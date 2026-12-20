"""Summarise the local radio SQLite table without using its labels or joining flows."""
import sqlite3
from contextlib import closing

DEVICE = "cellid, ue_id, rnti"
VALID_TIME = "typeof(timestamp) IN ('integer','real') AND abs(timestamp) < 1e20"
VALID_DEVICE = "cellid IS NOT NULL AND ue_id IS NOT NULL AND nullif(trim(rnti),'') IS NOT NULL"


def audit_radio(path):
    if any(path.with_name(path.name + suffix).exists() for suffix in ("-wal", "-journal")):
        raise ValueError("Radio database may be active. Supply a closed, stable SQLite snapshot.")
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=FILE")
        db.execute("PRAGMA cache_size=-16384")
        schema = {r[1]: r[2] for r in db.execute("PRAGMA table_info(lower_layer_data)")}
        if not {"cellid", "ue_id", "rnti", "timestamp"} <= schema.keys():
            raise ValueError("Unexpected lower_layer_data schema. Rerun without --radio-db for network only.")
        db.row_factory = sqlite3.Row

        def one(sql):
            return dict(db.execute(sql).fetchone())

        coverage = one(f"""SELECT count(*) AS rows, count(DISTINCT cellid) AS cells,
            count(DISTINCT ue_id) AS ue_ids, count(DISTINCT rnti) AS rntis,
            count(*) FILTER (WHERE NOT ({VALID_DEVICE})) AS missing_device,
            count(*) FILTER (WHERE NOT ({VALID_TIME})) AS invalid_time
            FROM lower_layer_data""")
        clock = one(f"""SELECT min(timestamp) AS first_tick, max(timestamp) AS last_tick,
            count(DISTINCT timestamp) AS distinct_ticks,
            count(*) FILTER (WHERE timestamp != cast(timestamp AS INTEGER)) AS fractional_ticks
            FROM lower_layer_data WHERE {VALID_TIME}""")
        first, last = clock["first_tick"], clock["last_tick"]
        units = {1: "seconds", 1000: "milliseconds", 10**6: "microseconds", 10**9: "nanoseconds"}
        clock["possible_unix_unit"] = next(
            (name for factor, name in units.items()
             if first is not None and 1e9 * factor <= first <= last < 3e9 * factor), None)
        # A gap may be a missing observation or a new capture. Never assign a boundary here.
        valid = f"FROM lower_layer_data WHERE {VALID_DEVICE} AND {VALID_TIME}"
        streams = one(f"""SELECT count(*) AS candidate_streams,
            count(*) FILTER (WHERE n > 1) AS multi_sample_streams,
            max(span) AS longest_span_ticks FROM (
              SELECT count(*) AS n, max(timestamp)-min(timestamp) AS span
              {valid} GROUP BY {DEVICE})""")
        streams.update(one(f"""SELECT count(*) AS cell_ue_pairs,
            count(*) FILTER (WHERE n > 1) AS pairs_with_multiple_rntis FROM (
              SELECT count(DISTINCT rnti) AS n {valid} GROUP BY cellid, ue_id)"""))
        streams.update(one(f"""SELECT count(*) AS cell_rnti_pairs,
            count(*) FILTER (WHERE n > 1) AS pairs_with_multiple_ue_ids FROM (
              SELECT count(DISTINCT ue_id) AS n {valid} GROUP BY cellid, rnti)"""))
        ambiguity = one(f"""SELECT count(*) AS repeated_device_ticks,
            coalesce(sum(n),0) AS rows_in_repeated_device_ticks FROM (
              SELECT count(*) AS n {valid} GROUP BY {DEVICE}, timestamp HAVING count(*)>1)""")
        ambiguity.update(one(f"""SELECT count(*) AS ticks_with_multiple_devices FROM (
            SELECT timestamp FROM (SELECT DISTINCT {DEVICE}, timestamp {valid})
            GROUP BY timestamp HAVING count(*)>1)"""))
        deltas = f"""SELECT timestamp - lag(timestamp) OVER (
            PARTITION BY {DEVICE} ORDER BY timestamp) AS dt {valid}"""
        intervals = one(f"""SELECT count(*) AS positive_intervals, min(dt) AS min_ticks,
            max(dt) AS max_ticks, avg(dt) AS mean_ticks FROM ({deltas}) WHERE dt>0""")
        intervals["common_ticks"] = [dict(r) for r in db.execute(f"""
            SELECT dt, count(*) AS n FROM ({deltas}) WHERE dt>0
            GROUP BY dt ORDER BY n DESC, dt LIMIT 5""")]
        return dict(schema=schema, coverage=coverage, clock=clock, device_mapping=streams,
                    ambiguous_radio_keys=ambiguity, sample_intervals=intervals,
                    capture_boundaries="Unknown. Device spans and gaps cannot identify experiments.",
                    linkage="unavailable", overlap=None, ambiguous_network_matches=None,
                    reason="No network event time, capture ID or verified endpoint-to-device map. "
                           "Clock units are inferred from magnitude only. No cross-layer join attempted.")
