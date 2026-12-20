"""Private, offline stage 02 audit of the NetsLab network summary."""
import argparse
import csv
import hashlib
import json
import math
import platform
import re
import sqlite3
import tempfile
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path

from detector.radio_audit import audit_radio

LABELS = ("traffic_type", "attack_category", "attack_type")
IDS = ("uid", "src_ip", "dst_ip", "src_port", "dst_port")
EXPECTED = set("""
uid src_ip src_port dst_ip dst_port proto service duration src_bytes dst_bytes
conn_state missed_bytes history src_pkts src_ip_bytes dst_pkts dst_ip_bytes
ip_proto http_trans_depth attack_category attack_type files_total_bytes
is_GET_mthd http_status_error is_file_transfered traffic_type
""".split())
MISSING = ("", "-", "?", "na", "n/a", "nan", "null", "none", "(empty)")
PROTOCOLS = {"tcp": 6, "udp": 17, "icmp": 1, "icmp6": 58, "icmpv6": 58}
INTEGER = re.compile(r"[+-]?[0-9]+")
GROUPS = {
    "uid": ("uid",),
    "address_pair": ("src_ip", "dst_ip"),
    "directed_5_tuple": ("src_ip", "dst_ip", "src_port", "dst_port", "proto"),
    **{key: (key,) for key in ("src_ip", "dst_ip", "src_port", "dst_port",
                               "proto", "service", "conn_state", "ip_proto")},
}
ROOT = Path(__file__).resolve().parents[1]
CACHE = Path.home() / ".cache/kagglehub/datasets/netslabdemo/netslab-5g-oran-idd/versions/4"


def log(message):
    print(message, flush=True)


def fingerprint(path):
    before = path.stat()
    with path.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"path": str(path.resolve()), "bytes": before.st_size,
            "mtime_ns": before.st_mtime_ns, "sha256": digest}


def verify_unchanged(info):
    stat = Path(info["path"]).stat()
    if (stat.st_size, stat.st_mtime_ns) != (info["bytes"], info["mtime_ns"]):
        raise ValueError("Input changed during audit. Use a stable local copy.")


def kind(value):
    text = value.strip()
    if text.lower() in MISSING:
        return "missing"
    if INTEGER.fullmatch(text):
        return "integer"
    try:
        return "real" if math.isfinite(float(text)) else "nonfinite"
    except ValueError:
        return "text"


def expected_proto(attack):
    # Only explicit transport names and TCP flags. No transport assumed for web/probe.
    words = set(re.findall("[a-z]+", attack.lower()))
    possible = set()
    if words & {"tcp", "syn", "ack", "rst", "fin"}:
        possible.add("tcp")
    for name in ("udp", "icmp"):
        if name in words:
            possible.add(name)
    return next(iter(possible)) if len(possible) == 1 else None


def protocol_check(attack, proto, number):
    expected = expected_proto(attack)
    name = proto.strip().lower()
    if not expected or name not in PROTOCOLS:
        status = "unassessed"
    elif expected == name or (expected == "icmp" and name.startswith("icmp")):
        status = "consistent"
    else:
        status = "review"
    try:
        code = float(number)
        conflict = name in PROTOCOLS and math.isfinite(code) and code != PROTOCOLS[name]
    except ValueError:
        conflict = False
    return status, conflict


def load_rows(path, db):
    # Store raw parsed strings. The vector retains every field outside IDs and labels.
    db.execute("""CREATE TABLE flows(uid TEXT, src_ip TEXT, dst_ip TEXT,
        src_port TEXT, dst_port TEXT, proto TEXT, service TEXT, conn_state TEXT,
        ip_proto TEXT, vector TEXT, lid INTEGER)""")
    labels, combinations, protocols = {}, Counter(), Counter()
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        header = next(reader, [])
        if len(header) != len(EXPECTED) or set(header) != EXPECTED:
            raise ValueError("Header differs from stage 01. Review schema and possible time or capture fields.")
        features = [k for k in header if k not in LABELS + IDS]
        profiles = {k: Counter() for k in header}
        markers = {k: Counter() for k in header}
        indexes = [header.index(k) for k in features]
        count = 0
        for count, row in enumerate(reader, 1):
            if len(row) != len(header):
                raise ValueError(f"Wrong column count ending at physical line {reader.line_num}")
            data = dict(zip(header, row))
            for key, value in data.items():
                dtype = kind(value)
                profiles[key][dtype] += 1
                if dtype == "missing":
                    markers[key][value.strip().lower()] += 1
            label = tuple(data[k] for k in LABELS)
            proto, number = data["proto"], data["ip_proto"]
            if max(map(len, (*label, proto, number))) > 128:
                raise ValueError(f"Unexpected long label/protocol at record {count}")
            lid = labels.setdefault(label, len(labels))
            combinations[label] += 1
            protocols[label, proto, number] += 1
            if len(labels) > 1024 or len(protocols) > 4096:
                raise ValueError("Unexpected label/protocol cardinality. Review schema before increasing limits.")
            vector = json.dumps([row[i] for i in indexes], separators=(",", ":"))
            db.execute("INSERT INTO flows VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       (*(data[k] for k in IDS), proto, data["service"], data["conn_state"],
                        number, vector, lid))
            if count % 50000 == 0:
                log(f"Read {count:,} network records")
        if not count:
            raise ValueError("CSV has a header but no records")
    db.commit()
    columns = {}
    classes = {k: Counter() for k in LABELS}
    for label, n in combinations.items():
        for key, value in zip(LABELS, label):
            classes[key][value] += n
    for key, profile in profiles.items():
        observed = set(profile) - {"missing"}
        if not observed:
            inferred = "all missing"
        elif observed <= {"integer", "real"}:
            inferred = "real" if "real" in observed else "integer"
        else:
            inferred = "mixed" if len(observed) > 1 else next(iter(observed))
        columns[key] = dict(inferred=inferred, counts=profile, missing=profile["missing"],
                            missing_markers=markers[key])
    details, checks = [], Counter()
    for (label, proto, number), n in protocols.most_common():
        status, conflict = protocol_check(label[2], proto, number)
        checks[status] += n
        checks["protocol_number_conflicts"] += n * conflict
        details.append(dict(zip(LABELS, label), proto=proto, ip_proto=number, rows=n,
                            label_check=status, number_conflict=conflict))
    return list(labels), dict(rows=count, column_count=len(header), header=header,
        vector_fields=features, columns=columns, classes=classes,
        joint_labels=[dict(zip(LABELS, key), rows=n) for key, n in combinations.most_common()],
        protocol_checks={k: checks[k] for k in
                         ("review", "consistent", "unassessed", "protocol_number_conflicts")},
        protocols=details)


def grouped(db, fields, complete_only=False):
    # One sorted disk query per definition. Only the current group's label counts
    # need to be resident. Field names come exclusively from constants above.
    keys = ", ".join(fields)
    where, params = "", []
    if complete_only:
        marks = ",".join("?" for _ in MISSING)
        where = "WHERE " + " AND ".join(
            f"lower(trim({k}, ?)) NOT IN ({marks})" for k in fields)
        params = [" \r\n\t\v\f", *MISSING] * len(fields)
    cursor = db.execute(f"""SELECT {keys}, lid, count(*) FROM flows {where}
                            GROUP BY {keys}, lid ORDER BY {keys}, lid""", params)
    for _, rows in groupby(cursor, key=lambda r: r[:-2]):
        yield {row[-2]: row[-1] for row in rows}


def duplicates(db, labels, fields):
    summary = dict(distinct_vectors=0, repeated_vectors=0, rows_in_repeats=0,
                   repeated_same_label_groups=0, redundant_rows_same_labels=0, conflicting_vectors=0,
                   rows_in_conflicts=0, conflicts_by_label={k: 0 for k in LABELS},
                   redacted_examples=[])
    for hits in grouped(db, fields):
        summary["distinct_vectors"] += 1
        n = sum(hits.values())
        if n < 2:
            continue
        summary["repeated_vectors"] += 1
        summary["rows_in_repeats"] += n
        summary["repeated_same_label_groups"] += sum(v > 1 for v in hits.values())
        summary["redundant_rows_same_labels"] += n - len(hits)
        if len(hits) > 1:
            summary["conflicting_vectors"] += 1
            summary["rows_in_conflicts"] += n
            for i, key in enumerate(LABELS):
                if len({labels[lid][i] for lid in hits}) > 1:
                    summary["conflicts_by_label"][key] += 1
            if len(summary["redacted_examples"]) < 3:
                summary["redacted_examples"].append(
                    {"rows": n, "distinct_label_triples": len(hits),
                     "labels": [labels[lid] for lid in list(hits)[:4]]})
    return summary


def group_stats(db, labels, fields, total):
    by_label = {k: {"groups_per_class": Counter(), "mixed_groups": 0,
                    "rows_in_pure_repeated_groups": 0} for k in LABELS}
    groups = rows = repeated = largest = mixed = 0
    for hits in grouped(db, fields, complete_only=True):
        n = sum(hits.values())
        rows += n
        groups += 1
        repeated += n > 1
        largest = max(largest, n)
        mixed += len(hits) > 1
        for i, key in enumerate(LABELS):
            values = {labels[lid][i] for lid in hits}
            stats = by_label[key]
            stats["groups_per_class"].update(sorted(values))
            stats["mixed_groups"] += len(values) > 1
            if len(values) == 1 and n > 1:
                stats["rows_in_pure_repeated_groups"] += n
    return dict(fields=fields, rows_with_missing_key=total-rows, distinct_groups=groups,
                repeated_groups=repeated, excess_rows=rows-groups, largest_group=largest,
                groups_with_multiple_label_triples=mixed, by_label=by_label)


def network_audit(path, scratch):
    with closing(sqlite3.connect(scratch)) as db:
        db.execute("PRAGMA temp_store=FILE")
        db.execute("PRAGMA cache_size=-32768")
        log("Reading CSV and profiling fields")
        labels, result = load_rows(path, db)
        log(f"Read {result['rows']:,} records. Counting duplicates on disk")
        definitions = {
            "all_nonlabels": (*IDS, "vector"),
            "without_uid": (*IDS[1:], "vector"),
            "behaviour": ("vector",),
        }
        result["duplicates"] = {}
        for name, keys in definitions.items():
            log(f"Comparing vectors: {name}")
            result["duplicates"][name] = duplicates(db, labels, keys)
        full = result["duplicates"]["all_nonlabels"]
        result["exact_duplicates"] = dict(
            repeated_distinct_rows=full["repeated_same_label_groups"],
            excess_rows=full["redundant_rows_same_labels"],
            rows_in_repeated_sets=full["repeated_same_label_groups"] + full["redundant_rows_same_labels"])
        result["groups"] = {}
        for name, fields in GROUPS.items():
            log(f"Counting candidate groups: {name}")
            result["groups"][name] = group_stats(db, labels, fields, result["rows"])
        result["independent_captures_per_class"] = None
        result["time"] = dict(event_timestamp=None, capture_id=None, precision=None,
                              overlap=None, reason="Only duration is present. No event clock.")
        return result


def check_totals(net):
    """Reject incomplete accounting before writing a success marker."""
    n = net["rows"]
    totals = [sum(c["counts"].values()) for c in net["columns"].values()]
    totals.extend(sum(c.values()) for c in net["classes"].values())
    totals.extend(sum(r["rows"] for r in net[k]) for k in ("joint_labels", "protocols"))
    totals.extend(g["distinct_groups"] + g["excess_rows"] + g["rows_with_missing_key"]
                  for g in net["groups"].values())
    totals.extend(d["distinct_vectors"] - d["repeated_vectors"] + d["rows_in_repeats"]
                  for d in net["duplicates"].values())
    if any(total != n for total in totals):
        raise ValueError("Inconsistent row counts across audit summaries")


def report(data):
    net = data["network"]
    src = data["provenance"]["network"]
    uid = net["groups"]["uid"]
    lines = [
        "# Stage 02 | Private exploratory audit", "",
        f"{net['rows']:,} records, {net['column_count']} columns, {src['bytes']:,} bytes.",
        f"Local SHA-256 {src['sha256']}.",
        data["provenance"]["source"], "",
        "## Interpretation limits", "",
        *["- " + warning for warning in data["warnings"]], "",
        "## Fields", "", "Field | Inferred type | Candidate missing | Nonfinite",
        "---|---|---:|---:",
    ]
    for field, info in net["columns"].items():
        lines.append(f"{field} | {info['inferred']} | {info['missing']} | "
                     f"{info['counts'].get('nonfinite', 0)}")
    lines += ["", "## Labels and protocols", ""]
    for key, counts in net["classes"].items():
        lines.append(f"- {key} (up to 30 most frequent) " + repr(counts.most_common(30)))
    lines += ["", "Most frequent (traffic_type, attack_category, attack_type) triples, up to 30", ""]
    for item in net["joint_labels"][:30]:
        lines.append(f"- {tuple(item[k] for k in LABELS)!r} — {item['rows']:,}")
    checks = net["protocol_checks"]
    lines += ["", f"Protocol screen against attack_type — {checks['review']:,} require review, "
              f"{checks['consistent']:,} consistent, {checks['unassessed']:,} unassessed. "
              f"Separate proto/ip_proto conflicts — {checks['protocol_number_conflicts']:,}.", "",
              "Up to ten label or number discrepancies, with all endpoint details suppressed", ""]
    flags = [r for r in net["protocols"] if r["label_check"] == "review" or r["number_conflict"]]
    for r in flags[:10]:
        lines.append(f"- {r['rows']:,} rows, {r['attack_category']!r} / {r['attack_type']!r}, "
                     f"proto {r['proto']!r}, ip_proto {r['ip_proto']!r}, "
                     f"label screen {r['label_check']}, number conflict {r['number_conflict']}")
    if not flags:
        lines.append("No flags under the specified rules.")
    exact = net["exact_duplicates"]
    lines += ["", "## Repetitions and label conflicts", "",
              f"{exact['repeated_distinct_rows']:,} distinct full rows repeat, "
              f"accounting for {exact['excess_rows']:,} copies after the first occurrence.",
              f"Repeated UIDs {uid['repeated_groups']:,}, excess occurrences {uid['excess_rows']:,}, "
              f"UIDs with multiple label triples {uid['groups_with_multiple_label_triples']:,}.",
              "", "Vector | Distinct | Repeated | Vectors with conflicting labels | Rows in conflicts",
              "---|---:|---:|---:|---:"]
    for name, d in net["duplicates"].items():
        lines.append(f"{name} | {d['distinct_vectors']} | {d['repeated_vectors']} | "
                     f"{d['conflicting_vectors']} | {d['rows_in_conflicts']}")
    lines += ["", "Behaviour omits the three labels, UID, both addresses and both ports. "
              "See counts.json for definitions, per-label conflicts and redacted examples.",
              "", "## Grouping and collection shortcuts", "",
              "Pure rows below belong to repeated groups with just one attack_category. "
              "Check largest groups and class support before interpreting purity.",
              "", "Key | Groups | Missing rows | Largest | Mixed categories | Pure rows | Groups per attack_category (up to 12)",
              "---|---:|---:|---:|---:|---:|---"]
    for name, group in net["groups"].items():
        s = group["by_label"]["attack_category"]
        lines.append(f"{name} | {group['distinct_groups']} | {group['rows_with_missing_key']} | "
                     f"{group['largest_group']} | {s['mixed_groups']} | "
                     f"{s['rows_in_pure_repeated_groups']} | {s['groups_per_class'].most_common(12)!r}")
    lines += ["", "## Radio", ""]
    if data["radio"] is None:
        lines.append("Optional input omitted. No linkage attempted.")
    else:
        radio = data["radio"]
        lines.append(f"Linkage {radio['linkage']}. {radio['reason']}")
        for key in ("coverage", "clock", "device_mapping", "sample_intervals",
                    "ambiguous_radio_keys", "capture_boundaries"):
            lines.append(f"- {key} {radio[key]}")
    return "\n".join(lines) + "\n"


WARNINGS = [
    "Exploratory, label-bearing output. Exclude this directory from runtime, retrieval and public commits.",
    "The local metadata describes Zeek flows and experiments organised by attack/tool. "
    "It does not establish how each row was labelled. Treat scenario labels as plausible. "
    "Protocol mismatches and mixed labels warrant review, not automatic relabelling or removal.",
    "Treat traffic_type, attack_category and attack_type as possible targets or direct leaks. "
    "Paths, UID, endpoints, ports, protocol and service can reveal the collection environment.",
    "No timestamp or capture ID. Time precision, temporal overlap and independent group counts "
    "per class are unknown. UID, address pairs and directed five-tuples are proxies only.",
    "Missing markers are candidates. Literal values remain intact for duplicate and class counts. "
    "An unassessed protocol is not agreement. Number conflicts may overlap the other counts.",
    "Checksums identify local files. Upstream identity, release mapping and completeness remain unverified.",
]


def run(csv_path, radio_path, output):
    output.mkdir(exist_ok=False, parents=True)
    log(f"Private output directory: {output}")
    log("Fingerprinting inputs")
    provenance = dict(network=fingerprint(csv_path), python=platform.python_version(),
                      sqlite=sqlite3.sqlite_version, created_utc=datetime.now(timezone.utc).isoformat(),
                      scripts={p.name: fingerprint(p)["sha256"] for p in
                               (Path(__file__), Path(__file__).with_name("radio_audit.py"))})
    cached = csv_path.resolve() == (CACHE / "Network_Dataset.csv").resolve()
    provenance["source"] = (
        "netslabdemo/netslab-5g-oran-idd, KaggleHub cache version 4. "
        "Stage 01 metadata DOI 10.34740/kaggle/dsv/12757426, CC BY 4.0."
        if cached else "User-supplied path. Release unknown.")
    radio = None
    if radio_path:
        log("Checking read-only radio schema and sampling")
        provenance["radio"] = fingerprint(radio_path)
        radio = audit_radio(radio_path)
        verify_unchanged(provenance["radio"])
    with tempfile.TemporaryDirectory(dir=output) as scratch:
        network = network_audit(csv_path, Path(scratch) / "groups.sqlite")
    check_totals(network)
    verify_unchanged(provenance["network"])
    data = dict(provenance=provenance, network=network, radio=radio,
                warnings=WARNINGS, missing_candidates=MISSING)
    (output / "counts.json").write_text(json.dumps(data, indent=2, allow_nan=False) + "\n",
                                        encoding="utf-8")
    (output / "summary.md").write_text(report(data), encoding="utf-8")
    (output / "SUCCESS").write_text(provenance["network"]["sha256"] + "\n", encoding="ascii")
    log(f"SUCCESS: {network['rows']:,} rows. Review summary.md and counts.json in {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", type=Path, required=True)
    parser.add_argument("--radio-db", type=Path, help="Optional local Lower_Layer_Data.db")
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    run(args.csv, args.radio_db, ROOT / "local" / "audit" / stamp)


if __name__ == "__main__":
    main()
