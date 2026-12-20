"""Stage 04. Re-running the same command resumes at the last committed phase."""
import argparse
import csv
import hashlib
import json
import platform
import sqlite3
from collections import Counter
from contextlib import closing, ExitStack
from itertools import groupby
from pathlib import Path

from detector.audit import EXPECTED, ROOT, protocol_check, verify_unchanged
from detector.partition import RATIOS, SEED, link_records, plan, save_plan
from detector.preprocessing import (TARGET, CLASSES, NUMERIC, CATEGORICAL, FEATURES, MISSING,
                                    fit_training, float_key, parse, transform)

AUDIT = ROOT / "local/audit/20261220T113526291604Z"
OUTPUT = ROOT / "local/prepare/stage04"
LIMITS = [
    "Grouped within one testbed. No reliable clock, session boundary or capture ID.",
    "Addresses can recur across partitions. They are excluded from predictors.",
    "Contradictions are retained. Scenario agreement cannot verify malicious intent.",
    "Network only. No verified label-independent radio alignment. No active learning.",
    "Class weights are for later RF training only. No resampling or scoring here.",
]


def log(text):
    print(text, flush=True)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def save(path, value):
    temp = path.with_suffix(path.suffix + ".partial")
    temp.write_text(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    encoding="utf-8")
    temp.replace(path)


def packed(values):
    return json.dumps(values, separators=(",", ":"), allow_nan=False)


def check_input(source, audit):
    info = json.loads((audit / "counts.json").read_text(encoding="utf-8"))
    expected = info["provenance"]["network"]["sha256"]
    if (audit / "SUCCESS").read_text().strip() != expected:
        raise ValueError("Stage 02 marker does not match counts.json")
    stat = source.stat()
    log("Checking source SHA-256 against the completed audit")
    if digest(source) != expected:
        raise ValueError("CSV differs from the audited file. Preserve both and review provenance.")
    signature = dict(path=str(source.resolve()), bytes=stat.st_size, mtime_ns=stat.st_mtime_ns,
                     sha256=expected)
    verify_unchanged(signature)
    scripts = ["prepare.py", "partition.py", "preprocessing.py", "audit.py"]
    return dict(source=signature, audit_sha256=digest(audit / "counts.json"),
                expected_rows=info["network"]["rows"],
                expected_excess=info["network"]["exact_duplicates"]["excess_rows"],
                scripts={name: digest(Path(__file__).with_name(name)) for name in scripts},
                python=platform.python_version(), sqlite=sqlite3.sqlite_version, seed=SEED)


def ingest(db, source, provenance):
    db.execute("CREATE TABLE source_rows(n INTEGER PRIMARY KEY, raw TEXT NOT NULL)")
    with source.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        header = next(reader, [])
        if len(header) != len(EXPECTED) or set(header) != EXPECTED:
            raise ValueError("Expected the audited 26 columns")
        n = 0
        for n, row in enumerate(reader, 1):
            if len(row) != len(header):
                raise ValueError(f"Wrong width at data record {n}")
            db.execute("INSERT INTO source_rows VALUES (?,?)", (n, packed(row)))
            if n % 100000 == 0:
                log(f"Read {n:,} source records")
    verify_unchanged(provenance["source"])
    if n != provenance["expected_rows"]:
        raise ValueError("Record count differs from audit")
    return dict(header=header, rows=n)


def observation(raw, header):
    return dict(zip(header, json.loads(raw), strict=True))


def keys(row, values):
    uid = row["uid"].strip()
    if not uid or values[len(NUMERIC)] is None:
        raise ValueError("Missing UID or protocol prevents protected grouping")
    endpoints = sorted((row[k+"_ip"].strip().lower(), int(row[k+"_port"]))
                       for k in ("src", "dst"))
    if any(not ip for ip, _ in endpoints):
        raise ValueError("Missing endpoint prevents protected grouping")
    flow = packed([*endpoints, values[len(NUMERIC)]])
    pair = packed([p[0] for p in endpoints])
    # Missing values have their own mask. A second check follows imputation.
    nums = values[:len(NUMERIC)]
    signature = (bytes(x is None for x in nums) + float_key([x or 0 for x in nums])
                 + packed(values[len(NUMERIC):]).encode())
    return uid, flow, pair, signature


def deduplicate(db, header, provenance):
    db.execute("""CREATE TABLE records(
        id INTEGER PRIMARY KEY, n INTEGER, copies INTEGER, rid TEXT, uid TEXT,
        flow TEXT, pair TEXT, signature BLOB, target TEXT, original TEXT,
        subtype TEXT, screen TEXT, number_conflict INTEGER)""")
    db.execute("CREATE TABLE copies(n INTEGER PRIMARY KEY, representative INTEGER)")
    before, after, warnings = Counter(), Counter(), Counter()
    raw_targets, unique_targets = Counter(), Counter()
    source = db.execute("SELECT raw,n FROM source_rows ORDER BY raw,n")
    for idx, (raw, matches) in enumerate(groupby(source, key=lambda r: r[0]), 1):
        n = next(matches)[1]
        multiplicity = 1
        for _, duplicate in matches:
            db.execute("INSERT INTO copies VALUES (?,?)", (duplicate, n))
            multiplicity += 1
        row = observation(raw, header)
        original = row["attack_category"]
        if original not in TARGET:
            raise ValueError(f"Unexpected attack_category at record {n}")
        target = TARGET[original]
        before[original] += multiplicity
        after[original] += 1
        raw_targets[target] += multiplicity
        unique_targets[target] += 1
        values = parse(row)
        for key, value in zip(NUMERIC, values):
            if value is not None and value < 0:
                warnings[key + "_negative"] += 1
            if key in NUMERIC[-3:] and value not in (None, 0, 1):
                warnings[key + "_nonbinary"] += 1
        uid, flow, pair, signature = keys(row, values)
        # No target, split, category prefix or readable row number in the case ID.
        rid = hashlib.sha256(packed([provenance["source"]["sha256"], uid, n]).encode()).hexdigest()[:32]
        status, conflict = protocol_check(row["attack_type"], row["proto"], row["ip_proto"])
        db.execute("INSERT INTO records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (idx, n, multiplicity, rid, uid, flow, pair, signature, target, original,
                    row["attack_type"], status, conflict))
        if idx % 100000 == 0:
            log(f"Retained {idx:,} distinct parsed rows")
    excess = before.total() - after.total()
    if before.total() != provenance["expected_rows"] or excess != provenance["expected_excess"]:
        raise ValueError("Exact row accounting differs from the completed audit")
    db.execute("CREATE UNIQUE INDEX record_ids ON records(rid)")
    return dict(before_by_original=before, after_by_original=after, exact_copies=excess,
                before_by_target=raw_targets, after_by_target=unique_targets,
                representatives=after.total(), coding_flags_retained=warnings)


def training_rows(db, header):
    cursor = db.execute("""SELECT raw,target FROM assigned JOIN source_rows USING(n)
                           WHERE part='train' ORDER BY id""")
    for i, (raw, target) in enumerate(cursor, 1):
        if i % 100000 == 0:
            log(f"Read {i:,} training records for preprocessing")
        yield parse(observation(raw, header)), target


def overlap(db, field):
    # Field names are internal constants. No row-level keys leave the restricted DB.
    return db.execute(f"""SELECT count(*) FROM (
        SELECT {field} FROM checked GROUP BY {field} HAVING min(part) != max(part))""").fetchone()[0]


def export(db, out, header, fitted, allocation):
    private, cases = out / "restricted", out / "cases"
    cases.mkdir(exist_ok=True)
    # Store keys for independent checks on the actual published assignment.
    db.execute("""CREATE TEMP TABLE checked(
        part TEXT, component INTEGER, uid TEXT, flow TEXT, pair TEXT,
        signature BLOB, transformed BLOB, exact BLOB, rid TEXT)""")
    totals = {part: Counter() for part in RATIOS}
    flags = {part: {k: Counter() for k in CLASSES} for part in RATIOS}
    with ExitStack() as stack:
        def writer(path, fields):
            file = stack.enter_context(path.open("w", newline="", encoding="utf-8"))
            w = csv.writer(file)
            w.writerow(fields)
            return w

        observations = writer(cases / "observations.csv.partial", ["record_id", *FEATURES])
        manifests = {p: writer(private / f"{p}.csv", [
            "record_id", "group_id", "source_record", "multiplicity", "target",
            "attack_category", "attack_type", "protocol_screen", "number_conflict"])
            for p in RATIOS}
        cursor = db.execute("""SELECT rid,component,n,copies,target,original,subtype,
            screen,number_conflict,part,uid,flow,pair,signature,raw
            FROM assigned JOIN source_rows USING(n) ORDER BY rid""")
        for i, item in enumerate(cursor, 1):
            (rid, group, n, copies, target, original, subtype, screen, conflict,
             part, uid, flow, pair, signature, raw) = item
            row = observation(raw, header)
            features = [row[k] for k in FEATURES]
            observations.writerow([rid, *features])
            manifests[part].writerow([rid, group, n, copies, target, original, subtype, screen, conflict])
            transformed = float_key(transform(parse(row), fitted))
            db.execute("INSERT INTO checked VALUES (?,?,?,?,?,?,?,?,?)",
                       (part, group, uid, flow, pair, signature, transformed,
                        hashlib.sha256(raw.encode()).digest(), rid))
            totals[part][target] += 1
            flags[part][target][screen] += 1
            flags[part][target]["number_conflict"] += conflict
            if i % 100000 == 0:
                log(f"Exported {i:,} opaque cases")
    if any(totals[p] != allocation["splits"][p]["classes"] for p in RATIOS):
        raise ValueError("Exported class totals differ from plan")
    protected = {}
    for key in ("component", "uid", "flow", "signature", "transformed", "exact", "rid"):
        log(f"Checking partition overlap: {key}")
        protected[key] = overlap(db, key)
    leakage = dict(protected_cross_partition_keys=protected,
                   shared_address_pairs=overlap(db, "pair"),
                   checks_passed=not any(protected.values()), limitations=LIMITS)
    save(out / "leakage.json", leakage)
    if not leakage["checks_passed"]:
        raise ValueError("Cross-partition overlap. Review leakage.json. Do not use these outputs.")
    (cases / "observations.csv.partial").replace(cases / "observations.csv")
    return dict(protocol_screen_by_partition_and_target=flags, leakage=leakage)


def summary_text(summary):
    allocation = summary["allocation"]
    lines = ["Stage 04 | " + summary["status"],
             f"Distinct rows {summary['dedup']['representatives']:,} | "
             f"exact copies {summary['dedup']['exact_copies']:,} | "
             f"components {allocation['components']:,}",
             "Partition    Rows        Groups      " + "   ".join(CLASSES)]
    for p, s in allocation["splits"].items():
        nums = "   ".join(f"{s['classes'][k]:,}" for k in CLASSES)
        lines.append(f"{p:12} {s['rows']:>9,}  {s['groups']:>9,}      {nums} ({s['fraction']:.2%})")
    lines.append(f"Largest linked group {allocation['largest_components'][0]['size']:,} records")
    lines.append(f"Mixed five-class vectors {summary['conflicts']['target']['mixed_vectors']:,}")
    lines.extend(allocation["errors"])
    if "failure" in summary:
        lines.append(summary["failure"])
    if "leakage" in summary:
        lines.append(f"Protected overlap counts {summary['leakage']['protected_cross_partition_keys']}")
        lines.append(f"Shared address pairs {summary['leakage']['shared_address_pairs']:,}")
    lines.extend(LIMITS)
    return "\n".join(lines) + "\n"


def write_summary(out, summary):
    save(out / "summary.json", summary)
    (out / "summary.txt").write_text(summary_text(summary), encoding="utf-8")


def checkpoint(db, name, task):
    previous = db.execute("SELECT result FROM progress WHERE phase=?", (name,)).fetchone()
    if previous:
        log(f"Using checkpoint: {name}")
        return json.loads(previous[0])
    log(f"Starting: {name}")
    with db:
        db.execute("BEGIN IMMEDIATE")
        result = task()
        db.execute("INSERT INTO progress VALUES (?,?)", (name, packed(result)))
    log(f"Committed: {name}")
    return result


def prepare(source, audit, out):
    provenance = check_input(source, audit)
    private = out / "restricted"
    private.mkdir(parents=True, exist_ok=True)
    marker = out / "SUCCESS"
    config = out / "provenance.json"
    if config.exists():
        if json.loads(config.read_text(encoding="utf-8")) != provenance:
            raise ValueError("Source, audit, implementation or environment changed. Use a fresh --run.")
    elif any(private.iterdir()) or len(list(out.iterdir())) > 1:
        raise ValueError("Unrecognized run directory. Choose a fresh --run.")
    else:
        save(config, provenance)
    if marker.exists():
        checksums = json.loads(marker.read_text(encoding="utf-8"))
        for name, expected in checksums.items():
            if digest(out / name) != expected:
                raise ValueError(f"Published output changed: {name}. Preserve run and investigate.")
        log(f"SUCCESS already verified in {out}")
        return

    database = private / "preparation.sqlite"
    with closing(sqlite3.connect(database)) as db:
        db.execute("PRAGMA temp_store=FILE")
        db.execute("PRAGMA cache_size=-65536")
        db.execute("CREATE TABLE IF NOT EXISTS progress(phase TEXT PRIMARY KEY, result TEXT)")
        source_info = checkpoint(db, "ingest", lambda: ingest(db, source, provenance))
        header = source_info["header"]
        dedup = checkpoint(db, "deduplicate", lambda: deduplicate(db, header, provenance))
        conflicts = checkpoint(db, "link", lambda: link_records(db))

        def allocate_groups():
            assignment, diagnostics = plan(db)
            save(out / "group_report.json", diagnostics)
            if diagnostics["errors"]:
                write_summary(out, dict(status="BLOCKED", dedup=dedup, conflicts=conflicts,
                                        allocation=diagnostics))
                raise ValueError("Grouped allocation failed. Review summary.txt and group_report.json. "
                                 "No constraints were relaxed.")
            save_plan(db, assignment)
            return diagnostics

        allocation = checkpoint(db, "allocate", allocate_groups)
        summary = dict(status="INCOMPLETE", dedup=dedup, conflicts=conflicts,
                       allocation=allocation, provenance=provenance, limitations=LIMITS)
        write_summary(out, summary)
        fitted, reference = checkpoint(db, "train-only statistics",
                                       lambda: fit_training(training_rows(db, header)))
        log("Writing private split manifests and feature-only observations")
        try:
            summary.update(export(db, out, header, fitted, allocation))
        except ValueError as error:
            write_summary(out, dict(summary, status="BLOCKED", failure=str(error)))
            raise

    verify_unchanged(provenance["source"])
    log("Fingerprinting artifacts")
    manifest_hash = digest(private / "train.csv")
    fitted["training_manifest_sha256"] = manifest_hash
    reference["training_manifest_sha256"] = manifest_hash
    reference["reference_id"] = hashlib.sha256(packed(reference).encode()).hexdigest()
    save(out / "preprocessing.json", fitted)
    save(out / "benign_reference.json", reference)
    save(out / "classes.json", dict(order=CLASSES, mapping=TARGET))
    save(out / "schema.json", dict(features=FEATURES, numeric=NUMERIC, categorical=CATEGORICAL,
         missing_markers=MISSING, source_columns=header, case_columns=["record_id", *FEATURES],
         normalization="strip, lower proto, upper conn_state, finite numeric, zero canonicalised",
         units="Original CSV units. No unit conversion or inferred measurement units."))
    summary.update(status="COMPLETE", training_manifest_sha256=manifest_hash,
                   class_weights=fitted["class_weights"], benign_rows=reference["global"]["rows"])
    write_summary(out, summary)
    files = ["summary.json", "summary.txt", "provenance.json", "group_report.json",
             "preprocessing.json", "benign_reference.json", "classes.json", "schema.json",
             "leakage.json", "cases/observations.csv", "restricted/preparation.sqlite",
             *(f"restricted/{p}.csv" for p in RATIOS)]
    save(marker, {name: digest(out / name) for name in files})
    log(f"SUCCESS: {out / 'summary.txt'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", required=True, type=Path)
    parser.add_argument("--audit", type=Path, default=AUDIT, help="Completed stage 02 directory")
    parser.add_argument("--run", default="stage04", help="Private run name, also used to resume")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("--run must be alphanumeric")
    out = OUTPUT.parent / args.run
    log(f"Private run: {out}")
    try:
        prepare(args.csv, args.audit, out)
    except (ValueError, OSError, sqlite3.Error, csv.Error, OverflowError) as error:
        parser.exit(1, f"STOP: {error}\nPreserve {out}. Do not use incomplete outputs.\n")


if __name__ == "__main__":
    main()
