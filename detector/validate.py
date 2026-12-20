"""Stage 06. Score the complete validation partition only, without fitting."""
import argparse
from collections import Counter
from contextlib import closing
import csv
from datetime import datetime, timezone
from itertools import batched, zip_longest
import json
from pathlib import Path
import sqlite3

import numpy as np

from detector.predict import ASSETS, check, class_indices, digest, load_detector
from detector.preprocessing import CLASSES, FEATURES, TARGET, parse, transform
from detector.validation_metrics import analyse
from detector.validation_report import render

ROOT = Path(__file__).resolve().parents[1]
VALIDATION = "restricted/validation.csv"
DATABASE = "restricted/preparation.sqlite"
BATCH = 4096


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def save(path, obj):
    path.write_text(json.dumps(obj, indent=2, allow_nan=False) + "\n", encoding="utf-8")


def preflight(prepared, bundle):
    hashes = read(prepared / "SUCCESS")
    for name in ("summary.json", "leakage.json", "schema.json"):
        check(digest(prepared / name) == hashes[name], f"Preparation mismatch: {name}")
    summary = read(prepared / "summary.json")
    checks = read(prepared / "leakage.json")
    check(summary["status"] == "COMPLETE" and not summary["allocation"]["errors"]
          and summary["leakage"] == checks and checks["checks_passed"] is True
          and checks["protected_cross_partition_keys"] == dict.fromkeys(
              ("component", "exact", "flow", "rid", "signature", "transformed", "uid"), 0),
          "Stage 04 integrity checks failed")
    check(digest(bundle / "manifest.json") == (bundle / "SUCCESS").read_text().strip(),
          "Stage 05 completion marker mismatch")
    m = read(bundle / "manifest.json")
    check(m["preparation_sha256"] == hashes[DATABASE]
          and m["training_manifest_sha256"] == hashes["restricted/train.csv"]
          and all(m["sha256"][k] == hashes[k] for k in ASSETS)
          and m["training_classes"] == summary["allocation"]["splits"]["train"]["classes"],
          "Detector and preparation differ")
    split = summary["allocation"]["splits"]["validation"]
    check(set(split["classes"]) == set(CLASSES) and min(split["classes"].values()) > 0
          and sum(split["classes"].values()) == split["rows"], "Invalid validation support")
    return hashes, split, m


def validation_rows(root, fitted):
    """Select only validation observations and match every restricted membership row."""
    columns = read(root / "schema.json")["source_columns"]
    check(len(columns) == len(set(columns)), "Duplicate field in preparation schema")
    fields = ", ".join(f"json_extract(raw, '$[{columns.index(k)}]')" for k in FEATURES)
    sql = f"""SELECT rid,component,target,original,subtype,{fields}
              FROM assigned JOIN source_rows USING(n) WHERE part='validation' ORDER BY rid"""
    uri = (root / DATABASE).resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db, (root / VALIDATION).open(
            encoding="utf-8", newline="") as f:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=FILE")
        previous = ""
        for row, member in zip_longest(db.execute(sql), csv.DictReader(f, strict=True)):
            check(row is not None and member is not None, "Validation length mismatch")
            rid, group, target, original, subtype, *values = row
            expected = tuple(member[k] for k in ("record_id", "group_id", "target",
                                                  "attack_category", "attack_type"))
            check((rid, str(group), target, original, subtype) == expected and rid > previous
                  and TARGET[original] == target, "Invalid validation membership or class mapping")
            previous = rid
            observation = dict(zip(FEATURES, values, strict=True))
            yield (rid, group, CLASSES.index(target), original, subtype,
                   transform(parse(observation), fitted))


def batch_scores(forest, vectors):
    """Batched equivalent of detector.predict.describe, in the same tree order."""
    order = np.array(class_indices(forest.classes_))
    n = len(vectors)
    totals = np.zeros((n, len(CLASSES)))
    votes = np.zeros_like(totals, dtype=np.int32)
    ties = np.zeros(n, dtype=np.int32)
    check(len(forest.estimators_) > 0 and np.isfinite(vectors).all(), "Empty RF or nonfinite data")
    for tree in forest.estimators_:
        columns = order[class_indices(tree.classes_)]
        scores = np.asarray(tree.predict_proba(vectors))[:, np.argsort(columns)]
        check(scores.shape == totals.shape and np.isfinite(scores).all()
              and scores.min() >= 0 and scores.max() <= 1
              and np.allclose(scores.sum(axis=1), 1., rtol=1e-9, atol=1e-8),
              "Invalid tree outputs")
        totals += scores
        votes[np.arange(n), scores.argmax(axis=1)] += 1
        ties += (scores == scores.max(axis=1, keepdims=True)).sum(axis=1) > 1
    return totals / len(forest.estimators_), votes, ties


def collect(rows, forest, split, log):
    n = split["rows"]
    ids, original, subtype = [], [], []
    groups = np.empty(n, dtype=np.int64)
    y = np.empty(n, dtype=np.int32)
    scores = np.empty((n, len(CLASSES)))
    votes = np.empty_like(scores, dtype=np.int32)
    ties = np.empty(n, dtype=np.int32)
    i = 0
    for block in batched(rows, BATCH):
        end = i + len(block)
        check(end <= n, "Unexpected extra validation rows")
        vectors = np.asarray([r[-1] for r in block], dtype=np.float32)
        for j, (rid, group, label, source, attack, _) in enumerate(block, i):
            ids.append(rid)
            groups[j], y[j] = group, label
            original.append(source)
            subtype.append(attack)
        scores[i:end], votes[i:end], ties[i:end] = batch_scores(forest, vectors)
        i = end
        log(f"Validation rows {i:,}/{n:,}")
    check(i == n and len(np.unique(groups)) == split["groups"]
          and Counter(CLASSES[k] for k in y) == split["classes"],
          "Validation group or class totals changed")
    return ids, y, scores, votes, ties, groups, np.asarray(original), np.asarray(subtype)


def export_predictions(path, data, details, model_id):
    ids, y, scores, votes, ties, groups, original, subtype = data
    cols = ["record_id", "model_id", "group_id", "scenario", "attack_category", "attack_type",
            "predicted", "runner_up", "correct", "top_score", "gap", "disagreement", "tied_trees",
            *["score_" + k for k in CLASSES], *["votes_" + k for k in CLASSES]]
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(cols)
        for i, rid in enumerate(ids):
            writer.writerow([rid, model_id, groups[i], CLASSES[y[i]], original[i], subtype[i],
                             CLASSES[details["predicted"][i]], CLASSES[details["runner_up"][i]],
                             int(not details["errors"][i]), details["top"][i], details["gap"][i],
                             details["disagreement"][i], ties[i], *scores[i], *votes[i]])
    # Highest-scoring errors, one per linked group. Flag the descriptive 0.90 cutoff.
    examples, seen = [], set()
    for i in np.argsort(-details["top"], kind="stable"):
        if not details["errors"][i] or groups[i] in seen:
            continue
        seen.add(groups[i])
        examples.append(dict(record_id=ids[i], scenario=CLASSES[y[i]],
                             predicted=CLASSES[details["predicted"][i]],
                             runner_up=CLASSES[details["runner_up"][i]],
                             high_confidence=bool(details["top"][i] >= .90),
                             scores=dict(zip(CLASSES, scores[i].tolist())),
                             votes=dict(zip(CLASSES, votes[i].tolist())),
                             gap=float(details["gap"][i]), disagreement=float(details["disagreement"][i])))
        if len(examples) == 10:
            break
    return examples


def run_validation(prepared, bundle, out):
    out.mkdir(parents=True, exist_ok=False)

    def log(message):
        line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {message}"
        with (out / "progress.log").open("a", encoding="utf-8") as f:
            print(line, file=f)
        print(line, flush=True)

    try:
        log("Checking preparation, validation membership and frozen detector")
        hashes, split, manifest = preflight(prepared, bundle)
        check(digest(prepared / VALIDATION) == hashes[VALIDATION], "Validation manifest changed")
        # The DB is shared. Verify its bytes, then restrict all record queries to validation.
        check(digest(prepared / DATABASE) == hashes[DATABASE], "Prepared database changed")
        forest, actual, fitted, _ = load_detector(bundle)
        check(actual == manifest, "Detector changed during preflight")
        log(f"Model {manifest['model_id']}. Reading validation only")
        data = collect(validation_rows(prepared, fitted), forest, split, log)
        ids, y, scores, votes, ties, groups, original, subtype = data
        log("Preparing validation metrics and uncertainty tables")
        stats, calibration, uncertainty, details = analyse(
            y, scores, votes, groups, original, subtype, manifest["training_classes"])
        stats["rows_with_tied_tree"] = int((ties > 0).sum())
        private = out / "restricted"
        private.mkdir()
        examples = export_predictions(private / "predictions.csv", data, details, manifest["model_id"])
        save(private / "confident_errors.json", examples)
        save(out / "metrics.json", stats)
        save(out / "reliability.json", calibration)
        save(out / "uncertainty.json", uncertainty)
        provenance = dict(partition="validation", model_id=manifest["model_id"],
                          bundle=str(bundle.resolve()), versions=manifest["versions"],
                          manifest_sha256=digest(bundle / "manifest.json"),
                          validation_sha256=hashes[VALIDATION], preparation_sha256=hashes[DATABASE],
                          fit_seconds=manifest["fit_seconds"], model_bytes=manifest["model_bytes"],
                          model_sha256=manifest["sha256"], benign_reference_id=manifest["benign_reference_id"],
                          calibrated=False, escalation_selected=False, batch_rows=BATCH,
                          code={f: digest(Path(__file__).with_name(f)) for f in
                                ("validate.py", "validation_metrics.py", "validation_report.py", "predict.py")})
        save(out / "provenance.json", provenance)
        (out / "summary.md").write_text(
            render(provenance, stats, calibration, uncertainty, examples), encoding="utf-8")
        files = ("summary.md", "provenance.json", "metrics.json", "reliability.json",
                 "uncertainty.json", "restricted/predictions.csv", "restricted/confident_errors.json")
        save(out / "SUCCESS.partial", {k: digest(out / k) for k in files})
        (out / "SUCCESS.partial").rename(out / "SUCCESS")
        log(f"SUCCESS: {len(ids):,} validation rows. Read {out / 'summary.md'}")
    except (Exception, KeyboardInterrupt) as exc:
        log(f"STOP: {type(exc).__name__}: {exc}")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", default="stage06", help="New private validation directory name")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("--run must be alphanumeric")
    try:
        run_validation(ROOT / "local/prepare/stage04", ROOT / "local/train/stage05/detector",
                       ROOT / "local/validation" / args.run)
    except FileExistsError:
        parser.exit(1, "Output already exists. Preserve it and choose a new --run name.\n")
    except KeyboardInterrupt:
        parser.exit(130, "Interrupted. Restart with a fresh --run name.\n")
    except (ValueError, OSError, KeyError, sqlite3.Error, csv.Error) as exc:
        parser.exit(1, f"Validation stopped: {exc}\n")


if __name__ == "__main__":
    main()
