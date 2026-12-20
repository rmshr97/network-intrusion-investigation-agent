"""User-run stage 05 CPU training. No validation or test scoring entry points."""
import argparse
from collections import Counter
from contextlib import closing
import csv
from datetime import datetime, timezone
from itertools import zip_longest
import json
import math
from pathlib import Path
import pickle
import platform
import shutil
import sqlite3
import time

from detector.predict import (ASSETS, MODEL, check, check_assets, check_forest, class_indices,
                              digest, model_id, read_verified_bundle, versions)
from detector.preprocessing import CLASSES, FEATURES, parse, transform

ROOT = Path(__file__).resolve().parents[1]
TRAIN = "restricted/train.csv"
DATABASE = "restricted/preparation.sqlite"
PROTECTED = {"component", "exact", "flow", "rid", "signature", "transformed", "uid"}


def write_json(path, obj):
    path.write_text(json.dumps(obj, indent=2, sort_keys=True, allow_nan=False) + "\n",
                    encoding="utf-8")


def preparation_metadata(root):
    hashes = json.loads((root / "SUCCESS").read_text(encoding="utf-8"))
    small = (*ASSETS, "summary.json", "leakage.json", "provenance.json")
    metadata = {}
    for name in small:
        check(digest(root / name) == hashes[name], f"Stage 04 metadata changed: {name}")
        metadata[name] = json.loads((root / name).read_text(encoding="utf-8"))
    summary = metadata["summary.json"]
    leakage = metadata["leakage.json"]
    check(summary["status"] == "COMPLETE" and not summary["allocation"]["errors"],
          "Preparation did not complete cleanly")
    check(leakage == summary["leakage"] and leakage["checks_passed"] is True
          and leakage["protected_cross_partition_keys"] == dict.fromkeys(PROTECTED, 0),
          "Stage 04 protected overlap checks failed")
    check(metadata["provenance.json"]["scripts"]["preprocessing.py"]
          == digest(Path(__file__).with_name("preprocessing.py")), "Transformer changed since preparation")
    check(summary["training_manifest_sha256"] == hashes[TRAIN], "Wrong training manifest")
    split = summary["allocation"]["splits"]["train"]
    prep = metadata["preprocessing.json"]
    names = check_assets(metadata, hashes[TRAIN])
    counts = split["classes"]
    check(set(counts) == set(CLASSES) and all(n > 0 for n in counts.values())
          and sum(counts.values()) == split["rows"] == prep["training_rows"],
          "Invalid training counts")
    check(metadata["benign_reference.json"]["global"]["rows"] == counts["benign"],
          "Training benign population mismatch")
    for k, n in counts.items():
        check(math.isclose(prep["class_weights"][k], split["rows"] / (len(CLASSES)*n)),
              "Training weight mismatch")
    return metadata, hashes, split, names


def training_rows(root, metadata):
    """Read training members only and cross-check each ID and target in manifest order."""
    columns = metadata["schema.json"]["source_columns"]
    check(set(FEATURES).issubset(columns) and len(set(columns)) == len(columns), "Bad source schema")
    # Select only the approved fields from the immutable stage 04 JSON arrays.
    projection = ", ".join(f"json_extract(raw, '$[{columns.index(k)}]')" for k in FEATURES)
    query = f"""SELECT rid, target, {projection} FROM assigned JOIN source_rows USING(n)
                WHERE part = 'train' ORDER BY rid"""
    uri = (root / DATABASE).resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db, (root / TRAIN).open(
            encoding="utf-8", newline="") as f:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=FILE")
        db.execute("PRAGMA cache_size=-65536")
        previous = ""
        for item, member in zip_longest(db.execute(query), csv.DictReader(f, strict=True)):
            check(item is not None and member is not None, "Training membership length mismatch")
            rid, label, *fields = item
            check(rid > previous and (rid, label) == (member["record_id"], member["target"]),
                  "Training ID or target mismatch")
            previous = rid
            row = dict(zip(FEATURES, fields, strict=True))
            yield transform(parse(row), metadata["preprocessing.json"]), CLASSES.index(label)


def configuration(prep, trees, depth, jobs, seed, weighting="inverse"):
    check(1 <= trees and 1 <= depth and 1 <= jobs, "Trees, depth and jobs must be positive")
    check(0 <= seed < 2**32, "Seed must be an unsigned 32-bit integer")
    check(weighting in ("inverse", "sqrt", "none"), "Unknown weighting policy")
    weights = {i: prep["class_weights"][label] for i, label in enumerate(CLASSES)}
    if weighting == "sqrt":
        weights = {i: math.sqrt(w) for i, w in weights.items()}
    elif weighting == "none":
        weights = None
    return dict(n_estimators=trees, max_depth=depth, n_jobs=jobs, random_state=seed,
                criterion="gini", max_features="sqrt", min_samples_leaf=1,
                bootstrap=True, warm_start=False, oob_score=False, verbose=2,
                class_weight=weights)


def fit_cpu(rows, split, width, config, log):
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from threadpoolctl import threadpool_limits

    n = split["rows"]
    X = np.empty((n, width), dtype=np.float32)
    y = np.empty(n, dtype=np.int32)
    counts = Counter()
    log(f"Loading {n:,} training rows into a {X.nbytes/2**20:.1f} MiB feature matrix")
    for i, (values, label) in enumerate(rows):
        check(i < n and len(values) == width, "Unexpected training matrix shape")
        X[i] = values
        y[i] = label
        counts[CLASSES[label]] += 1
        if (i+1) % 100000 == 0:
            log(f"Prepared {i+1:,}/{n:,} training rows")
    check(counts == split["classes"] and np.isfinite(X).all(), "Training data failed final checks")
    forest = RandomForestClassifier(**config)
    log(f"Fitting {config['n_estimators']} trees, maximum depth {config['max_depth']}, "
        f"{config['n_jobs']} workers. Tree progress appears on the console.")
    with threadpool_limits(limits=1):
        start = time.perf_counter()
        forest.fit(X, y)
        elapsed = time.perf_counter() - start
    log(f"Fit finished in {elapsed:.3f} seconds")
    return forest, elapsed


def publish(root, run, forest, manifest, hashes, log):
    # A failed export cannot create a completed detector directory.
    stage = run / "incomplete"
    stage.mkdir()
    for name in ASSETS:
        shutil.copyfile(root / name, stage / name)
        check(digest(stage / name) == hashes[name], f"Asset changed during training: {name}")
    check_forest(forest, manifest)
    with (stage / MODEL).open("xb") as f:
        pickle.dump(forest, f, protocol=5)
    files = {name: hashes[name] for name in ASSETS}
    files[MODEL] = digest(stage / MODEL)
    manifest.update(model_bytes=(stage / MODEL).stat().st_size, model_id=model_id(files), sha256=files)
    write_json(stage / "manifest.json", manifest)
    checksum = digest(stage / "manifest.json")
    log("Checking saved model compatibility without predicting or scoring")
    read_verified_bundle(stage, checksum)
    (stage / "ready").write_text(checksum + "\n", encoding="ascii")
    destination = run / "detector"
    stage.rename(destination)
    (destination / "ready").rename(destination / "SUCCESS")
    return manifest


def run_training(root, run, trees=50, depth=15, jobs=2, seed=42, weighting="inverse"):
    if run.exists():
        raise FileExistsError(f"{run} already exists. Preserve the run and use a new --run name.")
    run.mkdir(parents=True)

    def log(message):
        line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {message}"
        with (run / "progress.log").open("a", encoding="utf-8") as stream:
            print(line, file=stream)
        print(line, flush=True)

    try:
        log("Stage 05 training only. Checking dependencies and preparation.")
        installed = versions()
        metadata, hashes, split, names = preparation_metadata(root)
        config = configuration(metadata["preprocessing.json"], trees, depth, jobs, seed, weighting)
        for name in (TRAIN, DATABASE):
            log(f"Verifying {name}")
            check(digest(root / name) == hashes[name], f"Preparation input changed: {name}")
        write_json(run / "settings.json", dict(configuration=config, weighting=weighting, versions=installed,
                                               training_manifest_sha256=hashes[TRAIN]))
        forest, seconds = fit_cpu(training_rows(root, metadata), split, len(names), config, log)
        manifest = dict(
            format=1, estimator="RandomForestClassifier", versions=installed,
            configuration=config, weighting=weighting, seed=seed, native_threads_per_worker=1,
            training_rows=split["rows"], training_classes=split["classes"],
            training_manifest_sha256=hashes[TRAIN], preparation_sha256=hashes[DATABASE],
            preprocessing_code_sha256=metadata["provenance.json"]["scripts"]["preprocessing.py"],
            training_code_sha256=digest(Path(__file__)),
            preprocessing_id=hashes["preprocessing.json"],
            benign_reference_id=metadata["benign_reference.json"]["reference_id"],
            class_order=list(CLASSES), forest_class_ids=class_indices(forest.classes_),
            feature_names=names, input_features=list(FEATURES), fit_seconds=seconds,
            platform=platform.platform(), cpu=platform.processor(),
            training_scope="All deduplicated training members, no resampling before RF bootstrap",
            evaluation="None. Stage 05 does not score any partition.")
        publish(root, run, forest, manifest, hashes, log)
        log(f"SUCCESS: {manifest['model_id']}, {manifest['model_bytes']:,} bytes. "
            f"Manifest: {run / 'detector' / 'manifest.json'}")
        return manifest
    except (Exception, KeyboardInterrupt) as exc:
        log(f"STOP: {type(exc).__name__}: {exc}")
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prepared", type=Path, default=ROOT / "local/prepare/stage04")
    parser.add_argument("--run", default="stage05", help="New private run name")
    parser.add_argument("--trees", type=int, default=50)
    parser.add_argument("--depth", type=int, default=15)
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("--run must be alphanumeric")
    run = ROOT / "local/train" / args.run
    try:
        run_training(args.prepared, run, args.trees, args.depth, args.jobs, args.seed)
    except KeyboardInterrupt:
        parser.exit(130, "Interrupted. Training restarts from scratch under a fresh --run name.\n")
    except (ImportError, ValueError, OSError, sqlite3.Error, KeyError, csv.Error) as error:
        parser.exit(1, f"Training stopped: {error}\n")


if __name__ == "__main__":
    main()
