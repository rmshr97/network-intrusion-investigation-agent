"""User-run paired minimum leaf size comparison. One new RF fit, validation only."""
import argparse
from pathlib import Path
import platform
import time

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits

from detector.bounded import PREP, SCRIPTS, log, materialize, train_members
from detector.bounded_metrics import evaluate, measure_single, render, score
from detector.predict import check, digest, load_detector, versions
from detector.preprocessing import CLASSES, FEATURES
from detector.review_metrics import tree_outputs, uncertainty
from detector.train import TRAIN, configuration, preparation_metadata, publish
from detector.validate import (BATCH, DATABASE, ROOT, VALIDATION, preflight, read, save,
                               validation_rows)
from detector.validation_metrics import classification, ratio

OLD = ROOT / "local/reassessment/bounded01"
LEAF10 = OLD / "leaf10/attempt1"
REFERENCE = LEAF10 / "detector"
EXPECTED = "rf-896016584b739019cc9bbd89"


def setup():
    """Check small provenance files before any data access or model deserialization."""
    hashes, val, base = preflight(PREP, REFERENCE)
    meta, _, train, names = preparation_metadata(PREP)
    marker = read(OLD/"SUCCESS")
    for key in ("plan.json", "comparison.json", "summary.md"):
        check(digest(OLD/key) == marker[key], "Changed bounded01 output")
    plan = read(OLD/"plan.json")
    check(all(digest(Path(__file__).with_name(k)) == plan["code"][k] for k in SCRIPTS),
          "Baseline analysis code changed")
    check(all(plan["inputs"][k] == hashes[k] for k in (TRAIN, VALIDATION, DATABASE)),
          "Different training or validation inputs")
    saved = read(OLD/"comparison.json")["leaf10"]
    success = read(OLD/"leaf10/SUCCESS")
    check(success["attempt"] == 1 and read(LEAF10/"metrics.json") == saved
          and digest(LEAF10/"metrics.json") == success["files"]["metrics.json"]
          and digest(REFERENCE/"manifest.json") == saved["manifest_sha256"]
          == success["files"]["detector/manifest.json"], "Leaf10 checkpoint changed")
    expected = configuration(meta["preprocessing.json"], 50, 15, 2, 42, "none")
    expected["min_samples_leaf"] = 10
    check(base["model_id"] == saved["model_id"] == EXPECTED
          and base["versions"] == versions() and base["trial"] == "leaf10"
          and base["configuration"] == saved["configuration"] == expected
          and base["weighting"] == "none" and base["sample_weight"] == {"method":"unit sample weights"}
          and base["input_features"] == list(FEATURES) and base["feature_names"] == names
          and base["class_order"] == list(CLASSES), "Unexpected leaf10 configuration")
    return hashes, meta, train, val, base, saved


def verify_change(base, m):
    for k in ("versions", "class_order", "input_features", "feature_names", "training_manifest_sha256",
              "preparation_sha256", "preprocessing_id", "benign_reference_id", "training_classes",
              "training_rows", "seed", "weighting", "sample_weight", "native_threads_per_worker"):
        check(m[k] == base[k], f"Uncontrolled change to {k}")
    check(base["configuration"]["min_samples_leaf"] == 10 and m["trial"] == "leaf20"
          and m["reference_model_id"] == base["model_id"]
          and m["configuration"] == dict(base["configuration"], min_samples_leaf=20),
          "Expected only min_samples_leaf to change from 10 to 20")


def fit(base, train, hashes, out):
    config = dict(base["configuration"], min_samples_leaf=20)
    forest = RandomForestClassifier(**config)
    with threadpool_limits(limits=1):
        start = time.perf_counter()
        forest.fit(train.x, train.y, sample_weight=None)
        elapsed = time.perf_counter()-start
    check(list(forest.classes_) == base["forest_class_ids"] and
          all(forest.get_params()[k] == v for k,v in config.items()), "Unexpected fitted RF settings")
    m = {k:v for k,v in base.items() if k not in ("model_id", "model_bytes", "sha256")}
    m.update(configuration=config, trial="leaf20", reference_model_id=base["model_id"],
             fit_seconds=elapsed, training_code_sha256=digest(Path(__file__)),
             evaluation="Strict leaf-size comparison saved separately",
             platform=platform.platform(), cpu=platform.processor())
    verify_change(base, m)
    publish(PREP, out, forest, m, hashes, log)


def diagnostics(forest, val, result):
    """Replay the same validation order and check agreement with each model's original scores."""
    pieces = [tree_outputs(forest, val.x[i:i+BATCH]) for i in range(0,len(val.x),BATCH)]
    data = {k: np.concatenate([part[k] for part in pieces]) for k in pieces[0]}
    del pieces
    p = data["scores"]
    predicted = p.argmax(axis=1)
    check(classification(val.y, predicted)["confusion"] == result["validation"]["confusion"],
          "Validation replay changed the confusion matrix")
    brier = ((p-np.eye(len(CLASSES))[val.y])**2).sum(axis=1).mean()
    check(abs(brier-result["validation"]["brier"]) < 1e-10, "Validation score mismatch")
    u = uncertainty(val.y, val.groups, data)
    for actual, expected in zip(u["disagreement"]["h1"]["bands"], result["h1"]["bands"], strict=True):
        check(all(actual[k] == expected[k] for k in ("n","errors")), "Disagreement bands changed")
    result["uncertainty"] = u
    high = p[:,0] >= .90
    misses = int((high & (val.y != 0)).sum())
    check(misses == result["validation"]["high_benign_misses"], "High-score miss count changed")
    result["high_benign"] = dict(rows=int(high.sum()), errors=misses, error_rate=ratio(misses, high.sum()))
    return predicted, p


def transitions(y, old, new):
    """Counts on the same cases distinguish gross changes from net differences."""
    old_miss, new_miss = (y != 0) & (old == 0), (y != 0) & (new == 0)
    return dict(changed=int((old != new).sum()),
                corrected=int(((old != y) & (new == y)).sum()),
                newly_wrong=int(((old == y) & (new != y)).sum()),
                recovered_attack=int((old_miss & ~new_miss).sum()),
                newly_missed_attack=int((~old_miss & new_miss).sum()))


def report(runs, paired):
    def pct(x):
        return "unavailable" if x is None else f"{x:.2%}"
    check(list(runs) == ["leaf10","leaf20"], "Unexpected comparison order")
    lines = ["# Minimum leaf size · paired validation",
             "", "Leaf10 is the saved reference. Only leaf20 was fitted.",
             *render(runs).splitlines()[3:], "", "## Score reliability and uncertainty", "",
             "Measure | leaf10 | leaf20", "---|---:|---:"]
    def row(label, fn, fmt=pct):
        lines.append(label+" | "+" | ".join(fmt(fn(r)) for r in runs.values()))
    row("All benign scores ≥0.90", lambda r:r["high_benign"]["rows"], lambda x:f"{x:,}")
    row("Error among benign scores ≥0.90", lambda r:r["high_benign"]["error_rate"])
    for key in ("raw_attack", "sigmoid_attack"):
        row(key+" binary AUROC", lambda r:r["calibration"][key]["auc"], lambda x:f"{x:.4f}")
    row("Sigmoid >0.5 false alarms",lambda r:r["calibration"]["sigmoid_attack"]["above_half"]["false_alarms"],
        lambda x:f"{x:,}")
    for i, name in enumerate(("unanimous","intermediate","high")):
        row(name+" error", lambda r:r["h1"]["bands"][i]["error_rate"])
        row(name+" component-weighted error", lambda r:r["h1"]["bands"][i]["weighted_error_rate"])
    row("Rows with any tied tree",lambda r:r["uncertainty"]["tie_sensitivity"]["tied_rows"],str)
    row("High-band changes with shared ties",lambda r:r["uncertainty"]["tie_sensitivity"]["high_changed"],str)
    lines += ["", "Signal | leaf10 | leaf20", "---|---:|---:"]
    for name in ("disagreement","fractional","entropy","one_minus_margin","variance"):
        row(name,lambda r:r["uncertainty"][name],
            lambda v:f"{v['error_auc']:.4f} / {v['group_auc']:.4f} / {pct(v['capture20'])}")
    lines += ["", "Signal cells show error AUROC / component-weighted error AUROC / errors captured at 20% review.",
              "", "## Changes from leaf10 to leaf20 on identical validation rows", "",
              f"- Five-way classifications changed on {paired['changed']:,} cases. "
              f"{paired['corrected']:,} became correct and {paired['newly_wrong']:,} became wrong.",
              f"- {paired['recovered_attack']:,} missed attack scenarios received an attack class. "
              f"{paired['newly_missed_attack']:,} attack scenarios became new misses.",
              "- A recovered attack can still have the wrong attack class. No threshold has been adopted."]
    return "\n".join(lines)+"\n"


def run(out):
    check(not out.exists(), "Preserve existing results and choose a new run name")
    hashes, meta, train_split, val_split, base, prior = setup()
    for key in (TRAIN,VALIDATION,DATABASE):
        log(f"Checking preparation fingerprint for {key}")
        check(digest(PREP/key) == hashes[key], f"Changed input {key}")
    out.mkdir(parents=True, exist_ok=False)
    save(out/"plan.json",dict(reference=prior["manifest_sha256"], inputs={k:hashes[k] for k in
         (TRAIN,VALIDATION,DATABASE)}, configuration=dict(base["configuration"],min_samples_leaf=20),
         code={k:digest(Path(__file__).with_name(k)) for k in (*SCRIPTS, "leaf20.py")}))
    width = len(base["feature_names"])
    log("Loading the original validation members and replaying leaf10")
    val = materialize(validation_rows(PREP,meta["preprocessing.json"]), val_split, width, True)
    old, actual, _, _ = load_detector(REFERENCE)
    check(actual == base, "Changed reference")
    y10, p10 = diagnostics(old, val, prior)
    # Re-time the saved model on this machine with the same batch and single-case logic.
    replay, _, _, elapsed = score(old, val.x, "Leaf10 validation", log)
    check(np.allclose(replay, p10, atol=1e-10, rtol=0), "Leaf10 replay mismatch")
    prior["timing"] = measure_single(old, val.x, p10, base["model_id"])
    prior["timing"].update(batch_rows=BATCH, validation_batch_seconds=elapsed, rows_per_second=len(p10)/elapsed)
    del old, replay, p10
    log("Loading the original ordered training members")
    train = materialize(train_members(meta), train_split, width, False)
    check(not np.intersect1d(train.groups, val.groups).size, "Training and validation groups overlap")
    log("Fitting only leaf20 with 50 trees at depth 15")
    fit(base, train, hashes, out)
    forest, manifest, _, _ = load_detector(out/"detector")
    verify_change(base, manifest)
    current = evaluate(forest, manifest, train, val, out, True, log)
    del train
    current.update(detector=str((out/"detector").relative_to(ROOT)), sample_weight=manifest["sample_weight"],
                   manifest_sha256=digest(out/"detector/manifest.json"))
    log("Comparing uncertainty and paired validation errors")
    y20, _ = diagnostics(forest, val, current)
    paired = transitions(val.y, y10, y20)
    runs = dict(leaf10=prior, leaf20=current)
    save(out/"comparison.json",dict(**runs, paired=paired))
    (out/"summary.md").write_text(report(runs,paired),encoding="utf-8")
    files = ("plan.json","comparison.json","summary.md","detector/manifest.json","detector/SUCCESS",
             "detector/forest.pkl","restricted/predictions.csv","restricted/confident_errors.json")
    save(out/"SUCCESS.partial",{k:digest(out/k) for k in files})
    (out/"SUCCESS.partial").rename(out/"SUCCESS")
    log(f"SUCCESS: {out/'summary.md'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run",default="leaf20")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Use a fresh alphanumeric name")
    run(ROOT/"local/reassessment"/args.run)


if __name__ == "__main__":
    main()
