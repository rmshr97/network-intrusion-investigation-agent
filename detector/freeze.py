"""Manual stage 06 finalisation. Fit one binary mapping from saved validation scores only."""
import argparse
import csv
from itertools import zip_longest
import math
from pathlib import Path
import shutil

import numpy as np
from scipy.optimize import minimize
from scipy.special import expit

from detector.frozen import (APPROVED, EPS, METHOD, RF_MANIFEST, attack_logit,
                             calibrated_attack, freeze_id, load_frozen, runtime_hashes)
from detector.predict import ASSETS, MODEL, check, digest, model_id, versions
from detector.preprocessing import CLASSES, FEATURES
from detector.validate import ROOT, VALIDATION, read, save

SWEEP = ROOT/"local/reassessment/leafsweep01"
ATTEMPT = SWEEP/"leaf50/attempt1"
SOURCE = ATTEMPT/"detector"
PREDICTIONS = "restricted/predictions.csv"
MEMBERS = ROOT/"local/prepare/stage04"/VALIDATION
SWEEP_HASH = "daaf485fb8bbf90c002301742cc9eaffeaec57b2e710cc49e901b375bbd48763"


def source_metadata():
    """Check the approved experiment chain using only compact saved metadata."""
    check(digest(SWEEP/"SUCCESS") == SWEEP_HASH, "Unexpected sweep completion record")
    marker = read(SWEEP/"SUCCESS")
    for key in ("plan.json", "comparison.json", "leaf50/SUCCESS"):
        check(digest(SWEEP/key) == marker[key], f"Changed sweep file {key}")
    plan = read(SWEEP/"plan.json")
    checkpoint = read(SWEEP/"leaf50/SUCCESS")
    files = checkpoint["files"]
    check(checkpoint["attempt"] == 1 and digest(ATTEMPT/"metrics.json") == files["metrics.json"],
          "Unexpected leaf50 checkpoint")
    m = read(SOURCE/"manifest.json")
    result = read(ATTEMPT/"metrics.json")
    check(result == read(SWEEP/"comparison.json")["leaf50"]
          and digest(SOURCE/"manifest.json") == RF_MANIFEST == files["detector/manifest.json"]
          == result["manifest_sha256"] == (SOURCE/"SUCCESS").read_text().strip(),
          "Approved detector metadata changed")
    check(result["model_id"] == m["model_id"] == model_id(m["sha256"]) == APPROVED
          and m["configuration"] == result["configuration"] == dict(plan["configuration"], min_samples_leaf=50)
          and m["input_features"] == list(FEATURES) and m["class_order"] == list(CLASSES)
          and m["versions"] == versions() and m["weighting"] == "none"
          and result["validation"]["rows"] == 213679, "Configuration or version mismatch")
    for key in ("predict.py", "preprocessing.py", "review_metrics.py"):
        check(digest(Path(__file__).with_name(key)) == plan["code"][key], f"Changed source {key}")
    return m, result, plan["inputs"][VALIDATION], files[PREDICTIONS]


def read_scores(members, predictions, valid):
    """Match one ordered validation export against its original private membership manifest."""
    n = valid["rows"]
    p = np.empty(n, dtype=float)
    attack = np.empty(n, dtype=bool)
    confusion = np.zeros((len(CLASSES), len(CLASSES)), dtype=np.int64)
    previous, count = "", 0
    check(CLASSES[0] == "benign", "Unexpected class order")
    for i, (member, row) in enumerate(zip_longest(members, predictions)):
        check(i < n and member is not None and row is not None, "Validation length mismatch")
        rid = member["record_id"]
        check(rid > previous and row["model_id"] == APPROVED and row["scenario"] == member["target"]
              and all(row[k] == member[k] for k in ("record_id", "group_id", "attack_category", "attack_type")),
              f"Validation identity mismatch at row {i+1}")
        previous = rid
        values = [float(row["score_"+name]) for name in CLASSES]
        check(all(0 <= x <= 1 for x in values) and math.isclose(sum(values), 1., abs_tol=1e-8),
              f"Invalid forest scores at row {i+1}")
        winner = values.index(max(values))
        label = CLASSES.index(member["target"])
        check(row["predicted"] == CLASSES[winner] and int(row["correct"]) == int(winner == label),
              "Raw five-class decision mismatch")
        confusion[label, winner] += 1
        p[i], attack[i] = values[0], label != 0
        count += 1
        if count % 50000 == 0:
            print(f"Verified {count:,}/{n:,} validation records", flush=True)
    check(count == n and confusion.tolist() == valid["confusion"] and 0 < attack.sum() < n,
          "Validation population or decisions changed")
    return p, attack


def fit_mapping(benign, attack, member_hash):
    """Match the binary objective, initialisation and bounds in review_metrics.recalibrate."""
    x = attack_logit(benign)
    y = attack.astype(float)
    def loss(ab):
        z = ab[0] * x + ab[1]
        return np.mean(np.logaddexp(0, z) - y*z)
    def gradient(ab):
        residual = expit(ab[0]*x + ab[1]) - y
        return [np.mean(residual*x), np.mean(residual)]
    fit = minimize(loss, [1., 0.], jac=gradient, bounds=[(0., 20.), (-30., 30.)], method="L-BFGS-B")
    check(fit.success and np.isfinite(fit.fun), f"Binary calibration failed: {fit.message}")
    mapping = dict(method=METHOD, epsilon=EPS, model_id=APPROVED, fit_partition="validation",
                   fit_rows=len(y), validation_sha256=member_hash, threshold=None,
                   slope=float(fit.x[0]), intercept=float(fit.x[1]))
    scores = calibrated_attack(benign, mapping)
    check(np.isfinite(scores).all() and ((scores >= 0) & (scores <= 1)).all(), "Invalid adjusted scores")
    return mapping


def copy_bundle(dest, m):
    dest.mkdir()
    for key in (*ASSETS, MODEL, "manifest.json", "SUCCESS"):
        shutil.copyfile(SOURCE/key, dest/key)
        if key in (*ASSETS, MODEL):
            check(digest(dest/key) == m["sha256"][key], f"Changed RF asset {key}")
    check(digest(dest/"manifest.json") == RF_MANIFEST == (dest/"SUCCESS").read_text().strip(),
          "Changed RF manifest")


def verify(root):
    _, mapping, identifier = load_frozen(root)
    check(read(root/"manifest.json")["sweep_sha256"] == SWEEP_HASH, "Unexpected sweep provenance")
    probe = calibrated_attack(np.array([1., .5, 0.]), mapping)
    check(np.isfinite(probe).all() and np.all(np.diff(probe) >= 0), "Invalid score mapping")
    print(f"VERIFIED {identifier} · {APPROVED} · {mapping['fit_rows']:,} validation rows", flush=True)


def run(out):
    stage = out.with_name(out.name+".partial")
    check(not out.exists() and not stage.exists(),
          "Preserve the existing run. Verify a completed release or choose a fresh name.")
    print("Checking approved leaf50 provenance and validation-only source hashes", flush=True)
    m, result, member_hash, prediction_hash = source_metadata()
    check(digest(MEMBERS) == member_hash and digest(ATTEMPT/PREDICTIONS) == prediction_hash,
          "Validation membership or saved predictions changed")
    with MEMBERS.open(encoding="utf-8", newline="") as members, (ATTEMPT/PREDICTIONS).open(
            encoding="utf-8", newline="") as predictions:
        benign, attack = read_scores(csv.DictReader(members, strict=True),
                                     csv.DictReader(predictions, strict=True), result["validation"])
    cal = result["calibration"]
    check(abs(np.mean(((1-benign)-attack)**2) - cal["raw_attack"]["brier"]) < 1e-12,
          "Aggregate raw attack scores changed")
    print("Fitting the approved validation-only sigmoid and copying the unchanged forest", flush=True)
    mapping = fit_mapping(benign, attack, member_hash)
    stage.mkdir(parents=True, exist_ok=False)
    copy_bundle(stage/"detector", m)
    save(stage/"calibration.json", mapping)
    metadata = dict(format=1, model_id=APPROVED, rf_manifest_sha256=RF_MANIFEST,
                    calibration_sha256=digest(stage/"calibration.json"), validation_sha256=member_hash,
                    sweep_sha256=SWEEP_HASH, predictions_sha256=prediction_hash,
                    runtime_sha256=runtime_hashes(), freeze_code_sha256=digest(Path(__file__)),
                    versions=versions(), cross_fitted_validation={k:cal[k] for k in ("raw_attack","sigmoid_attack")},
                    explanation_target="raw five-class RF", automatic_threshold=None)
    save(stage/"manifest.json", metadata)
    identifier = freeze_id(metadata)
    summary = [
        "# Approved leaf50 detector freeze", "", f"Release `{identifier}` · forest `{APPROVED}`",
        f"One supplementary sigmoid fitted to {len(attack):,} matched validation records.",
        "The raw five scores, class decision, model bytes and training assets are unchanged.",
        "TreeSHAP targets the raw RF. No automatic action threshold. No test access.",
        "", "## Earlier component-separated validation estimates", "",
        "Each fold used a map trained on other components. The final map uses all the same validation rows.",
        "", "Attack score | Brier | ECE | AUROC", "---|---:|---:|---:"
    ]
    for key in ("raw_attack", "sigmoid_attack"):
        item = cal[key]
        summary.append(f"{key} | {item['brier']:.5f} | {item['ece']:.2%} | {item['auc']:.4f}")
    (stage/"summary.md").write_text("\n".join(summary)+"\n", encoding="utf-8")
    save(stage/"SUCCESS", {"freeze_id": identifier, **{k:digest(stage/k) for k in ("manifest.json","summary.md")}})
    verify(stage)
    stage.rename(out)
    print(f"SUCCESS {out/'summary.md'}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--verify-only", action="store_true", help="Check an existing release without fitting")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Use an alphanumeric run name")
    root = ROOT/"local/freeze"/args.run
    if args.verify_only:
        verify(root)
    else:
        run(root)


if __name__ == "__main__":
    main()
