"""One controlled, validation-only class-weight comparison with the stage 05 RF."""
import argparse
import json
import math
from pathlib import Path

from detector.predict import check, digest, versions
from detector.preprocessing import CLASSES
from detector.train import configuration, run_training
from detector.validate import ROOT, read, run_validation, save, preflight


def compare_inputs(baseline, trial, mode):
    for k in ("versions", "training_manifest_sha256", "preparation_sha256", "preprocessing_id",
              "benign_reference_id", "class_order", "feature_names", "training_classes", "seed"):
        check(trial[k] == baseline[k], f"Uncontrolled change in {k}")
    weights = baseline["configuration"]["class_weight"]
    expected = None if mode == "none" else {k: math.sqrt(v) for k, v in weights.items()}
    check(trial["configuration"] == dict(baseline["configuration"], class_weight=expected),
          "Unexpected RF configuration")


def results(folder, manifest, validation_hash):
    hashes = read(folder / "SUCCESS")
    for name in ("metrics.json", "reliability.json", "uncertainty.json", "provenance.json"):
        check(digest(folder / name) == hashes[name], f"Changed validation file: {name}")
    provenance = read(folder / "provenance.json")
    check(provenance["partition"] == "validation" and provenance["model_id"] == manifest["model_id"]
          and provenance["validation_sha256"] == validation_hash, "Unmatched validation results")
    for name in ("validate.py", "validation_metrics.py", "predict.py"):
        check(digest(Path(__file__).with_name(name)) == provenance["code"][name],
              f"Validation implementation changed: {name}")
    m = read(folder / "metrics.json")
    cal = read(folder / "reliability.json")
    unc = read(folder / "uncertainty.json")
    return dict(model_id=manifest["model_id"], accuracy=m["accuracy"], macro_f1=m["macro"]["f1"],
                group_accuracy=m["group_equal_accuracy"], benign_fpr=m["benign_false_positive_rate"],
                brier=cal["brier"], top_ece=cal["top"]["expected_calibration_error"],
                dos_to_benign=m["confusion"][1][0], dos_to_bruteforce=m["confusion"][1][3],
                high_minus_zero_error=unc["overall"]["high_minus_zero_error_rate"],
                per_class=m["per_class"], confusion=m["confusion"])


def comparison(before, after, mode):
    lines = [f"# Validation only · inverse frequency versus {mode}", "",
             f"Baseline {before['model_id']} · trial {after['model_id']}", "",
             "Metric | Original | Trial | Trial minus original", "---|---:|---:|---:"]
    for key, old in before.items():
        new = after[key]
        if key in ("model_id", "per_class", "confusion"):
            continue
        if old is None or new is None:
            lines.append(f"{key} | {old} | {new} | unavailable")
        elif key.startswith("dos_to"):
            lines.append(f"{key} | {old:,} | {new:,} | {new-old:+,}")
        elif key == "brier":
            lines.append(f"{key} | {old:.5f} | {new:.5f} | {new-old:+.5f}")
        else:
            lines.append(f"{key} | {old:.2%} | {new:.2%} | {(new-old)*100:+.2f} pp")
    lines += ["", "Class | Support | Predicted | Precision | Recall | F1", "---|---:|---:|---:|---:|---:"]
    for label in CLASSES:
        a, b = (r["per_class"][label] for r in (before, after))
        check(a["support"] == b["support"], "Different validation class support")
        change = " | ".join(f"{a[k]:.2%} → {b[k]:.2%}" for k in ("precision", "recall", "f1"))
        lines.append(f"{label} | {a['support']:,} | {a['predicted']:,} → {b['predicted']:,} | {change}")
    return "\n".join(lines) + "\n"


def trial(name, mode):
    """Restart the experiment from scratch under a fresh name."""
    prepared = ROOT / "local/prepare/stage04"
    base = ROOT / "local/train/stage05/detector"
    out = ROOT / "local/reassessment" / name
    out.mkdir(parents=True, exist_ok=False)
    hashes, _, baseline = preflight(prepared, base)
    check(baseline["versions"] == versions(), "Restore the original training environment")
    config = configuration(read(base / "preprocessing.json"), 50, 15, 2, 42)
    check(json.loads(json.dumps(config)) == baseline["configuration"], "Unexpected baseline settings")
    before = results(ROOT / "local/validation/stage06", baseline, hashes["restricted/validation.csv"])
    print(f"Training five classes with weighting={mode}. Outputs: {out}", flush=True)
    run_training(prepared, out / "train", weighting=mode)
    bundle = out / "train/detector"
    manifest = read(bundle / "manifest.json")
    compare_inputs(baseline, manifest, mode)
    run_validation(prepared, bundle, out / "validation")
    after = results(out / "validation", manifest, hashes["restricted/validation.csv"])
    text = comparison(before, after, mode)
    save(out / "comparison.json", dict(weighting=mode, baseline=before, trial=after))
    (out / "comparison.md").write_text(text, encoding="utf-8")
    save(out / "SUCCESS", {name: digest(out / name) for name in ("comparison.md", "comparison.json")})
    print(f"SUCCESS: {out / 'comparison.md'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--weighting", choices=["none", "sqrt"], required=True)
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Choose a fresh alphanumeric run name")
    trial(args.run, args.weighting)


if __name__ == "__main__":
    main()
