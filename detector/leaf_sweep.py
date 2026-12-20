"""Manual development comparison. Reuse three completed fits and train only leaf50 and leaf100."""
import argparse
from pathlib import Path
import platform
import time

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits

from detector.bounded import PREP, REVIEW, SCRIPTS, checkpoint, log, materialize, train_members
from detector.bounded_metrics import evaluate, render
from detector.leaf20 import OLD, diagnostics, setup, verify_change
from detector.predict import check, digest, load_detector
from detector.train import TRAIN, publish
from detector.validate import DATABASE, ROOT, VALIDATION, preflight, read, save, validation_rows
from detector.validation_metrics import ratio

PREVIOUS = OLD.parent / "leaf20"
NEW = (50, 100)
FILES = ("metrics.json", "detector/manifest.json", "detector/SUCCESS", "detector/forest.pkl",
         "restricted/predictions.csv", "restricted/confident_errors.json")


def verified(folder, file):
    check(digest(folder/file) == read(folder/"SUCCESS")[file], f"Changed prior result {folder/file}")
    return read(folder/file)


def references():
    """Verify aggregate results and metadata without opening fitted forests or records."""
    hashes, meta, train, val, ten, saved = setup()
    plan = verified(PREVIOUS, "plan.json")
    prior = verified(PREVIOUS, "comparison.json")
    base = verified(PREVIOUS, "detector/manifest.json")
    verify_change(ten, base)
    inputs = {k: hashes[k] for k in (TRAIN, VALIDATION, DATABASE)}
    scripts = {k: digest(Path(__file__).with_name(k)) for k in (*SCRIPTS, "leaf20.py")}
    check(plan == dict(reference=saved["manifest_sha256"], inputs=inputs,
                       configuration=base["configuration"], code=scripts)
          and base["model_id"] == "rf-5915b9e6ae0d56aaa337f970"
          and base["training_code_sha256"] == scripts["leaf20.py"]
          and digest(PREVIOUS/"summary.md") == read(PREVIOUS/"SUCCESS")["summary.md"],
          "Changed leaf20 inputs, code or outputs")
    check(all(prior["leaf10"][k] == v for k, v in saved.items() if k != "timing"),
          "Leaf10 results changed")
    bounded = verified(OLD, "comparison.json")
    one = bounded["reference"]
    review = verified(REVIEW, "review.json")
    check(review["validation_sha256"] == hashes[VALIDATION]
          and review["manifest_sha256"] == one["manifest_sha256"]
          and one["model_id"] == "rf-e879fe1b41a5342a9bfcbef3", "Changed leaf1 reference")
    one["uncertainty"] = review["uncertainty"]
    runs = dict(leaf1=one, leaf10=prior["leaf10"], leaf20=prior["leaf20"])
    for leaf, r in zip((1, 10, 20), runs.values(), strict=True):
        bundle = ROOT/r["detector"]
        _, _, m = preflight(PREP, bundle)
        check(digest(bundle/"manifest.json") == r["manifest_sha256"]
              and r["model_id"] == m["model_id"] and r["model_bytes"] == m["model_bytes"]
              and m["configuration"] == r["configuration"] == dict(base["configuration"], min_samples_leaf=leaf)
              and m["versions"] == base["versions"] and m["weighting"] == "none"
              and r["sample_weight"] == base["sample_weight"]
              and r["validation"]["rows"] == val["rows"]
              and same_bands(r["h1"], r["uncertainty"]["disagreement"]["h1"]), f"Mismatch in leaf{leaf}")
    history = {
        "Inverse weights": verified(ROOT/"local/validation/stage06", "uncertainty.json")["overall"],
        "Square-root weights": verified(OLD.parent/"rfsqrt/validation", "uncertainty.json")["overall"],
        "100 trees, leaf1": verified(OLD.parent/"reviewtrees100", "review.json")["uncertainty"]["disagreement"]["h1"],
        "Group weights": bounded["group"]["h1"],
        "Depth 25": bounded["depth25"]["h1"],
    }
    check(all(sum(b["n"] for b in h["bands"]) == val["rows"] for h in history.values()),
          "Historical support mismatch")
    scripts[Path(__file__).name] = digest(Path(__file__))
    protocol = dict(leaves=list(NEW), inputs=inputs, code=scripts, versions=base["versions"],
                    reference=base["model_id"], prior={k: r["manifest_sha256"] for k, r in runs.items()},
                    configuration=base["configuration"], history=history,
                    comparisons=[digest(p/"comparison.json") for p in (OLD, PREVIOUS)])
    return protocol, hashes, meta, train, val, base, runs


def same_bands(a, b):
    # Component weights can differ at floating-point roundoff across replays.
    for x, y in zip(a["bands"], b["bands"], strict=True):
        if any(x[k] != y[k] for k in ("band", "n", "errors", "error_rate")):
            return False
        for k in ("group_weight", "weighted_error_rate"):
            if x[k] != y[k] and (None in (x[k], y[k]) or not np.isclose(x[k], y[k], rtol=1e-12, atol=1e-12)):
                return False
    return True


def fit(leaf, base, train, hashes, dest):
    check(leaf in NEW and base["configuration"]["min_samples_leaf"] == 20, "Unexpected comparison")
    config = dict(base["configuration"], min_samples_leaf=leaf)
    forest = RandomForestClassifier(**config)
    with threadpool_limits(limits=1):
        start = time.perf_counter()
        forest.fit(train.x, train.y, sample_weight=None)
        elapsed = time.perf_counter() - start
    check(all(forest.get_params()[k] == v for k, v in config.items()), "RF settings changed")
    manifest = {k: v for k, v in base.items() if k not in ("model_id", "model_bytes", "sha256")}
    manifest.update(configuration=config, trial=f"leaf{leaf}", reference_model_id=base["model_id"],
                    fit_seconds=elapsed, training_code_sha256=digest(Path(__file__)),
                    platform=platform.platform(), cpu=platform.processor())
    publish(PREP, dest, forest, manifest, hashes, log)


def arm(out, leaf, base, hashes, train, val):
    name = f"leaf{leaf}"
    folder = out/name
    folder.mkdir(exist_ok=True)
    saved = checkpoint(folder, name)
    if saved is not None:
        log(f"Verified and reused {name}")
        return saved
    number = 1
    while (folder/f"attempt{number}").exists():
        number += 1
    dest = folder/f"attempt{number}"
    dest.mkdir()
    log(f"Fitting {name}, attempt {number}, 50 trees at depth 15")
    fit(leaf, base, train, hashes, dest)
    bundle = dest/"detector"
    forest, m, _, _ = load_detector(bundle)
    check(m["trial"] == name and m["reference_model_id"] == base["model_id"]
          and m["configuration"] == dict(base["configuration"], min_samples_leaf=leaf)
          and m["training_manifest_sha256"] == hashes[TRAIN], "Unexpected trial")
    result = evaluate(forest, m, train, val, dest, True, log)
    result.update(detector=str(bundle.relative_to(ROOT)), sample_weight=m["sample_weight"],
                  manifest_sha256=digest(bundle/"manifest.json"))
    log(f"Checking {name} validation replay and secondary uncertainty diagnostics")
    diagnostics(forest, val, result)
    save(dest/"metrics.json", result)
    save(dest/"complete.json", dict(attempt=number, files={k: digest(dest/k) for k in FILES}))
    (dest/"complete.json").rename(folder/"SUCCESS")
    log(f"Completed {name} · validation macro F1 {result['validation']['macro']['f1']:.2%}")
    return result


def shortlist(runs):
    """Exploratory near-tie rule. H1 and all uncertainty indicators are excluded."""
    remaining = list(runs)
    steps = {}
    for name, metric in (
        ("Macro F1", lambda v: v["macro"]["f1"]),
        ("Accuracy", lambda v: v["accuracy"]),
        ("Outside UDP macro F1", lambda v: v["outside_udp"]["macro"]["f1"]),
        ("Equal subtype recall", lambda v: v["equal_subtype_recall"]),
    ):
        scores = {k: metric(runs[k]["validation"]) for k in remaining}
        remaining = [k for k in remaining if scores[k] >= max(scores.values()) - .005]
        steps[name] = remaining
    # Within a quality tie, remove candidates dominated on safety and binary reliability before cost.
    def losses(r):
        v, c = r["validation"], r["calibration"]
        return (v["missed_attacks"], v["high_benign_misses"], v["false_positives"],
                c["sigmoid_attack"]["brier"], -c["raw_attack"]["auc"])
    def dominates(a, b):
        left, right = losses(runs[a]), losses(runs[b])
        return left != right and all(x <= y for x, y in zip(left, right))
    remaining = [k for k in remaining if not any(dominates(j, k) for j in remaining)]
    steps["Undominated on errors and binary scores"] = remaining
    pick = min(remaining, key=lambda k: (runs[k]["model_bytes"], runs[k]["timing"]["median_ms"]))
    return dict(steps=steps, candidate=pick, model_id=runs[pick]["model_id"])


def pct(x):
    return "unavailable" if x is None else f"{x:.2%}"


def h1_report(history):
    lines = ["## H1 · secondary detector investigation", "",
             "As Random Forest trees disagree more, the detector is more likely to misclassify a record.",
             "Each cell gives five-way errors / records and error rate. Contrasts are high minus zero in pp.",
             "", "Configuration | Zero | (0, 0.25] | >0.25 | Records | Equal components",
             "---|---:|---:|---:|---:|---:"]
    positive = intermediate = supported = 0
    for name, h in history.items():
        rates = [b["error_rate"] for b in h["bands"]]
        cells = [f"{b['errors']:,}/{b['n']:,} ({pct(b['error_rate'])})" for b in h["bands"]]
        for k in ("high_minus_zero_error_rate", "high_minus_zero_weighted_error_rate"):
            cells.append("unavailable" if h[k] is None else f"{100*h[k]:+.2f}")
        lines.append(name+" | "+" | ".join(cells))
        if None not in rates:
            supported += 1
            positive += rates[2] > rates[0]
            intermediate += rates[1] > max(rates[0], rates[2])
    lines += ["", f"Among {supported} fits with all three bands, {positive} had a positive endpoint "
              f"contrast and {intermediate} had the highest error in the intermediate band.",
              "The direction is inconsistent and error is frequently non-monotonic. Reused validation "
              "cases make these comparisons dependent. H1 lacks consistent support.",
              "Disagreement is supplementary. Base investigation decisions on evidence sufficiency, "
              "contradictions, competing explanations and available resources."]
    return lines


def report(runs, history, choice):
    lines = ["# Five minimum leaf sizes · exploratory validation", "",
             "All five use 50 trees. Only leaf50 and leaf100 were newly fitted.",
             f"Provisional candidate for review **{choice['candidate']}** ({choice['model_id']}).",
             "For the first four steps retain models within 0.5 percentage points of the best remaining value. "
             "This practical tolerance does not establish equivalence. Drop a survivor if another is at least "
             "as good on misses, high-score misses, false alarms, sigmoid Brier and raw binary AUROC, "
             "and better on at least one. Prefer the smallest remaining forest subject to review.",
             ""]
    for step, names in choice["steps"].items():
        lines.append(f"- {step} · {', '.join(names)}")
    lines += ["", "Review subtype losses, misses, false alarms, calibration and timing before approval. "
              "No automatic promotion. Saved timings span sessions and exclude agent work.",
              "", *[line for line in render(runs).splitlines()[3:] if not line.startswith("H1 ")],
              "", "## Additional reliability and generalisation checks", "",
              "Measure | "+" | ".join(runs), "---|"+"|".join(["---:"]*len(runs))]
    def row(name, values):
        lines.append(name+" | "+" | ".join(values))
    valid = [r["validation"] for r in runs.values()]
    totals = [v["subtypes"]["benign"]["high_benign"] + v["high_benign_misses"] for v in valid]
    row("Benign scores ≥0.90", [f"{n:,}" for n in totals])
    row("Error among those scores", [pct(ratio(v["high_benign_misses"], n)) for v,n in zip(valid,totals)])
    row("Misses outside UDP", [f"{v['missed_attacks']-v['subtypes']['udp']['benign_calls']:,}" for v in valid])
    row("Extra correct outside UDP vs leaf20", [f"{v['outside_udp']['correct']-runs['leaf20']['validation']['outside_udp']['correct']:+,}" for v in valid])
    cal = [r["calibration"] for r in runs.values()]
    for key in ("raw_attack", "sigmoid_attack"):
        row(key+" AUROC", [f"{c[key]['auc']:.4f}" for c in cal])
    row("Sigmoid >0.5 false alarms", [f"{c['sigmoid_attack']['above_half']['false_alarms']:,}" for c in cal])
    row("Folds improving binary Brier", [str(sum(b < a for a,b in zip(
        c["raw_attack"]["fold_brier"], c["sigmoid_attack"]["fold_brier"], strict=True)))+"/5" for c in cal])
    lines += ["", "Outside UDP excludes only the original udp attack subtype. The >0.5 screens are illustrative.",
              "", *h1_report(history), "", "Signal · error AUROC / component-weighted AUROC | "+" | ".join(runs),
              "---|"+"|".join(["---:"]*len(runs))]
    for signal in ("disagreement", "fractional", "entropy", "one_minus_margin", "variance"):
        row(signal, [f"{u['error_auc']:.4f} / {u['group_auc']:.4f}"
                     for u in (r["uncertainty"][signal] for r in runs.values())])
    return "\n".join(lines)+"\n"


def run(out, resume):
    check(not (out/"SUCCESS").exists(), "Completed outputs are protected")
    check((out/"plan.json").is_file() if resume else not out.exists(), "Check run name and --resume")
    plan, hashes, meta, train_split, val_split, base, runs = references()
    if resume:
        check(read(out/"plan.json") == plan, "Changed plan, sources or implementation")
    else:
        out.mkdir(parents=True, exist_ok=False)
        save(out/"plan.json", plan)
    for key in plan["inputs"]:
        log(f"Checking preparation fingerprint for {key}")
        check(digest(PREP/key) == hashes[key], f"Changed input {key}")
    width = len(base["feature_names"])
    log("Loading original ordered training and validation members")
    train = materialize(train_members(meta), train_split, width, False)
    val = materialize(validation_rows(PREP,meta["preprocessing.json"]), val_split, width, True)
    check(not np.intersect1d(train.groups, val.groups).size, "Training and validation groups overlap")
    for leaf in NEW:
        result = arm(out, leaf, base, hashes, train, val)
        check(result["configuration"] == dict(base["configuration"], min_samples_leaf=leaf)
              and result["sample_weight"] == base["sample_weight"], "Unexpected checkpoint")
        runs[f"leaf{leaf}"] = result
    choice = shortlist(runs)
    history = {**plan["history"], **{name:r["h1"] for name,r in runs.items()}}
    summary = report(runs, history, choice)
    save(out/"comparison.json", dict(**runs, h1_history=history, selection=choice))
    (out/"summary.md").write_text(summary, encoding="utf-8")
    files = ("plan.json","comparison.json","summary.md","leaf50/SUCCESS","leaf100/SUCCESS")
    save(out/"SUCCESS.partial", {k:digest(out/k) for k in files})
    (out/"SUCCESS.partial").rename(out/"SUCCESS")
    log(f"SUCCESS: {out/'summary.md'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Use an alphanumeric run name")
    run(OLD.parent/args.run, args.resume)


if __name__ == "__main__":
    main()
