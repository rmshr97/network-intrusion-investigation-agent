"""User-run, development-only review of the provisional uniform RF."""
import argparse
from pathlib import Path

import numpy as np

from detector.predict import check, digest, load_detector, versions
from detector.preprocessing import CLASSES
from detector.review_design import read_development
from detector.review_metrics import (calibration, operating_points, performance, subtypes,
                                     tree_outputs, uncertainty, weights)
from detector.train import TRAIN, preparation_metadata, run_training
from detector.validate import (BATCH, DATABASE, ROOT, VALIDATION, batch_scores, preflight,
                               read, run_validation, save)

REFERENCE = ROOT / "local/reassessment/rfnone"
PREPARED = ROOT / "local/prepare/stage04"
TRIALS = {"current": {}, "depth25": {"max_depth": 25}, "trees100": {"n_estimators": 100}}


def verify_trial(m, base, mode):
    for k in ("versions", "preprocessing_id", "training_manifest_sha256", "preparation_sha256",
              "class_order", "input_features", "feature_names", "benign_reference_id", "seed"):
        check(m[k] == base[k], f"Trial changed {k}")
    check(m["configuration"] == dict(base["configuration"], **TRIALS[mode])
          and m["weighting"] == "none", "Unexpected configuration change")


def collect_scores(forest, x, val):
    results = {}
    for part, indices in (("train", np.flatnonzero(~val)), ("validation", np.flatnonzero(val))):
        pieces = []
        for start in range(0, len(indices), BATCH):
            block = x[indices[start:start+BATCH]]
            if part == "train":
                pieces.append({"scores": batch_scores(forest, block)[0]})
            else:
                pieces.append(tree_outputs(forest, block))
            if start % (25*BATCH) == 0:
                print(f"Scoring {part} at {start:,}/{len(indices):,}", flush=True)
        results[part] = {k: np.concatenate([b[k] for b in pieces]) for k in pieces[0]}
    return results["train"]["scores"], results["validation"]


def summarize(forest, x, y, val, group, subtype, design, expected):
    train_p, data = collect_scores(forest, x, val)
    p, truth, groups, sub = data["scores"], y[val], group[val], subtype[val]
    train_m, valid_m = performance(y[~val], train_p), performance(truth, p)
    check(valid_m["confusion"] == expected["metrics"]["confusion"]
          and int((data["ties"] > 0).sum()) == expected["metrics"]["rows_with_tied_tree"]
          and abs(valid_m["brier"]-expected["reliability"]["brier"]) < 1e-10,
          "Validation replay differs from saved results")
    valid_m["group_accuracy"] = float(np.average(p.argmax(1) == truth, weights=weights(groups)))
    depth = forest.max_depth
    leaf_stats = []
    for tree in forest.estimators_:
        t = tree.tree_
        depths = t.compute_node_depths()
        capped = (t.children_left == -1) & (depths-depths[0] == depth)
        leaf_stats.append(t.weighted_n_node_samples[capped & (t.impurity > 1e-12)].sum()
                          / t.weighted_n_node_samples[0])
    print("Comparing uncertainty, subtypes and five grouped calibration folds", flush=True)
    risk = uncertainty(truth, groups, data)
    for actual, saved in zip(risk["disagreement"]["h1"]["bands"],
                             expected["uncertainty"]["overall"]["bands"], strict=True):
        check((actual["n"], actual["errors"]) == (saved["n"], saved["errors"]), "Vote replay mismatch")
    strata = subtypes(truth, p, sub, groups)
    for name, counts in expected["metrics"]["subgroups"]["attack_type"].items():
        check(all(strata[name][k] == counts[k] for k in ("n", "errors")), "Subtype replay mismatch")
    no_udp = sub != "udp"
    prior = np.bincount(y[~val], minlength=len(CLASSES))/(~val).sum()
    baseline = dict(five=float(((prior-np.eye(len(CLASSES))[truth])**2).sum(axis=1).mean()),
                    attack=float(((prior[0]-(truth == 0))**2).mean()))
    return dict(design=design, training=train_m, validation=valid_m,
                training_frequency_brier=baseline,
                mean_bootstrap_mass_impure_at_cap=float(np.mean(leaf_stats)),
                validation_without_udp_subtype=performance(truth[no_udp], p[no_udp]),
                equal_attack_subtype_recall=float(np.mean([1-z["error_rate"] for k,z in strata.items()
                                                           if k != "benign"])),
                subtypes=strata, uncertainty=risk, binary=operating_points(truth, p),
                calibration=calibration(truth, p, groups))


def pct(x):
    return "—" if x is None else f"{x:.2%}"


def render(r):
    lines = ["# Provisional RF review", "", f"Model {r['model_id']} · development only",
             "", "Sample | Rows | Accuracy | Macro F1 | Brier", "---|---:|---:|---:|---:"]
    for k in ("training", "validation", "validation_without_udp_subtype"):
        m = r[k]
        lines.append(f"{k} | {m['rows']:,} | {m['accuracy']:.2%} | {m['macro']['f1']:.2%} | {m['brier']:.5f}")
    lines += ["", f"Validation equal-component accuracy {r['validation']['group_accuracy']:.2%}. "
              f"Equal attack subtype recall {r['equal_attack_subtype_recall']:.2%}.",
              f"Mean bootstrap mass in impure leaves at depth limit {r['mean_bootstrap_mass_impure_at_cap']:.2%}.",
              "", "Target | Train recall | Validation recall | Train F1 | Validation F1", "---|---:|---:|---:|---:"]
    for k in CLASSES:
        a,b = (r[p]["per_class"][k] for p in ("training","validation"))
        lines.append(f"{k} | {a['recall']:.2%} | {b['recall']:.2%} | {a['f1']:.2%} | {b['f1']:.2%}")
    if r["design"]:
        g = r["design"]["grouping"]
        lines += ["", f"Simulated UID and vector groups {g['simulated_groups']:,}, largest {g['simulated_max_group']:,}.",
                  "No partition change or fitting on the simulated split.",
                  "", "Split | Shared tuples | Exposed validation rows | Class TV | Subtype TV",
                  "---|---:|---:|---:|---:"]
        for key in ("original", "simulated"):
            a = g[key]
            lines.append(f"{key} | {a['shared_tuples']:,}/{a['validation_tuples']:,} | "
                         f"{a['exposed_validation_rows']:,}/{a['validation']:,} | {a['class_tv']:.3f} | {a['subtype_tv']:.3f}")
        f = r["design"]["features"]
        lines += ["", f"Minimum conflicting-vector mistakes per split {f['base_collision_errors']}.",
                  "Reductions are in-sample lookup bounds only. Excluded fields never enter the model.",
                  "", "Field | Missing validation | Unseen validation | TV | Reduction train | Reduction validation",
                  "---|---:|---:|---:|---:|---:"]
        for key,a in f["candidates"].items():
            lines.append(f"{key} | {a['missing_validation']:,} | {a['unseen_validation']:,} | {a['tv']:.3f} | "
                         f"{a['train_collision_reduction']:,} | {a['validation_collision_reduction']:,}")
    u = r["uncertainty"]
    lines += ["", "Error ranking | AUC | Group AUC | Errors captured at 20% review", "---|---:|---:|---:"]
    for k,a in u.items():
        if "error_auc" in a:
            lines.append(f"{k} | {pct(a['error_auc'])} | {pct(a['group_auc'])} | {pct(a['capture20'])}")
    for k in ("disagreement", "fractional"):
        a = u[k]["h1"]
        lines += ["", f"{k} error by original bands " + " / ".join(pct(b["error_rate"]) for b in a["bands"])]
    a,b = u["tie_sensitivity"],u["halves"]
    lines += ["", f"Tied rows {a['tied_rows']:,}. High-band membership changes with split votes {a['high_changed']:,}.",
              f"Disjoint tree halves disagree on {b['prediction_flips']:.2%} of predictions and "
              f"{b['high_band_flips']:.2%} of high-band assignments.",
              "", "Validation calibration | Brier | Group Brier | ECE", "---|---:|---:|---:"]
    for k,a in r["calibration"].items():
        lines.append(f"{k} | {a['brier']:.5f} | {a['group_brier']:.5f} | {a['ece']:.2%}")
    prior = r["training_frequency_brier"]
    lines += ["", f"Training-frequency Brier for five classes {prior['five']:.5f}, binary attack {prior['attack']:.5f}."]
    lines += ["", "Compare within each task only. Adjusted scores use five held-out component folds.",
              "", "Binary screen | Coverage | Missed attacks | False alarms | Deferred attacks | Accepted error",
              "---|---:|---:|---:|---:|---:"]
    for k,a in r["binary"].items():
        lines.append(f"{k} | {a['coverage']:.2%} | {a['missed']:,} | {a['false_alarms']:,} | "
                     f"{a['deferred_attacks']:,} | {pct(a['error_accepted'])}")
    lines += ["", "Subtype | Rows | Groups | Five-way errors | Called benign | Benign score ≥0.90 | Groups at ≥0.90",
              "---|---:|---:|---:|---:|---:|---:"]
    for k,a in r["subtypes"].items():
        lines.append(f"{k} | {a['n']:,} | {a['groups']:,} | {a['errors']:,} | {a['benign_calls']:,} | "
                     f"{a['high_benign']:,} | {a['high_benign_groups']:,}")
    return "\n".join(lines)+"\n"


def run(out, mode):
    out.mkdir(parents=True, exist_ok=False)
    base = REFERENCE / "train/detector"
    hashes, split, reference = preflight(PREPARED, base)
    check(reference["model_id"] == "rf-e879fe1b41a5342a9bfcbef3" and reference["versions"] == versions()
          and reference["configuration"]["class_weight"] is None, "Unexpected reference model")
    meta, _, train, _ = preparation_metadata(PREPARED)
    print("Checking input fingerprints", flush=True)
    for name in (DATABASE, TRAIN, VALIDATION):
        check(digest(PREPARED/name) == hashes[name], f"Changed preparation input {name}")
    bundle, results = base, REFERENCE/"validation"
    if mode != "current":
        config = dict(reference["configuration"], **TRIALS[mode])
        m = run_training(PREPARED, out/"train", trees=config["n_estimators"],
                         depth=config["max_depth"], weighting="none")
        verify_trial(m, reference, mode)
        bundle, results = out/"train/detector", out/"validation"
        run_validation(PREPARED, bundle, results)
    _, _, manifest = preflight(PREPARED, bundle)
    verify_trial(manifest, reference, mode)
    marker = read(results/"SUCCESS")
    expected = {}
    for key in ("metrics", "uncertainty", "reliability", "provenance"):
        file = results/(key+".json")
        check(digest(file) == marker[file.name], f"Changed {key} summary")
        expected[key] = read(file)
    pr = expected["provenance"]
    check(pr["model_id"] == manifest["model_id"] and pr["partition"] == "validation"
          and pr["validation_sha256"] == hashes[VALIDATION]
          and pr["manifest_sha256"] == digest(bundle/"manifest.json"), "Validation provenance mismatch")
    forest, actual, prep, _ = load_detector(bundle)
    check(actual == manifest, "Changed model")
    x,y,val,g,sub,design = read_development(PREPARED/DATABASE, meta["schema.json"]["source_columns"],
                                           prep, train["rows"]+split["rows"], mode=="current")
    for mask, expected_split in ((val,split),(~val,train)):
        check(np.bincount(y[mask], minlength=len(CLASSES)).tolist() ==
              [expected_split["classes"][c] for c in CLASSES]
              and len(np.unique(g[mask])) == expected_split["groups"], "Membership counts changed")
    check(not np.intersect1d(g[val], g[~val]).size, "Shared development group")
    result = summarize(forest, x, y, val, g, sub, design, expected)
    result.update(mode=mode, model_id=manifest["model_id"], validation_sha256=hashes[VALIDATION],
                  manifest_sha256=pr["manifest_sha256"], validation_marker=digest(results/"SUCCESS"),
                  code={k: digest(Path(__file__).with_name(k)) for k in
                        ("review.py","review_design.py","review_metrics.py","validation_metrics.py","validate.py")})
    save(out/"review.json", result)
    (out/"summary.md").write_text(render(result), encoding="utf-8")
    save(out/"SUCCESS", {k:digest(out/k) for k in ("review.json","summary.md")})
    print(f"SUCCESS: {out / 'summary.md'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--trial", choices=TRIALS, default="current")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Use a fresh alphanumeric run name")
    run(ROOT/"local/reassessment"/args.run, args.trial)


if __name__ == "__main__":
    main()
