"""Summaries and case export from the single committed prediction stream."""
import csv
import json

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score

from detector.predict import check
from detector.preprocessing import CLASSES, FEATURES
from detector.validation_metrics import classification, disagreement_table, rates, reliability
from evidence.tools import validate_case
from .selection import select
from .storage import encode, output, publish


def binary(y, score):
    attack = y != CLASSES.index("benign")
    both = len(np.unique(attack)) == 2
    return dict(brier=float(np.square(score-attack).mean()),
                roc_auc=float(roc_auc_score(attack, score)) if both else None,
                average_precision=float(average_precision_score(attack, score)) if both else None,
                **reliability(score, attack))


def component_table(path, group_ids, inverse, disagreement, errors):
    band = (disagreement > 0).astype(int) + (disagreement > .25).astype(int)
    key = inverse * 3 + band
    totals = np.bincount(key, minlength=len(group_ids)*3).reshape(-1, 3)
    misses = np.bincount(key[errors], minlength=len(group_ids)*3).reshape(-1, 3)
    with output(path) as stream:
        writer = csv.writer(stream)
        writer.writerow(["group_id", "zero_n", "mid_n", "high_n", "zero_errors",
                         "mid_errors", "high_errors", "high_minus_zero_error_rate"])
        for group, n, e in zip(group_ids, totals, misses, strict=True):
            delta = e[2]/n[2]-e[0]/n[0] if n[0] and n[2] else ""
            writer.writerow([group, *n, *e, delta])


def predictions(path, indices, data, model_id, predicted, disagreement, gaps):
    with output(path) as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "model_id", "group_id", "scenario", "attack_category",
                         "attack_type", "predicted", "correct", "gap", "disagreement", "tied_trees",
                         "score_leaders", "vote_leaders", "raw_attack", "sigmoid_attack",
                         *["score_"+c for c in CLASSES], *["votes_"+c for c in CLASSES]])
        def leaders(values):
            return "|".join(CLASSES[j] for j in np.flatnonzero(values == values.max()))
        for i in indices:
            scores, votes = data["scores"][i], data["votes"][i]
            writer.writerow([data["ids"][i], model_id, data["groups"][i], CLASSES[data["y"][i]],
                             data["original"][i], data["subtype"][i], CLASSES[predicted[i]],
                             int(data["y"][i] == predicted[i]), gaps[i], disagreement[i],
                             data["ties"][i], leaders(scores), leaders(votes),
                             data["raw"][i], data["adjusted"][i], *scores, *votes])


def export(home, cases_file, data, plan, identity):
    ids, y, groups = data["ids"], data["y"], data["groups"]
    scores, votes = data["scores"], data["votes"]
    predicted = scores.argmax(axis=1)
    errors = predicted != y
    top = scores.max(axis=1)
    gap = top - np.sort(scores, axis=1)[:, -2]
    disagreement = 1 - votes.max(axis=1) / votes.sum(axis=1)
    ordered, selection = select(ids, y, predicted, gap, groups, plan["selection"]["seed"])
    model = plan["base"]["rf_id"]
    selection["manifest_id"] = identity
    publish(home/"selection.json", encode(selection))
    predictions(home/"predictions.csv", range(len(ids)), data, model, predicted, disagreement, gap)
    predictions(home/"paired_rf.csv", ordered, data, model, predicted, disagreement, gap)

    keys, inverse, counts = np.unique(groups, return_inverse=True, return_counts=True)
    weights = 1.0 / counts[inverse]
    component_table(home/"components.csv", keys, inverse, disagreement, errors)
    def contrast(mask):
        return disagreement_table(mask, disagreement, errors, weights)
    h1 = dict(overall=contrast(np.ones(len(y), dtype=bool)),
              by_true_class={c:contrast(y == j) for j,c in enumerate(CLASSES)},
              by_score_decile={str(j):contrast(np.minimum(9, (top*10).astype(int)) == j)
                               for j in range(10)},
              components=len(keys), score_ties=int((gap == 0).sum()),
              vote_ties=int(((votes == votes.max(axis=1, keepdims=True)).sum(axis=1)>1).sum()),
              rows_with_tied_trees=int((data["ties"] > 0).sum()),
              tied_tree_predictions=int(data["ties"].sum()))
    def breakdown(field):
        values = data[field]
        return {str(k):rates(values == k, errors) for k in np.unique(values)}
    metrics = dict(manifest_id=identity, full=classification(y, predicted),
                   paired_rf=classification(y[ordered], predicted[ordered]),
                   category=breakdown("original"), subtype=breakdown("subtype"),
                   binary=dict(raw=binary(y, data["raw"]), sigmoid=binary(y, data["adjusted"])),
                   h1=h1)
    publish(home/"metrics.json", encode(metrics))
    # Construct a new allowlisted object. No paths, strata, scores, labels or policy order.
    with output(cases_file) as f:
        for i in ordered:
            case = dict(zip(FEATURES, data["features"][i], strict=True), record_id=ids[i])
            validate_case(case)
            f.write(json.dumps(case, allow_nan=False)+"\n")
    return dict(manifest_id=identity, test_rows=len(ids), paired_cases=len(ordered),
                classes=len(CLASSES), rf_correct=selection["correct"], rf_errors=selection["errors"],
                h3_limited=selection["h3_limited"], no_misclassifications=selection["no_misclassifications"])


def validate_export(home, cases_file, summary):
    selected = read_lines(cases_file)
    check(len(selected) == summary["paired_cases"] and 20 <= len(selected) <= 40,
          "Wrong number of paired cases")
    for case in selected:
        validate_case(case)
    ids = [case["record_id"] for case in selected]
    with (home/"paired_rf.csv").open(encoding="utf-8", newline="") as f:
        paired = list(csv.DictReader(f))
    selection = json.loads((home/"selection.json").read_text(encoding="utf-8"))
    check(len(set(ids)) == len(ids) and ids == [x["record_id"] for x in paired]
          == [x["record_id"] for x in selection["cases"]]
          and set(CLASSES) == {r["scenario"] for r in paired}
          and sum(int(r["correct"]) for r in paired) == summary["rf_correct"],
          "Paired sample integrity failure")
    remaining = {r["record_id"]:r for r in paired}
    n = 0
    with (home/"predictions.csv").open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            n += 1
            if row["record_id"] in remaining:
                check(row == remaining.pop(row["record_id"]), "Detector baseline mismatch")
    check(n == summary["test_rows"] and not remaining, "Full and paired predictions differ")


def read_lines(path):
    return [json.loads(row) for row in path.read_text(encoding="utf-8").splitlines()]
