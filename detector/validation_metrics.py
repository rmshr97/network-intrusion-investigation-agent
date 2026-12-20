"""Descriptive stage 06 tables for frozen RF outputs. No model or data loading."""
import numpy as np

from detector.preprocessing import CLASSES

K = len(CLASSES)


def ratio(n, d):
    return float(n / d) if d else None


def classification(y, predicted):
    matrix = np.bincount(y * K + predicted, minlength=K*K).reshape(K, K)
    per_class = {}
    for i, name in enumerate(CLASSES):
        tp = int(matrix[i, i])
        support, calls = int(matrix[i].sum()), int(matrix[:, i].sum())
        per_class[name] = dict(support=support, predicted=calls, true_positive=tp,
                               precision=tp / max(calls, 1), recall=tp / max(support, 1),
                               f1=2*tp / max(support+calls, 1))
    macro = {k: sum(row[k] for row in per_class.values()) / K for k in ("precision", "recall", "f1")}
    benign = per_class["benign"]
    fp = benign["support"] - benign["true_positive"]
    return dict(rows=len(y), correct=int(matrix.trace()), accuracy=float(matrix.trace()/len(y)),
                macro=macro, per_class=per_class, confusion=matrix.tolist(),
                class_order=list(CLASSES), false_positives=fp,
                benign_false_positive_rate=ratio(fp, benign["support"]))


def reliability(scores, outcomes):
    """Ten fixed bins [lo, hi), with 1 included in the last bin."""
    bins = np.minimum(9, (scores * 10).astype(int))
    table = []
    ece = 0.0
    for i in range(10):
        mask = bins == i
        n, hits = int(mask.sum()), int(outcomes[mask].sum())
        avg, observed = ratio(scores[mask].sum(), n), ratio(hits, n)
        if n:
            ece += n * abs(avg - observed)
        table.append(dict(bin=f"[{i/10:.1f},{(i+1)/10:.1f}" + ("]" if i == 9 else ")"),
                          n=n, positives=hits, mean_score=avg, observed=observed))
    return dict(bins=table, expected_calibration_error=ece/len(scores))


def rates(mask, errors):
    n = int(mask.sum())
    e = int(errors[mask].sum())
    return dict(n=n, errors=e, error_rate=ratio(e, n))


def disagreement_table(mask, disagreement, errors, weights):
    table = []
    for band, selected in (
        ("0", disagreement == 0),
        ("(0,0.25]", (disagreement > 0) & (disagreement <= .25)),
        ("(0.25,1]", disagreement > .25),
    ):
        take = mask & selected
        mass = float(weights[take].sum())
        table.append(dict(band=band, **rates(take, errors), group_weight=mass,
                          weighted_error_rate=ratio(weights[take & errors].sum(), mass)))
    result = {"bands": table}
    for field in ("error_rate", "weighted_error_rate"):
        lo, hi = table[0][field], table[-1][field]
        result["high_minus_zero_" + field] = None if None in (lo, hi) else hi - lo
    delta = result["high_minus_zero_error_rate"]
    result["high_error_rate_vs_zero"] = (
        "unavailable" if delta is None else "higher" if delta > 0 else "lower" if delta < 0 else "equal")
    return result


def analyse(y, scores, votes, groups, original, subtype, training_counts):
    """Summarise in the approved class order, retaining denominators and empty bins."""
    rank = np.argsort(-scores, axis=1, kind="stable")
    first, second = rank[:, 0], rank[:, 1]
    index = np.arange(len(y))
    top, other = scores[index, first], scores[index, second]
    gap = top - other
    disagreement = 1 - votes.max(axis=1) / votes.sum(axis=1)
    errors = first != y
    _, ids, sizes = np.unique(groups, return_inverse=True, return_counts=True)
    weights = 1.0 / sizes[ids]
    all_rows = np.ones(len(y), dtype=bool)
    stats = classification(y, first)
    stats["groups"] = len(sizes)
    stats["group_equal_accuracy"] = float(weights[~errors].sum() / len(sizes))
    stats["score_ties"] = int((gap == 0).sum())
    stats["vote_ties"] = int(((votes == votes.max(axis=1, keepdims=True)).sum(axis=1) > 1).sum())
    stats["vote_and_score_winners_differ"] = int((votes.argmax(axis=1) != first).sum())
    stats["subgroups"] = {
        field: {str(k): rates(values == k, errors) for k in np.unique(values)}
        for field, values in (("attack_category", original), ("attack_type", subtype))
    }
    observed = np.eye(K)[y]
    prior = np.array([training_counts[k] for k in CLASSES], dtype=float)
    prior /= prior.sum()
    calibration = {
        "top": reliability(top, ~errors),
        "one_vs_rest": {k: reliability(scores[:, i], y == i) for i, k in enumerate(CLASSES)},
        "brier": float(np.square(scores-observed).sum(axis=1).mean()),
        "training_frequency_brier": float(np.square(prior-observed).sum(axis=1).mean()),
        "training_frequencies": prior.tolist(),
    }

    def h1(mask):
        return disagreement_table(mask, disagreement, errors, weights)

    score_bins = np.minimum(9, (top * 10).astype(int))
    confident = top >= .90
    uncertainty = {
        "overall": h1(all_rows),
        "by_true_class": {k: h1(y == i) for i, k in enumerate(CLASSES)},
        "by_top_score": {b["bin"]: h1(score_bins == i)
                         for i, b in enumerate(calibration["top"]["bins"])},
        "high_confidence": rates(confident, errors),
        "high_confidence_by_prediction": {k: rates(confident & (first == i), errors)
                                           for i, k in enumerate(CLASSES)},
        "true_class_in_top_two": int(((first == y) | (second == y)).sum()),
    }
    edges = [0, .05, .10, .20, .40, .60, .80, 1]
    gap_bins = np.searchsorted(edges[1:-1], gap, side="right")
    uncertainty["gap"] = [dict(band=f"[{lo:.2f},{hi:.2f}" + ("]" if hi == 1 else ")"),
                               **rates(gap_bins == i, errors))
                          for i, (lo, hi) in enumerate(zip(edges, edges[1:]))]
    uncertainty["competition"] = []
    for i, a in enumerate(CLASSES):
        for j, b in enumerate(CLASSES):
            if i == j:
                continue
            pair = (first == i) & (second == j)
            uncertainty["competition"].append(dict(
                first=a, second=b, **rates(pair, errors), runner_up_correct=int((pair & (y == j)).sum()),
                mean_gap=ratio(gap[pair].sum(), int(pair.sum()))))

    # Descriptive candidate workload vs captured errors. No policy is selected.
    candidates = []
    for feature, values, thresholds, direction in (
        ("disagreement", disagreement, [0, .10, .25, .40], ">"),
        ("gap", gap, [.05, .10, .20, .40], "<"),
        ("top_score", top, [.60, .75, .90, .95], "<"),
    ):
        for t in thresholds:
            flag = values > t if direction == ">" else values < t
            row = rates(flag, errors)
            candidates.append(dict(signal=feature, op=direction, threshold=t, **row,
                                   fraction_flagged=row["n"]/len(y),
                                   fraction_errors_captured=ratio(row["errors"], int(errors.sum())),
                                   unflagged=rates(~flag, errors),
                                   by_true_class={k: rates(flag & (y == i), errors)
                                                  for i, k in enumerate(CLASSES)}))
    uncertainty["candidates"] = candidates
    details = dict(predicted=first, runner_up=second, top=top, gap=gap,
                   disagreement=disagreement, errors=errors)
    return stats, calibration, uncertainty, details
