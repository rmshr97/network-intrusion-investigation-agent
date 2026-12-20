"""Aggregate development diagnostics. No thresholds or calibration maps are exported."""
import numpy as np
from scipy.optimize import minimize, minimize_scalar
from scipy.special import expit, softmax, xlogy
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold

from detector.predict import check, class_indices
from detector.preprocessing import CLASSES
from detector.validation_metrics import classification, ratio, reliability, rates, disagreement_table


def tree_outputs(forest, x):
    """Use the original score and tie order. Also split tied hard votes equally for sensitivity."""
    order = np.array(class_indices(forest.classes_))
    n = len(forest.estimators_)
    total = np.zeros((len(x), len(CLASSES)))
    squares, votes, shared = (np.zeros_like(total) for _ in range(3))
    ties = np.zeros(len(x), dtype=int)
    for i, tree in enumerate(forest.estimators_, 1):
        columns = order[class_indices(tree.classes_)]
        p = np.asarray(tree.predict_proba(x))[:, np.argsort(columns)]
        check(np.isfinite(p).all() and p.min() >= 0 and p.max() <= 1
              and np.allclose(p.sum(axis=1), 1), "Invalid tree scores")
        total += p
        squares += p*p
        winners = p == p.max(axis=1, keepdims=True)
        k = winners.sum(axis=1)
        votes[np.arange(len(x)), p.argmax(axis=1)] += 1
        shared += winners / k[:, None]
        ties += k > 1
        if i == n//2:
            first = total.copy()
            first_votes = votes.copy()
    mean = total/n
    half = n//2
    second = (total-first)/(n-half)
    return dict(scores=mean, ties=ties, disagreement=1-votes.max(axis=1)/n,
                fractional=1-shared.max(axis=1)/n,
                variance=np.maximum(0, squares/n-mean**2).sum(axis=1),
                first=first/half, second=second,
                first_d=1-first_votes.max(axis=1)/half,
                second_d=1-(votes-first_votes).max(axis=1)/(n-half))


def weights(groups):
    _, indices, counts = np.unique(groups, return_inverse=True, return_counts=True)
    return 1.0/counts[indices]


def performance(y, scores):
    m = classification(y, scores.argmax(axis=1))
    m["brier"] = float(((scores-np.eye(len(CLASSES))[y])**2).sum(axis=1).mean())
    return m


def auc(y, value, w=None):
    return float(roc_auc_score(y, value, sample_weight=w)) if len(np.unique(y)) == 2 else None


def capture(value, errors):
    """Error coverage at 20% review effort. Average over ties at the boundary."""
    k = max(1, len(value)//5)
    t = np.partition(value, -k)[-k]
    above, equal = value > t, value == t
    hits = errors[above].sum() + (k-above.sum())*errors[equal].mean()
    return ratio(hits, errors.sum())


def uncertainty(y, groups, data):
    p = data["scores"]
    w = weights(groups)
    err = p.argmax(axis=1) != y
    ranked = np.sort(p, axis=1)
    signals = {k: data[k] for k in ("disagreement", "fractional", "variance")}
    signals["entropy"] = -xlogy(p, p).sum(axis=1)/np.log(p.shape[1])
    signals["one_minus_margin"] = 1-(ranked[:, -1]-ranked[:, -2])
    result = {}
    for name, signal in signals.items():
        strata = {}
        for i, label in enumerate(CLASSES):
            rows = y == i
            strata[label] = auc(err[rows], signal[rows])
        result[name] = dict(error_auc=auc(err, signal), group_auc=auc(err, signal, w),
                            capture20=capture(signal, err), class_auc=strata)
    all_rows = np.ones(len(y), dtype=bool)
    for name in ("disagreement", "fractional"):
        result[name]["h1"] = disagreement_table(all_rows, signals[name], err, w)
    tied = data["ties"] > 0
    result["tie_sensitivity"] = dict(
        tied_rows=int(tied.sum()), mean_tied_trees=float(data["ties"].mean()),
        high_changed=int(((signals["disagreement"] > .25) != (signals["fractional"] > .25)).sum()),
        with_tie=disagreement_table(tied, signals["disagreement"], err, w),
        without_tie=disagreement_table(~tied, signals["disagreement"], err, w))
    a, b = data["first"], data["second"]
    da, db = data["first_d"], data["second_d"]
    result["halves"] = dict(prediction_flips=float((a.argmax(1) != b.argmax(1)).mean()),
                            high_band_flips=float(((da > .25) != (db > .25)).mean()),
                            first_to_full_prediction_flips=float((a.argmax(1) != p.argmax(1)).mean()),
                            first_to_full_band_flips=float(((da > .25) != (data["disagreement"] > .25)).mean()),
                            mean_abs_disagreement_change=float(np.abs(da-db).mean()),
                            first_macro_f1=performance(y, a)["macro"]["f1"],
                            second_macro_f1=performance(y, b)["macro"]["f1"])
    return result


def binary(y, attack_call, accept=None):
    attack = y != 0
    if accept is None:
        accept = np.ones(len(y), dtype=bool)
    miss = accept & attack & ~attack_call
    fp = accept & ~attack & attack_call
    return dict(coverage=float(accept.mean()), deferred=int((~accept).sum()),
                deferred_attacks=int((~accept & attack).sum()),
                missed=int(miss.sum()), false_alarms=int(fp.sum()),
                attack_recall_accepted=ratio((accept & attack & attack_call).sum(), (accept & attack).sum()),
                benign_fpr_accepted=ratio(fp.sum(), (accept & ~attack).sum()),
                error_accepted=ratio(miss.sum()+fp.sum(), accept.sum()))


def operating_points(y, scores):
    benign = scores[:, 0]
    call = scores.argmax(axis=1) != 0
    result = {"argmax": binary(y, call)}
    for t in (.3, .4, .5, .6, .7, .9):
        # Compare directly with decimal benign boundaries to match the saved bins.
        result[f"attack_gt_{t}"] = binary(y, benign < round(1-t, 1))
    result["defer_argmax_benign"] = binary(y, call, call)
    result["defer_middle"] = binary(y, benign < .5, (benign < .3) | (benign >= .9))
    return result


def calibration_folds(groups):
    """Entire validation components stay together. No outcome-dependent fold selection."""
    return GroupKFold(n_splits=5).split(np.zeros(len(groups)), groups=groups)


def recalibrate(train_scores, train_y, other):
    # One order-preserving power for the five scores. Binary Platt scaling is separate.
    logp = np.log(np.clip(train_scores, 1e-12, 1))
    def nll(power):
        p = softmax(logp*power, axis=1)
        return -np.log(p[np.arange(len(train_y)), train_y]).mean()
    fit = minimize_scalar(nll, bounds=(.1, 10), method="bounded")
    check(fit.success, "Temperature calibration did not converge")
    adjusted = softmax(np.log(np.clip(other, 1e-12, 1))*fit.x, axis=1)

    def attack_logit(p):
        return np.log(np.maximum(1-p[:, 0], 1e-12))-np.log(np.maximum(p[:, 0], 1e-12))
    x = attack_logit(train_scores)
    truth = train_y != 0
    def loss(ab):
        z = ab[0]*x + ab[1]
        return np.mean(np.logaddexp(0, z)-truth*z)
    def gradient(ab):
        residual = expit(ab[0]*x + ab[1])-truth
        return [np.mean(residual*x), np.mean(residual)]
    sigmoid = minimize(loss, [1., 0.], jac=gradient, bounds=[(0., 20.), (-30., 30.)], method="L-BFGS-B")
    check(sigmoid.success, "Binary calibration did not converge")
    a, b = sigmoid.x
    return adjusted, expit(a*attack_logit(other)+b)


def calibration(y, scores, groups):
    """Out-of-fold diagnostics only. No fitting on an assessed component's outcomes."""
    power, attack = np.empty_like(scores), np.empty(len(y))
    seen = np.zeros(len(y), dtype=bool)
    folds = []
    for train, val in calibration_folds(groups):
        check(not seen[val].any() and not np.intersect1d(groups[train], groups[val]).size,
              "Calibration fold overlap")
        power[val], attack[val] = recalibrate(scores[train], y[train], scores[val])
        seen[val] = True
        folds.append(val)
    check(seen.all() and np.array_equal(power.argmax(1), scores.argmax(1)), "Calibration coverage or rank")
    w = weights(groups)
    def summarize(loss, prob, outcome):
        return dict(brier=float(loss.mean()), group_brier=float(np.average(loss, weights=w)),
                    fold_brier=[float(loss[ix].mean()) for ix in folds],
                    ece=reliability(prob, outcome)["expected_calibration_error"])
    report = {}
    for name, p in (("raw_five", scores), ("temperature_five", power)):
        loss = ((p-np.eye(len(CLASSES))[y])**2).sum(axis=1)
        report[name] = summarize(loss, p.max(1), p.argmax(1) == y)
    for name, prob in (("raw_attack", 1-scores[:, 0]), ("sigmoid_attack", attack)):
        report[name] = summarize((prob-(y != 0))**2, prob, y != 0)
        report[name]["above_half"] = binary(y, prob > .5)
        report[name]["auc"] = auc(y != 0, prob)
    return report


def subtypes(y, scores, subtype, groups):
    pred = scores.argmax(1)
    result = {}
    for name in np.unique(subtype):
        mask = subtype == name
        high_benign = mask & (scores[:, 0] >= .9)
        result[str(name)] = dict(**rates(mask, y != pred), groups=len(np.unique(groups[mask])),
                                 benign_calls=int((mask & (pred == 0)).sum()),
                                 high_benign=int(high_benign.sum()),
                                 high_benign_groups=len(np.unique(groups[high_benign])),
                                 aggregate_misses=int((mask & (y != 0) & (scores[:, 0] >= .5)).sum()))
    return result
