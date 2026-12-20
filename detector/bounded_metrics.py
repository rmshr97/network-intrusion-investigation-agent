"""Comparable strict-split diagnostics for the bounded RF round."""
import time
import numpy as np

from detector.predict import check, describe
from detector.preprocessing import CLASSES
from detector.review_metrics import calibration, operating_points, performance, subtypes, weights
from detector.validate import BATCH, batch_scores, export_predictions, save
from detector.validation_metrics import disagreement_table


def measure_single(forest, x, p, identifier):
    """In-memory single-case RF call including probabilities, votes, gap and tie checks."""
    indices = np.random.default_rng(42).permutation(len(x))[:272]
    check(len(indices) > 16, "Insufficient timing cases")
    times = []
    for k, index in enumerate(indices):
        row = x[index].tolist()
        start = time.perf_counter_ns()
        result = describe(forest, row, identifier)
        elapsed = time.perf_counter_ns()-start
        actual = [result["class_scores"][c] for c in CLASSES]
        check(np.allclose(actual, p[index], atol=1e-10, rtol=0), "Single-case and batch disagree")
        if k >= 16:
            times.append(elapsed/1e6)
    return dict(warmup=16, cases=len(times), median_ms=float(np.median(times)),
                p95_ms=float(np.quantile(times, .95)), samples_ms=times)


def score(forest, x, label, log):
    p = np.empty((len(x), len(CLASSES)))
    votes = np.empty_like(p, dtype=np.int32)
    ties = np.empty(len(x), dtype=np.int32)
    seconds = 0.
    for i in range(0, len(x), BATCH):
        block = x[i:i+BATCH]
        start = time.perf_counter()
        scores, counts, tied = batch_scores(forest, block)
        seconds += time.perf_counter()-start
        p[i:i+BATCH], votes[i:i+BATCH], ties[i:i+BATCH] = scores, counts, tied
        if i % (BATCH*50) == 0:
            log(f"{label} scoring {i+len(block):,}/{len(x):,}")
    return p, votes, ties, seconds


def population(y, p, groups, subtype):
    m = performance(y, p)
    m["subtypes"] = subtypes(y, p, subtype, groups)
    m["missed_attacks"] = sum(row[0] for row in m["confusion"][1:])
    m["high_benign_misses"] = int(((y != 0) & (p[:,0] >= .9)).sum())
    return m


def evaluate(forest, manifest, train, val, out, export, log):
    p_train = score(forest, train.x, "Training", log)[0]
    fit = population(train.y, p_train, train.groups, train.subtype)
    del p_train
    p, votes, ties, seconds = score(forest, val.x, "Validation", log)
    mid = manifest["model_id"]
    timing = measure_single(forest, val.x, p, mid)
    timing.update(batch_rows=BATCH, validation_batch_seconds=seconds, rows_per_second=len(p)/seconds)
    truth = val.y
    ranking = np.argsort(-p, axis=1, kind="stable")
    first, second = ranking[:,0], ranking[:,1]
    correct = first == truth
    d = 1-votes.max(axis=1)/votes.sum(axis=1)
    if export:
        ix = np.arange(len(p))
        top = p[ix,first]
        details = dict(predicted=first, runner_up=second, top=top, gap=top-p[ix,second],
                       disagreement=d, errors=~correct)
        data = (val.ids, truth, p, votes, ties, val.groups, val.original, val.subtype)
        private = out/"restricted"
        private.mkdir()
        examples = export_predictions(private/"predictions.csv", data, details, mid)
        save(private/"confident_errors.json", examples)
    valid = population(truth, p, val.groups, val.subtype)
    w = weights(val.groups)
    valid["group_accuracy"] = float(np.average(correct, weights=w))
    valid["equal_subtype_recall"] = float(np.mean([1-s["error_rate"]
        for name,s in valid["subtypes"].items() if name != "benign"]))
    keep = val.subtype != "udp"
    valid["outside_udp"] = performance(truth[keep], p[keep])
    h1 = disagreement_table(np.ones(len(d), bool), d, ~correct, w)
    log("Checking aggregate attack scores on five component-separated folds")
    cal = calibration(truth, p, val.groups)
    return dict(model_id=mid, configuration=manifest["configuration"],
                fit_seconds=manifest["fit_seconds"], model_bytes=manifest["model_bytes"],
                training=fit, validation=valid, binary=operating_points(truth,p),
                calibration=cal, timing=timing, h1=h1,
                gaps_pp=dict(accuracy=100*(fit["accuracy"]-valid["accuracy"]),
                             macro_f1=100*(fit["macro"]["f1"]-valid["macro"]["f1"])))


def render(runs):
    names = list(runs)
    lines = ["# Final bounded comparison · strict development split", "",
             "Each column is a separate model. The reference is the original uniform RF.",
             "Higher five-way accuracy and macro F1 are desirable. Positive gaps favour training.",
             "", "Measure | " + " | ".join(names), "---|" + "|".join(["---:"]*len(names))]
    def row(name, get, fmt=".2%"):
        lines.append(name+" | "+" | ".join(format(get(r),fmt) for r in runs.values()))
    for split in ("training","validation"):
        row(split+" accuracy", lambda r:r[split]["accuracy"])
        row(split+" macro F1", lambda r:r[split]["macro"]["f1"])
        row(split+" missed attacks", lambda r:r[split]["missed_attacks"],",")
    for key in ("accuracy","macro_f1"):
        row(key+" gap (pp)",lambda r:r["gaps_pp"][key],"+.2f")
    row("Equal-component accuracy",lambda r:r["validation"]["group_accuracy"])
    row("Equal attack-subtype recall",lambda r:r["validation"]["equal_subtype_recall"])
    row("Accuracy outside UDP subtype",lambda r:r["validation"]["outside_udp"]["accuracy"])
    row("Macro F1 outside UDP subtype",lambda r:r["validation"]["outside_udp"]["macro"]["f1"])
    row("Benign false alarms",lambda r:r["validation"]["false_positives"],",")
    row("Benign FPR",lambda r:r["validation"]["benign_false_positive_rate"])
    row("Misses with benign score ≥0.90",lambda r:r["validation"]["high_benign_misses"],",")
    row("Raw aggregate >0.5 misses",lambda r:r["binary"]["attack_gt_0.5"]["missed"],",")
    row("Raw aggregate >0.5 false alarms",lambda r:r["binary"]["attack_gt_0.5"]["false_alarms"],",")
    row("Fit seconds",lambda r:r["fit_seconds"],".2f")
    row("Forest MiB",lambda r:r["model_bytes"]/2**20,".2f")
    for k in ("median_ms","p95_ms","validation_batch_seconds","rows_per_second"):
        row(k,lambda r:r["timing"][k],".3f")
    for key in ("raw_five","raw_attack","sigmoid_attack"):
        row(key+" Brier",lambda r:r["calibration"][key]["brier"],".5f")
        row(key+" ECE",lambda r:r["calibration"][key]["ece"])
    row("Sigmoid group Brier",lambda r:r["calibration"]["sigmoid_attack"]["group_brier"],".5f")
    row("Sigmoid >0.5 misses",lambda r:r["calibration"]["sigmoid_attack"]["above_half"]["missed"],",")
    row("Sigmoid >0.5 benign FPR",lambda r:r["calibration"]["sigmoid_attack"]["above_half"]["benign_fpr_accepted"])
    row("H1 high minus zero (pp)",lambda r:100*r["h1"]["high_minus_zero_error_rate"]
        if r["h1"]["high_minus_zero_error_rate"] is not None else float("nan"),"+.2f")
    for c in CLASSES:
        for metric in ("precision","recall","f1"):
            row(c+" "+metric,lambda r:r["validation"]["per_class"][c][metric])
    lines += ["", "Subtype | Validation rows | "+" | ".join(names),
              "---|---:|"+"|".join(["---:"]*len(names))]
    for name,z in runs[names[0]]["validation"]["subtypes"].items():
        values = [r["validation"]["subtypes"][name] for r in runs.values()]
        lines.append(f"{name} | {z['n']:,} | "+" | ".join(
            f"{1-v['error_rate']:.2%} / {v['benign_calls']:,}" for v in values))
    lines += ["", "Subtype cells give mapped-class recall / calls labelled benign. The benign row counts true negatives.",
              "Missed attacks use the original five-way winner unless a binary screen is specified.",
              "Latency is warmed, in-memory RF scoring only. Binary calibration is cross-fitted and diagnostic.",
              "Compare candidates against the same reference. No threshold or model has been adopted."]
    return "\n".join(lines)+"\n"
