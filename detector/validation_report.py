"""Render small validation tables without including source rows or identities."""


def pct(value):
    return "—" if value is None else f"{100*value:.2f}%"


def contrast(value):
    return "unavailable" if value is None else f"{100*value:+.2f} percentage points"


def render(provenance, stats, calibration, uncertainty, examples):
    macro = stats["macro"]
    labels = stats["class_order"]
    overall = uncertainty["overall"]
    high = uncertainty["high_confidence"]
    lines = [
        "# RF validation · exploratory", "",
        f"Model `{provenance['model_id']}` · {stats['rows']:,} cases · {stats['groups']:,} linked groups.",
        "Scores describe agreement with scenario labels. No calibration, escalation rule or test evaluation.",
        "A dash means the denominator was zero. Undefined classification metrics contribute zero to macro averages.",
        "", "## Classification", "",
        f"- Accuracy {stats['correct']:,}/{stats['rows']:,} ({pct(stats['accuracy'])}). "
        f"Equal group weight {pct(stats['group_equal_accuracy'])}.",
        f"- Macro precision {pct(macro['precision'])}, recall {pct(macro['recall'])}, F1 {pct(macro['f1'])}.",
        f"- Benign cases called attack {stats['false_positives']:,}/{stats['per_class']['benign']['support']:,} "
        f"({pct(stats['benign_false_positive_rate'])}).",
        f"- Correct class among top two {uncertainty['true_class_in_top_two']:,}/{stats['rows']:,}.",
        f"- Score ties {stats['score_ties']:,}, vote ties {stats['vote_ties']:,}, "
        f"different score and vote winners {stats['vote_and_score_winners_differ']:,}.",
        "", "Scenario | Support | Predicted | Correct | Precision | Recall | F1",
        "---|---:|---:|---:|---:|---:|---:",
    ]
    for name, r in stats["per_class"].items():
        lines.append(f"{name} | {r['support']:,} | {r['predicted']:,} | {r['true_positive']:,} | "
                     f"{pct(r['precision'])} | {pct(r['recall'])} | {pct(r['f1'])}")
    lines.extend(["", "### Confusion matrix", "", "Actual / predicted | " + " | ".join(labels),
                  "---" + "|---:"*len(labels)])
    for name, row in zip(labels, stats["confusion"]):
        lines.append(name + " | " + " | ".join(f"{n:,}" for n in row))
    confusions = [(n, labels[i], labels[j]) for i, row in enumerate(stats["confusion"])
                  for j, n in enumerate(row) if i != j and n]
    lines += ["", "Most frequent off-diagonal cells by count", ""]
    for n, name, pred in sorted(confusions, reverse=True)[:5]:
        size = stats["per_class"][name]["support"]
        lines.append(f"- {name} → {pred} · {n:,}/{size:,} ({pct(n/size)})")
    if not confusions:
        lines.append("No off-diagonal observations.")
    lines += ["", "## H1 · tree disagreement", "",
              "Band | Rows | Errors | Error rate | Group-weighted error rate",
              "---|---:|---:|---:|---:"]
    for b in overall["bands"]:
        lines.append(f"{b['band']} | {b['n']:,} | {b['errors']:,} | {pct(b['error_rate'])} | "
                     f"{pct(b['weighted_error_rate'])}")
    lines += ["", f"High (>0.25) versus unanimous error rate · {overall['high_error_rate_vs_zero']} "
              f"({contrast(overall['high_minus_zero_error_rate'])}). "
              f"Weighted difference {contrast(overall['high_minus_zero_weighted_error_rate'])}.",
              "Check score strata in uncertainty.json. This contrast describes association only.",
              "", "Scenario | Unanimous errors / rows | High errors / rows | High minus unanimous",
              "---|---:|---:|---:"]
    for name, result in uncertainty["by_true_class"].items():
        low, _, upper = result["bands"]
        lines.append(f"{name} | {low['errors']:,}/{low['n']:,} | {upper['errors']:,}/{upper['n']:,} | "
                     f"{contrast(result['high_minus_zero_error_rate'])}")
    lines += ["", "### Top-two gap", "", "Gap | Rows | Errors | Error rate", "---|---:|---:|---:"]
    for b in uncertainty["gap"]:
        lines.append(f"{b['band']} | {b['n']:,} | {b['errors']:,} | {pct(b['error_rate'])}")
    lines += ["", "## Reliability of the original RF scores", "",
              f"Top-score expected calibration error {pct(calibration['top']['expected_calibration_error'])}. "
              f"Multiclass Brier {calibration['brier']:.5f}, training-frequency baseline "
              f"{calibration['training_frequency_brier']:.5f}. Lower Brier is better.",
              "", "Score | Rows | Correct | Mean score | Accuracy", "---|---:|---:|---:|---:"]
    for b in calibration["top"]["bins"]:
        lines.append(f"{b['bin']} | {b['n']:,} | {b['positives']:,} | "
                     f"{pct(b['mean_score'])} | {pct(b['observed'])}")
    lines += ["", f"At scores ≥0.90, {high['errors']:,}/{high['n']:,} were wrong "
              f"({pct(high['error_rate'])}). This is a reporting cutoff only.",
              "", "Highest-scoring errors from distinct groups, up to five shown", ""]
    for e in examples[:5]:
        lines.append(f"- {e['scenario']} → {e['predicted']} ({pct(max(e['scores'].values()))}), "
                     f"runner-up {e['runner_up']}, gap {pct(e['gap'])}, disagreement {pct(e['disagreement'])}")
    if not examples:
        lines.append("No errors available.")
    lines += ["", "## Candidate escalation workload", "",
              "Flag | Flagged | Share | Errors captured | Share of all errors | Flagged error rate | Remaining error rate",
              "---|---:|---:|---:|---:|---:|---:"]
    for c in uncertainty["candidates"]:
        lines.append(f"`{c['signal']} {c['op']} {c['threshold']:.2f}` | {c['n']:,} | "
                     f"{pct(c['fraction_flagged'])} | {c['errors']:,} | {pct(c['fraction_errors_captured'])} | "
                     f"{pct(c['error_rate'])} | {pct(c['unflagged']['error_rate'])}")
    lines += ["", "Each row is a separate descriptive screen. Flagging an error does not show that extra "
              "evidence could correct it or save energy. Review per-class support, confident errors and "
              "the group sensitivity before choosing a rule. No rule has been selected."]
    return "\n".join(lines) + "\n"
