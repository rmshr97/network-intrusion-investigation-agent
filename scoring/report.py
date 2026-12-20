"""Human-readable summary with all denominators retained in JSON."""
def fmt(x):
    return "unavailable" if x is None else f"{x:,.4f}"


def pct(x):
    return "unavailable" if x is None else f"{x:.2%}"


def bounds(interval):
    return "unavailable" if interval is None else " to ".join(fmt(v) for v in interval)


def tables(report):
    lines = [f"**{report['n']} cases assigned to both policies** · {report['h2']}","",
             "Policy | Exact | Macro F1 | Binary accuracy | Benign FPR | Coverage | Decided accuracy | Abstain | Incomplete | Tools | Resolved",
             "---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:"]
    for p in ("RF","A","B"):
        q = report["quality"][p]
        rates = [q["overall"]["accuracy"],q["overall"]["macro_f1"],q["binary"]["accuracy"],
                 q["binary"]["benign_fpr"],q["coverage"],q["decided"]["accuracy"]]
        counts = ["—"]*4 if p=="RF" else [q["abstentions"],q["incomplete"],q["all_tools"],
                                         f"{q['resolved']}/{q['emitted']}"]
        lines.append(" | ".join([p,*map(pct,rates),*map(str,counts)]))
    lines += ["","Matched resources | Pairs | A | B | B minus A | Change (%) | Paired SD | Missing",
              "---|---:|---:|---:|---:|---:|---:|---:"]
    for k,v in report["resources"]["all"].items():
        lines.append(" | ".join([k,str(v["n"]),*[fmt(v[x]) for x in ("A","B","delta","percent","sd")],
                                 str(v["missing"])]))
    lines += ["","Quality guardrail | B minus A (pp) | Limit (pp) | Within limit",
              "---|---:|---:|---"]
    for k,v in report["checks"].items():
        lines.append(f"{k} | {fmt(v['pp'])} | {100*v['tolerance']:g} | "+
                     {None:"pending",True:"yes",False:"no"}[v["passed"]])
    for arm in "AB":
        q = report["quality"][arm]
        lines += ["",f"{arm} corrected {q['corrected']}/{q['rf_errors']} RF errors. "
                  f"Challenged or abstained on {q['challenged_or_abstained']}. "
                  f"Harmful overrides {q['harmful_overrides']}/{q['rf_correct']}. "
                  f"Abstentions on RF successes {q['correct_rf_abstained']}."]
    return lines


def effort(report):
    lines = []
    for arm in "BA":
        result = report["h3"][arm]
        lines += ["",f"**Policy {arm}** · {result['direction']}",""]
        for k in ("error","correct"):
            g = result[k]
            lines.append(f"- RF {k} · {g['request_cases']} observed request cases among {g['n']}, "
                         f"{g['unknown']} unknown. Rate {pct(g['rate'])} (95% CI {bounds(g['ci95'])}). "
                         f"{g['requests']} requests, {g['denied']} denied, {g['obtained']} acquired, {g['revised']} revised "
                         f"({pct(g['revision_rate'])}). Mean {fmt(g['mean_requests'])} requests and "
                         f"{fmt(g['mean_tool_seconds'])} optional tool seconds. "
                         f"{g['opportunities']} opportunities and {g['incomplete']} incomplete. "
                         f"Known-history rate {pct(g['known_rate'])}. Possible rate range "
                         f"{bounds(g['lower_upper_if_missing'])}.")
        lines += ["",f"Error minus correct {fmt(result['error_minus_correct_pp'])} pp "
                  f"(95% CI {bounds(result['ci95_pp'])}). Exploratory two-sided Fisher p "
                  f"{fmt(result['fisher_two_sided'])}."]
    return lines


def render(result):
    p = result["primary"]
    lines = ["# Stage 15 · offline score summary","",result["design_id"],"",
             "## H2 · assigned cases","",*tables(p),"",
             "Abstentions and incomplete reports count as misses. Scenario agreement does not verify intent. "
             "The targeted sample cannot estimate population accuracy.",
             "", "Energy is measured gross CPU package J including host activity. No estimation. "
             "Only comparable pairs enter the contrast. Elapsed time includes live tools, model, "
             "monitoring, report writing and structural replay. Setup, warm-up and aggregation are excluded.",
             "",f"Manual audit pending for {result['audit']['reports']} reports. "
             f"Missing reports {len(result['audit']['missing'])}. Diagnostic {result['diagnostic']}.",
             "", "## H3 · optional requests",*effort(p),"",
             "Costs are direct optional tool seconds including linked repairs. Per-request joules are unavailable. "
             "A provisional change does not establish benefit. Intervals and tests are descriptive."]
    if "curtailed" in result:
        m = p["matched"]
        lines[4:4] = ["**Curtailed evaluation. The minimum of 20 cases was not met.** "
                      "Computational and submission-time constraints curtailed the intended 20-case "
                      "evaluation to five attempted cases from a frozen schedule of 40. "
                      "Eight of ten investigations completed. Slots 01A and 05B were interrupted. "
                      "Only 02–04 have paired measurements. All ten attempts remain in quality accounting.",
                      "", "Missing scenarios among attempts · "+", ".join(p["missing_classes"])+
                      ". Missing in complete pairs · "+", ".join(m["missing_classes"])+". "
                      "Five-class macro F1 and preservation are unassessable. H2 and H3 are inconclusive. "
                      "H1 retains the complete RF test partition.",""]
        lines += ["","## Descriptive comparison · complete pairs 02–04","",*tables(m),*effort(m),
                  "", "The six investigations are a subset of the ten attempts. These results cannot "
                  "establish quality preservation or reliable allocation differences. "
                  "Interrupted histories are unknown. Raw measurements remain in resource-log.json."]
    if "sensitivity20" in p:
        s = p["sensitivity20"]
        lines += ["","## Sensitivity · first two cases per scenario and RF outcome","",
                  "Nested sample, excluded from the primary verdict.","",*tables(s),*effort(s)]
    rf = result["full_test"]
    lines += ["","## Complete held-out RF partition","",
              f"{rf['classification']['rows']:,} rows. Multiclass Brier {fmt(rf['multiclass_brier'])}, "
              f"top-score ECE {pct(rf['confidence']['expected_calibration_error'])}."]
    for k,b in rf["binary"].items():
        lines.append(f"- {k} attack score · Brier {fmt(b['brier'])}, "
                     f"ECE {pct(b['expected_calibration_error'])}, AUROC {fmt(b['roc_auc'])}.")
    h = rf["h1"]
    lines += ["","## H1 · tree disagreement","",
              "Band | Errors / rows | Rate | 95% component-adjusted CI (proportion)",
              "---|---:|---:|---:"]
    for b in h["bands"]:
        lines.append(f"{b['band']} | {b['errors']}/{b['n']} | {pct(b['rate'])} | {bounds(b['ci95'])}")
    lines += ["",f"High minus zero {fmt(h['high_minus_zero_pp'])} pp (95% CI {bounds(h['difference_ci95_pp'])}). "
              f"Error AUROC {fmt(h['auc'])}, equal-component AUROC {fmt(h['equal_component_auc'])}.",
              "", "![Disagreement bands](disagreement.svg)","",
              "Inspect scores.json for individual pairs, omissions, order, complete-pair and class sensitivities. "
              "Component counts and errors are in local/heldout/stage12/components.csv. "
              "See the separate audit result for any subsequent human judgements."]
    return ("\n".join(lines)+"\n").encode()
