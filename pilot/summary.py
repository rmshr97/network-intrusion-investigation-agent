"""Descriptive validation summaries. Scenario labels enter only after all checkpoints close."""
from collections import Counter
from statistics import mean, median, stdev
from detector.preprocessing import CLASSES
from local_llm.adapter import require

METRICS = ("seconds","prompt_tokens","completion_tokens","tokens","model_calls","tool_calls",
           "tool_attempts","peak_bytes","peak_context","model_seconds","retrieval_seconds",
           "explain_seconds","additional_count","energy_j")
TOLERANCES = dict(exact_accuracy=.05,macro_f1=.05,coverage=.05,benign_fpr=.05,
                  unsupported_claim_rate=.05,all_tool_rate=0.,citation_resolution=0.)


def ratio(a,b):
    return a/b if b else None


def spread(values):
    values = [v for v in values if v is not None]
    return dict(n=len(values),mean=mean(values) if values else None,median=median(values) if values else None,
                sd=stdev(values) if len(values)>1 else None,
                minimum=min(values,default=None),maximum=max(values,default=None))


def quality(rows,truth):
    n = len(rows)
    pairs = [(truth[r["case_id"]],r["reported_class"]) for r in rows]
    support = Counter(t for t,p in pairs)
    f1 = {}
    for c in CLASSES:
        tp = sum(t==p==c for t,p in pairs)
        f1[c] = ratio(2*tp,support[c]+sum(p==c for t,p in pairs)) if support[c] else None
    exact = sum(t==p for t,p in pairs)
    covered = sum(p is not None for t,p in pairs)
    false = sum(t=="benign" and p not in (None,"benign") for t,p in pairs)
    emitted = sum(r["references"] for r in rows)
    resolved = sum(r["resolved"] for r in rows)
    return dict(attempts=n,completed=sum(r["status"]=="complete" for r in rows),
                all_tool_rate=ratio(sum(r["all_tools"] for r in rows),n),
                covered=covered,coverage=ratio(covered,n),correct=exact,exact_accuracy=ratio(exact,n),
                conditional_accuracy=ratio(exact,covered),
                false_alarms=false,benign=support["benign"],benign_fpr=ratio(false,support["benign"]),
                scenario_support=dict(support),class_f1=f1,
                macro_f1=mean(f1.values()) if all(v is not None for v in f1.values()) else None,
                resolved=resolved,emitted=emitted,citation_resolution=ratio(resolved,emitted),
                unsupported_claim_rate=None,unmetered=sum(r["unmetered"] for r in rows),
                failed_actions=sum(r["failures"] for r in rows),stops=dict(Counter(r["stop"] for r in rows)))


def allocation(rows,truth):
    groups = {}
    for tag in ("correct","error","unknown"):
        part = [r for r in rows if ("unknown" if r["rf_winner"] is None else
                "correct" if r["rf_winner"]==truth[r["case_id"]] else "error")==tag]
        count = sum(r["additional_requested"] for r in part)
        groups[tag] = dict(n=len(part),request_cases=count,rate=ratio(count,len(part)),
                           requests=sum(r["additional_count"] for r in part),
                           obtained=sum(r["optional_obtained"] for r in part),
                           revised=sum(r["optional_revised"] for r in part),
                           no_opportunity=sum(not r["opportunity"] for r in part),
                           incomplete_without_opportunity=sum(r["status"]!="complete" and not r["opportunity"] for r in part))
    a,b = groups["correct"]["rate"],groups["error"]["rate"]
    groups["error_minus_correct"] = b-a if a is not None and b is not None else None
    return groups


def compare(rows,truth):
    require(len(rows)>0 and len(rows)%2==0 and len({r["investigation_id"] for r in rows})==len(rows),
            "Duplicate or incomplete schedule")
    pairs = []
    for i in range(0,len(rows),2):
        first,second = rows[i:i+2]
        require(first["policy"]+second["policy"]==("AB" if (i//2)%2==0 else "BA")
                and first["case_id"]==second["case_id"],"Unmatched pair or order")
        a,b = sorted((first,second),key=lambda r:r["policy"])
        if a["rf_winner"] and b["rf_winner"]:
            require(a["rf_winner"]==b["rf_winner"],"Detector disagreement across policies")
        delta = {k:b[k]-a[k] if b[k] is not None and a[k] is not None else None for k in METRICS}
        pairs.append(dict(case_id=a["case_id"],order=first["policy"]+second["policy"],
                          repeat=any(r["case_id"]==a["case_id"] for r in pairs),delta=delta,
                          both_complete=all(r["status"]=="complete" for r in (a,b)),
                          same_power=all(a[k] not in (None,"unknown") and a[k]==b[k]
                                         for k in ("power_scheme","ac","server_pid","session")),
                          A=a["decision"],B=b["decision"]))
    unique = [r for r in pairs if not r["repeat"]]
    def differences(group):
        return {k:spread(r["delta"][k] for r in group) for k in METRICS}
    result = dict(scope="Exploratory validation only. Selection and calibration preclude confirmatory interpretation.",
                  pairs=pairs,primary_pairs=len(unique),all_pairs=len(pairs),tolerances=TOLERANCES,
                  delta_first=differences(unique),delta_all=differences(pairs),
                  delta_complete=differences([p for p in unique if p["both_complete"]]),
                  energy="Unavailable. Neither measured nor estimated. H2 remains unresolved.",
                  policies={})
    for policy in ("A","B"):
        all_rows = [r for r in rows if r["policy"]==policy]
        primary = [r for r,p in zip(all_rows,pairs,strict=True) if not p["repeat"]]
        repeats = {k:spread(r[k] for r in all_rows if r["case_id"]==primary[0]["case_id"]) for k in METRICS}
        result["policies"][policy] = dict(quality=quality(primary,truth),all_attempt_quality=quality(all_rows,truth),
            resources={k:spread(r[k] for r in primary) for k in METRICS},
            all_resources={k:spread(r[k] for r in all_rows) for k in METRICS},repeat_first_case=repeats,
            allocation=allocation(primary,truth))
    adaptive = [r for r,p in zip([r for r in rows if r["policy"]=="B"],pairs,strict=True) if not p["repeat"]]
    result["observed_both_behaviours"] = any(r["additional_requested"] for r in adaptive) and any(
        r["status"]=="complete" and not r["additional_requested"] for r in adaptive)
    result["quality_delta"] = {}
    for k,limit in TOLERANCES.items():
        x,y = [result["policies"][key]["quality"][k] for key in "AB"]
        diff = y-x if x is not None and y is not None else None
        result["quality_delta"][k] = dict(delta=diff,within_limit=None if diff is None else
            (diff if k in ("benign_fpr","unsupported_claim_rate") else -diff)<=limit)
    return result


def render(s):
    def fmt(x):
        return "unavailable" if x is None else f"{x:.3f}"
    lines = ["# Stage 11 · paired validation pilot","",s["scope"],"",s["energy"],"",
             "The first pair per case contributes to the main description. The repeated pair checks variation.",
             "Differences are B minus A. Each mean uses the available measurements for that metric.","",
             "Metric | A mean | B mean | Paired difference | Pairs","---|---:|---:|---:|---:"]
    for k in METRICS:
        a,b = [s["policies"][p]["resources"][k] for p in "AB"]
        d = s["delta_first"][k]
        lines.append(f"{k} | {fmt(a['mean'])} | {fmt(b['mean'])} | {fmt(d['mean'])} | {d['n']}")
    lines += ["","Case | Order | Repeat | A | B | Seconds difference | Same session and power",
              "---|---|---|---|---|---:|---"]
    for p in s["pairs"]:
        lines.append(f"{p['case_id']} | {p['order']} | {p['repeat']} | {p['A']} | {p['B']} | "
                     f"{fmt(p['delta']['seconds'])} | {p['same_power']}")
    lines += ["","## Quality and discretionary evidence",""]
    for name,info in s["policies"].items():
        q = info["quality"]
        lines.append(f"- {name} completed {q['completed']}/{q['attempts']}, covered {q['covered']}/{q['attempts']}, "
                     f"exact {q['correct']}/{q['attempts']}, false alarms {q['false_alarms']}/{q['benign']} benign, "
                     f"resolved references {q['resolved']}/{q['emitted']}.")
    for tag in ("correct","error","unknown"):
        g = s["policies"]["B"]["allocation"][tag]
        lines.append(f"- Adaptive RF {tag} group had {g['request_cases']}/{g['n']} cases with requests, "
                     f"{g['requests']} requests, {g['obtained']} acquisitions, {g['revised']} revisions. "
                     f"Cases without an expansion opportunity numbered {g['no_opportunity']}.")
    lines += ["",("B showed both requesting and completion without a request." if s["observed_both_behaviours"]
                  else "The first pairs did not demonstrate both adaptive request behaviours."),
              "Factual audit pending. Undefined denominators and missing classes prevent quality-preservation claims.",
              "See summary.json for variation, raw counts, quality limits and repeat sensitivity. H3 remains descriptive."]
    return "\n".join(lines)+"\n"
