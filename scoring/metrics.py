"""Scenario agreement and paired costs. Each record is one assignment."""
from collections import Counter
from statistics import mean, median, stdev
from detector.predict import check
from detector.preprocessing import CLASSES

RESOURCES = ("energy_j","seconds","prompt_tokens","completion_tokens","tokens","model_calls",
             "tool_calls","tool_attempts","peak_bytes","peak_context","model_seconds",
             "retrieval_seconds","explain_seconds","failures","retries","cache_hits")


def ratio(x,n):
    return x/n if n else None


def classify(rows, binary=False):
    labels = ("benign","attack") if binary else CLASSES
    def label(x):
        return "attack" if binary and x not in (None,"benign") else x
    counts = Counter((label(r["truth"]),label(r["prediction"])) for r in rows)
    per = {}
    for k in labels:
        n = sum(v for (t,p),v in counts.items() if t==k)
        calls = sum(v for (t,p),v in counts.items() if p==k)
        tp = counts[k,k]
        per[k] = dict(n=n,calls=calls,tp=tp,precision=ratio(tp,calls),recall=ratio(tp,n),
                      f1=ratio(2*tp,n+calls))
    correct = sum(v["tp"] for v in per.values())
    benign = per["benign"]["n"]
    fp = sum(v for (t,p),v in counts.items() if t=="benign" and p not in ("benign",None))
    return dict(n=len(rows),correct=correct,accuracy=ratio(correct,len(rows)),per_class=per,
                macro_f1=mean(v["f1"] for v in per.values()) if all(v["n"] for v in per.values()) else None,
                benign=benign,false_positives=fp,benign_fpr=ratio(fp,benign),
                labels=list(labels),columns=[*labels,"undecided"],
                confusion=[[counts[k,p] for p in (*labels,None)] for k in labels])


def quality(rows,rf=False):
    n = len(rows)
    decided = [r for r in rows if r["prediction"] is not None]
    result = dict(overall=classify(rows),decided=classify(decided),binary=classify(rows,True),
                  binary_decided=classify(decided,True),coverage=ratio(len(decided),n))
    if rf:
        return result
    incomplete = sum(r["status"]!="complete" for r in rows)
    abstain = n-len(decided)-incomplete
    refs = sum(r.get("references",0) for r in rows)
    resolved = sum(r.get("resolved",0) for r in rows)
    tools = sum(r["all_tools"] for r in rows)
    wrong = [r for r in rows if r["truth"]!=r["rf"]]
    right = [r for r in rows if r["truth"]==r["rf"]]
    def abstains(r):
        return r["status"]=="complete" and r["prediction"] is None
    def challenged(r):
        return bool(r.get("state",{}).get("contradictions")) or r["prediction"] not in (None,r["rf"])
    result.update(abstentions=abstain,abstention_rate=ratio(abstain,n),incomplete=incomplete,
                  incomplete_rate=ratio(incomplete,n),undecided_rate=ratio(n-len(decided),n),
                  all_tools=tools,all_tool_rate=ratio(tools,n),emitted=refs,resolved=resolved,
                  unresolved=refs-resolved,citation_resolution=ratio(resolved,refs),
                  unavailable_reports=sum("references" not in r for r in rows),
                  structural_pass=sum(r["structural_pass"] for r in rows),
                  failed_actions_observed=sum(r.get("failures") or 0 for r in rows),
                  unsupported_claim_rate=None,rf_errors=len(wrong),rf_correct=len(right),
                  corrected=sum(r["prediction"]==r["truth"] for r in wrong),
                  challenged=sum(challenged(r) for r in wrong),
                  challenged_or_abstained=sum(challenged(r) or abstains(r) for r in wrong),
                  errors_abstained=sum(abstains(r) for r in wrong),
                  errors_incomplete=sum(r["status"]!="complete" for r in wrong),
                  harmful_overrides=sum(r["prediction"] not in (None,r["rf"]) for r in right),
                  correct_rf_abstained=sum(abstains(r) for r in right),
                  unnecessary_abstentions=None)
    return result


def difference(a,b):
    delta = b-a if None not in (a,b) else None
    return dict(A=a,B=b,delta=delta,percent=100*delta/a if a and delta is not None else None)


def compare_quality(q,tolerances):
    def value(arm,key):
        if key=="exact_accuracy":
            return arm["overall"]["accuracy"]
        if key=="macro_f1":
            return arm["overall"]["macro_f1"]
        if key=="benign_fpr":
            return arm["binary"]["benign_fpr"]
        return arm[key]

    result = {}
    for key,limit in tolerances.items():
        d = difference(value(q["A"],key),value(q["B"],key))
        sign = 1 if key in ("benign_fpr","unsupported_claim_rate") else -1
        delta = d["delta"]
        result[key] = dict(**d,tolerance=limit,pp=None if delta is None else 100*delta,
                           passed=None if delta is None else delta*sign<=limit+1e-12)
    return result


def describe(pairs,key):
    good = [p["values"][key] for p in pairs if p["values"][key]["delta"] is not None]
    d = [v["delta"] for v in good]
    stats = difference(*(mean(v[k] for v in good) if good else None for k in "AB"))
    return dict(**stats,n=len(d),missing=len(pairs)-len(d),sd=stdev(d) if len(d)>1 else None,
                median=median(d) if d else None,minimum=min(d,default=None),maximum=max(d,default=None))


def paired(rows):
    pairs = []
    for a,b in zip(rows["A"],rows["B"],strict=True):
        check(a["case_id"]==b["case_id"],"Unmatched IDs")
        issues = []
        if a["session"]!=b["session"]:
            issues.append("split session")
        if not a["valid_environment"] or not b["valid_environment"]:
            issues.append("unmatched operating conditions")
        if any(r["energy_j"] is None for r in (a,b)):
            issues.append("missing counter")
        values = {k:difference(a.get(k),b.get(k)) for k in RESOURCES}
        if any(r.get("stop")=="interrupted" for r in (a,b)):
            # A partial clock window is not full investigation latency. Retain both raw readings.
            for v in values.values():
                v.update(delta=None,percent=None)
        if issues:
            values["energy_j"].update(delta=None,percent=None)
        pairs.append(dict(case_id=a["case_id"],order=a["order"],energy_exclusions=issues,
                          complete=a["status"]==b["status"]=="complete",values=values))
    def stats(group):
        return {key:describe(group,key) for key in RESOURCES}
    result = dict(all=stats(pairs),complete=stats([p for p in pairs if p["complete"]]),
                  by_order={o:stats([p for p in pairs if p["order"]==o]) for o in ("AB","BA")},
                  without_first=stats(pairs[1:]),pairs=pairs)
    return result


def gate(resources,checks):
    energy = resources["all"]["energy_j"]
    if energy["missing"] or not energy["n"]:
        return "unresolved: missing comparable energy"
    if any(c["passed"] is None for c in checks.values()):
        return "unresolved: audit or denominator pending"
    if any(c["passed"] is False for c in checks.values()) or energy["delta"]>=0:
        return "observed criteria not met"
    return "observed criteria met on this targeted sample"


def choose(rows,limit):
    counts = Counter()
    selected = []
    for r in rows:
        cell = (r["truth"],r["rf"]==r["truth"])
        if counts[cell]<limit:
            selected.append(r["case_id"])
        counts[cell] += 1
    return selected
