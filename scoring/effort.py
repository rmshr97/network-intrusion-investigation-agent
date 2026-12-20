"""H3 uses original RF correctness and the recorded discretionary-request ledger."""
from math import sqrt
from statistics import mean
from scipy.stats import fisher_exact

from detector.predict import check
from .metrics import ratio


def duration(events,requests):
    # Direct tool time only. Include repairs linked to the initial optional question.
    times = {}
    for start,end in zip(events[1:-1:2],events[2:-1:2],strict=True):
        if start["name"]!="model" and (start["kind"]=="discretionary" or
                (start["kind"]=="retry" and start["question"])):
            times[start["call_id"]] = end["duration"]
    for r in requests:
        check(r["denied"] or r["call_id"] in times,"Unmatched optional dispatch")
    return sum(times.values())


def wilson(k,n):
    if not n:
        return None
    p,z = k/n,1.959963984540054
    centre = p+z*z/(2*n)
    margin = z*sqrt(p*(1-p)/n+z*z/(4*n*n))
    return [max(0,(centre-margin)/(1+z*z/n)),min(1,(centre+margin)/(1+z*z/n))]


def group(rows):
    n = len(rows)
    known = [r for r in rows if r["additional_requested"] is not None]
    yes = sum(r["additional_requested"] for r in known)
    req = sum(r["additional_count"] for r in known)
    got = sum(r["optional_obtained"] for r in known)
    rev = sum(r["optional_revised"] for r in known)
    denied = sum(item["denied"] for r in known for item in r["requests"])
    eligible = [r for r in known if r["opportunity"]]
    costs = [r["optional_seconds"] for r in known]
    unknown = n-len(known)
    return dict(n=n,unknown=unknown,incomplete=sum(r["status"]!="complete" for r in rows),
                request_cases=yes,requests=req,denied=denied,obtained=got,revised=rev,
                rate=ratio(yes,n) if not unknown else None,
                lower_upper_if_missing=[yes/n,(yes+unknown)/n] if n else None,
                ci95=wilson(yes,n) if not unknown else None,known_rate=ratio(yes,len(known)),
                mean_requests=ratio(req,n) if not unknown else None,
                mean_tool_seconds=mean(costs) if costs and not unknown else None,
                seconds_per_request=ratio(sum(costs),req),acquisition_rate=ratio(got,req),
                revision_rate=ratio(rev,req),revision_ci95=wilson(rev,req),
                opportunities=len(eligible),no_opportunity=len(known)-len(eligible),
                eligible_rate=ratio(sum(r["additional_requested"] for r in eligible),len(eligible)),
                incomplete_without_opportunity=sum(r["status"]!="complete" and not r["opportunity"]
                                                   for r in known))


def allocation(rows):
    error = group([r for r in rows if r["rf"]!=r["truth"]])
    correct = group([r for r in rows if r["rf"]==r["truth"]])
    groups = [error,correct]
    independent = len({r["group"] for r in rows})==len(rows)
    gap = interval = fisher = None
    if all(g["rate"] is not None for g in groups):
        a,b = [g["rate"] for g in groups]
        gap = 100*(a-b)
        if independent:
            lo,hi = error["ci95"]
            low,high = correct["ci95"]
            interval = [gap-100*sqrt((a-lo)**2+(high-b)**2),
                        gap+100*sqrt((hi-a)**2+(b-low)**2)]
            table = [[g["request_cases"],g["n"]-g["request_cases"]] for g in groups]
            if all(g["opportunities"] for g in groups):
                fisher = float(fisher_exact(table,alternative="two-sided").pvalue)
    assessable = independent and gap is not None and all(g["opportunities"] for g in groups)
    return dict(error=error,correct=correct,error_minus_correct_pp=gap,ci95_pp=interval,
                distinct_components=independent,fisher_two_sided=fisher,
                direction="inconclusive" if not assessable else
                          "higher on RF errors" if gap>0 else "no directional support",
                scope="Exploratory. Optional tool seconds include linked repairs, exclude model time. "
                      "A revision is an immediate provisional change, not evidence of benefit.")
