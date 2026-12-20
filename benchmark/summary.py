"""Label-free collection accounting. No hypothesis tests or judgements of correctness."""
from collections import Counter
from statistics import mean

from detector.predict import check
from heldout.storage import encode
from local_llm.adapter import encode as line

METRICS = ("seconds","energy_j","prompt_tokens","completion_tokens","tokens","model_calls",
           "tool_calls","tool_attempts","peak_bytes","peak_context","retries")


def arm(rows):
    means = {}
    for key in METRICS:
        values = [r[key] for r in rows if r.get(key) is not None]
        means[key] = dict(n=len(values),mean=mean(values) if values else None)
    complete = sum(r["status"]=="complete" for r in rows)
    return dict(assigned=len(rows),complete=complete,incomplete=len(rows)-complete,
                interrupted=sum(r["stop"]=="interrupted" for r in rows),
                abstained=sum(r["status"]=="complete" and r["decision"]=="insufficient_evidence"
                              for r in rows),
                all_tools=sum(r["all_tools"] for r in rows),
                structural_pass=sum(r["structural_pass"] for r in rows),
                stops=dict(Counter(r["stop"] for r in rows)),
                failed_calls_recorded=sum(r["failures"] or 0 for r in rows),
                request_cases=sum(r["additional_requested"] is True for r in rows),
                unknown_requests=sum(r["additional_requested"] is None for r in rows),
                opportunities=sum(r["opportunity"] is True for r in rows),
                requests=sum(r["additional_count"] or 0 for r in rows),
                obtained=sum(r["optional_obtained"] or 0 for r in rows),
                revised=sum(r["optional_revised"] or 0 for r in rows),resources=means)


def summary(rows,plan,mid):
    check(len(rows)==len(plan["schedule"]) and len(rows)%2==0 and all(
          (r["case_id"],r["slot"],r["policy"])==(t["case_id"],t["slot"],t["policy"])
          for r,t in zip(rows,plan["schedule"],strict=True)), "Schedule mismatch")
    invalid = []
    for x,y in zip(rows[::2],rows[1::2],strict=True):
        check(x["case_id"]==y["case_id"] and x["policy"]!=y["policy"], "Unpaired cases")
        if x["session"]!=y["session"] or not all(
                r["valid_environment"] and r["energy_j"] is not None for r in (x,y)):
            invalid.append(x["slot"][:-1])
    return dict(design_id=plan["design_id"],benchmark_id=mid,slots=len(rows),pairs=len(rows)//2,
                sessions=len({r["session"] for r in rows}),invalid_energy_pairs=invalid,
                matched_energy_pairs=len(rows)//2-len(invalid),
                review_slots=[r["slot"] for r in rows if r["status"]!="complete" or r["failures"]
                              or not r["valid_environment"] or r["energy_j"] is None
                              or r.get("incomplete_samples")],
                policies={p:arm([r for r in rows if r["policy"]==p]) for p in "AB"})


def render(s):
    text = ["# Stage 13 paired collection", "",
            f"Design {s['design_id']} · batch {s['benchmark_id']}",
            f"{s['slots']} assigned slots recorded across {s['pairs']} cases and {s['sessions']} sessions.",
            f"Matched CPU package measurements for {s['matched_energy_pairs']}/{s['pairs']} pairs.",
            "Unmatched pair numbers — "+(", ".join(s["invalid_energy_pairs"]) or "none"),
            "Review slots — "+(", ".join(s["review_slots"]) or "none"), "",
            "Policy | Assigned | Complete | Incomplete | Interrupted¹ | Abstained | Four tools | Failed calls | Request cases | Requests | Acquisitions | Revisions",
            "---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:"]
    keys = ("assigned","complete","incomplete","interrupted","abstained","all_tools",
            "failed_calls_recorded","request_cases","requests","obtained","revised")
    for p,x in s["policies"].items():
        text.append(" | ".join([p]+[str(x[k]) for k in keys]))
    text += ["","¹ Interrupted slots count as incomplete. Missing measurements stay unknown.",
             "Resource means below use available slots per policy. They are unpaired descriptions.",
             "", "Metric | A mean (n) | B mean (n)", "---|---:|---:"]
    for key in METRICS:
        cells = [key]
        for x in s["policies"].values():
            b = x["resources"][key]
            cells.append(f"{b['mean']:.2f} ({b['n']})" if b["n"] else "unavailable")
        text.append(" | ".join(cells))
    text += ["","Energy is gross CPU package J, including background CPU activity. Warm-ups excluded.",
             "No labels joined. Factual review and paired quality comparisons remain pending."]
    if s["invalid_energy_pairs"]:
        text.append("Missing matched energy prevents a positive H2 claim under the frozen rule.")
    return "\n".join(text)+"\n"


def outputs(rows,plan,mid):
    result = summary(rows,plan,mid)
    return {"summary.json":encode(result),"summary.md":render(result).encode(),
            "attempts.jsonl":"".join(line(r)+"\n" for r in rows).encode()}
