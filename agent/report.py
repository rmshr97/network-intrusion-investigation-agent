"""Render evidence-linked statements from successful receipts only."""
from .state import ALTERNATIVE, LIMIT, signed

RESPONSES = {
    "benign":"Continue routine monitoring. Reopen if independent alerts or service impact emerge.",
    "attack":"Refer the suspected pattern to an analyst. Check independent logs and service health before intervention.",
    "insufficient_evidence":"Withhold classification. Seek missing evidence and request analyst review before intervention.",
}
PATTERN = {
    "benign":"Two-way packet and byte counts lie within their benign ranges, with a known state and no HTTP error flag.",
    "denial_of_service":"High request-side packet and IP byte counts with no return traffic warrant volume review.",
    "probe":"A failed exchange with unusually little response warrants review for probing.",
    "web":"An HTTP error accompanies unusually high transaction depth and warrants application review.",
}


def assessment(session,summary):
    state = session.state
    claims = []
    label,decision = state["hypothesis"],summary["decision"]
    def add(kind,text,ids,passages=()):
        claims.append(dict(claim_id=f"C{len(claims)+1:02d}",kind=kind,finding=text,
                           evidence_ids=list(dict.fromkeys(ids)),passage_ids=list(passages)))
    for k,o in state["observations"].items():
        comp = o["comparison"]
        detail = comp["status"]
        if "difference_from_median" in comp:
            detail += f", median {o['reference']['p50']:.6g}, difference {comp['difference_from_median']:+.6g}"
        if "benign_frequency" in comp:
            detail += f", frequency {comp['benign_frequency']:.3%}"
        value = "missing" if o["value"] is None else o["value"]
        add("observation",f"{k} = {value} ({o['unit']}). Benign {o['reference_scope']} reference "
            f"(n={o['reference_rows']}), {detail}.",[o["evidence_id"]])
    for name,r in session.results:
        eid = r["evidence_id"]
        if name=="detect":
            add("prediction",f"Preliminary RF winner {label} at {r['class_scores'][label]:.6f}. "
                f"Aggregate attack score {r['raw_attack_score']:.6f}, supplementary sigmoid "
                f"{r['calibrated_attack_score']:.6f}, vote disagreement {r['tree_disagreement']:.3f}. "
                "These quantities describe one detector.",[eid])
        if name=="explain":
            effects = []
            for key,value in signed(r).items():
                row = next(s for s in r["sums_by_input"] if s["feature"]==key)
                effects.append(f"{key} ({'imputed' if row['imputed'] else 'observed'} {row['model_input']}) {value:+.6g}")
            add("attribution",f"Raw {label} score, baseline {r['reference_value']:.6g}, signed extremes "
                +", ".join(effects)+". Positive contributions support this score and negative ones oppose it. "
                "Feature attribution cannot establish causation.",[eid,r["detector_evidence_id"]])
    sources = []
    for pid,h in state["passages"].items():
        sources.append(dict(passage_id=pid,source_id=h["source_id"],title=h["title"],url=h["url"],
                            locator=h["locator"],evidence_id=h["evidence_id"]))
        add("knowledge",f"{h['title']}. Review guidance from the local corpus. "
            f"{h['analyst_review']['indicator']} {h['analyst_limitation']}",[h["evidence_id"]],[pid])
    limitations = list(state["gaps"])+[
        "One scenario-labelled network record cannot establish intent. Duration units are unverified.",
        "A retrieved passage offers context. Neither attribution nor a citation proves an attack."]
    if label in LIMIT:
        limitations.append(LIMIT[label])
    if state["missing"]:
        limitations.append("Missing raw fields include "+", ".join(state["missing"])+".")
    if state["pending"]:
        limitations.append("Missing mandatory evidence from "+", ".join(state["pending"])+".")
    if state["contradictory"]:
        limitations.append("Observations in tension with the preliminary class include "+
                           ", ".join(state["contradictory"])+".")
    relevant = state["relevant_passages"][:1]
    if decision=="insufficient_evidence":
        justification = "The investigation ended without an endorsed, corroborated conclusion. Stop reason "+summary["stop"]+"."
        if state["gaps"]:
            justification += " "+state["gaps"][0]+"."
    else:
        justification = PATTERN[label]+" This is a provisional triage judgement. "+LIMIT[label]
    if relevant:
        guidance = state["passages"][relevant[0]]["analyst_review"]
        justification += " Further corroboration needed. "+guidance["corroboration"]
    add("inference",justification,state["evidence_ids"],relevant)
    return dict(investigation_id=session.id,case_id=summary["case_id"],status=summary["status"],
                decision=decision,suspected_class=label if decision=="attack" else None,
                severity={"benign":"low","attack":"moderate","insufficient_evidence":"undetermined"}[decision],
                severity_scope="Review priority only. Service impact is unverified.",
                findings=claims,justification=justification,citations=sources,detector=state["detector"],
                alternative_explanations=state["alternatives"] or ["Routine traffic and misuse remain possible."],
                limitations=list(dict.fromkeys(limitations)),response=RESPONSES[decision])


def markdown(a):
    lines = ["# Network investigation", "", f"Case `{a['case_id']}` · {a['status']} · **{a['decision']}**",
             "",f"Review priority {a['severity']}. {a['severity_scope']}", "",a["justification"],"",
             "## Evidence and inference",""]
    for c in a["findings"]:
        refs = ", ".join(c["evidence_ids"]+c["passage_ids"]) or "no supporting receipts"
        lines.append(f"- {c['claim_id']} · {c['kind']} · {c['finding']} ({refs})")
    for key,title in (("alternative_explanations","Alternatives"),("limitations","Limitations")):
        lines.extend(["","## "+title,"",*["- "+s for s in a[key]]])
    lines.extend(["","## Recommended response","",a["response"],"","## Sources",""])
    lines.extend(f"- [{s['title']}]({s['url']}) · {s['locator']} · {s['passage_id']}" for s in a["citations"])
    return "\n".join(lines)+"\n"
