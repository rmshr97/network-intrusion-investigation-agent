"""Deterministic monitoring of a preliminary claim, alternatives and obtainable evidence."""
from detector.preprocessing import FEATURES
from evidence.tools import validate_case
from local_llm.adapter import rf_view

TOOLS = ("inspect","detect","explain","retrieve")
VOLUME = ("src_pkts","dst_pkts","src_bytes","dst_bytes")
NEEDS = {
    "benign": (*VOLUME,"conn_state","http_status_error"),
    "denial_of_service": ("src_pkts","dst_pkts","src_ip_bytes","dst_ip_bytes"),
    "probe": ("conn_state","src_pkts","dst_pkts","dst_bytes"),
    "bruteforce": ("conn_state","src_bytes","dst_bytes"),
    "web": ("http_trans_depth","http_status_error","is_GET_mthd"),
}
# Public source IDs identify relevant guidance, never the class of the case.
CONTEXT = {
    "benign": {"nist-false-positive","rfc768","rfc4732"},
    "denial_of_service": {"owasp-dos","mitre-t1498","mitre-t1498-001"},
    "probe": {"nist-port-scanning","mitre-t1046","mitre-t1595","rfc4949"},
    "bruteforce": {"mitre-t1110","owasp-auth","owasp-logging"},
    "web": {"mitre-t1190","owasp-sql","owasp-xss","owasp-forced-browsing","mitre-t1499-002"},
}
LIMIT = {
    "benign":"Ordinary-looking traffic cannot rule out low-volume abuse.",
    "denial_of_service":"Sustained rate, coordination and service impact require independent telemetry.",
    "probe":"One exchange cannot establish a sweep over ports or hosts.",
    "bruteforce":"No authentication events establish repeated credential failures.",
    "web":"Request contents and application outcomes are unavailable.",
}
ALTERNATIVE = {
    "benign":"Low-volume misuse could resemble routine traffic.",
    "denial_of_service":"A legitimate bulk transfer or transient demand could raise traffic volume.",
    "probe":"An authorised health check or an unavailable service can yield a short failed exchange.",
    "bruteforce":"Ordinary session retries may reflect expired credentials or connectivity issues.",
    "web":"A broken link or application fault may cause an HTTP error.",
}


def monitor(case, results):
    observed, hits, ids = {}, {}, []
    det = exp = None
    for name, r in results:
        eid = r["evidence_id"]
        ids.append(eid)
        if name=="inspect":
            observed.update({k:dict(o,evidence_id=eid) for k,o in r["observations"].items()})
        elif name=="detect":
            det = r
        elif name=="explain":
            exp = r
        else:
            for h in r["passages"]:
                hits[h["passage_id"]] = dict(h,evidence_id=eid)

    completed = [k for k in TOOLS if any(t==k for t,_ in results)]
    pending = [k for k in TOOLS if k not in completed]
    label = det["preliminary_class"] if det else None
    ranked = sorted(det["class_scores"],key=det["class_scores"].get,reverse=True) if det else []
    needed = NEEDS.get(label,())
    # Uninspected fields may be requested. A missing raw value cannot be recovered by asking again.
    values = validate_case(case)
    available = [k for k in needed if k not in observed and values[k] is not None]
    missing = [k for k in FEATURES if values[k] is None]
    relevant = [h for h in hits.values() if h["source_id"] in CONTEXT.get(label,set())
                and (h["source_id"]!="rfc768" or values["proto"]=="udp")]
    support, conflict, gaps = [], [], []
    unavailable = bool(set(needed)&set(missing)) or label=="bruteforce"
    if label:
        if available:
            gaps.append("No reference comparison yet for "+", ".join(available))
        if set(needed)&set(missing):
            gaps.append("Unavailable values for "+", ".join(sorted(set(needed)&set(missing))))
        if not relevant:
            gaps.append("No directly relevant guidance for "+label)
        if label=="bruteforce":
            gaps.append(LIMIT[label])
        for k in needed:
            if k in observed and observed[k]["comparison"]["status"]=="no reference observations":
                gaps.append("No benign reference for "+k)
                unavailable = True
        if any(observed[k]["reference_scope"]=="global" for k in needed if k in observed):
            gaps.append("A matching protocol reference is unavailable")
            unavailable = True
        if not available and not set(needed)&set(missing):
            support,conflict = corroboration(label,observed)
            if not support:
                gaps.append("Observed pattern does not distinguish the competing explanation")
    sufficient = bool(not pending and support and not conflict and not gaps)
    options = {}
    if not pending and not sufficient and not unavailable:
        if available:
            options["inspect"] = "Which missing comparisons support or contradict "+label+" versus routine traffic?"
        if not relevant and label!="bruteforce" and not conflict and (available or support):
            options["retrieve"] = "What documented alternative could explain the apparent "+label+" pattern?"
    # Retrieved context informs the interpretation. It cannot contribute a second traffic observation.
    alternatives = [ALTERNATIVE[label]] if label else []
    if relevant:
        alternatives.append(relevant[0]["analyst_review"]["alternative"])
    return dict(case_id=case["record_id"], hypothesis=label or "undetermined", competing=ranked[1:3],
                detector=None if not det else dict(rf_view(det),model_id=det["model_id"],freeze_id=det["freeze_id"]),
                completed=completed,pending=pending,evidence_ids=ids,observations=observed,
                supporting=support,contradictory=conflict,missing=missing,gaps=gaps,
                alternatives=alternatives,questions=options,available_fields=available,
                relevant_passages=[h["passage_id"] for h in relevant],sufficient=sufficient,
                provisional=("benign" if label=="benign" else "attack") if sufficient else "insufficient_evidence",
                searches=[dict(query=r["query"],limit=r["limit"]) for n,r in results if n=="retrieve"],
                passages=hits, explanation=exp)


def corroboration(label,obs):
    """Conservative pilot gates on measured patterns. Never use a score, vote or attribution."""
    def v(k):
        return obs[k]["value"]
    def pos(k):
        return obs[k]["comparison"]["status"]
    def high(k):
        return pos(k)=="above p95"
    def ordinary(k):
        return pos(k)=="within p05 to p95"
    support, conflicts = [], []
    if label=="benign":
        support = [k for k in VOLUME if ordinary(k) and v(k)>0]
        conflicts = [k for k in VOLUME if k not in support]
        if not obs["conn_state"]["comparison"].get("benign_count"):
            conflicts.append("conn_state")
        if v("http_status_error")!=0:
            conflicts.append("http_status_error")
    elif label=="denial_of_service":
        if high("src_pkts") and high("src_ip_bytes") and v("dst_pkts")==0 and v("dst_ip_bytes")==0:
            support = list(NEEDS[label])
        elif all(ordinary(k) for k in NEEDS[label]):
            conflicts = list(NEEDS[label])
    elif label=="probe":
        if (v("conn_state") in ("REJ","S0") and v("src_pkts")>0 and v("dst_pkts")==0
                and v("dst_bytes")==0 and pos("dst_pkts")=="below p05"):
            support = list(NEEDS[label])
        elif v("conn_state")=="SF" and v("dst_bytes")>0:
            conflicts = ["conn_state","dst_bytes"]
    elif label=="web":
        if v("http_status_error")==1 and high("http_trans_depth") and v("http_trans_depth")>0:
            support = ["http_status_error","http_trans_depth"]
        elif v("http_status_error")==0 and v("http_trans_depth")==0:
            conflicts = ["http_status_error","http_trans_depth"]
    return support, conflicts


def compact(state):
    """Expose observed facts and supporting sources in a bounded view, without private annotations."""
    view = {k:v for k,v in state.items() if k not in ("observations","explanation","passages")}
    view["searches"] = view["searches"][-2:]
    if state["detector"]:
        # Log disagreement in the full state only. Changing it cannot steer the model.
        view["detector"] = {k:v for k,v in state["detector"].items() if k!="diagnostic_tree_disagreement"}
    view["traffic"] = {k:[o["value"],o["unit"],o["comparison"]["status"],
                       o["comparison"].get("difference_from_median",o["comparison"].get("benign_frequency"))]
                       for k,o in state["observations"].items()}
    if state["explanation"]:
        view["signed_raw_score_effects"] = signed(state["explanation"])
    preferred = list(dict.fromkeys(state["relevant_passages"]+list(state["passages"])))
    view["context"] = {k:state["passages"][k]["excerpt"][:220] for k in preferred[:2]}
    return view


def signed(exp):
    rows = exp["sums_by_input"]
    return {r["feature"]:r["contribution"] for r in
            (min(rows,key=lambda x:x["contribution"]),max(rows,key=lambda x:x["contribution"]))}
