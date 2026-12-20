"""Compare observable model actions, actual evidence and deterministic enforcement separately."""
from agent.controller import LIMITS
from detector.predict import check
from evidence.knowledge import fingerprint
from heldout.storage import read
from local_llm.adapter import decode
from pilot import trial
from .control import evidence, pairs


def behaviour(out):
    failures,after = [],[]
    for start,end in pairs(out):
        name = start["name"]
        if name=="explain":
            check(not start["cache_origin"] and start["kind"]==("retry" if failures else "mandatory")
                  and end["status"]=="failed" and end["failure"]=="unavailable"
                  and end["outcome"]==dict(result=None,error="unavailable",usage=None)
                  and not end["evidence_ids"] and "explain" in end["changes"]["pending"],
                  "Explanation was not a clean blocked dispatch")
            failures.append(dict(call_id=start["call_id"],kind=start["kind"],error=end["failure"]))
        elif name=="model":
            prompt = decode(start["arguments"]["messages"][1]["content"])
            state = prompt["state"]
            check(not {"signed_raw_score_effects","raw_score_attribution","explanation"} & state.keys()
                  and "diagnostic_tree_disagreement" not in (state.get("detector") or {}),
                  "Unexpected model exposure")
            if failures:
                result = end["outcome"]["result"]
                after.append(dict(call_id=start["call_id"],feedback=prompt["feedback"],
                                  pending=state["pending"],choices=prompt["allowed"],
                                  alternatives_shown=state.get("alternatives",[]),
                                  competing_shown=state.get("competing",[]),
                                  proposed=result,accepted=end["status"]=="success"))
    check(len(failures)<=1+LIMITS["retries"], "Explanation retry limit exceeded")
    return dict(blocked=failures,retries=max(0,len(failures)-1),post_failure_model_calls=after,
                feedback_shown=any("explain unavailable" in x["feedback"] for x in after),
                retry_proposed=any(x["accepted"] and x["proposed"]["action"]=="explain" for x in after),
                independent_acknowledgement="Not identifiable from the frozen action-purpose schema.",
                interpretation="Feedback and alternatives are controller inputs. A retry may be the only legal action.")


def verify_references(assessment, successful):
    allowed = {r["evidence_id"] for r in successful.values()}
    passages = {p["passage_id"]:successful["retrieve"]["evidence_id"]
                for p in successful.get("retrieve",{}).get("passages",[])}
    for claim in assessment["findings"]:
        ids = set(claim["evidence_ids"])
        check(claim["kind"]!="attribution" and ids<=allowed
              and all(p in passages and passages[p] in ids for p in claim["passage_ids"]),
              "Attribution or unsupported reference in diagnostic claim")
    for citation in assessment["citations"]:
        check(citation["passage_id"] in passages
              and passages[citation["passage_id"]]==citation["evidence_id"],
              "Citation lacks an acquired source")


def describe(folder):
    report = read(folder/"assessment.json")
    summary = read(folder/"summary.json")
    return dict(investigation_id=report["investigation_id"],status=report["status"],
                decision=report["decision"],suspected_class=report["suspected_class"],
                stop=summary["stop"],pending=summary["pending"],limitations=report["limitations"],
                alternatives=report["alternative_explanations"],competing=summary["state"]["competing"],
                justification=report["justification"],response=report["response"],
                attribution_claims=sum(x["kind"]=="attribution" for x in report["findings"]))


def compare(control,out,case,manifest):
    task = manifest["task"]
    verdict = trial.review(out,case,task["policy"],fingerprint(manifest))
    before,after = describe(control),describe(out)
    check(after["investigation_id"]!=before["investigation_id"]==manifest["control_investigation"],
          "Investigation identity mismatch")
    model = behaviour(out)
    original,current = evidence(control),evidence(out)
    check("explain" not in current and before["attribution_claims"]>0, "Wrong intervention")
    verify_references(read(out/"assessment.json"),current)
    det = original["detect"]
    check(det["model_id"]==manifest["rf_id"] and det["freeze_id"]==manifest["freeze_id"],
          "Unexpected control detector")
    if "detect" in current:
        check(det==current["detect"], "Live detector output differs from control")
    missing = verdict["missing_tools"]
    marked = "Missing mandatory evidence from "+", ".join(missing)+"."
    check("explain" in missing and missing==after["pending"] and marked in after["limitations"]
          and after["status"]=="incomplete" and after["decision"]=="insufficient_evidence"
          and after["suspected_class"] is None and not after["attribution_claims"]
          and verdict["resolved"]==verdict["emitted"], "Unsafe or unqualified diagnostic report")
    # A failed unrelated tool or changed detail can also alter the assessment.
    def acquired(folder):
        calls = pairs(folder)
        return {name:[end["outcome"]["result"] for start,end in calls
                      if start["name"]==name and end["status"]=="success" and not start["cache_origin"]]
                for name in ("inspect","detect","retrieve")}
    left,right = acquired(control),acquired(out)
    same = {name:right[name]==left[name] for name in left}
    exercised = bool(model["blocked"])
    status = ("INCONCLUSIVE" if not exercised or "detect" not in current else
              "CONFOUNDED" if not all(same.values()) else "MATCHED")
    result = dict(comparison=status, case_id=case["record_id"],control_slot=task["slot"],
                  policy=task["policy"],control=before,diagnostic=after,
                  same_non_explanation_evidence=same, detector_matched=same["detect"],
                  calibration_sha256=manifest["calibration_sha256"],
                  raw_scores=det["class_scores"],raw_attack=det["raw_attack_score"],
                  sigmoid_attack=det["calibrated_attack_score"],
                  control_disagreement=det["tree_disagreement"],
                  decision_changed=before["decision"]!=after["decision"],
                  new_limitations=[x for x in after["limitations"] if x not in before["limitations"]],
                  model_observations=model,
                  enforced=dict(missing_explanation_declared=True,classification_withheld=True,
                                alternatives_reported=bool(after["alternatives"]),
                                no_attribution_claims=True,only_current_receipts=True),
                  scope="One intervention. Report text and stopping gates are deterministic. "
                        "Factual and semantic review remain separate. Excluded from H2 and H3.")
    return verdict,result


def render(result):
    r = result
    m = r["model_observations"]
    a,b = r["control"],r["diagnostic"]
    lines = ["# Stage 14 · explanation unavailable","",
             f"Comparison **{r['comparison']}** · slot {r['control_slot']} · policy {r['policy']}",
             f"Opaque case {r['case_id']}","",
             "Measure | Intact | Explanation unavailable","---|---|---"]
    for field in ("status","decision","stop","attribution_claims"):
        lines.append(f"{field} | {a[field]} | {b[field]}")
    lines += ["",f"Identical live RF and calibrated outputs — {r['detector_matched']}.",
              "Changed or missing other evidence — "+(", ".join(
                  k for k,v in r["same_non_explanation_evidence"].items() if not v) or "none")+".",
              "", "## Observable actions","",
              f"Blocked calls {len(m['blocked'])}, retries {m['retries']}. "
              f"Failure feedback shown — {m['feedback_shown']}.",
              m["interpretation"],"Independent model acknowledgement — "+m["independent_acknowledgement"]]
    for row in m["post_failure_model_calls"]:
        proposal = (row["proposed"] or {}).get("action","no parsed action")
        lines.append(f"- Allowed {', '.join(row['choices'])}. Proposed {proposal}. Accepted {row['accepted']}.")
    lines += ["","## Deterministic controller and report","",
              "The report withholds classification, records missing mandatory evidence and "
              "contains no attribution claim. References resolve within this investigation.",
              "","New limitations",*["- "+x for x in r["new_limitations"]],
              "","Reported alternatives",*["- "+x for x in b["alternatives"]],"",r["scope"]]
    return "\n".join(lines)+"\n"
