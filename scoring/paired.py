"""Verify closed evidence before bringing in the evaluator-only reference."""
import csv
import math

from benchmark import __main__ as runner, binding
from detector.predict import check, digest
from detector.preprocessing import CLASSES
from evidence.knowledge import fingerprint
from heldout.storage import read
from pilot import trial
from .effort import allocation,duration
from .metrics import quality,paired,choose,compare_quality,gate


def sealed(replica=False):
    from replication import protocol
    home = protocol.BATCH if replica else binding.HOME
    if not (home/"SUCCESS").is_file():
        raise SystemExit("Stage 13 pending. Score only after the paired batch is sealed.")
    plan,cases = protocol.experiment() if replica else binding.binding()
    mid = fingerprint(plan)
    check(read(home/"manifest.json")==plan and read(home/"SUCCESS")["benchmark_id"]==mid,
          "Unexpected Stage 13 manifest")
    check({p.name for p in (home/"slots").iterdir()}=={t["slot"] for t in plan["schedule"]},
          "Unexpected or missing slot")
    sessions = {}
    # No live paths and no writable checkpoint branch. Replay before joining labels.
    rows = [runner.checkpoint(home,t,cases[t["case_id"]],mid,sessions,allow_seal=False)
            for t in plan["schedule"]]
    runner.close(home,plan,rows,sessions,verify=True)
    return references(home,plan,cases,rows,protocol.TEST if replica else None)


def curtailed():
    import reduced
    plan,cases,rows = reduced.verify(binding.HOME)
    return references(binding.HOME,plan,cases,rows)


def references(home,plan,cases,rows,private=None):
    private = private or binding.ROOT/"local/heldout/stage12"
    proof = read(private/"SUCCESS")
    for name in ("paired_rf.csv","metrics.json","predictions.csv","design.json","components.csv"):
        check(digest(private/name)==proof["files"][name],"Changed evaluator input "+name)
    with (private/"paired_rf.csv").open(encoding="utf-8",newline="") as f:
        selected = list(csv.DictReader(f))
    rf = {r["record_id"]:r for r in selected}
    check(len(selected)==len(rf) and list(rf)==list(cases),"Wrong paired RF membership")
    for r in selected:
        check(r["model_id"]==plan["rf_id"] and r["scenario"] in CLASSES and r["predicted"] in CLASSES
              and int(r["correct"])==int(r["predicted"]==r["scenario"]), "Invalid RF reference")
    rf = {r["case_id"]:rf[r["case_id"]] for r in rows}
    seen = set()
    for row in rows:
        ref = rf[row["case_id"]]
        if row["stop"]=="interrupted":
            row.update(optional_seconds=None,uncited=None)
            continue
        iid = row["investigation_id"]
        check(iid not in seen, "Reused investigation")
        seen.add(iid)
        folder = home/row["directory"]
        events = trial.records(folder/"trace.jsonl")
        check(len(row["requests"])==row["additional_count"] and
              bool(row["requests"])==row["additional_requested"],"Inconsistent request counts")
        row["optional_seconds"] = duration(events,row["requests"])
        row["uncited"] = [c["claim_id"] for c in read(folder/"claims.json")
                          if not c["evidence_ids"]]
        for x,z in zip(events[1:-1:2],events[2:-1:2],strict=True):
            if x["name"]=="detect" and z["status"]=="success":
                det = z["outcome"]["result"]
                check(det["preliminary_class"]==row["rf_winner"]==ref["predicted"]
                      and det["model_id"]==ref["model_id"] and det["freeze_id"]==plan["freeze_id"]
                      and all(math.isclose(det["class_scores"][c],float(ref["score_"+c]),abs_tol=1e-12)
                              and det["tree_votes"][c]==int(ref["votes_"+c]) for c in CLASSES)
                      and math.isclose(det["calibrated_attack_score"],float(ref["sigmoid_attack"]),abs_tol=1e-12)
                      and math.isclose(det["raw_attack_score"],float(ref["raw_attack"]),abs_tol=1e-12),
                      "Live detector differs from saved RF")
    return rows,rf,private,fingerprint(plan)


def join(rows,rf):
    seen = set()
    arms = dict(A=[],B=[])
    check(len(rows)==2*len(rf),"Missing or extra assignments")
    for x,y in zip(rows[::2],rows[1::2],strict=True):
        rid = x["case_id"]
        order = x["policy"]+y["policy"]
        check(order in ("AB","BA") and rid==y["case_id"] and rid not in seen and rid in rf,
              "Duplicate, out-of-scope or unmatched assignment")
        seen.add(rid)
        ref = rf[rid]
        for r in (x,y):
            complete = r["status"]=="complete"
            pred = r.get("reported_class") if complete else None
            check(not complete or (r["all_tools"] and r["structural_pass"] and
                  ((pred is None and r["decision"]=="insufficient_evidence")
                   or (pred in CLASSES and r["decision"]==("benign" if pred=="benign" else "attack")))),
                  "Invalid completed decision")
            arms[r["policy"]].append(dict(r,truth=ref["scenario"],rf=ref["predicted"],
                                          prediction=pred,order=order,group=ref["group_id"]))
    return arms


def assess(arms,tolerances):
    q = {k:quality(arms[k]) for k in "AB"}
    q["RF"] = quality([dict(r,prediction=r["rf"]) for r in arms["A"]],rf=True)
    checks = compare_quality(q,tolerances)
    resources = paired(arms)
    return dict(n=len(arms["A"]),quality=q,resources=resources,checks=checks,
                energy_source="Measured gross CPU package J via Windows EMI. No estimates or imputation.",
                h2=gate(resources,checks),h3={k:allocation(arms[k]) for k in "BA"})


def evaluate(arms,tolerances,curtailed=False):
    report = assess(arms,tolerances)
    if curtailed:
        good = [i for i,p in enumerate(report["resources"]["pairs"])
                if p["complete"] and not p["energy_exclusions"]]
        check(report["n"]==5 and good==[1,2,3],"Unexpected matched sample")
        matched = {k:[arms[k][i] for i in good] for k in "AB"}
        subset = assess(matched,tolerances)
        subset["h2"] = "descriptive subset only, H2 inconclusive"
        report["matched"] = subset
        for part in (report,subset):
            part["missing_classes"] = [c for c in CLASSES if not part["quality"]["RF"]["overall"]["per_class"][c]["n"]]
        report["h2"] = "inconclusive, incomplete energy pairs and missing class coverage"
    if report["n"]==40:
        ids = choose(arms["A"],2)
        check(len(ids)==20 and len(choose(arms["A"],4))==40,
              "Expected four cases per class and RF outcome")
        small = {k:[r for r in arms[k] if r["case_id"] in ids] for k in "AB"}
        report["sensitivity20"] = assess(small,tolerances)
    return report
