"""Read-only selection from a sealed batch. Never call a batch writer or evaluator."""
from pathlib import Path

from benchmark import binding
from benchmark.record import files
from detector.predict import check, digest
from evidence.knowledge import fingerprint
from heldout.storage import read
from pilot import trial

RULE = ("Prefer B, then A only if B has no complete case. Within policy prefer the "
        "first complete slot where explain succeeded after the other three tools, "
        "otherwise the first complete slot. Frozen order, no label or score filter.")


def pairs(folder):
    rows = trial.records(folder/"trace.jsonl")
    return list(zip(rows[1:-1:2],rows[2:-1:2],strict=True))


def evidence(folder):
    return {start["name"]:end["outcome"]["result"] for start,end in pairs(folder)
            if start["name"]!="model" and end["status"]=="success" and not start["cache_origin"]}


def choose(home, plan, rows):
    tasks = plan["schedule"]
    check(len(rows)==len(tasks) and all(
        (r["slot"],r["case_id"],r["policy"],r["directory"]) ==
        (t["slot"],t["case_id"],t["policy"],"slots/"+t["slot"])
        for r,t in zip(rows,tasks,strict=True)), "Stage 13 schedule differs")
    for policy in "BA":
        eligible = [t for t,r in zip(tasks,rows,strict=True)
                    if t["policy"]==policy and r["status"]=="complete"
                    and r["all_tools"] and r["structural_pass"]]
        for task in eligible:
            done = set()
            for start,end in pairs(home/"slots"/task["slot"]):
                if end["status"]=="success" and start["name"]!="model":
                    if start["name"]=="explain":
                        if done=={"inspect","detect","retrieve"}:
                            return task,True
                        break
                    done.add(start["name"])
        if eligible:
            return eligible[0],False
    raise ValueError("No complete standard control. Do not substitute a pilot or a diagnostic.")


def prepare(home,replica=False):
    if not (home/"SUCCESS").is_file():
        raise SystemExit("Stage 13 has no completion receipt. Leave an active batch alone. "
                         "After completion verify it before running this diagnostic.")
    if replica:
        from replication.protocol import experiment
        plan,cases = experiment()
    else:
        plan,cases = binding.binding()
    mid = fingerprint(plan)
    receipt = read(home/"SUCCESS")
    hashes = receipt["files"]
    check(receipt["benchmark_id"]==mid and read(home/"manifest.json")==plan,
          "Changed benchmark identity")
    for name in ("manifest.json","summary.json","summary.md","attempts.jsonl"):
        check(digest(home/name)==hashes[name], "Changed Stage 13 file "+name)
    summary = read(home/"summary.json")
    check(summary["design_id"]==plan.get("design_id",binding.ID) and summary["benchmark_id"]==mid
          and summary["slots"]==len(plan["schedule"])==80 and summary["pairs"]==40
          and all(summary["policies"][k]["assigned"]==40 for k in "AB"),
          "Expected a sealed paired batch of 80 slots")
    task,last = choose(home,plan,trial.records(home/"attempts.jsonl"))
    return control_for(home,plan,cases,task,last,digest(home/"SUCCESS"),
                       hashes["slots/"+task["slot"]+"/SUCCESS"])


def prepare_reduced(home):
    import reduced
    plan,cases,rows = reduced.verify(home)
    # Preserve the original control rule over all available complete investigations.
    task,last = choose(home,dict(schedule=plan["schedule"][:len(rows)]),rows)
    mark = digest(home/"slots"/task["slot"]/"SUCCESS")
    manifest,case,folder = control_for(home,plan,cases,task,last,None,mark)
    manifest.update(scope="curtailed",scope_sha256=digest(reduced.CONFIG))
    return manifest,case,folder


def control_for(home,plan,cases,task,last,batch_receipt,slot_receipt):
    mid = fingerprint(plan)
    control = home/"slots"/task["slot"]
    mark = read(control/"SUCCESS")
    case = cases[task["case_id"]]
    check(digest(control/"SUCCESS")==slot_receipt
          and mark["task"]==task and mark["manifest"]==mid and mark["files"]==files(control)
          and fingerprint(case)==task["observation"], "Changed control record")
    validation = trial.review(control,case,task["policy"],mid)
    check(validation==read(control/"validation.json") and not validation["missing_tools"]
          and read(control/"summary.json")["status"]=="complete"
          and set(evidence(control))=={"inspect","detect","explain","retrieve"},
          "Control must have four live successful tools")
    manifest = dict(stage=14, purpose="Single explanation outage, excluded from all standard aggregates",
                    selection=RULE, explanation_last=last, task=task, benchmark_id=mid,
                    benchmark_receipt=batch_receipt, control_receipt=digest(control/"SUCCESS"),
                    control_investigation=validation["investigation_id"], design_id=plan.get("design_id",binding.ID),
                    rf_id=plan["rf_id"], freeze_id=plan["freeze_id"],
                    calibration_sha256=plan["calibration_sha256"], limits=plan["limits"],
                    policy_version=plan["policy_version"], model=plan["model"],
                    intervention="All explain dispatches unavailable. Fresh session, no explanation cache.",
                    code={f.name:digest(f) for f in sorted(Path(__file__).parent.glob("*.py"))})
    return manifest,case,control
