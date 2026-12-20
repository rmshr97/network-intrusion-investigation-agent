"""Read-only verification of the approved, curtailed Stage 13 prefix. No evaluator labels."""
from pathlib import Path

from benchmark import binding
from benchmark.__main__ import session_info
from benchmark.record import files, recorded
from detector.predict import check, digest
from evidence.knowledge import fingerprint
from heldout.storage import read
from pilot.trial import records

CONFIG = Path(__file__).with_suffix(".json")


def verify(home):
    scope = read(CONFIG)
    plan,cases = binding.binding()
    mid = fingerprint(plan)
    check(mid==scope["benchmark_id"] and read(home/"manifest.json")==plan
          and len(plan["schedule"])==80 and scope["attempted_cases"]==5
          and scope["scheduled_cases"]==40 and scope["required_cases"]==20,
          "Original schedule or scope changed")
    tasks = plan["schedule"][:10]
    slots = home/"slots"
    check({p.name for p in slots.iterdir()}=={t["slot"] for t in tasks},
          "Expected exactly the ten approved attempts. Preserve any different collection.")
    hashes = [digest(slots/t["slot"]/"SUCCESS") for t in tasks]
    check(fingerprint(hashes)==scope["ordered_slot_receipts"],"Changed slot receipt")
    rows,sessions,ids = [],{},set()
    for t in tasks:
        folder = slots/t["slot"]
        receipt = read(folder/"SUCCESS")
        sid = receipt["session"]
        if sid not in sessions:
            check(digest(home/"sessions"/sid/"SUCCESS")==scope["session_receipts"][sid],
                  "Changed warm session receipt")
            sessions[sid] = session_info(home,sid,mid)
        check(receipt==dict(task=t,manifest=mid,session=sid,files=files(folder)),
              "Changed source files in "+t["slot"])
        case = cases[t["case_id"]]
        row = recorded(folder,t,case,mid,sessions[sid],replay=True)
        events = records(folder/"trace.jsonl")
        first = events[0]
        iid = first["investigation_id"]
        check(iid not in ids and first["event"]=="open" and first["case"]==case
              and first["policy"]==t["policy"] and first["manifest_id"]==mid
              and all(e["case_id"]==t["case_id"] and e["investigation_id"]==iid for e in events),
              "Trace identity mismatch")
        ids.add(iid)
        if t["slot"] in scope["interrupted"]:
            check(row["stop"]=="interrupted" and row["status"]=="incomplete"
                  and row["energy_j"] is None and events[-1]["event"]=="start",
                  "Expected an unfinished trace without valid energy")
            row["investigation_id"] = iid
        else:
            check(row["status"]=="complete" and row["structural_pass"] and row["all_tools"]
                  and row["resolved"]==row["references"]>0 and row["valid_environment"]
                  and all(row[k] is not None and row[k]>0 for k in ("seconds","energy_j","peak_bytes","tokens"))
                  and row["incomplete_samples"]==0 and events[-1]["event"]=="close",
                  "Missing evidence or resources in "+t["slot"])
        rows.append(row)
    matched = []
    for x,y in zip(rows[::2],rows[1::2],strict=True):
        check(x["case_id"]==y["case_id"] and {x["policy"],y["policy"]}=={"A","B"},
              "Schedule pairing mismatch")
        if x["status"]==y["status"]=="complete" and x["session"]==y["session"]:
            matched.append(x["slot"][:-1])
    check(len({r["case_id"] for r in rows})==5 and matched==scope["complete_pairs"]==["02","03","04"]
          and [r["slot"] for r in rows if r["stop"]=="interrupted"]==["01A","05B"],
          "Unexpected set of complete pairs")
    return plan,cases,rows


if __name__=="__main__":
    _,_,attempts = verify(binding.HOME)
    for r in attempts:
        print(r["slot"], r["status"], "resolved",r.get("resolved"),"joules",r["energy_j"])
    print("REDUCED VERIFIED | 5 attempted cases | 8/10 complete | 3 valid pairs (02-04) | minimum unmet")
