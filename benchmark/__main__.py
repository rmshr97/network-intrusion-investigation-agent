"""One fixed paired batch. No paths, alternative schedules or per-policy switches."""
import argparse
import re

from agent.trace import utc
from detector.predict import check, digest
from energy.rerun import worker
from evidence.knowledge import fingerprint
from heldout.storage import exclusive, publish, read
from pilot import trial
from .binding import HOME, SYNTHETIC, binding, live_preflight
from .record import files, measure, recorded, require_power, save, stable, warmup
from .summary import outputs


def session_info(home, sid, mid):
    check(re.fullmatch("[a-f0-9]{32}",sid), "Invalid session ID")
    folder = home/"sessions"/sid
    session = read(folder/"environment.json")
    check(session["id"]==sid and session["manifest"]==mid and stable(session,session)
          and read(folder/"SUCCESS")==files(folder), "Warm-up or session identity changed")
    for policy in "AB":
        out = folder/policy
        validation = read(out/"validation.json")
        check(trial.review(out,SYNTHETIC,policy,mid)==validation and not validation["missing_tools"]
              and read(out/"summary.json")["status"]=="complete", "Invalid warm-up")
    return session


def checkpoint(home, task, case, mid, sessions, allow_seal):
    folder = home/"slots"/task["slot"]
    receipt = folder/"SUCCESS"
    sid = read(folder/"run.json")["session"]
    if sid not in sessions:
        sessions[sid] = session_info(home,sid,mid)
    expected = dict(task=task,manifest=mid,session=sid,files=files(folder))
    if receipt.exists():
        check(read(receipt)==expected, "Changed slot receipt or file: "+task["slot"])
    else:
        check(allow_seal, "Unsealed slot: "+task["slot"])
    row = recorded(folder,task,case,mid,sessions[sid],replay=True)
    if not receipt.exists():
        save(receipt,expected)
    return row


def progress(home, message):
    with (home/"progress.log").open("a",encoding="utf-8") as log:
        print(utc(),message,file=log)
    print(message,flush=True)


def close(home, plan, rows, sessions, verify):
    mid = fingerprint(plan)
    artifacts = outputs(rows,plan,mid)
    for name,data in artifacts.items():
        path = home/name
        if not verify:
            publish(path,data)
        check(path.read_bytes()==data, "Summary mismatch: "+name)
    names = ["manifest.json", *artifacts, *["slots/"+r["slot"]+"/SUCCESS" for r in rows],
             *["sessions/"+s+"/SUCCESS" for s in sorted(sessions)]]
    receipt = dict(benchmark_id=mid,files={name:digest(home/name) for name in names})
    if not verify:
        save(home/"SUCCESS",receipt)
    check(read(home/"SUCCESS")==receipt, "Changed batch receipt")
    print("BENCHMARK VERIFIED" if verify else "BENCHMARK SAVED",
          len(rows),"/",len(plan["schedule"]),mid,home/"summary.md",flush=True)


def batch(home, mode, plan, cases):
    mid = fingerprint(plan)
    path = home/"manifest.json"
    verify = mode=="verify" or (home/"SUCCESS").exists()
    if not path.exists() and not verify:
        check(not any(p.name!="run.lock" and p.suffix!=".partial" for p in home.iterdir()),
              "Existing batch has no manifest")
        save(path,plan)
    check(read(path)==plan and fingerprint(read(path))==mid, "Configuration or input identity changed")
    slots = home/"slots"
    if not verify:
        slots.mkdir(exist_ok=True)
    check({p.name for p in slots.iterdir()} <= {t["slot"] for t in plan["schedule"]},
          "Unexpected slot directory")
    rows, sessions, pending = [],{},[]
    for task in plan["schedule"]:
        folder = slots/task["slot"]
        if not (folder/"run.json").exists():
            check(not verify and (not folder.exists() or all(
                  p.suffix==".partial" for p in folder.iterdir())), "Missing run record")
            pending.append(task)
            continue
        check(not pending, "Non-contiguous execution")
        row = checkpoint(home,task,cases[task["case_id"]],mid,sessions,not verify)
        rows.append(row)
        print("Checked",task["slot"],row["status"],row["stop"],flush=True)

    if pending:
        progress(home,f"Preflight for {len(pending)} remaining slots")
        hardware = live_preflight()
        require_power()
        with worker() as exchange:
            session = warmup(home,mid,hardware)
            sessions[session["id"]] = session_info(home,session["id"],mid)
            for task in pending:
                if len(rows)%2==0 and (home/"PAUSE").exists():
                    progress(home,"PAUSED between pairs. Rename PAUSE before resuming.")
                    return
                slot, case = task["slot"],cases[task["case_id"]]
                progress(home,f"Starting {len(rows)+1}/{len(plan['schedule'])} {slot}")
                ok = measure(slots/slot,task,case,mid,session,exchange)
                row = checkpoint(home,task,case,mid,sessions,True)
                rows.append(row)
                energy = "EMI unavailable" if row["energy_j"] is None else f"{row['energy_j']:.2f} J"
                progress(home,f"Checkpoint {slot} {row['status']} {row['stop']} "
                              f"{row['seconds']:.2f} s {energy}")
                check(ok, "Power, server or EMI changed. Restore the frozen conditions and resume.")
    close(home,plan,rows,sessions,verify)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("run","resume","verify"))
    args = parser.parse_args()
    plan,cases = binding()
    if args.mode=="run":
        HOME.mkdir(parents=True,exist_ok=False)
    check(HOME.is_dir(), "No existing benchmark to resume or verify")
    with exclusive(HOME/"run.lock"):
        batch(HOME,args.mode,plan,cases)


if __name__=="__main__":
    main()
