"""Manual paired validation pilot. No alternative split or server may be specified."""
import argparse
from contextlib import closing, contextmanager
import csv
import json
import re
import sqlite3
import time
from uuid import uuid4

from agent.__main__ import deployment
from agent.controller import LIMITS
from agent.trace import identity, utc
from detector.predict import digest
from evidence import knowledge as kb
from evidence.tools import validate_case
from evidence.tool_check import PREP, DATABASE, VALIDATION, project
from local_llm import config as cfg
from local_llm.adapter import Adapter, require
from .meter import Monitor, INTERVAL, environment
from .policies import VERSION, PairedSession
from .summary import compare, render, TOLERANCES
from .trial import measured, observation, review

ROOT = cfg.ROOT/"local/pilot"
STAGE10 = cfg.ROOT/"local/agent/stage10"
ARTIFACTS = ("assessment.json","incident.md","summary.json","claims.json","trace.jsonl","memory.jsonl",
             "resources.json","validation.json","run.json")
OUTPUTS = ("summary.json","summary.md","attempts.jsonl","manifest.json")


def binding():
    receipt = kb.read(STAGE10/"SUCCESS")
    v = kb.read(STAGE10/"validation.json")
    require(all(digest(STAGE10/k)==receipt[k] for k in ("assessment.json","incident.md","claims.json",
            "summary.json","validation.json","trace.jsonl")) and v["structural_validation"]=="PASS"
            and v["status"]=="complete" and v["required_tools_passed"],"Stage 10 verification mismatch")
    manifest = kb.read(cfg.ROOT/"local/freeze/leaf50v1/manifest.json")
    require(digest(PREP/VALIDATION)==manifest["validation_sha256"] and
            digest(PREP/"schema.json")==kb.read(PREP/"SUCCESS")["schema.json"],"Changed preparation")
    code = {str(p.relative_to(cfg.ROOT)):digest(p) for folder in ("pilot","evidence","local_llm")
            for p in sorted((cfg.ROOT/folder).glob("*.py"))}
    return dict(base=identity(),release=VERSION,code=code,stage10=digest(STAGE10/"SUCCESS"),
                hardware=kb.read(cfg.HOME/"ready.json")["hardware_target"],
                membership=manifest["validation_sha256"],limits=LIMITS,tolerances=TOLERANCES,
                sample_interval=INTERVAL,energy_j=None,
                energy_basis="No verified joule counter. Windows energy service metadata alone is insufficient.",
                clock="Submission through local trace replay and rendering, excluding setup, warm-up and aggregation.",
                memory="Simultaneous sampled working sets. Shared pages may repeat. Missing server means no combined peak.",
                cache="One new Session per attempt. No prompt reuse. Shared warm server and OS file cache.",
                order="AB, BA, AB, BA. Repeat the first case with the opposite order.",
                differences="A standard evidence. B compact evidence and explicit gap, conflict and alternative monitoring.")


def schedule(ids):
    require(len(ids)==len(set(ids))==3,"Need three different validation cases")
    return [dict(slot=f"{i+1:02d}{policy}",case_id=rid,policy=policy)
            for i,rid in enumerate([*ids,ids[0]]) for policy in ("AB" if i%2==0 else "BA")]


def cases():
    """Select without consulting targets. Prefer a genuinely missing input within a bounded screen."""
    candidates,groups = [],set()
    with (PREP/VALIDATION).open(encoding="utf-8",newline="") as f:
        for row in csv.DictReader(f,strict=True):
            if row["group_id"] not in groups:
                candidates.append(row["record_id"])
                groups.add(row["group_id"])
            if len(candidates)==64:
                break
    require(len(candidates)>=3 and candidates[0]==kb.read(STAGE10/"summary.json")["case_id"],
            "Unexpected validation order or insufficient components")
    uri = (PREP/DATABASE).resolve().as_uri()+"?mode=ro&immutable=1"
    cols = kb.read(PREP/"schema.json")["source_columns"]
    with closing(sqlite3.connect(uri,uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        sample = {}
        for rid in candidates:
            row = project(db,cols,rid)
            sample[rid] = row
            if None in validate_case(row).values() and rid!=candidates[0]:
                candidates = [candidates[0],rid,next(k for k in candidates[1:] if k!=rid)]
                break
        return {k:sample.get(k) or project(db,cols,k) for k in candidates[:3]}


def evaluator(ids):
    with (PREP/VALIDATION).open(encoding="utf-8",newline="") as f:
        truth = {r["record_id"]:r["target"] for r in csv.DictReader(f,strict=True) if r["record_id"] in ids}
    require(set(truth)==set(ids),"Missing validation targets")
    return truth


def publish(path,data):
    temp = path.with_name(path.name+"."+uuid4().hex+".partial")
    kb.write(temp,data)
    require(not path.exists(),"Existing output preserved")
    temp.rename(path)


def warmup(home):
    session = home/"sessions"/uuid4().hex
    session.mkdir(parents=True)
    info = environment()
    info.update(id=session.name,started=utc())
    kb.write(session/"environment.json",info)
    from detector.preprocessing import FEATURES
    synthetic = dict.fromkeys(FEATURES,"0") | dict(record_id="0"*32,proto="tcp",conn_state="SF")
    from agent.grounding import assets, sources
    assets()
    sources()
    adapter = Adapter()
    print("Separate synthetic model warm-up",flush=True)
    start = time.perf_counter()
    req = PairedSession(synthetic,"warmup","A").next(0)["arguments"]
    # One valid synthetic proposal for warm-up only. No tool or scored behaviour.
    branches = req["response_format"]["schema"]["anyOf"]
    req["response_format"]["schema"] = next(b for b in branches if b["properties"]["action"]["enum"]==["detect"])
    req["messages"][1]["content"] = "Warm-up only. Propose detect with empty arguments for a synthetic example."
    adapter.generate(req,cfg.TIMEOUT)
    kb.write(session/"warmup.json",dict(request=req,seconds=time.perf_counter()-start,prompt_tokens=adapter.prompt_tokens,
             completion_tokens=adapter.completion_tokens,scope="One synthetic model request, no tool execution"))
    return info


def checkpoint(folder,task,mid):
    mark = kb.read(folder/"SUCCESS")
    require(mark["task"]==task and mark["manifest"]==mid and re.fullmatch("[a-f0-9]{32}",mark["attempt"]),
            "Changed checkpoint identity")
    out = folder/mark["attempt"]
    require(mark["files"]=={k:digest(out/k) for k in ARTIFACTS},"Changed checkpoint file")
    return out


def attempt(folder,task,case,mid,session):
    if (folder/"SUCCESS").exists():
        return checkpoint(folder,task,mid)
    out = folder/uuid4().hex
    out.mkdir(parents=True)
    info = environment()
    require(info["server_pid"]==session["server_pid"],"Server changed during the session")
    kb.write(out/"run.json",dict(**info,session=session["id"],started=utc(),manifest=mid,task=task))
    try:
        measured(out,case,task["policy"],mid,Monitor(info["server_pid"]))
    except BaseException as exc:
        kb.write(out/"interruption.json",dict(at=utc(),error=type(exc).__name__))
        raise
    publish(folder/"SUCCESS",dict(attempt=out.name,manifest=mid,task=task,files={k:digest(out/k) for k in ARTIFACTS}))
    return out


def collect(home,manifest,selected,check):
    mid = kb.fingerprint(manifest)
    rows = []
    for task in manifest["schedule"]:
        folder = home/task["slot"]
        out = checkpoint(folder,task,mid)
        info = kb.read(out/"run.json")
        require(info["task"]==task and info["manifest"]==mid,"Wrong task")
        if check:
            require(review(out,selected[task["case_id"]],task["policy"],mid)==kb.read(out/"validation.json"),
                    "Replay mismatch")
        item = observation(out)
        item["memory_scope"] = "driver+server+active tool" if item["peak_bytes"] is not None else "combined unavailable"
        require(item["case_id"]==task["case_id"] and item["policy"]==task["policy"],"Wrong pair")
        item.update({k:info[k] for k in ("session","ac","power_scheme","server_pid")})
        item.update(slot=task["slot"],directory=out.relative_to(home).as_posix())
        rows.append(item)
    # No truth is read into the controller or supplied to either policy.
    summary = compare(rows,evaluator(selected))
    return rows,summary


def finish(home,manifest,selected,check):
    rows,summary = collect(home,manifest,selected,check)
    artifacts = {"summary.md":render(summary),"summary.json":json.dumps(summary,indent=2,allow_nan=False),
                 "attempts.jsonl":"".join(json.dumps(r,allow_nan=False)+"\n" for r in rows)}
    for name,data in artifacts.items():
        path = home/name
        if not check and not path.exists():
            tmp = home/(name+"."+uuid4().hex+".partial")
            tmp.write_text(data,encoding="utf-8")
            tmp.rename(path)
        require(path.read_text(encoding="utf-8")==data,"Aggregate mismatch "+name)
    names = [*OUTPUTS,*[t["slot"]+"/SUCCESS" for t in manifest["schedule"]]]
    for s in sorted(set(r["session"] for r in rows)):
        names.extend([f"sessions/{s}/environment.json",f"sessions/{s}/warmup.json"])
    hashes = {k:digest(home/k) for k in names}
    if check:
        require(kb.read(home/"SUCCESS")==hashes,"Pilot receipt mismatch")
    else:
        publish(home/"SUCCESS",hashes)
    print("VERIFIED" if check else "PILOT SAVED",home/"summary.md",flush=True)


@contextmanager
def exclusive(home):
    import msvcrt
    with (home/"run.lock").open("a+b") as f:
        f.seek(0)
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        try:
            yield
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("run","resume","verify"))
    parser.add_argument("--run",default="stage11")
    args = parser.parse_args()
    require(re.fullmatch("stage11[a-zA-Z0-9]{0,24}",args.run),"Invalid run name")
    home = ROOT/args.run
    if args.mode=="run":
        home.mkdir(parents=True,exist_ok=False)
    require(home.is_dir(),"Missing pilot directory")
    with exclusive(home):
        deployment(False)
        settings = binding()
        selected = cases()
        path = home/"manifest.json"
        plan = dict(settings=settings,schedule=schedule(list(selected)),observations=kb.fingerprint(selected),
                    selection="Stage 10 unresolved case and two other validation components. Prefer missing input among first 64.")
        if not path.exists() and args.mode!="verify":
            publish(path,plan)
        require(kb.read(path)==plan,"Changed configuration, membership or code. Preserve the original pilot.")
        check = args.mode=="verify" or (home/"SUCCESS").exists()
        if not check:
            session = None
            for task in plan["schedule"]:
                folder = home/task["slot"]
                if (folder/"SUCCESS").exists():
                    checkpoint(folder,task,kb.fingerprint(plan))
                    print("Reused",task["slot"],flush=True)
                    continue
                if session is None:
                    deployment(True)
                    session = warmup(home)
                print("Starting",task["slot"],flush=True)
                out = attempt(folder,task,selected[task["case_id"]],kb.fingerprint(plan),session)
                print("Checkpoint",task["slot"],kb.read(out/"validation.json")["missing_tools"],flush=True)
        finish(home,plan,selected,check)


if __name__=="__main__":
    try:
        main()
    except (OSError,ValueError,KeyError,RuntimeError,TypeError,sqlite3.Error) as exc:
        raise SystemExit(f"Pilot stopped. Preserve all run files. {exc}") from None
