"""Append at dispatch and return. Replay from recorded facts, without any model calls."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import re
import time
from uuid import uuid4

from detector.predict import digest
from evidence import knowledge as kb
from evidence.tools import validate_case
from local_llm import config as cfg
from local_llm.adapter import Adapter, decode, encode, require
from .actions import VERSION, INSTRUCTION
from .controller import LIMITS, Session, invoke, run_tool
from .report import assessment, markdown

FILES = ("trace.jsonl","assessment.json","incident.md","claims.json","summary.json","validation.json")


def identity():
    return dict(**cfg.metadata(), investigation_prompt=VERSION,
                instruction_sha256=sha256(INSTRUCTION.encode()).hexdigest(),
                code={p.name:digest(p) for p in sorted(Path(__file__).parent.glob("*.py"))},
                adapter_sha256=digest(cfg.ROOT/"local_llm/adapter.py"),
                deployment_sha256=digest(cfg.HOME/"ready.json"))


def utc():
    return datetime.now(timezone.utc).isoformat()


def products(session,t):
    summary = session.summary(t)
    report = assessment(session,summary)
    summary["state"] = dict(hypothesis=session.state["hypothesis"],competing=session.state["competing"],
                            missing=session.state["missing"],contradictions=session.state["contradictory"],
                            alternatives=session.state["alternatives"],questions=session.state["questions"],
                            sufficient=session.state["sufficient"],gaps=session.state["gaps"])
    summary["scope"] = "One development observation. No correctness or hypothesis test."
    return {"assessment.json":report,"claims.json":report["findings"],"incident.md":markdown(report),
            "summary.json":summary}


def execute(out,case,adapter=None,tool=run_tool,limits=None):
    validate_case(case)
    out.mkdir(parents=True,exist_ok=False)
    session = Session(case,uuid4().hex,limits)
    adapter = adapter or Adapter()
    meta = identity()
    with (out/"trace.jsonl").open("x",encoding="utf-8") as f:
        start = time.monotonic()
        def elapsed():
            return round(time.monotonic()-start,6)
        def emit(event,**data):
            f.write(encode(dict(investigation_id=session.id,case_id=case["record_id"],
                                timestamp=utc(),event=event,**data))+"\n")
            f.flush()
        emit("open",case=case,settings=meta,limits=session.limits)
        while True:
            at = elapsed()
            spec = session.next(at)
            if spec is None:
                break
            emit("start",at=at,**spec)
            print(spec["call_id"],spec["name"],spec["kind"],flush=True)
            raw = invoke(spec,session,adapter,tool)
            end = elapsed()
            event = session.apply(spec,raw,end)
            emit("return",call_id=spec["call_id"],at=end,duration=round(end-at,6),outcome=raw,**event)
            print(event["status"],event["failure"] or "",event["evidence_ids"],flush=True)
        emit("close",at=at,summary=session.summary(at))
    for name,data in products(session,at).items():
        (out/name).write_text(data if isinstance(data,str) else json.dumps(data,indent=2,allow_nan=False),
                              encoding="utf-8")
    result = replay(out,limits)
    kb.write(out/"validation.json",result)
    kb.write(out/"receipt.tmp",{file:digest(out/file) for file in FILES})
    (out/"receipt.tmp").rename(out/"SUCCESS")
    return result


def replay(out,limits=None):
    lines = (out/"trace.jsonl").read_text(encoding="utf-8").splitlines()
    first,*calls,last = [decode(line) for line in lines]
    iid,case = first["investigation_id"],first["case"]
    validate_case(case)
    require(first["event"]=="open" and last["event"]=="close" and len(calls)%2==0
            and re.fullmatch("[0-9a-f]{32}",iid) and first["settings"]==identity()
            and first["limits"]==(limits if limits is not None else LIMITS),"Invalid run header or incomplete trace")
    session = Session(case,iid,limits)
    previous = 0.
    for event in (first,*calls,last):
        require(event["investigation_id"]==iid and event["case_id"]==case["record_id"]
                and datetime.fromisoformat(event["timestamp"]).tzinfo is not None,"Foreign or undated event")
        at = event.get("at",0.)
        require(type(at) in (float,int) and math.isfinite(at) and at>=previous,"Invalid event clock")
        previous = at
    common = {"event","at","timestamp","case_id","investigation_id"}
    for start,end in zip(calls[::2],calls[1::2],strict=True):
        spec = session.next(start["at"])
        require(spec and start["event"]=="start" and end["event"]=="return"
                and end["call_id"]==spec["call_id"] and end["duration"]==round(end["at"]-start["at"],6)
                and {k:v for k,v in start.items() if k not in common}==spec,
                "Wrong action, ownership, timing or cache origin")
        expected = session.apply(spec,end["outcome"],end["at"])
        require({k:v for k,v in end.items() if k not in common|{"duration","call_id","outcome"}}==expected,
                "Receipt or state change mismatch")
    t = last["at"]
    require(session.next(t) is None and last["summary"]==session.summary(t),"Premature or inconsistent close")
    expected = products(session,t)
    for file,value in expected.items():
        raw = (out/file).read_text(encoding="utf-8")
        require((raw if isinstance(value,str) else decode(raw))==value, "Changed or unsupported "+file)
    valid_ids = {r["evidence_id"] for _,r in session.results}
    for claim in expected["claims.json"]:
        require(set(claim["evidence_ids"])<=valid_ids and all(
                session.state["passages"][pid]["evidence_id"] in claim["evidence_ids"]
                for pid in claim["passage_ids"]),"Unresolved citation")
    return dict(structural_validation="PASS",factual_review="pending",investigation_id=iid,
                case_id=case["record_id"],status=last["summary"]["status"],decision=last["summary"]["decision"],
                stop=session.stop,validated_attempts=session.calls,validated_evidence=len(valid_ids),
                required_tools_passed=not session.state["pending"],missing_tools=session.state["pending"],
                investigation_seconds=t,additional_requests=len(session.extra),
                scope="Replay checks consistency and provenance within this trace. No independent factual judgement.")


def verify(out):
    result = replay(out)
    require(kb.read(out/"validation.json")==result and
            kb.read(out/"SUCCESS")=={file:digest(out/file) for file in FILES},"Changed run receipt")
    return result
