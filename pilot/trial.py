"""Case-local trace, independent replay and paired resource accounting."""
from datetime import datetime
import json
from uuid import uuid4

from agent.controller import invoke
from agent.trace import products, utc
from evidence import knowledge as kb
from evidence.tools import validate_case
from local_llm.adapter import Adapter, decode, encode, require
from .policies import PairedSession


def records(path):
    return [decode(x) for x in path.read_text(encoding="utf-8").splitlines()]


def stamp(f,event,**fields):
    f.write(encode(dict(timestamp=utc(),event=event,**fields))+"\n")
    f.flush()


def live(out,case,policy,manifest_id,meter,adapter):
    iid = uuid4().hex
    session = PairedSession(case,iid,policy)
    common = dict(investigation_id=iid,case_id=case["record_id"])
    def now():
        return round(meter.clock()-meter.start,6)
    with (out/"trace.jsonl").open("x",encoding="utf-8") as f:
        stamp(f,"open",**common,policy=policy,manifest_id=manifest_id,case=case)
        while True:
            at = now()
            spec = session.next(at)
            if not spec:
                break
            stamp(f,"start",**common,at=at,**spec)
            print(policy,spec["call_id"],spec["name"],spec["kind"],flush=True)
            raw = invoke(spec,session,adapter,meter.tool)
            end = now()
            event = session.apply(spec,raw,end)
            stamp(f,"return",**common,at=end,duration=round(end-at,6),call_id=spec["call_id"],outcome=raw,**event)
            print(event["status"],event["failure"] or "",flush=True)
        stamp(f,"close",**common,at=at,summary=session.summary(at))
    for name,obj in products(session,at).items():
        if isinstance(obj,str):
            (out/name).write_text(obj,encoding="utf-8")
        else:
            kb.write(out/name,obj)


def review(out,case,policy,manifest_id):
    first,*calls,last = records(out/"trace.jsonl")
    iid = first["investigation_id"]
    validate_case(case)
    require(first["event"]=="open" and first["case"]==case and first["policy"]==policy
            and first["manifest_id"]==manifest_id and last["event"]=="close" and len(calls)%2==0,
            "Case or policy changed")
    session = PairedSession(case,iid,policy)
    previous = 0
    for row in (first,*calls,last):
        require(row["investigation_id"]==iid and row["case_id"]==case["record_id"]
                and datetime.fromisoformat(row["timestamp"]).tzinfo is not None
                and row.get("at",0)>=previous,"Invalid ownership or timestamp")
        previous = row.get("at",0)
    common = {"timestamp","event","at","case_id","investigation_id"}
    for start,end in zip(calls[::2],calls[1::2],strict=True):
        spec = session.next(start["at"])
        require(start["event"]=="start" and end["event"]=="return" and spec
                and end["call_id"]==spec["call_id"] and round(end["at"]-start["at"],6)==end["duration"]
                and {k:v for k,v in start.items() if k not in common}==spec,"Request or provenance mismatch")
        event = session.apply(spec,end["outcome"],end["at"])
        require({k:v for k,v in end.items() if k not in common|{"duration","call_id","outcome"}}==event,
                "Inconsistent evidence or state")
    t = last["at"]
    require(session.next(t) is None and session.summary(t)==last["summary"],"Early termination")
    files = products(session,t)
    for name,obj in files.items():
        saved = (out/name).read_text(encoding="utf-8")
        require((saved if isinstance(obj,str) else decode(saved))==obj,"Changed output "+name)
    refs = 0
    for c in files["claims.json"]:
        require(set(c["evidence_ids"])<=set(session.state["evidence_ids"]) and all(
            session.state["passages"][k]["evidence_id"] in c["evidence_ids"] for k in c["passage_ids"]),
            "Unknown evidence or citation")
        refs += len(c["evidence_ids"])+len(c["passage_ids"])
    return dict(structural_validation="PASS",factual_review="pending",resolved=refs,emitted=refs,
                missing_tools=session.state["pending"],investigation_id=iid)


def measured(out,case,policy,manifest_id,meter,adapter=None):
    validate_case(case)
    meter.begin()
    try:
        live(out,case,policy,manifest_id,meter,adapter or Adapter())
        validation = review(out,case,policy,manifest_id)
        kb.write(out/"validation.json",validation)
    finally:
        costs = meter.finish()
        with (out/"memory.jsonl").open("x",encoding="utf-8") as f:
            for sample in meter.rows:
                f.write(encode(sample)+"\n")
    kb.write(out/"resources.json",costs)


def observation(out):
    s = kb.read(out/"summary.json")
    a = kb.read(out/"assessment.json")
    v = kb.read(out/"validation.json")
    m = kb.read(out/"resources.json")
    lines = records(out/"trace.jsonl")
    starts,ends = lines[1:-1:2],lines[2:-1:2]
    tools = [(x,y) for x,y in zip(starts,ends,strict=True) if x["name"]!="model"]
    uses = [x["outcome"]["usage"] for x in ends if x["outcome"]["usage"]]
    optional = [r for r in s["additional_requests"]]
    counts = {k:s[k] for k in ("case_id","investigation_id","status","decision","stop","model_calls",
              "tool_attempts","failures","cache_hits","unmetered","additional_count","additional_requested")}
    counted = not s["unmetered"]
    return dict(**counts,**m,policy=lines[0]["policy"],structural_pass=v["structural_validation"]=="PASS",
                all_tools=not v["missing_tools"],references=v["emitted"],resolved=v["resolved"],
                rf_winner=a["detector"]["raw_five_way"]["winner"] if a["detector"] else None,
                reported_class=a["suspected_class"] if a["decision"]=="attack" else
                               "benign" if a["decision"]=="benign" else None,
                tool_calls=sum(x["kind"]!="cache" for x,y in tools),
                optional_obtained=sum(r["obtained"] for r in optional),
                optional_revised=sum(r["revised"] for r in optional),
                opportunity=any("insufficient" in decode(x["arguments"]["messages"][1]["content"])["allowed"]
                     and any(k in decode(x["arguments"]["messages"][1]["content"])["allowed"]
                             for k in ("inspect","retrieve")) for x in starts if x["name"]=="model"),
                prompt_tokens=s["prompt_tokens"] if counted else None,
                completion_tokens=s["completion_tokens"] if counted else None,
                tokens=s["prompt_tokens"]+s["completion_tokens"] if counted else None,
                peak_context=max((u["prompt"]+u["completion"] for u in uses),default=None),
                retrieval_seconds=sum(y["duration"] for x,y in tools if x["name"]=="retrieve"),
                explain_seconds=sum(y["duration"] for x,y in tools if x["name"]=="explain"),
                model_seconds=sum(y["duration"] for x,y in zip(starts,ends) if x["name"]=="model"))
