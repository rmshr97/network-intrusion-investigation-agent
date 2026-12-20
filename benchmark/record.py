"""Live collection and immutable per-attempt records. No evaluator joins."""
import ctypes
from uuid import uuid4

from agent.trace import utc
from detector.predict import check, digest
from energy.rerun import Meter, validate_cost
from evidence.knowledge import fingerprint
from heldout.storage import encode, publish, read
from pilot import trial
from pilot.meter import Monitor, environment
from .binding import SCHEME, SYNTHETIC


def save(path, obj):
    publish(path, encode(obj))


def files(folder):
    return {p.relative_to(folder).as_posix():digest(p) for p in sorted(folder.rglob("*"))
            if p.is_file() and p != folder/"SUCCESS" and p.suffix != ".partial"}


def stable(info, expected):
    return (info["ac"]=="plugged in" and info["power_scheme"]==SCHEME
            and info["server_pid"] is not None and info["server_pid"]==expected["server_pid"]
            and info["driver_pid"]==expected["driver_pid"])


def require_power(expected=None):
    info = environment()
    check(stable(info, expected or info), "Check mains power, Windows Balanced plan and pinned server")
    return info


class SamplingMeter(Meter):
    def finish(self):
        # Preserve the investigation and its other resources even if the counter fails.
        costs = Monitor.finish(self)
        try:
            raw = self.exchange("finish")
            check(raw["start"] == self.before, "Counter start mismatch")
            costs.update(package_counter=raw,energy_j=raw["joules"])
            validate_cost(costs)
        except Exception as exc:
            costs.update(energy_j=None, counter_error=type(exc).__name__, counter_start=self.before)
        return costs

    def sample(self):
        super().sample()
        status = (ctypes.c_ubyte*12)()
        ok = ctypes.WinDLL("kernel32").GetSystemPowerStatus(status)
        self.rows[-1]["on_ac"] = bool(ok and status[0]==1)


def warmup(home, mid, hardware):
    info = require_power()
    session = dict(info, id=uuid4().hex, started=utc(), hardware=hardware, manifest=mid)
    folder = home/"sessions"/session["id"]
    folder.mkdir(parents=True)
    save(folder/"environment.json", session)
    for policy in "AB":
        out = folder/policy
        out.mkdir()
        print("Excluded synthetic warm-up",policy,flush=True)
        require_power(info)
        trial.measured(out,SYNTHETIC,policy,mid,Monitor(info["server_pid"]))
        check(read(out/"summary.json")["status"]=="complete" and
              not read(out/"validation.json")["missing_tools"], "Incomplete synthetic warm-up")
        require_power(info)
    save(folder/"SUCCESS", files(folder))
    return session


def measure(out, task, case, mid, session, exchange):
    info = require_power(session)
    check(fingerprint(case)==task["observation"] and case["record_id"]==task["case_id"],
          "Observation changed")
    out.mkdir(exist_ok=True)
    meter = SamplingMeter(info["server_pid"],exchange)
    meter.begin()
    try:
        save(out/"run.json",dict(task=task, manifest=mid, session=session["id"],
                                 before=info, started=utc()))
        trial.live(out,case,task["policy"],mid,meter,trial.Adapter())
        verdict = trial.review(out,case,task["policy"],mid)
        save(out/"validation.json",verdict)
    except BaseException as exc:
        save(out/"interruption.json",dict(time=utc(),error=type(exc).__name__))
        raise
    finally:
        try:
            costs = meter.finish()
            save(out/"resources.json",costs)
        finally:
            publish(out/"memory.jsonl",b"".join((trial.encode(r)+"\n").encode() for r in meter.rows))
    after = environment()
    valid = stable(after,session) and all(r["on_ac"] for r in meter.rows)
    save(out/"end.json",dict(after=after, valid_environment=valid, ended=utc()))
    return valid and costs["energy_j"] is not None


def check_resources(costs):
    if costs["energy_j"] is None:
        check(costs.get("counter_error") and costs.get("counter_start"), "Unexplained missing energy")
    else:
        validate_cost(costs)


def partial(out):
    """A hard interruption after submission uses its assigned slot. Never invent missing data."""
    row = dict(status="incomplete",stop="interrupted",decision="insufficient_evidence",
               all_tools=False,structural_pass=False,additional_requested=None,opportunity=None,
               optional_obtained=None,optional_revised=None,additional_count=None,failures=None,
               seconds=None,energy_j=None,peak_bytes=None,model_calls=None,tool_calls=None,
               prompt_tokens=None,completion_tokens=None,tokens=None,retries=None)
    if (out/"resources.json").exists():
        costs = read(out/"resources.json")
        check_resources(costs)
        row.update(costs)
    return row


def recorded(out, task, case, mid, session, replay):
    run = read(out/"run.json")
    check(run["task"]==task and run["manifest"]==mid and run["session"]==session["id"]
          and stable(run["before"],session) and fingerprint(case)==task["observation"],
          "Attempt identity mismatch")
    if (out/"end.json").exists():
        end = read(out/"end.json")
        if replay:
            check(trial.review(out,case,task["policy"],mid)==read(out/"validation.json"),
                  "Structural replay mismatch")
        row = trial.observation(out)
        check_resources(row)
        samples = trial.records(out/"memory.jsonl")
        check(len(samples)==row["samples"] and len(samples)>0, "Memory log mismatch")
        valid = stable(end["after"],session) and all(r["on_ac"] for r in samples)
        check(valid==end["valid_environment"] and row["policy"]==task["policy"]
              and row["case_id"]==task["case_id"] and row["structural_pass"], "Invalid slot record")
        summary = read(out/"summary.json")
        trace = trial.records(out/"trace.jsonl")
        starts = trace[1:-1:2]
        successes = {x["name"] for x,y in zip(starts,trace[2:-1:2],strict=True)
                     if x["kind"]!="cache" and y["status"]=="success" and x["name"]!="model"}
        check(row["status"]!="complete" or (row["all_tools"] and successes==
              {"inspect","detect","explain","retrieve"}), "Missing live evidence")
        row.update(state=summary["state"], requests=summary["additional_requests"],
                   retries=sum(x["kind"]=="retry" for x in starts),
                   successful_tools=sorted(successes))
    else:
        row = partial(out)
        valid = False
    return dict(row, slot=task["slot"],case_id=task["case_id"],policy=task["policy"],
                session=session["id"],valid_environment=valid,server_pid=session["server_pid"],
                ac=session["ac"],power_scheme=session["power_scheme"],directory="slots/"+task["slot"])
