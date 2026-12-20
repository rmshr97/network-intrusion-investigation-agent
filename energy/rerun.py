"""Meter a fresh Stage 11 schedule. Reuse the original controller, evidence and checkpoint format."""
from contextlib import contextmanager
import json
import math
from pathlib import Path
import re
import subprocess
from uuid import uuid4

from pilot import __main__ as pilot
from pilot.meter import Monitor, environment
from pilot.trial import measured
from .analysis import HOME, ROOT, PILOTS, check, digest, read, write, pairs
from .emi import CC, PKG, validate_window

PYTHON = HOME/"cc333/Scripts/python.exe"
ORIGINAL = PILOTS/"stage11"


@contextmanager
def worker():
    # Run the counter reader in its own interpreter to keep detector dependencies unchanged.
    proc = subprocess.Popen([str(PYTHON),"-B","-u","-m","energy.emi","serve"],cwd=ROOT,
                            stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,encoding="utf-8")
    def exchange(command):
        if command:
            proc.stdin.write(command+"\n")
            proc.stdin.flush()
        line = proc.stdout.readline()
        check(line,"EMI reader stopped. Check device permissions in native PowerShell.")
        return json.loads(line)
    try:
        check(exchange(None)==dict(ready=PKG,version=CC),"Wrong EMI reader")
        yield exchange
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        proc.stdout.close()


def validate_cost(data):
    window = data["package_counter"]
    metrics = validate_window(window)
    check(all(math.isclose(window[k],v,rel_tol=1e-10) for k,v in metrics.items()),"Changed counter metrics")
    check(math.isclose(metrics["joules"],data["energy_j"],rel_tol=1e-10),"Wrong reported joules")
    check(0 <= metrics["measurement_seconds"]-data["seconds"] <= .5,"EMI and case boundaries diverged")


class Meter(Monitor):
    def __init__(self,server,exchange):
        super().__init__(server)
        self.exchange = exchange

    def begin(self):
        self.before = self.exchange("begin")
        super().begin()

    def finish(self):
        costs = super().finish()
        raw = self.exchange("finish")
        check(raw["start"]==self.before,"Counter start mismatch")
        costs.update(energy_j=raw["joules"],package_counter=raw)
        validate_cost(costs)
        return costs


def plan_and_cases():
    original = read(ORIGINAL/"manifest.json")
    check(digest(ORIGINAL/"manifest.json")==read(ORIGINAL/"SUCCESS")["manifest.json"],"Original manifest changed")
    check(pilot.binding()==original["settings"],"Original pilot implementation or inputs changed")
    cases = pilot.cases()
    check(pilot.schedule(list(cases))==original["schedule"] and pilot.kb.fingerprint(cases)==original["observations"],
          "Original paired observations or order changed")
    plan = dict(original)
    files = list(Path(__file__).parent.glob("*.py"))+[Path(__file__).with_name("requirements-win-py314.txt")]
    plan["settings"] = dict(original["settings"],energy_basis="CodeCarbon 3.3.3 Windows EMI CPU package only",
                            channel=PKG,source_receipt=digest(ORIGINAL/"SUCCESS"),
                            energy_code={f.name:digest(f) for f in sorted(files)},
                            energy_reader=digest(HOME/"cc333/Lib/site-packages/codecarbon/core/windows_emi.py"))
    plan["settings"].pop("energy_j")
    return plan,cases


def attempt(folder,task,case,mid,session,exchange):
    out = folder/uuid4().hex
    out.mkdir(parents=True)
    info = environment()
    check(all(info[k]==session[k] for k in ("server_pid","ac","power_scheme")),"Server or power mode changed")
    write(out/"run.json",dict(**info,session=session["id"],started=pilot.utc(),manifest=mid,task=task))
    try:
        measured(out,case,task["policy"],mid,Meter(info["server_pid"],exchange))
        after = environment()
        check(all(after[k]==info[k] for k in ("server_pid","ac","power_scheme")),"Server or power mode changed")
        data = read(out/"resources.json")
        validate_cost(data)
    except BaseException as exc:
        write(out/"interruption.json",dict(at=pilot.utc(),error=type(exc).__name__))
        raise
    pilot.publish(folder/"SUCCESS",dict(attempt=out.name,manifest=mid,task=task,
                  files={k:digest(out/k) for k in pilot.ARTIFACTS}))
    print("Checkpoint",task["slot"],round(data["energy_j"],3),"CPU package J",flush=True)


def close(home,plan,cases,verify):
    rows,result = pilot.collect(home,plan,cases,verify)
    for row in rows:
        validate_cost(row)
    stats = pairs(rows,"energy_j")
    primary = stats["first"]
    result["cpu_package"] = stats
    result["energy"] = ("Windows EMI CPU package only, including other host CPU activity. "
        f"Mean paired difference {primary['mean_difference_J']:.2f} J "
        f"({primary['percent_of_A_change']:+.2f}% relative to A). Descriptive only.")
    if not all(p["same_power"] for p in result["pairs"]):
        result["energy"] += " At least one pair crossed sessions or lacked a matched power record."
    files = {"summary.md":pilot.render(result),"summary.json":json.dumps(result,indent=2,allow_nan=False),
             "attempts.jsonl":"".join(json.dumps(r,allow_nan=False)+"\n" for r in rows)}
    for name,data in files.items():
        path = home/name
        if not verify and not path.exists():
            tmp = home/(name+"."+uuid4().hex+".partial")
            tmp.write_text(data,encoding="utf-8")
            tmp.rename(path)
        check(path.read_text(encoding="utf-8")==data,"Changed aggregate "+name)
    names = [*pilot.OUTPUTS,*[r["slot"]+"/SUCCESS" for r in rows]]
    for session in {r["session"] for r in rows}:
        names.extend([f"sessions/{session}/environment.json",f"sessions/{session}/warmup.json"])
    hashes = {k:digest(home/k) for k in names}
    if verify:
        check(read(home/"SUCCESS")==hashes,"Energy receipt mismatch")
    else:
        pilot.publish(home/"SUCCESS",hashes)
    print("ENERGY VERIFIED" if verify else "ENERGY SAVED",home/"summary.md")


def main(mode,name):
    check(re.fullmatch("stage11emi[0-9]{2,4}",name),"Use a new stage11emiNN name")
    home = PILOTS/name
    if mode=="run":
        home.mkdir(parents=True,exist_ok=False)
    check(home.is_dir() and home.resolve()!=ORIGINAL.resolve(),"Invalid run")
    with pilot.exclusive(home):
        pilot.deployment(False)
        plan,cases = plan_and_cases()
        path = home/"manifest.json"
        if mode!="verify" and not path.exists():
            pilot.publish(path,plan)
        check(read(path)==plan,"Changed schedule or code")
        verify = mode=="verify" or (home/"SUCCESS").exists()
        if not verify:
            mid = pilot.kb.fingerprint(plan)
            pending = []
            for task in plan["schedule"]:
                folder = home/task["slot"]
                if (folder/"SUCCESS").exists():
                    pilot.checkpoint(folder,task,mid)
                    print("Reused",task["slot"])
                else:
                    pending.append(task)
            if pending:
                pilot.deployment(True)
                with worker() as exchange:
                    session = pilot.warmup(home)
                    print("Meter ready",PKG,"power",session["ac"],flush=True)
                    for task in pending:
                        attempt(home/task["slot"],task,cases[task["case_id"]],mid,session,exchange)
        close(home,plan,cases,verify)
