"""Analysis of saved, paired Stage 11 evidence, without changing the pilot."""
from pathlib import Path
import hashlib
import json
import math
import statistics as stats

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT/"local/energy"
PILOTS = ROOT/"local/pilot"
TDP = 15.0


def check(ok,message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write(path,data):
    with path.open("x",encoding="utf-8") as f:
        json.dump(data,f,indent=2,allow_nan=False)


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f,"sha256").hexdigest()


def records(pilot):
    receipt = read(pilot/"SUCCESS")
    for name in ("manifest.json","summary.json","summary.md","attempts.jsonl"):
        check(receipt[name]==digest(pilot/name),"Pilot receipt mismatch")
    plan = read(pilot/"manifest.json")
    rows = [json.loads(x) for x in (pilot/"attempts.jsonl").read_text(encoding="utf-8").splitlines()]
    for row,task in zip(rows,plan["schedule"],strict=True):
        check(all(task[k]==row[k] for k in ("case_id","policy","slot")),"Schedule changed")
        folder = pilot/task["slot"]
        check(digest(folder/"SUCCESS")==receipt[task["slot"]+"/SUCCESS"],"Slot receipt mismatch")
        mark = read(folder/"SUCCESS")
        case = folder/mark["attempt"]
        check(mark["task"]==task and case==pilot/row["directory"],"Attempt changed")
        for k in ("resources.json","run.json","validation.json"):
            check(digest(case/k)==mark["files"][k],"Changed resource or run metadata")
        res = read(case/"resources.json")
        check(all(row[k]==v for k,v in res.items()),"Inconsistent aggregate")
        check(read(case/"run.json")["ac"]==row["ac"],"Power status changed")
    return rows


def pairs(rows,key):
    result = []
    seen = set()
    for left,right in zip(rows[::2],rows[1::2],strict=True):
        a,b = sorted((left,right),key=lambda r:r["policy"])
        check((a["policy"],b["policy"])==("A","B") and a["case_id"]==b["case_id"],"Unpaired observations")
        x,y = a[key],b[key]
        check(all(math.isfinite(v) and v>0 for v in (x,y)),"Invalid energy")
        result.append(dict(case_id=a["case_id"],A=x,B=y,difference=y-x,
                           repeat=a["case_id"] in seen,order=left["policy"]+right["policy"]))
        seen.add(a["case_id"])
    def describe(items):
        x,y = [stats.mean(r[k] for r in items) for k in "AB"]
        return dict(n=len(items),mean_A_J=x,mean_B_J=y,mean_difference_J=y-x,
                    percent_of_A_change=100*(y-x)/x,
                    paired_sd_J=stats.stdev(r["difference"] for r in items) if len(items)>1 else None)
    return dict(first=describe([p for p in result if not p["repeat"]]),all=describe(result),pairs=result)


def integrate(samples,start,stop,max_gap):
    """Linearly interpolate power at exact boundaries and integrate only bracketed data."""
    check(math.isfinite(start) and math.isfinite(stop) and stop>start,"Bad measurement interval")
    check(len(samples)>=2 and samples[0][0]<=start and stop<=samples[-1][0],"Samples do not bracket the run")
    joules = 0.
    for (t0,w0),(t1,w1) in zip(samples,samples[1:]):
        check(t1>t0,"Duplicate or reversed timestamps")
        a,b = max(t0,start),min(t1,stop)
        if b<=a:
            continue
        check(t1-t0<=max_gap,"Gap in sensor coverage")
        check(all(math.isfinite(w) and 0<w<=150 for w in (w0,w1)),"Invalid CPU package power")
        joules += (b-a)*(w0+(w1-w0)*((a+b)/2-t0)/(t1-t0))
    return joules
