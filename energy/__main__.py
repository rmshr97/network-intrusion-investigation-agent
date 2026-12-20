"""Separate Stage 11 CPU energy measurement, sensitivity analysis and sensor-log import."""
import argparse
from datetime import datetime
import json
import re
from .analysis import PILOTS, HOME, TDP, check, digest, records, pairs, write
from .hwinfo import energy, parse


def estimate(rows):
    values = []
    for row in rows:
        u,t = row["host_busy_fraction"],row["seconds"]
        check(0<=u<=1 and t>0,"Invalid host load")
        # Apply the machine-mode curve to one mean only. This is not sampled CodeCarbon output.
        values.append(dict(slot=row["slot"],case_id=row["case_id"],policy=row["policy"],ac=row["ac"],
                           mean_host_busy=u,seconds=t,cubic_J=TDP*t*(.1+.9*u**3),
                           linear_J=TDP*t*(.1+.9*u)))
    cubic,linear = pairs(values,"cubic_J"),pairs(values,"linear_J")
    lo,hi = cubic["first"],linear["first"]
    return dict(scope="Retrospective CPU sensitivity only. No hardware joules in the original run.",
                nominal_tdp_W=TDP,rows=values,mean_load_cubic=cubic,linear_sensitivity=linear,
                possible_paired_difference_J_under_cubic=[lo["mean_B_J"]-hi["mean_A_J"],
                                                         hi["mean_B_J"]-lo["mean_A_J"]],
                tdp_sensitivity=[dict(W=w,A_J=w/TDP*lo["mean_A_J"],B_J=w/TDP*lo["mean_B_J"])
                                 for w in (10,15,25)])


def sensor(pilot,rows,args):
    samples = parse(args.csv,day_first=not args.month_first,offset=args.offset_minutes)
    values = []
    for row in rows:
        path = pilot/row["directory"]/"trace.jsonl"
        with path.open(encoding="utf-8") as f:
            start = json.loads(next(f))
            first = json.loads(next(f))
            for line in f:
                last = json.loads(line)
        timestamp = lambda e:datetime.fromisoformat(e["timestamp"]).timestamp()
        # Use the initial trace clock as a proxy for submission on runs without direct EMI endpoints.
        t = timestamp(first)-first["at"]
        check(abs(timestamp(start)-t)<.5 and abs(timestamp(last)-last["at"]-t)<.5,
              "Trace clock discontinuity")
        check(last["at"]<=row["seconds"],"Mismatched timing")
        window = row.get("package_counter")
        a,b = (window["start"]["utc"],window["end"]["utc"]) if window else (t,t+row["seconds"])
        joules = energy(samples,dict(utc_start=a,utc_end=b,monotonic_seconds=row["seconds"]))
        values.append(dict(slot=row["slot"],case_id=row["case_id"],policy=row["policy"],start=a,stop=b,
                           alignment="EMI endpoints" if window else "approximate trace start",package_J=joules))
    return dict(scope="HWiNFO CPU Package Power integrated in watts over seconds. No other sensors added.",
                log_sha256=digest(args.csv),rows=values,comparison=pairs(values,"package_J"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode",required=True)
    for name in ("run","resume","verify"):
        sub.add_parser(name).add_argument("--run",default="stage11emi01")
    sub.add_parser("estimate")
    from pathlib import Path
    hw = sub.add_parser("hwinfo")
    hw.add_argument("--run",required=True)
    hw.add_argument("--csv",type=Path,required=True)
    hw.add_argument("--month-first",action="store_true")
    hw.add_argument("--offset-minutes",type=int)
    args = parser.parse_args()
    if args.mode in ("run","resume","verify"):
        from .rerun import main as experiment
        experiment(args.mode,args.run)
        return
    name = getattr(args,"run","stage11")
    check(re.fullmatch(r"stage11[a-zA-Z0-9]*",name),"Invalid run")
    pilot = PILOTS/name
    rows = records(pilot)
    result = estimate(rows) if args.mode=="estimate" else sensor(pilot,rows,args)
    result["source_receipt"] = digest(pilot/"SUCCESS")
    out = HOME/(name+"-"+args.mode+".json")
    HOME.mkdir(exist_ok=True,parents=True)
    if not out.exists():
        write(out,result)
    else:
        check(json.loads(out.read_text(encoding="utf-8"))==result,"Existing report differs. Preserve original.")
    stats = result["mean_load_cubic"] if args.mode=="estimate" else result["comparison"]
    print(result["scope"],stats["first"],out)


if __name__=="__main__":
    main()
