"""Create policy-masked review packets and validate reviewer-entered counts."""
import csv
from io import StringIO
from collections import Counter

from detector.predict import check
from evidence.knowledge import fingerprint
from heldout.storage import encode, publish, read
from pilot import trial
from .metrics import choose, ratio

COUNTS = ("supported","contradicted","insufficient_support")
NOTES = ("numeric_check","shap_direction","passage_support","alternatives","uncertainty",
         "followup_relevance","abstention_necessary","notes")
FIXED = ("key","case_id","kind","text","citations","packet")


def sheet(records):
    stream = StringIO(newline="")
    writer = csv.DictWriter(stream,fieldnames=(*FIXED,*COUNTS,*NOTES))
    writer.writeheader()
    writer.writerows(records)
    return stream.getvalue().encode("utf-8-sig")


def export(home,out,arms,census=False):
    selected = [r["case_id"] for r in arms["A"]] if census else choose(arms["A"],1)
    records,key,missing = [],{},[]
    for rid in selected:
        for p in "AB":
            r = next(row for row in arms[p] if row["case_id"]==rid)
            folder = home/r["directory"]
            token = "D"+fingerprint([rid,r.get("investigation_id"),p])[:14]
            key[token] = dict(policy=p,slot=r["slot"],case_id=rid,
                              abstained=r["status"]=="complete" and r["prediction"] is None)
            if r["stop"]=="interrupted":
                missing.append(token)
                continue
            report = read(folder/"assessment.json")
            events = trial.records(folder/"trace.jsonl")
            ledger,timeline = {},[]
            for start,end in zip(events[1:-1:2],events[2:-1:2],strict=True):
                if start["name"]=="model":
                    continue
                if end["status"]=="success":
                    receipt = end["outcome"]["result"]
                    ledger[receipt["evidence_id"]] = receipt
                timeline.append(dict(call_id=start["call_id"],tool=start["name"],kind=start["kind"],
                                     arguments=start["arguments"],gaps_before=start["gaps"],
                                     status=end["status"],failure=end["failure"],
                                     evidence_ids=end["evidence_ids"],after=end["changes"]))
            path = "packets/"+token+".json"
            publish(out/path,encode(dict(report=report,evidence=ledger,state=r["state"],
                                         optional_requests=r["requests"],tools=timeline)))
            for claim in report["findings"]:
                records.append(dict(key=token+"-"+claim["claim_id"],case_id=rid,kind=claim["kind"],
                                    text=claim["finding"],packet=path,
                                    citations=" | ".join(claim["evidence_ids"]+claim["passage_ids"])))
            context = " | ".join([report["decision"],report["response"],
                                   *report["alternative_explanations"],*report["limitations"]])
            records.append(dict(key=token+"-other",case_id=rid,kind="other and uncited",text=context,
                                packet=path,citations="Check remaining report facts once, including uncited facts"))
            for i,req in enumerate(r["requests"],1):
                records.append(dict(key=token+f"-Q{i}",case_id=rid,kind="optional request",
                                    text=req["question"]+" | "+" | ".join(req["trigger"]),
                                    packet=path,citations=req["call_id"]))
    records.sort(key=lambda r:r["key"])
    publish(out/"audit-template.csv",sheet(records))
    publish(out/"private-key.json",encode(dict(documents=key,missing=missing)))
    return dict(status="pending",cases=len(selected),reports=len(key)-len(missing),
                missing=missing,worksheet_rows=len(records))


def aggregate(template,completed,mapping):
    def read_sheet(data):
        reader = csv.DictReader(StringIO(data.decode("utf-8-sig"),newline=""))
        check(reader.fieldnames==[*FIXED,*COUNTS,*NOTES],"Worksheet columns changed")
        records = {}
        for r in reader:
            check(None not in r and None not in r.values() and r["key"] not in records,
                  "Duplicate or malformed audit row")
            records[r["key"]] = r
        return records

    expected,actual = read_sheet(template),read_sheet(completed)
    check(expected.keys()==actual.keys(),"Audit rows added or removed")
    by_doc = {k:Counter() for k in mapping["documents"]}
    for key,original in expected.items():
        row = actual[key]
        check(all(row[k]==original[k] for k in FIXED),"Changed audit source "+key)
        token = key.split("-")[0]
        counts = by_doc[token]
        verdict = row["abstention_necessary"].strip().lower()
        if row["kind"]=="other and uncited" and mapping["documents"][token].get("abstained"):
            check(verdict in ("yes","no","unclear",""),"Expected yes, no or unclear at "+key)
            counts[{"yes":"necessary","no":"unnecessary","unclear":"unclear","":"unreviewed"}[verdict]] += 1
        else:
            check(not verdict,"Review abstentions only on the relevant other and uncited row")
        if row["kind"]=="optional request":
            check(not any(row[k].strip() for k in COUNTS),"Do not count questions as claims")
            counts["optional_reviewed" if row["followup_relevance"].strip() else "optional_pending"] += 1
            continue
        fields = [row[k].strip() for k in COUNTS]
        if not any(fields):
            counts["pending"] += 1
            continue
        check(all(x.isascii() and x.isdigit() for x in fields),"Enter three nonnegative counts at "+key)
        counts.update({k:int(v) for k,v in zip(COUNTS,fields)})
        counts["reviewed_rows"] += 1
    results = {}
    for p in "AB":
        docs = [k for k,v in mapping["documents"].items() if v["policy"]==p]
        totals = sum((by_doc[k] for k in docs),Counter())
        n = sum(totals[k] for k in COUNTS)
        unsupported = totals["contradicted"]+totals["insufficient_support"]
        pending = [k for k in docs if k in mapping["missing"] or by_doc[k]["pending"]
                   or by_doc[k]["optional_pending"] or not sum(by_doc[k][c] for c in COUNTS)]
        available_pending = [k for k in pending if k not in mapping["missing"]]
        judged = totals["necessary"]+totals["unnecessary"]
        results[p] = dict(counts={k:totals[k] for k in COUNTS}|dict(totals),
                          abstentions=dict(judged=judged,unnecessary=totals["unnecessary"],
                                           unclear=totals["unclear"],unreviewed=totals["unreviewed"],
                                           unnecessary_rate=ratio(totals["unnecessary"],judged)),
                          audited_atoms=n,unsupported=unsupported,available_pending=available_pending,
                          available_report_rate=None if available_pending else ratio(unsupported,n),
                          pending_documents=pending,unsupported_claim_rate=None if pending else ratio(unsupported,n))
    return results


def sample(home,out,arms,matched_only=False):
    for a,b in zip(arms["A"],arms["B"],strict=True):
        if matched_only and (a["status"]!="complete" or b["status"]!="complete"):
            continue
        for row in ((a,b) if a["order"]=="AB" else (b,a)):
            if row["status"]=="complete":
                folder = home/row["directory"]
                names = ("incident.md","assessment.json","trace.jsonl","claims.json",
                         "summary.json","validation.json","run.json","SUCCESS","resources.json",
                         "memory.jsonl","end.json")
                for name in names:
                    publish(out/"sample"/name,(folder/name).read_bytes())
                return dict(slot=row["slot"],case_id=row["case_id"],folder="sample")
    return dict(folder=None,reason="No complete standard investigation")
