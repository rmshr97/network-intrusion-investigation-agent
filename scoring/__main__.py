"""Offline evaluation from recorded investigations and detector predictions."""
import argparse
from pathlib import Path
import reduced
from replication import protocol

from benchmark import binding
from detector.predict import check,digest
from evidence.knowledge import fingerprint
from heldout.storage import encode,exclusive,publish,read,sha
from . import audit,detector,paired,report
from .metrics import compare_quality,gate

HOME = binding.ROOT/"local/score/stage15"
REDUCED = HOME.with_name("stage15-reduced")
WORK = "audit-review.csv"


def code():
    return {p.name:digest(p) for p in sorted(Path(__file__).parent.glob("*.py"))}


def inventory(out):
    return {p.relative_to(out).as_posix():digest(p) for p in sorted(out.rglob("*"))
            if p.is_file() and p.relative_to(out).parts[0] not in
            (WORK,"SUCCESS","score.lock","audits","diagnostic") and p.suffix!=".partial"}


def verify(out):
    receipt = read(out/"SUCCESS")
    check(receipt["files"]==inventory(out),"Changed scoring output")
    result = read(out/"scores.json")
    check(receipt["id"]==fingerprint(result["provenance"]) and result["provenance"]["code"]==code(),
          "Scorer or receipt changed")
    if "curtailed" in result:
        check(result["curtailed"]==read(reduced.CONFIG)
              and result["provenance"]["scope_sha256"]==digest(reduced.CONFIG)
              and result["provenance"]["reader"]==digest(Path(reduced.__file__)),
              "Reduced scope or verifier changed")
        print("STAGE15 VERIFIED",receipt["id"],"5 attempted cases | 3 valid pairs | minimum unmet")
    else:
        print("STAGE15 VERIFIED",receipt["id"],result["primary"]["n"],"pairs")
    return result


def score(out,curtailed=False,replica=False):
    if (out/"SUCCESS").exists():
        verify(out)
        return
    print("Checking sealed standard records and replaying evidence",flush=True)
    batch = protocol.BATCH if replica else binding.HOME
    rows,refs,private,mid = paired.curtailed() if curtailed else paired.sealed(replica)
    arms = paired.join(rows,refs)
    design = read(private/"design.json")
    print("Computing paired summaries and full-test statistics from saved predictions",flush=True)
    primary = paired.evaluate(arms,design["tolerances"],curtailed)
    full = detector.full_test(private/"predictions.csv",read(private/"metrics.json"),refs)
    provenance = dict(design=binding.DESIGN,stage12=binding.RECEIPT,benchmark_id=mid,
                      stage13=None if curtailed else digest(batch/"SUCCESS"),code=code(),
                      rf_id=binding.cfg.RF,freeze_id=binding.cfg.FREEZE)
    print("Preparing masked review packets and matching sample",flush=True)
    if replica:
        provenance.update(design=digest(private/"design.json"),stage12=digest(private/"SUCCESS"),
                          replication_of=binding.ID)
    result = dict(design_id=read(private/"SUCCESS")["manifest_id"] if replica else binding.ID,
                  provenance=provenance,primary=primary,full_test=full,
                  tolerances=design["tolerances"],sample=audit.sample(batch,out,arms,curtailed),
                  audit=audit.export(batch,out,arms,curtailed),
                  diagnostic="pending separate review, excluded from standard metrics")
    if curtailed:
        provenance.update(scope_sha256=digest(reduced.CONFIG),reader=digest(Path(reduced.__file__)))
        result["curtailed"] = read(reduced.CONFIG)
        publish(out/"matched3.json",encode(primary["matched"]))
        publish(out/"resource-log.json",encode([dict(slot=r["slot"],status=r["status"],
                resources=read(path) if path.is_file() else None)
                for r in rows for path in [binding.HOME/r["directory"]/"resources.json"]]))
    publish(out/"scores.json",encode(result))
    if "sensitivity20" in primary:
        publish(out/"pairs20.json",encode(primary["sensitivity20"]))
    publish(out/"summary.md",report.render(result))
    publish(out/"disagreement.svg",detector.chart(full["h1"]))
    record = ("slot","case_id","policy","truth","rf","prediction","status","decision","stop",
              "all_tools","structural_pass","references","resolved","uncited","failures","cache_hits",
              "additional_requested","additional_count","optional_obtained","optional_revised",
              "optional_seconds","opportunity","retries","incomplete_samples","valid_environment","session")
    publish(out/"decisions.json",encode([{k:r.get(k) for k in record} for p in "AB" for r in arms[p]]))
    if not (out/WORK).exists():
        publish(out/WORK,(out/"audit-template.csv").read_bytes())
    publish(out/"SUCCESS",encode(dict(id=fingerprint(provenance),files=inventory(out))))
    verify(out)


def reviewed(out):
    result = verify(out)
    human = (out/WORK).read_bytes()
    audit_result = audit.aggregate((out/"audit-template.csv").read_bytes(),human,read(out/"private-key.json"))
    contrasts = {}
    for key in ("primary","sensitivity20"):
        if key=="sensitivity20" and key not in result["primary"]:
            continue
        p = result["primary"] if key=="primary" else result["primary"][key]
        for arm in "AB":
            p["quality"][arm]["unsupported_claim_rate"] = audit_result[arm]["unsupported_claim_rate"]
        checks = compare_quality(p["quality"],result["tolerances"])
        contrasts[key] = dict(checks=checks,h2=gate(p["resources"],checks))
    folder = out/"audits"/sha(human)[:24]
    publish(folder/"worksheet.csv",human)
    publish(folder/"result.json",encode(dict(worksheet_sha256=sha(human),audit=audit_result,
                                            contrasts=contrasts,source=digest(out/"SUCCESS"))))
    pending = any(v["unsupported_claim_rate"] is None for v in audit_result.values())
    if "curtailed" in result and all(v["available_report_rate"] is not None for v in audit_result.values()):
        print("AVAILABLE REPORTS REVIEWED | 2 reports missing | full audit unavailable",folder/"result.json")
    else:
        print("AUDIT PENDING" if pending else "AUDIT AGGREGATED",folder/"result.json")
    print("Primary H2",contrasts["primary"]["h2"])


def diagnostic(out):
    result = verify(out)
    from diagnostic import __main__ as diag
    small = "curtailed" in result
    replica = "replication_of" in result["provenance"]
    home = protocol.WORK/"diagnostic" if replica else diag.REDUCED if small else diag.HOME
    if not (home/"SUCCESS").is_file():
        print("DIAGNOSTIC PENDING. No change to standard results.")
        return
    if replica:
        manifest,case,control = diag.prepare(protocol.BATCH,replica=True)
    else:
        manifest,case,control = (diag.prepare_reduced if small else diag.prepare)(binding.HOME)
    check(manifest["benchmark_id"]==result["provenance"]["benchmark_id"],"Diagnostic batch mismatch")
    diag.finish(home,manifest,case,control,True)
    for name in ("comparison.md","comparison.json","validation.json","SUCCESS"):
        target = "source-receipt.json" if name=="SUCCESS" else name
        publish(out/"diagnostic"/target,(home/name).read_bytes())
    print("DIAGNOSTIC SEPARATE",out/"diagnostic/comparison.md")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=["run","verify","audit","diagnostic"])
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--reduced",action="store_true",help="Original ten attempts only")
    scope.add_argument("--replication",action="store_true",help="Independent full replication")
    args = parser.parse_args()
    action = args.action
    home = protocol.WORK/"scores" if args.replication else REDUCED if args.reduced else HOME
    batch = protocol.BATCH if args.replication else binding.HOME
    if action=="run":
        if not args.reduced and not (batch/"SUCCESS").is_file():
            raise SystemExit("Stage 13 is pending. No evaluation started.")
        home.mkdir(parents=True,exist_ok=True)
        with exclusive(home/"score.lock"):
            score(home,args.reduced,args.replication)
    else:
        check((home/"SUCCESS").exists(),"No sealed score export")
        dict(verify=verify,audit=reviewed,diagnostic=diagnostic)[action](home)


if __name__=="__main__":
    main()
