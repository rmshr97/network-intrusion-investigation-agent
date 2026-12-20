"""Stage 16 local inventory for the curtailed evaluation. Never publishes or runs inference."""
from detector.predict import check,digest
from heldout.storage import read,sha
from scoring import __main__ as scores, audit


def inspect(out):
    result = scores.verify(out)
    p = result["primary"]
    check("curtailed" in result and p["n"]==5 and p["matched"]["n"]==3
          and p["resources"]["all"]["energy_j"]["n"]==3
          and read(out/"matched3.json")==p["matched"]
          and len(read(out/"resource-log.json"))==10,"Unexpected reduced comparison")
    sample = result["sample"]
    check(sample["slot"][:2] in result["curtailed"]["complete_pairs"] and
          all((out/"sample"/k).is_file() for k in ("incident.md","assessment.json","trace.jsonl",
                                                  "claims.json","resources.json","validation.json")),
          "Missing sample or unmatched control")
    print("Minimum unmet | 5 cases attempted | 8 investigations complete | 3 valid pairs")
    print("Missing scenarios in complete pairs",", ".join(p["matched"]["missing_classes"]))
    print("H2 and H3 inconclusive. H1 uses the full saved RF test partition.")
    print("Private sample",sample["slot"],out/"sample")
    review = (out/scores.WORK).read_bytes()
    folder = out/"audits"/sha(review)[:24]
    if (folder/"result.json").exists():
        record = read(folder/"result.json")
        check(record["worksheet_sha256"]==sha(review) and (folder/"worksheet.csv").read_bytes()==review
              and record["source"]==digest(out/"SUCCESS") and record["audit"]==
              audit.aggregate((out/"audit-template.csv").read_bytes(),review,read(out/"private-key.json")),
              "Changed audit")
        for arm,data in record["audit"].items():
            print(arm,"available-report unsupported rate",data["available_report_rate"],
                  "pending available reports",len(data["available_pending"]))
        print("Two interrupted reports unavailable. Review",folder/"result.json")
    else:
        print("PENDING | aggregate the current human worksheet")
    folder = out/"diagnostic"
    if (folder/"source-receipt.json").exists():
        receipt = read(folder/"source-receipt.json")
        for k in ("comparison.json","comparison.md","validation.json"):
            check(receipt["files"][k]==digest(folder/k),"Changed diagnostic attachment")
        print("Separate diagnostic",receipt["status"],folder/"comparison.md")
    else:
        print("PENDING | separate Stage 14 comparison")
    print("Manual checks remain for factual review, privacy, page count, demo duration and links.")


if __name__=="__main__":
    inspect(scores.REDUCED)
