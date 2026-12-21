"""Only temporary data, deterministic arrays and simulated trace metadata."""
import csv
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import numpy as np

from detector.preprocessing import CLASSES
from heldout.storage import encode,read,sha
from scoring import __main__ as cli,audit,detector,effort,metrics,paired

LIMITS = dict(exact_accuracy=.05,macro_f1=.05,coverage=.05,benign_fpr=.05,
              unsupported_claim_rate=.05,all_tool_rate=0,citation_resolution=0)


def fixture(n=20):
    rows,refs = [],{}
    for i in range(n):
        rid = f"{i+1:032x}"
        truth = CLASSES[i%5]
        wrong = (i//5)%2==0
        pred = CLASSES[(i+wrong)%5]
        refs[rid] = dict(record_id=rid,scenario=truth,predicted=pred,group_id=str(i),
                         disagreement=str((0,.2,.4)[i%3]),raw_attack=".4" if pred=="benign" else ".9",
                         sigmoid_attack=".7")
        for c in CLASSES:
            refs[rid]["score_"+c] = ".6" if c==pred else ".1"
            refs[rid]["votes_"+c] = str(50-i%3*10 if c==pred else i%3*10 if c==CLASSES[(i+wrong+1)%5] else 0)
        for p in ("AB" if i%2==0 else "BA"):
            slot = f"{i+1:02d}{p}"
            req = int(wrong and p=="B")
            rows.append(dict(case_id=rid,policy=p,slot=slot,investigation_id="fake"+slot,
                             status="complete",decision="attack" if pred!="benign" else "benign",
                             reported_class=pred,session="x",valid_environment=True,energy_j=10 if p=="A" else 8,
                             all_tools=True,structural_pass=True,references=3,resolved=3,stop="finish",
                             state={},additional_count=req,additional_requested=bool(req),requests=[],
                             optional_seconds=req*.2,optional_obtained=req,optional_revised=req,
                             opportunity=True,directory="slots/"+slot))
    return rows,refs


class Scores(unittest.TestCase):
    def test_twenty_and_forty(self):
        for n in (20,40):
            result = paired.evaluate(paired.join(*fixture(n)),LIMITS)
            self.assertEqual(result["n"],n)
            self.assertEqual(result["quality"]["RF"]["overall"]["accuracy"],.5)
            self.assertEqual(result["quality"]["B"]["coverage"],1)
            self.assertEqual(result["resources"]["all"]["energy_j"]["percent"],-20)
            self.assertIsNone(result["checks"]["unsupported_claim_rate"]["passed"])
            self.assertIn("unresolved",result["h2"])
            self.assertEqual(result["h3"]["B"]["error_minus_correct_pp"],100)
            self.assertLess(result["h3"]["B"]["fisher_two_sided"],.01)
            self.assertEqual(result["h3"]["B"]["error"]["revision_rate"],1)
            if n==40:
                self.assertEqual(result["sensitivity20"]["n"],20)

    def test_missingness_and_rejections(self):
        rows,refs = fixture()
        rows[0].update(status="incomplete",all_tools=False,additional_requested=None,
                       energy_j=None,opportunity=None,additional_count=None)
        rows[1].update(decision="insufficient_evidence",reported_class=None)
        rows[2].update(session="other")
        s = paired.evaluate(paired.join(rows,refs),LIMITS)
        self.assertEqual(s["quality"]["A"]["incomplete"],1)
        self.assertEqual(s["quality"]["B"]["abstentions"],1)
        self.assertEqual(s["quality"]["B"]["decided"]["n"],19)
        self.assertEqual(s["quality"]["B"]["overall"]["n"],20)
        self.assertEqual(s["resources"]["all"]["energy_j"]["n"],18)
        self.assertIsNone(s["h3"]["A"]["error"]["rate"])
        self.assertIn("missing comparable",s["h2"])
        with self.assertRaises(ValueError):
            paired.join(rows[:-1],refs)
        with self.assertRaises(ValueError):
            paired.join(rows[:-2]+rows[:2],refs)

    def test_harm_and_decided_metrics(self):
        arms = paired.join(*fixture())
        a = arms["A"]
        a[0]["prediction"] = a[0]["truth"]
        a[5]["prediction"] = "probe"
        a[6]["prediction"] = None
        q = metrics.quality(a)
        self.assertEqual(q["harmful_overrides"],1)
        self.assertEqual(q["corrected"],1)
        self.assertEqual(q["correct_rf_abstained"],1)
        self.assertGreater(q["binary"]["accuracy"],q["overall"]["accuracy"])
        self.assertIsNone(metrics.classify([])["macro_f1"])
        self.assertIsNone(metrics.difference(0,1)["percent"])

    def test_costs_and_intervals(self):
        events = [{},dict(name="retrieve",call_id="1",kind="discretionary"),dict(duration=.25),
                  dict(name="retrieve",call_id="2",kind="retry",question="gap"),dict(duration=.5),
                  dict(name="model",call_id="3",kind="proposal"),dict(duration=12),{}]
        self.assertEqual(effort.duration(events,[dict(call_id="1",denied=False)]),.75)
        result = detector.bands(np.array([0,0,0,.25,.4,.4]),
                                np.array([0,0,1,0,1,0],dtype=bool),np.array([1,1,2,3,4,5]))
        self.assertEqual(result["bands"][0]["components"],2)
        self.assertEqual(result["bands"][1]["n"],1)
        self.assertIsNone(result["bands"][1]["ci95"])
        self.assertAlmostEqual(result["high_minus_zero_pp"],100/6)
        self.assertIsNotNone(result["difference_ci95_pp"])

    def test_audit_blank_partial_and_bad_row(self):
        records = [dict(key=k+"-C01",case_id="x",kind="observation",text="fixture",citations="",packet="")
                   for k in "XY"]
        key = dict(documents={"X":{"policy":"A"},"Y":{"policy":"B"}},missing=[])
        blank = audit.sheet(records)
        self.assertIsNone(audit.aggregate(blank,blank,key)["A"]["unsupported_claim_rate"])
        records[0].update(supported=2,contradicted=1,insufficient_support=1)
        result = audit.aggregate(blank,audit.sheet(records),key)
        self.assertEqual(result["A"]["unsupported_claim_rate"],.5)
        self.assertIsNone(result["B"]["unsupported_claim_rate"])
        records[1]["text"]="changed"
        with self.assertRaises(ValueError):
            audit.aggregate(blank,audit.sheet(records),key)

    def test_absent_batch_rejected_before_binding(self):
        with TemporaryDirectory() as d,patch.object(cli.binding,"HOME",Path(d)),patch.object(
                cli.binding,"binding",side_effect=AssertionError):
            with self.assertRaises(SystemExit):
                paired.sealed()
            self.assertFalse(list(Path(d).iterdir()))

    def test_reviewed_abstention_and_requests(self):
        rows = [dict(key="X-other",case_id="x",kind="other and uncited",text="x",citations="",packet=""),
                dict(key="X-Q1",case_id="x",kind="optional request",text="q",citations="",packet="")]
        blank = audit.sheet(rows)
        key = dict(documents={"X":dict(policy="B",abstained=True)},missing=[])
        rows[0].update(supported=2,contradicted=0,insufficient_support=0,abstention_necessary="no")
        self.assertIsNone(audit.aggregate(blank,audit.sheet(rows),key)["B"]["unsupported_claim_rate"])
        rows[1].update(followup_relevance="clarified alternative")
        result = audit.aggregate(blank,audit.sheet(rows),key)["B"]
        self.assertEqual(result["unsupported_claim_rate"],0)
        self.assertEqual(result["abstentions"]["unnecessary"],1)
        rows[0]["abstention_necessary"]="unclear"
        self.assertIsNone(audit.aggregate(blank,audit.sheet(rows),key)["B"]["abstentions"]["unnecessary_rate"])

    def test_trace_contract_in_temporary_directories(self):
        import test_benchmark
        from diagnostic.control import evidence
        from local_llm import adapter
        from detector.predict import digest
        fx = test_benchmark.Benchmark()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        fx.plan.update(rf_id=cli.binding.cfg.RF,freeze_id=cli.binding.cfg.FREEZE)
        with patch.object(adapter,"request",side_effect=fx.warm+fx.steps*4):
            fx.execute()
        private = fx.fx.root/"local/heldout/stage12"
        private.mkdir(parents=True)
        data = []
        for i,rid in enumerate(fx.cases):
            det = evidence(fx.home/"slots"/f"0{i+1}A")["detect"]
            ref = dict(record_id=rid,group_id=i,scenario=det["preliminary_class"],
                       predicted=det["preliminary_class"],correct=1,model_id=det["model_id"],
                       sigmoid_attack=det["calibrated_attack_score"],raw_attack=det["raw_attack_score"])
            for c in CLASSES:
                ref["score_"+c] = det["class_scores"][c]
                ref["votes_"+c] = det["tree_votes"][c]
            data.append(ref)
        with (private/"paired_rf.csv").open("w",newline="") as f:
            w = csv.DictWriter(f,fieldnames=list(data[0]))
            w.writeheader()
            w.writerows(data)
        for name in ("metrics.json","predictions.csv","design.json","components.csv"):
            (private/name).write_bytes(b"fixture")
        (private/"SUCCESS").write_bytes(encode(dict(files={p.name:digest(p) for p in private.iterdir()})))
        proof = {p:digest(p) for p in fx.home.rglob("*") if p.is_file()}
        with patch.object(cli.binding,"HOME",fx.home),patch.object(cli.binding,"ROOT",fx.fx.root),patch.object(
                cli.binding,"binding",return_value=(fx.plan,fx.cases)),patch.object(
                adapter,"request",side_effect=AssertionError):
            rows,refs,_,_ = paired.sealed()
            arms = paired.join(rows,refs)
            self.assertEqual(metrics.quality(arms["B"])["all_tools"],2)
            self.assertEqual(audit.export(fx.home,fx.fx.root/"out",arms)["reports"],2)
        self.assertEqual(proof,{p:digest(p) for p in fx.home.rglob("*") if p.is_file()})

    def test_temporary_export_and_audit(self):
        self.check_export(False)

    def test_reduced_export_and_review(self):
        self.check_export(True)

    def check_export(self,small):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            private,home,out = [root/k for k in ("private","simulated","output")]
            for path in (private,home,out):
                path.mkdir()
            rows,refs = fixture(40)
            if small:
                rows = rows[:10]
                refs = dict(list(refs.items())[:5])
                for i,item in enumerate(refs.values()):
                    item["scenario"] = ("benign","benign","probe","benign","denial_of_service")[i]
                for r in rows:
                    r.update(requests=[],additional_count=0,additional_requested=False,
                             optional_obtained=0,optional_revised=0,opportunity=False,
                             reported_class=None,decision="insufficient_evidence")
                    if r["slot"] in ("01A","05B"):
                        r.update(status="incomplete",stop="interrupted",all_tools=False,energy_j=None,
                                 valid_environment=False,additional_requested=None,seconds=16)
                        r.pop("references")
                        r.pop("resolved")
                    else:
                        r["seconds"]=102
            (private/"design.json").write_bytes(encode(dict(tolerances=LIMITS)))
            hits = sum(r["scenario"]==r["predicted"] for r in refs.values())
            (private/"metrics.json").write_bytes(encode(dict(full=dict(rows=len(refs),correct=hits),
                                                         h1=dict(by_score_decile={}))))
            with (private/"predictions.csv").open("w",newline="") as f:
                w = csv.DictWriter(f,fieldnames=list(next(iter(refs.values()))))
                w.writeheader()
                w.writerows(refs.values())
            if not small:
                (home/"SUCCESS").write_bytes(b"synthetic")
            for r in rows:
                slot = home/r["directory"]
                slot.mkdir(parents=True)
                if r["stop"]=="interrupted":
                    continue
                for name in ("incident.md","claims.json","run.json","validation.json","summary.json",
                             "resources.json","SUCCESS","end.json","memory.jsonl"):
                    (slot/name).write_bytes(b"{}")
                (slot/"trace.jsonl").write_text("{}\n{}\n")
                (slot/"assessment.json").write_bytes(encode(dict(findings=[dict(
                    kind="prediction",finding="number",claim_id="C01",evidence_ids=[],passage_ids=[])],
                    response="review",decision=r["decision"],alternative_explanations=[],limitations=[])))
            from diagnostic import __main__ as diag
            with patch.object(cli.binding,"HOME",home),patch.object(
                    diag,"REDUCED" if small else "HOME",root/"absent"),patch.object(
                    paired,"curtailed" if small else "sealed",return_value=(rows,refs,private,"fixture")) as call:
                cli.score(out,small)
                cli.diagnostic(out)
                self.assertFalse((out/"diagnostic").exists())
                result = cli.verify(out)
                if small:
                    p = result["primary"]
                    self.assertEqual(result["audit"]["reports"],8)
                    self.assertEqual(len(result["audit"]["missing"]),2)
                    self.assertEqual(p["matched"]["n"],3)
                    self.assertEqual(p["matched"]["quality"]["A"]["abstentions"],3)
                    self.assertEqual(p["quality"]["B"]["incomplete"],1)
                    self.assertEqual(p["quality"]["A"]["coverage"],0)
                    self.assertEqual(p["resources"]["all"]["seconds"]["n"],3)
                    self.assertEqual(p["resources"]["all"]["energy_j"]["missing"],2)
                    self.assertIsNone(p["quality"]["A"]["overall"]["macro_f1"])
                    self.assertEqual(p["missing_classes"],["bruteforce","web"])
                    self.assertFalse((out/"pairs20.json").exists())
                    self.assertEqual(result["sample"]["slot"],"02B")
                else:
                    self.assertEqual(result["audit"]["reports"],20)
                    self.assertEqual(result["primary"]["sensitivity20"]["n"],20)
                    self.assertEqual(read(out/"pairs20.json"),result["primary"]["sensitivity20"])
                self.assertTrue((out/"sample/incident.md").exists())
                self.assertTrue((out/"disagreement.svg").read_text().startswith("<svg"))
                with (out/cli.WORK).open(encoding="utf-8-sig",newline="") as f:
                    records = list(csv.DictReader(f))
                for row in records:
                    row.update(supported=1,contradicted=0,insufficient_support=0)
                (out/cli.WORK).write_bytes(audit.sheet(records))
                cli.reviewed(out)
                cli.score(out,small)
                self.assertEqual(call.call_count,1)
                final = read(next((out/"audits").glob("*/result.json")))
                if small:
                    self.assertEqual(read(out/"matched3.json"),p["matched"])
                    self.assertEqual(len(read(out/"resource-log.json")),10)
                    self.assertEqual(p["resources"]["all"]["energy_j"]["n"],3)
                    for name in ("incident.md","assessment.json","trace.jsonl","claims.json",
                                 "resources.json","validation.json"):
                        self.assertTrue((out/"sample"/name).is_file())
                    review = (out/cli.WORK).read_bytes()
                    self.assertEqual(final["worksheet_sha256"],sha(review))
                    self.assertEqual((out/"audits"/sha(review)[:24]/"worksheet.csv").read_bytes(),review)
                    self.assertEqual(final["source"],sha((out/"SUCCESS").read_bytes()))
                    self.assertEqual(final["audit"],audit.aggregate(
                        (out/"audit-template.csv").read_bytes(),review,read(out/"private-key.json")))
                    self.assertEqual(final["audit"]["A"]["available_report_rate"],0)
                    self.assertIsNone(final["audit"]["A"]["unsupported_claim_rate"])
                    self.assertIn("unresolved",final["contrasts"]["primary"]["h2"])
                else:
                    self.assertIn("observed criteria met",final["contrasts"]["primary"]["h2"])
                (out/"sample/incident.md").write_text("tamper")
                with self.assertRaises(ValueError):
                    cli.verify(out)
