"""Stage 14 uses only temporary receipts, synthetic tools and canned transport fixtures."""
from unittest.mock import patch
import unittest

from benchmark.record import files
from detector.predict import digest
from diagnostic import __main__ as cli, control, compare
from evidence.knowledge import fingerprint
from heldout.storage import encode, read
from local_llm import adapter, config
from pilot import trial
import test_pilot


class RemovalTests(unittest.TestCase):
    def setUp(self):
        self.fx = test_pilot.PilotTests()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.root = self.fx.root
        self.out,self.batch = self.root/"diagnostic",self.root/"standard"
        self.batch.mkdir()
        self.row = dict(self.fx.row,record_id="a"*32)
        d,i,e,r,f = self.fx.steps
        self.full = [d,i,r,e,f]
        self.outage = [d,i,r,e,e]
        self.tools = []
        def tool(name,args,case,timeout):
            self.tools.append(name)
            meter = test_pilot.FakeMonitor()
            meter.begin()
            return meter.tool(name,args,case,timeout)
        self.enterContext(patch.object(cli,"run_tool",side_effect=tool))

    def standard(self,steps=None):
        # Only one complete control. The other slots carry no trace or classification.
        rows = [self.row]+[dict(self.row,record_id=f"{k+1:032x}") for k in range(39)]
        jobs = control.binding.schedule(rows)
        task = jobs[1]
        plan = dict(schedule=jobs,limits=dict(cli_fixture=True),rf_id=config.RF,freeze_id=config.FREEZE,
                    calibration_sha256="fixture",policy_version="fixture",model={})
        self.enterContext(patch.object(control.binding,"binding",return_value=(
            plan,{r["record_id"]:r for r in rows})))
        mid = fingerprint(plan)
        folder = self.batch/"slots"/task["slot"]
        folder.mkdir(parents=True)
        with patch.object(adapter,"request",side_effect=self.fx.replies(steps or self.full)):
            trial.measured(folder,self.row,"B",mid,test_pilot.FakeMonitor())
        (folder/"SUCCESS").write_bytes(encode(dict(manifest=mid,task=task,files=files(folder))))
        items = [dict(**j,directory="slots/"+j["slot"],status="incomplete") for j in jobs]
        items[1].update(status="complete",all_tools=True,structural_pass=True)
        (self.batch/"attempts.jsonl").write_text("".join(adapter.encode(r)+"\n" for r in items))
        summary = dict(design_id=control.binding.ID,benchmark_id=mid,slots=80,pairs=40,
                       policies={p:dict(assigned=40) for p in "AB"})
        (self.batch/"summary.json").write_bytes(encode(summary))
        (self.batch/"summary.md").write_text("fixture")
        (self.batch/"manifest.json").write_bytes(encode(plan))
        (self.batch/"SUCCESS").write_bytes(encode(dict(benchmark_id=mid,files=files(self.batch))))
        return control.prepare(self.batch)

    def test_active_batch_is_untouched(self):
        with patch.object(control.binding,"binding",side_effect=AssertionError):
            with self.assertRaises(SystemExit):
                control.prepare(self.batch)
        self.assertEqual(list(self.batch.iterdir()),[])

    def test_reduced_control_with_no_batch_receipt(self):
        self.standard()
        plan,cases = control.binding.binding()
        rows = trial.records(self.batch/"attempts.jsonl")[:10]
        with patch("reduced.verify",return_value=(plan,cases,rows)):
            manifest,case,folder = control.prepare_reduced(self.batch)
        self.assertEqual(case,self.row)
        self.assertEqual(folder.name,"01B")
        self.assertIsNone(manifest["benchmark_receipt"])
        self.assertEqual(manifest["scope"],"curtailed")

    def test_control_outage_and_offline_replay(self):
        manifest,row,folder = self.standard()
        old = files(self.batch)
        self.assertTrue(manifest["explanation_last"])
        with patch.object(adapter,"request",side_effect=self.fx.replies(self.outage)):
            cli.capture(self.out,manifest,row)
        self.assertEqual(self.tools,["detect","inspect","retrieve"])
        cli.finish(self.out,manifest,row,folder,False)
        cli.finish(self.out,manifest,row,folder,True)
        result = read(self.out/"comparison.json")
        self.assertEqual(result["comparison"],"MATCHED")
        model = result["model_observations"]
        self.assertEqual(model["retries"],1)
        self.assertTrue(model["feedback_shown"] and model["retry_proposed"])
        self.assertEqual(model["post_failure_model_calls"][0]["choices"],["explain"])
        self.assertTrue(result["decision_changed"] and result["detector_matched"])
        self.assertEqual(result["diagnostic"]["status"],"incomplete")
        self.assertEqual(result["diagnostic"]["pending"],["explain"])
        self.assertTrue(result["diagnostic"]["alternatives"])
        self.assertNotEqual(result["control"]["investigation_id"],result["diagnostic"]["investigation_id"])
        self.assertEqual(old,files(self.batch))
        with self.assertRaises(FileExistsError):
            cli.capture(self.out,manifest,row)
        (self.out/"claims.json").write_text("[]")
        with self.assertRaises(ValueError):
            cli.finish(self.out,manifest,row,folder,True)

    def test_early_failure_and_changed_evidence_are_disclosed(self):
        self.fx.fx.votes(True)
        manifest,row,folder = self.standard(self.fx.steps[:-1])
        with patch.object(adapter,"request",side_effect=self.fx.replies(
                [self.fx.steps[0],self.fx.steps[2],self.fx.steps[2]])):
            cli.capture(self.out,manifest,row)
        _,result = compare.compare(folder,self.out,row,manifest)
        self.assertEqual(result["comparison"],"CONFOUNDED")
        self.assertEqual(result["control_disagreement"],.8)
        self.assertFalse(result["same_non_explanation_evidence"]["retrieve"])

    def test_no_trigger_is_inconclusive(self):
        manifest,row,folder = self.standard()
        with patch.object(adapter,"request",side_effect=TimeoutError()):
            cli.capture(self.out,manifest,row)
        _,result = compare.compare(folder,self.out,row,manifest)
        self.assertEqual(result["comparison"],"INCONCLUSIVE")
        self.assertFalse(result["detector_matched"])

    def test_reject_stale_citations_false_claims_and_cache(self):
        for kind in ("attribution","inference"):
            record = dict(kind=kind,evidence_ids=["EXP-old"] if kind=="inference" else [],passage_ids=[])
            with self.assertRaises(ValueError):
                compare.verify_references(dict(findings=[record],citations=[]),{})
        with patch.object(compare,"pairs",return_value=[(dict(name="explain",cache_origin="stale"),{})]):
            with self.assertRaises(ValueError):
                compare.behaviour(self.out)

    def test_altered_control_rejected(self):
        _,_,folder = self.standard()
        (folder/"assessment.json").write_text("{}")
        with self.assertRaises(ValueError):
            control.prepare(self.batch)
