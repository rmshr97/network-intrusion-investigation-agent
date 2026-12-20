"""Offline paired-policy, restart and measurement fixtures. No subprocess or server."""
import json
import os
import unittest
from unittest.mock import patch

from agent.controller import LIMITS
from evidence import knowledge as kb
from evidence.__main__ import dispatch
from local_llm import adapter
from pilot import __main__ as app, policies, trial
from pilot.meter import Monitor
from pilot.summary import compare
import test_agent as base
from test_local_llm import reply


class Clock:
    def __init__(self):
        self.t = 0.

    def __call__(self):
        self.t += .01
        return round(self.t,5)


class FakeMonitor(Monitor):
    def __init__(self,server=123):
        super().__init__(server,Clock(),lambda pid: {123:100,345:30}.get(pid,10))

    def begin(self):
        self.start = self.clock()
        self.sample()

    def finish(self):
        self.sample()
        return self.metrics(self.clock()-self.start)

    def tool(self,name,args,row,timeout):
        self.child = 345
        self.sample()
        self.child = None
        return dispatch(name,dict(observation=row,arguments=args))


class PilotTests(unittest.TestCase):
    def setUp(self):
        self.fx = base.InvestigationTests()
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.row,self.root = self.fx.row,self.fx.root
        self.home = self.root/"pilot"
        self.home.mkdir()
        self.steps = [base.DETECT,base.DOS,base.EXPLAIN,base.retrieve("T1498.001 direct flood"),base.FINISH]

    def replies(self,steps):
        return [reply(dict(o,reason=policies.PURPOSE[o["action"]])) for o in steps]

    def runone(self,policy,steps=None):
        path = self.home/policy
        path.mkdir()
        with patch.object(adapter,"request",side_effect=self.replies(steps or self.steps)) as send:
            trial.measured(path,self.row,policy,"fixture",FakeMonitor())
            self.assertEqual(send.call_count,len(steps or self.steps))
        return path,trial.observation(path)

    def test_two_views_same_evidence_and_actual_inputs_logged(self):
        a,ra = self.runone("A")
        b,rb = self.runone("B")
        self.assertEqual(ra["tool_calls"],4)
        self.assertEqual((ra["model_calls"],rb["model_calls"]),(5,5))
        self.assertEqual(ra["peak_bytes"],140)
        self.assertIsNone(ra["energy_j"])
        for f in (a,b):
            self.assertGreater(kb.read(f/"resources.json")["seconds"],kb.read(f/"summary.json")["investigation_seconds"])
        x,y = [trial.records(f/"trace.jsonl") for f in (a,b)]
        def evidence(events):
            return [e["outcome"]["result"] for e in events if e.get("evidence_ids")]
        self.assertEqual(evidence(x),evidence(y))
        self.assertEqual(len(evidence(y)[2]["sums_by_input"]),14)
        def last_view(events):
            payload = events[-3]["arguments"]
            self.assertNotIn("diagnostic_tree_disagreement",json.dumps(payload))
            return json.loads(payload["messages"][1]["content"])["state"]
        self.assertEqual(len(last_view(x)["raw_score_attribution"]["effects"]),14)
        self.assertLessEqual(len(last_view(y)["signed_raw_score_effects"]),2)
        self.assertNotIn("questions",last_view(x))
        self.assertIn("questions",last_view(y))
        self.assertEqual(last_view(x)["detector"],last_view(y)["detector"])
        self.assertEqual(ra["additional_count"],0)
        self.assertTrue(ra["all_tools"] and rb["all_tools"])
        self.assertEqual(ra["decision"],rb["decision"])
        with self.assertRaises(ValueError):
            trial.review(a,self.row,"B","fixture")

    def test_optional_requested_obtained_and_revised(self):
        steps = [self.steps[3],base.inspect("src_pkts"),base.DETECT,base.EXPLAIN,
                 base.inspect("dst_pkts","src_ip_bytes","dst_ip_bytes"),base.FINISH]
        for p in "AB":
            _,row = self.runone(p,steps)
            self.assertEqual((row["additional_count"],row["optional_obtained"],row["optional_revised"]),(1,1,1))
            self.assertTrue(row["opportunity"])

    def test_unanimous_low_volume_abstains(self):
        self.row.update(src_pkts="2",src_ip_bytes="1")
        for p in "AB":
            path,row = self.runone(p,self.steps[:-1])
            self.assertEqual(row["decision"],"insufficient_evidence")
            s = kb.read(path/"summary.json")
            self.assertIn("src_pkts",s["state"]["contradictions"])
            self.assertIn("failed connection",s["state"]["alternatives"][0])
            self.assertFalse(s["additional_requested"])

    def test_high_disagreement_can_stop_with_sufficient_evidence(self):
        self.fx.votes(True)
        self.row.update(src_pkts="4",dst_pkts="3",src_bytes="5",dst_bytes="1")
        steps = [base.inspect(*base.NEEDS["benign"]),base.DETECT,
                 base.retrieve("ordinary traffic false positive"),base.EXPLAIN,base.FINISH]
        for p in "AB":
            out,row = self.runone(p,steps)
            self.assertEqual(kb.read(out/"assessment.json")["detector"]["diagnostic_tree_disagreement"],.8)
            self.assertEqual(row["decision"],"benign")
            self.assertFalse(row["additional_requested"])

    def test_missing_or_extreme_disagreement_does_not_change_requests(self):
        p,_ = self.runone("B")
        det = trial.records(p/"trace.jsonl")[4]["outcome"]["result"]
        for policy in "AB":
            from agent.state import monitor
            state = monitor(self.row,[("detect",det)])
            def build():
                return policies.prompt(policy,self.row,state,LIMITS,"")
            start = build()
            state["detector"]["diagnostic_tree_disagreement"] = .8
            self.assertEqual(start,build())
            del state["detector"]["diagnostic_tree_disagreement"]
            self.assertEqual(start,build())

    def test_no_case_score_queries_or_invented_thresholds(self):
        for p in "AB":
            steps = [reply(dict(base.DETECT,reason="Above a threshold")),
                     reply(dict(base.retrieve("what is the RF score"),reason=policies.PURPOSE["retrieve"]))]
            out = self.home/p
            out.mkdir()
            with patch.object(adapter,"request",side_effect=steps):
                trial.measured(out,self.row,p,"fixture",FakeMonitor())
            row = trial.observation(out)
            self.assertEqual((row["failures"],row["status"],row["tool_calls"]),(2,"incomplete",0))
            self.assertFalse(row["additional_requested"])

    def test_incomplete_memory_keeps_null_and_partial_totals(self):
        m = FakeMonitor(None)
        m.begin()
        s = m.finish()
        self.assertIsNone(s["peak_bytes"])
        self.assertEqual(s["driver_peak"],10)
        self.assertEqual(s["incomplete_samples"],2)

    def test_schedule_checkpoints_replay_and_aggregation(self):
        selected = {k*32:dict(self.row,record_id=k*32) for k in "abc"}
        plan = dict(schedule=app.schedule(list(selected)))
        mid = kb.fingerprint(plan)
        env = dict(server_pid=123,power_scheme="test",ac="plugged in",driver_pid=os.getpid())
        session = dict(env,id="test")
        root = self.home/"sessions"/"test"
        root.mkdir(parents=True)
        kb.write(root/"environment.json",env)
        kb.write(root/"warmup.json",{})
        kb.write(self.home/"manifest.json",plan)
        truth = dict(zip(selected,["benign","denial_of_service","probe"],strict=True))
        with patch.object(app,"environment",return_value=env),patch.object(app,"Monitor",FakeMonitor), \
             patch.object(app,"evaluator",return_value=truth), \
             patch.object(adapter,"request",side_effect=self.replies(self.steps)*8) as send:
            for index,task in enumerate(plan["schedule"]):
                folder = self.home/task["slot"]
                args = (folder,task,selected[task["case_id"]],mid,session)
                if index==0:
                    with patch.object(app,"measured",side_effect=InterruptedError()):
                        with self.assertRaises(InterruptedError):
                            app.attempt(*args)
                    self.assertFalse((folder/"SUCCESS").exists())
                out = app.attempt(*args)
                self.assertEqual(app.attempt(*args),out)
            self.assertEqual(send.call_count,40)
            app.finish(self.home,plan,selected,False)
            app.finish(self.home,plan,selected,True)
            rows,s = app.collect(self.home,plan,selected,False)
            self.assertEqual([p["order"] for p in s["pairs"]],["AB","BA","AB","BA"])
            self.assertEqual((s["primary_pairs"],s["all_pairs"]),(3,4))
            self.assertIsNone(s["policies"]["A"]["quality"]["macro_f1"])
            self.assertEqual(s["policies"]["A"]["quality"]["benign_fpr"],1.)
            self.assertEqual(s["policies"]["B"]["allocation"]["error"]["n"],2)
            self.assertEqual(s["delta_first"]["seconds"]["mean"],0.)
            rows[1]["seconds"] += 3
            rows[1]["tokens"] = None
            rows[1]["session"] = "restart"
            changed = compare(rows,truth)
            self.assertEqual(changed["delta_first"]["seconds"]["mean"],1.)
            self.assertEqual(changed["delta_first"]["tokens"]["n"],2)
            self.assertFalse(changed["pairs"][0]["same_power"])
            (out/"resources.json").write_text("{}",encoding="utf-8")
            with self.assertRaises(ValueError):
                app.attempt(*args)
