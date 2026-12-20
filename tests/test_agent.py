"""Stage 10 regression tests. Hand-written trees and replies only, with no process or network."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from agent import grounding, trace
from agent.controller import LIMITS
from agent.state import NEEDS
from detector.preprocessing import Columns
from evidence import knowledge as kb, tools
from evidence.__main__ import dispatch
from local_llm import adapter, config as cfg
from test_evidence import case, fixtures, tiny_tree
from test_local_llm import action, reply
from test_tool_check import synthetic_release


def inspect(*fields):
    return action(fields=list(fields),detail="summary")


def retrieve(q="T1498.001"):
    return action("retrieve",query=q,limit=1)


DETECT,EXPLAIN,FINISH = (action(k) for k in ("detect","explain","finish"))
DOS = inspect(*NEEDS["denial_of_service"])


class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stdout(StringIO()))
        self.root = Path(self.enterContext(TemporaryDirectory()))
        self.path = self.root/"trial"
        self.row = dict(case(),src_pkts="90",src_ip_bytes="500",dst_bytes="1")
        release = synthetic_release()
        self.forest,_,prep,ref = release[0]
        col = Columns()
        for _ in range(100):
            col.add([0.,5.,1.,4.,3.,8.,7.,0.,0.,0.,0.,0.,"tcp","SF"])
        ref.update(protocol_support={"tcp":100},by_protocol={"tcp":col.reference()})
        ref["global"] = col.reference()
        self.votes(False)
        docs = fixtures()+[s for s in kb.reviewed_sources() if s["id"] in
                           ("mitre-t1498-001","nist-false-positive","mitre-t1046")]
        index = kb.compile_index(docs)
        self.enterContext(patch.object(cfg,"INDEX","kb-"+kb.fingerprint(index)[:24]))
        self.enterContext(patch.object(tools,"_index",return_value=index))
        self.enterContext(patch.object(tools,"_reference",return_value=ref))
        self.enterContext(patch.object(tools,"_release",return_value=release))
        self.enterContext(patch.object(grounding,"assets",return_value=(ref,prep,release[1])))
        self.enterContext(patch.object(trace,"identity",return_value={"synthetic":True}))
        self.sent = []

    def votes(self,split):
        trees = []
        for i in range(5):
            t = tiny_tree()
            dist = [.1,.9,0,0,0]
            if split:
                dist = [.1975]*5
                dist[i] = .21
                if i==0:
                    dist = [.9,.025,.025,.025,.025]
            t.value[:,:,:] = dist
            trees += [SimpleNamespace(tree_=t,classes_=range(5),predict_proba=lambda x,t=t:t.value[8])]*10
        self.forest.estimators_ = trees

    def run_case(self,steps,limits=None,fail=None):
        def tool(name,args,row,timeout):
            if name==fail:
                raise RuntimeError("failure fixture")
            return dispatch(name,dict(observation=row,arguments=args))
        def send(path,data,timeout):
            self.sent.append(data)
            index = len(self.sent)-1
            item = steps[index]
            if isinstance(item,Exception):
                raise item
            return reply(item)
        with patch.object(adapter,"request",side_effect=send):
            result = trace.execute(self.path,self.row,tool=tool,limits=limits)
        if limits is None:
            self.assertEqual(result,trace.verify(self.path))
        return kb.read(self.path/"summary.json"),kb.read(self.path/"assessment.json")

    def events(self):
        return [json.loads(x) for x in (self.path/"trace.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_selects_order_and_targeted_expansion(self):
        summary,a = self.run_case([retrieve(),inspect("src_pkts"),DETECT,EXPLAIN,
                                  inspect("dst_pkts","src_ip_bytes","dst_ip_bytes"),FINISH])
        self.assertEqual(a["decision"],"attack")
        self.assertEqual(summary["status"],"complete")
        self.assertEqual(summary["additional_count"],1)
        extra = summary["additional_requests"][0]
        self.assertTrue(extra["question"] and extra["trigger"] and extra["obtained"] and extra["revised"])
        self.assertEqual(summary["tool_attempts"],5)
        self.assertEqual(summary["model_calls"],6)
        self.assertEqual(self.events()[3]["name"],"retrieve")
        self.assertNotIn("diagnostic_tree_disagreement",json.dumps(self.sent))
        self.assertNotIn("correct",json.dumps([json.loads(x["messages"][1]["content"])["preview"] for x in self.sent]))
        self.assertFalse({"group_id","scenario","attack_type","target"} & set(self.events()[0]["case"]))
        self.assertTrue(a["citations"])
        with self.assertRaises(FileExistsError):
            trace.execute(self.path,self.row)

    def test_unanimous_but_contradicted(self):
        self.row.update(src_pkts="4",dst_pkts="3",src_ip_bytes="8",dst_ip_bytes="7")
        summary,a = self.run_case([DETECT,EXPLAIN,DOS,retrieve()])
        self.assertEqual(a["detector"]["diagnostic_tree_disagreement"],0.)
        self.assertTrue(summary["state"]["contradictions"])
        self.assertEqual((a["status"],a["decision"]),("complete","insufficient_evidence"))

    def test_five_way_vote_split_with_sufficient_ordinary_traffic(self):
        self.votes(True)
        self.row.update(src_pkts="4",dst_pkts="3",src_bytes="5",dst_bytes="1")
        summary,a = self.run_case([inspect(*NEEDS["benign"]),DETECT,retrieve("false positive"),EXPLAIN,FINISH])
        self.assertEqual(a["detector"]["diagnostic_tree_disagreement"],.8)
        self.assertEqual(a["decision"],"benign")
        self.assertFalse(summary["additional_requested"])
        self.assertGreater(a["detector"]["same_rf_binary"]["supplementary_sigmoid"],.5)

    def test_missing_data_and_abstain(self):
        self.row["src_pkts"]="-"
        summary,a = self.run_case([DOS,DETECT,retrieve(),EXPLAIN])
        self.assertEqual(a["decision"],"insufficient_evidence")
        self.assertIn("src_pkts",summary["state"]["missing"])
        self.assertFalse(summary["additional_requested"])

    def test_cache_and_no_cross_run_reuse(self):
        steps = [DETECT,DOS,EXPLAIN,retrieve("T1046"),retrieve("T1046"),retrieve(),FINISH]
        s,_ = self.run_case(steps)
        self.assertEqual((s["cache_hits"],s["additional_count"]),(1,1))
        self.assertEqual(s["decision"],"attack")
        events = self.events()
        cached = next(e for e in events if e.get("cache_origin"))
        self.path = self.root/"second"
        self.sent = []
        other,_ = self.run_case([DETECT,DOS,EXPLAIN,retrieve(),FINISH])
        self.assertNotEqual(other["investigation_id"],s["investigation_id"])
        self.assertEqual(other["cache_hits"],0)
        self.path = self.root/"trial"
        cached["cache_origin"] = other["investigation_id"]+"-002"
        self.reject_trace(events)

    def reject_trace(self,events):
        (self.path/"trace.jsonl").write_text("".join(json.dumps(e)+"\n" for e in events),encoding="utf-8")
        with self.assertRaises((ValueError,KeyError)):
            trace.replay(self.path)

    def test_failed_tool_and_bounded_retry(self):
        s,a = self.run_case([DETECT,DETECT],fail="detect")
        self.assertEqual((s["failures"],s["stop"]),(2,"retry limit"))
        self.assertEqual(a["status"],"incomplete")
        self.assertFalse(s["additional_requested"])
        self.assertEqual(self.events()[-3]["kind"],"retry")

    def test_no_match_mandatory_retry(self):
        s,_ = self.run_case([retrieve("zzzzzzzz"),retrieve(),DETECT,DOS,EXPLAIN,FINISH])
        self.assertEqual((s["failures"],s["additional_count"]),(1,0))
        self.assertEqual(s["status"],"complete")

    def test_optional_denial_and_repair_are_one_request(self):
        s,_ = self.run_case([DETECT,EXPLAIN,inspect("src_pkts"),retrieve(),inspect("proto"),
                             inspect("dst_pkts","src_ip_bytes","dst_ip_bytes"),FINISH])
        self.assertEqual(s["additional_count"],1)
        extra = s["additional_requests"][0]
        self.assertTrue(extra["denied"] and extra["obtained"] and extra["revised"])
        self.assertNotEqual(extra["call_id"],extra["repair_call_id"])

    def test_optional_request_denied_at_tool_budget(self):
        s,a = self.run_case([DETECT,EXPLAIN,inspect("src_pkts"),retrieve(),inspect("dst_pkts")],
                            limits=dict(LIMITS,tools=4))
        self.assertEqual(s["tool_attempts"],4)
        self.assertEqual(s["additional_count"],1)
        self.assertTrue(s["additional_requests"][0]["denied"])
        self.assertFalse(s["additional_requests"][0]["obtained"])
        self.assertEqual((a["decision"],a["status"]),("insufficient_evidence","complete"))

    def test_unrelated_expansion_is_declined_then_model_abstains(self):
        s,a = self.run_case([DETECT,EXPLAIN,DOS,retrieve("T1046"),retrieve("gardening"),action("insufficient")])
        self.assertEqual(s["tool_attempts"],4)
        self.assertTrue(s["additional_requests"][0]["denied"])
        self.assertEqual((a["decision"],a["status"]),("insufficient_evidence","complete"))

    def test_invalid_action_and_premature_completion(self):
        s,a = self.run_case([action("explain",target="probe"),FINISH])
        self.assertEqual((s["failures"],s["tool_attempts"]),(2,0))
        self.assertEqual((a["decision"],a["status"]),("insufficient_evidence","incomplete"))
        self.assertEqual(s["completion_tokens"],44)

    def test_unmetered_timeout_stops(self):
        s,_ = self.run_case([TimeoutError()])
        self.assertEqual((s["unmetered"],s["model_calls"]),(1,1))
        self.assertEqual(s["status"],"incomplete")

    def test_no_budget_no_calls(self):
        for key in ("tools","tokens","seconds","model_calls"):
            self.path = self.root/key
            s,_ = self.run_case([],limits={**LIMITS,key:0})
            self.assertEqual(s["status"],"incomplete")
            self.assertFalse(self.sent)

    def test_reject_foreign_evidence_numerical_tampering_and_fabricated_claim(self):
        self.run_case([DETECT,DOS,EXPLAIN,retrieve(),FINISH])
        self.clean = self.events()
        for key,val in (("record_id","b"*32),("calibrated_attack_score",.3)):
            events = json.loads(json.dumps(self.clean))
            det = events[4]["outcome"]["result"]
            det[key] = val
            body = dict(det)
            body.pop("evidence_id")
            det.update(tools.evidence("DET",self.row,body))
            self.reject_trace(events)
        (self.path/"trace.jsonl").write_text("".join(json.dumps(e)+"\n" for e in self.clean),encoding="utf-8")
        claims = kb.read(self.path/"claims.json")
        claims[0]["evidence_ids"]=["OBS-fabricated"]
        (self.path/"claims.json").write_text(json.dumps(claims),encoding="utf-8")
        with self.assertRaises(ValueError):
            trace.replay(self.path)
