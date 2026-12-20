"""Stage 07 fixtures only. No sklearn fitting, saved models, real cases or production index."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
from itertools import combinations
import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np

from detector.preprocessing import CLASSES, FEATURES, Columns
from evidence import tools, knowledge as kb
from evidence.__main__ import dispatch, unique
from evidence.treeshap import explain_forest, tree_attribution


def case():
    return dict.fromkeys(FEATURES, "0") | dict(record_id="a"*32, proto="tcp", conn_state="SF",
                                               duration="0.4", src_bytes="90", dst_bytes="-")


def tiny_tree():
    # Feature 0 repeats on one path. Covers at all internal nodes equal their child totals.
    t = SimpleNamespace(max_depth=3, n_leaves=5,
        weighted_n_node_samples=np.array([20., 12., 8., 5., 7., 3., 5., 2., 3.]),
        children_left=[1,3,5,7,-1,-1,-1,-1,-1], children_right=[2,4,6,8,-1,-1,-1,-1,-1],
        feature=[0,0,1,2,-2,-2,-2,-2,-2], threshold=[1.5,.5,.5,.5,0,0,0,0,0])
    p = np.array([0., 0., 0., 0., .1, .2, .8, .3, .9])
    for n in (3, 2, 1, 0):
        p[n] = sum(p[j]*t.weighted_n_node_samples[j] for j in (t.children_left[n],t.children_right[n])) / t.weighted_n_node_samples[n]
    t.value = np.array([[[1-v,v,0.,0.,0.]] for v in p])
    return t


def exhaustive(t, x, known, node=0):
    j = t.feature[node]
    if j < 0:
        return t.value[node,0,1]
    a, b = t.children_left[node], t.children_right[node]
    if j in known:
        return exhaustive(t, x, known, a if x[j] <= t.threshold[node] else b)
    return sum(exhaustive(t, x, known, k)*t.weighted_n_node_samples[k]
               for k in (a,b))/t.weighted_n_node_samples[node]


def fixtures():
    return [dict(id=f"fixture-{i}", topic=c, publisher="Fixture only", title=f"Fixture {c}",
                 url=f"https://csrc.nist.gov/fixture/{i}", locator="Synthetic test", checked="2026-12-21",
                 excerpt="synthetic text "+c, keywords="test", limitation="no real evidence",
                 review=dict(fields=["proto"], indicator="synthetic", alternative="fixture",
                             corroboration="fixture missing evidence"))
            for i,c in enumerate(CLASSES)]


class EvidenceTests(unittest.TestCase):
    def test_path_shap_matches_all_coalitions_and_repeated_feature(self):
        t = tiny_tree()
        for x in ([0,1,0],[0,0,1],[1,0,0],[2,1,1],[2,0,0]):
            base, phi, actual = tree_attribution(t, x, 1)
            self.assertAlmostEqual(base, exhaustive(t,x,set()))
            self.assertAlmostEqual(actual, exhaustive(t,x,{0,1,2}))
            for i in range(3):
                exact = 0.
                for size in range(3):
                    for subset in combinations(sorted({0,1,2}-{i}), size):
                        change = exhaustive(t,x,set(subset)|{i}) - exhaustive(t,x,set(subset))
                        exact += change/(3*math.comb(2,size))
                self.assertAlmostEqual(phi[i], exact, places=12)
            self.assertAlmostEqual(base+sum(phi),actual)

    def test_encoded_class_order_and_float32_threshold(self):
        t = tiny_tree()
        tree = SimpleNamespace(tree_=t, classes_=[1,2,0,3,4])
        forest = SimpleNamespace(n_features_in_=3, classes_=[2,3,4,0,1], estimators_=[tree,tree])
        base, phi = explain_forest(forest,[.500000001,0,1],4,.9)
        self.assertAlmostEqual(base+sum(phi),.9)
        with self.assertRaises(ValueError):
            explain_forest(forest,[0,0,1],4,.6)
        t.value[0,0,:2] = [.5,.5]
        with self.assertRaises(ValueError):
            explain_forest(forest,[0,0,1],4,.9)

    def test_raw_and_grouped_explanation_identity(self):
        row = case()
        fitted = Columns()
        for name in ("tcp","udp"):
            fitted.add([0.]*12+[name,"SF"])
        prep = fitted.preprocessing()
        manifest = dict(feature_names=[e["name"] for e in prep["output_features"]], class_order=list(CLASSES))
        t = tiny_tree()
        t.feature[0] = 12
        t.threshold[0] = .5
        forest = SimpleNamespace(n_features_in_=len(manifest["feature_names"]), classes_=list(range(5)),
                                 estimators_=[SimpleNamespace(tree_=t,classes_=list(range(5)))])
        detector = (forest, manifest, prep, {})
        raw = dict(record_id=row["record_id"], freeze_id=tools.FREEZE_ID, model_id=tools.APPROVED,
                   preliminary_class=CLASSES[1], class_scores=dict(zip(CLASSES,[.2,.8,0.,0.,0.])),
                   calibrated_attack_score=.99)
        with patch.object(tools,"_release",return_value=(detector,{},tools.FREEZE_ID)), \
             patch.object(tools,"predict_frozen",return_value=raw):
            result = tools.explain_prediction(row)
            self.assertEqual(result["detector_evidence_id"],tools.run_detector(row)["evidence_id"])
            self.assertEqual(result["target_class"], CLASSES[1])
            self.assertAlmostEqual(result["reconstructed_score"], .8)
            self.assertEqual(len(result["sums_by_input"]),14)
            self.assertTrue(next(s for s in result["sums_by_input"] if s["feature"]=="dst_bytes")["imputed"])
            self.assertTrue(any(x["source"]=="proto" and x["contribution"] != 0
                                for x in result["transformed_contributions"]))
            json.dumps(result, allow_nan=False)

    def test_protocol_reference_and_missing_value(self):
        col = Columns()
        col.add([0.]*12+["tcp","SF"])
        group = col.reference()
        ref = dict(reference_id="fixture", population="fixture",
                   by_protocol={"tcp":deepcopy(group)}, protocol_support={"tcp":100,"udp":9},
                   minimum_protocol_rows=100)
        ref["global"] = group
        with patch.object(tools,"_reference",return_value=ref):
            result = tools.inspect_traffic(case())
            self.assertEqual(result["observations"]["src_bytes"]["comparison"]["status"], "above p95")
            self.assertEqual(result["observations"]["dst_bytes"]["comparison"]["status"], "missing")
            self.assertEqual(result["observations"]["proto"]["reference_scope"],"global")
            self.assertEqual(result["observations"]["conn_state"]["comparison"]["benign_frequency"],1.)
            for name, reason in [("udp","sparse"),("sctp","unseen"),("-","missing")]:
                out = tools.inspect_traffic(dict(case(),proto=name), fields=["duration"], detail="full")
                self.assertEqual(out["global_fallback_reason"],reason+" protocol")
                self.assertEqual(list(out["observations"]),["duration"])
            self.assertEqual(tools.inspect_traffic(case()),result)
            self.assertNotEqual(result["evidence_id"],
                                tools.inspect_traffic(dict(case(),record_id="b"*32))["evidence_id"])

    def test_reject_label_target_path_or_invalid_values(self):
        for v in [dict(target="web"),dict(group_id="7"),dict(duration="inf"),dict(record_id="../case"),
                  dict(proto="tcp\nlabel"),dict(duration=True)]:
            with self.assertRaises(ValueError):
                dispatch("detect",dict(observation=dict(case(),**v)))
        for cmd, args in (("retrieve",{"query":"q","index_run":"other"}),("inspect",{"fields":["uid"]}),
                          ("explain",{"target":"benign"}),("detect",{"path":"file"})):
            with self.assertRaises(ValueError):
                dispatch(cmd,dict(observation=case(), arguments=args))
        with self.assertRaises(ValueError):
            json.loads('{"name":0,"name":1}', object_pairs_hook=unique)

    def test_local_index_integrity_and_retrieval(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()):
            home = Path(tmp)
            source = home/"fixture.json"
            kb.write(source,fixtures())
            with patch.object(kb,"BASE",home), patch.object(kb,"SOURCES",source), \
                 patch.object(kb,"ATTACK_IDS",set()):
                kb.build("fixture")
                index = kb.load_index("fixture")
                with self.assertRaises(ValueError):
                    kb.build("fixture")
                with patch.object(tools,"_index",return_value=index):
                    result = dispatch("retrieve",dict(observation=case(),arguments={"query":"probe"}))
                    hit = result["passages"][0]
                    self.assertEqual(hit["excerpt"],"synthetic text probe")
                    self.assertEqual(hit["source_id"],"fixture-2")
                    self.assertEqual(hit["passage_id"],kb.search(index,"PROBE")[0]["passage_id"])
                    self.assertEqual(tools.retrieve_knowledge(case(),query="absent")["status"],"no_match")
                (home/"fixture/index.json").write_text("{}",encoding="utf-8")
                with self.assertRaises(ValueError):
                    kb.load_index("fixture")

    def test_no_invalid_corpus_or_query(self):
        for bad in (fixtures()[:-1], fixtures()+fixtures(), [dict(d,url="file:///local") for d in fixtures()]):
            with self.assertRaises(ValueError):
                kb.compile_index(bad)
        for q,k in (("",1),("query",0),("query",True),("q"*201,2)):
            with self.assertRaises(ValueError):
                kb.search(kb.compile_index(fixtures()),q,k)

    def test_reviewed_metadata_and_old_citations(self):
        docs = kb.reviewed_sources()
        self.assertEqual(len(docs),22)
        old = [kb.passage_id(d) for d in docs if "attack" not in d and d["id"] != "rfc9293"]
        self.assertEqual(len(old),14)
        self.assertEqual(kb.fingerprint(sorted(old)),
                         "86aa08ce7329dda1c501610f7bb373b6af293af5353c10282a2899d64685b962")
        entries = {d["attack"]["technique"]: d for d in docs if "attack" in d}
        self.assertEqual(set(entries), {"T1498","T1498.001","T1046","T1595","T1110","T1190","T1499.002"})
        self.assertIn("DET0376",entries["T1046"]["url"])
        for d in entries.values():
            self.assertIn("https://attack.mitre.org/", d["url"])
            self.assertTrue(d["review"]["alternative"] and d["review"]["corroboration"])
        with patch.object(kb,"read",return_value=[d for d in docs if d["id"]!="mitre-t1110"]):
            with self.assertRaises(ValueError):
                kb.reviewed_sources()

    def test_technique_queries_editorial_separation_and_case_isolation(self):
        # Miniature temporary corpus only. Never build or query the production index here.
        docs = fixtures()+[d for d in kb.read(kb.SOURCES) if d["id"] in
                           ("mitre-t1498","mitre-t1498-001","mitre-t1046")]
        index = kb.compile_index(docs)
        self.assertEqual(kb.manifest_for(index)["attack_ids"],["T1046","T1498","T1498.001"])
        for tid in ("T1046","T1498","T1498.001"):
            hits = kb.search(index,tid)
            self.assertEqual([h["attack"]["technique"] for h in hits], [tid])
            self.assertTrue(hits[0]["analyst_review"]["fields"])
            self.assertFalse({"target","topic","attack_type","group_id","keywords"} & hits[0].keys())
        with patch.object(tools, "_index",return_value=index):
            first = tools.retrieve_knowledge(case(),query="ICMP")
            other = tools.retrieve_knowledge(dict(case(), record_id="d"*32, proto="udp"),query="ICMP")
            self.assertEqual(first["passages"],other["passages"])
            self.assertNotEqual(first["evidence_id"],other["evidence_id"])
            self.assertEqual(first["passages"][0]["attack"]["technique"],"T1498.001")
        modified = deepcopy(docs[-1])
        modified["review"]["alternative"] = "another possible explanation"
        self.assertEqual(kb.passage_id(docs[-1]), kb.passage_id(modified))
        modified["excerpt"] += " changed"
        self.assertNotEqual(kb.passage_id(docs[-1]), kb.passage_id(modified))

    def test_reject_mislabelled_sources_and_hidden_fields(self):
        original = next(d for d in kb.read(kb.SOURCES) if d["id"] == "mitre-t1110")
        for altered in (dict(original, url="https://attack.mitre.org/techniques/T1190/"),
                        dict(original, url="https://attack.mitre.org.invalid/techniques/T1110/"),
                        dict(original, review=dict(original["review"],fields=["attack_type"])),
                        dict(original, review=dict(original["review"],fields=["target"])),
                        dict(original, attack=dict(original["attack"],case_label="private"))):
            with self.assertRaises(ValueError):
                kb.validate(fixtures()+[altered])
