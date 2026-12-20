"""Only tiny in-memory fixtures and doubles. Never train or validate a detector."""
from contextlib import closing, redirect_stdout
from io import StringIO
import json
import math
import sqlite3
import unittest

import numpy as np

from detector.prepare import keys
from detector.preprocessing import CLASSES, FEATURES, parse
from detector.reassess import diagnose, render, graph_stats, flow_flags, suspect_uid
from detector.train import configuration
from detector.weight_trial import compare_inputs


class ReviewTests(unittest.TestCase):
    def test_independent_replay_of_transitive_chain(self):
        with closing(sqlite3.connect(":memory:")) as db, redirect_stdout(StringIO()):
            db.execute("CREATE TABLE assigned(part,component,uid,signature,flow,target,original,subtype)")
            counts = dict.fromkeys(CLASSES, 1)
            for p in ("train", "validation"):
                for i, label in enumerate(CLASSES):
                    # Train chain: 0-1 UID / 1-2 identical vector / 2-3 tuple / 3-4 UID.
                    row = dict.fromkeys(FEATURES, "0")
                    row.update(duration=str([1, 2, 2, 4, 5][i] if p=="train" else 10+i),
                               uid=["a", "a", "b", "c", "c"][i] if p=="train" else f"v{i}",
                               src_ip="192.0.2.1", dst_ip="192.0.2.2",
                               src_port=[1,2,0,0,5][i] if p=="train" else i+30,
                               dst_port=80, proto="tcp", conn_state="SF")
                    uid, flow, _, sig = keys(row, parse(row))
                    db.execute("INSERT INTO assigned VALUES (?,?,?,?,?,?,?,?)",
                               (p, 9 if p=="train" else i, uid, sig, flow, label, label, str(i)))
            result = diagnose(db, {"train":dict(rows=5,groups=1,classes=counts),
                                   "validation":dict(rows=5,groups=5,classes=counts)})
        g = result["graph"]
        self.assertEqual(len(g["combinations"]), 7)
        self.assertEqual(g["combinations"]["uid"]["largest"], 2)
        self.assertEqual(g["combinations"]["uid+signature+flow"]["largest"], 5)
        self.assertEqual(g["key_reuse"]["flow"]["multiple_uid"], dict(keys=1,rows=2))
        self.assertEqual(g["suppress_flagged_links_only"]["zero_port"]["largest"], 3)
        self.assertEqual(g["loss_from_largest_on_removal"]["flow"], 2)
        self.assertEqual(result["distributions"]["all"]["duration"]["ks"], 1)
        self.assertEqual(result["distributions"]["all"]["proto"]["total_variation"], 0)
        self.assertIn("uid+signature+flow",render(result))
        json.dumps(result, allow_nan=False)

    def test_defaults_and_disconnected(self):
        self.assertTrue(suspect_uid("0000"))
        self.assertFalse(suspect_uid("C42"))
        self.assertEqual(flow_flags('[["0.0.0.0",1],["192.0.2.1",80],"tcp"]'), (True, False))
        self.assertEqual(graph_stats(np.arange(5))["singletons"], 5)

    def test_only_class_weight_changes(self):
        prep = {"class_weights": dict(zip(CLASSES,[4.,.33,2.,12.,.85]))}
        def config(mode):
            return json.loads(json.dumps(configuration(prep,50,15,2,42,mode)))
        baseline = dict.fromkeys(("versions","training_manifest_sha256","preparation_sha256",
                                  "preprocessing_id","benign_reference_id","class_order",
                                  "feature_names","training_classes","seed"), "same")
        baseline["configuration"] = config("inverse")
        self.assertIsNone(config("none")["class_weight"])
        self.assertEqual(config("sqrt")["class_weight"]["3"],math.sqrt(12.))
        for mode in ("none", "sqrt"):
            trial = dict(baseline,configuration=config(mode))
            compare_inputs(baseline,trial,mode)
            trial["configuration"]["n_estimators"] = 100
            with self.assertRaises(ValueError):
                compare_inputs(baseline,trial,mode)
