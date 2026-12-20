"""Small fabricated counts, fake tree outputs and mocked calibration only."""
import json
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np

from detector.prepare import keys
from detector.preprocessing import FEATURES, CLASSES, parse, transform
from detector.review import render, summarize, verify_trial
from detector.review_design import read_development, EXTRA, candidate_audit, grouping
from detector.review_metrics import (calibration_folds, capture, tree_outputs, operating_points,
                                     recalibrate)
from detector.validate import batch_scores
from detector.validation_metrics import analyse


class Stub:
    classes_ = np.arange(5)
    tree_ = SimpleNamespace(children_left=np.array([1,-1,-1]), compute_node_depths=lambda: np.array([1,2,2]),
                            weighted_n_node_samples=np.array([4,3,1]), impurity=np.array([.5,.1,0.]))
    def __init__(self, row):
        self.row = row

    def predict_proba(self, x):
        return np.tile(self.row, (len(x),1))


def fake_forest():
    return SimpleNamespace(classes_=np.arange(5), max_depth=1, estimators_=[
        Stub([.5,.5,0.,0.,0.]),Stub([1.,0.,0.,0.,0.])])


class Review(unittest.TestCase):
    def test_vote_sensitivity(self):
        r = tree_outputs(fake_forest(), np.ones((1,1)))
        self.assertEqual(r["disagreement"][0],0)
        self.assertEqual(r["fractional"][0],.25)
        self.assertEqual(r["variance"][0],.125)
        self.assertEqual(r["ties"][0],1)
        self.assertEqual(capture(np.ones(10),np.arange(10)<2),.2)

    def test_operating_points(self):
        p = np.array([[.5,.5,0,0,0],[.4,.3,.3,0,0],[.1,.9,0,0,0],[.95,.05,0,0,0]])
        r = operating_points(np.array([1,1,0,1]),p)
        self.assertEqual(r["argmax"]["missed"],3)
        self.assertEqual(r["attack_gt_0.5"]["missed"],2)
        self.assertEqual(r["defer_middle"]["missed"],1)
        self.assertEqual(r["defer_middle"]["deferred_attacks"],2)

    def test_folds_and_calibration_arithmetic(self):
        g = np.repeat(np.arange(10),2)
        seen = []
        for train,val in calibration_folds(g):
            self.assertFalse(set(g[train]) & set(g[val]))
            seen.extend(val)
        self.assertEqual(sorted(seen),list(range(20)))
        p = np.array([[.6,.1,.1,.1,.1],[.2,.3,.1,.3,.1]])
        def identity(fun, **kw):
            self.assertTrue(np.isfinite(fun(1.)))
            return SimpleNamespace(success=True,x=1.)
        def binary(fun, start, **kw):
            self.assertTrue(np.isfinite(fun(start)))
            self.assertTrue(np.isfinite(kw["jac"](start)).all())
            return SimpleNamespace(success=True,x=start)
        with patch("detector.review_metrics.minimize_scalar",identity), patch("detector.review_metrics.minimize",binary):
            adjusted, attack = recalibrate(p,np.array([0,1]),p)
        np.testing.assert_allclose(adjusted,p)
        np.testing.assert_allclose(attack,1-p[:,0])

    def test_no_combined_trials(self):
        base = dict.fromkeys(("versions","preprocessing_id","training_manifest_sha256","preparation_sha256",
                              "class_order","input_features","feature_names","benign_reference_id","seed"),"same")
        base.update(configuration={"max_depth":15,"n_estimators":50},weighting="none")
        trial = dict(base,configuration={"max_depth":25,"n_estimators":50})
        verify_trial(trial,base,"depth25")
        trial["configuration"]["n_estimators"]=100
        with self.assertRaises(ValueError):
            verify_trial(trial,base,"depth25")

    def test_linkage_and_collision_bounds(self):
        y = np.array([0,1,1,0,1,0])
        validation = np.arange(6)>=3
        vector = np.array([0,0,2,3,4,5])
        r = grouping(np.array([0,1,1,3,4,5]), vector, np.arange(6), y,y,validation)
        self.assertEqual(r["simulated_max_group"],3)
        a = candidate_audit(vector,{"service":np.arange(6)},y,validation)
        self.assertEqual(a["base_collision_errors"]["train"],1)
        self.assertEqual(a["candidates"]["service"]["train_collision_reduction"],1)

    def test_private_read_replay_and_render(self):
        prep = {"vocabulary":{"proto":["tcp"],"conn_state":["SF"]},"output_features":[{}]*16}
        with TemporaryDirectory() as tmp:
            path = Path(tmp)/"tiny.sqlite"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE source_rows(n INTEGER PRIMARY KEY,raw TEXT)")
                db.execute("CREATE TABLE assigned(n,id,part,component,target,subtype,signature,uid,flow)")
                for i in range(31):
                    part = "train" if i<10 else "validation" if i<30 else "test"
                    row = dict.fromkeys(FEATURES,"0")
                    row.update(proto="tcp",conn_state="SF",duration=str(i),src_ip="192.0.2.1",dst_ip="192.0.2.2",
                               uid=f"id{i}",src_port=i+1,dst_port=80)
                    uid,flow,_,sig = keys(row,parse(row))
                    db.execute("INSERT INTO source_rows VALUES (?,?)",(i,json.dumps([row.get(f,"-") for f in EXTRA])))
                    db.execute("INSERT INTO assigned VALUES (?,?,?,?,?,?,?,?,?)",
                               (i,i,part,i,CLASSES[i%5],"udp" if i%5==1 else CLASSES[i%5],sig,uid,flow))
                db.commit()
            x,y,val,g,sub,design = read_development(path,list(EXTRA),prep,30,True)
            self.assertEqual(len(x),30)
            self.assertEqual(x[-1,0],29)
            self.assertEqual(x[-1,1:].tolist(),transform(parse(row),prep)[1:])
            self.assertEqual(design["features"]["candidates"]["history"]["missing_validation"],20)
            forest = fake_forest()
            p,v,t = batch_scores(forest,x[val])
            m,c,u,_ = analyse(y[val],p,v,g[val],sub[val],sub[val],dict.fromkeys(CLASSES,2))
            m["rows_with_tied_tree"] = int((t>0).sum())
            expected = dict(metrics=m,reliability=c,uncertainty=u)
            with patch("detector.review_metrics.recalibrate",lambda a,b,p:(p,1-p[:,0])):
                r = summarize(forest,x,y,val,g,sub,design,expected)
            r.update(model_id="fixture")
            self.assertEqual(r["mean_bootstrap_mass_impure_at_cap"],.75)
            self.assertIn("fractional",render(r))
            json.dumps(r,allow_nan=False)
