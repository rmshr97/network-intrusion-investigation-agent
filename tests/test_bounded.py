"""Synthetic populations and mocked training, calibration and timers only."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import json

import numpy as np
from detector import bounded as b
from detector import bounded_metrics as bm
from detector.preprocessing import CLASSES


def rows(offset=0):
    for i in range(30):
        label = i%5
        original = ("benign","dos","probe","bruteforce","web")[label]
        sub = ("benign","syn" if i<15 else "udp","portscan_tcp","ssh","xss")[label]
        yield f"id{i}", offset+i//2, label, original, sub, [i,.25]


SPLIT = dict(rows=30, groups=15, classes=dict.fromkeys(CLASSES,6))


class BoundedTests(unittest.TestCase):
    def test_metadata_is_separate(self):
        s = b.materialize(rows(), SPLIT, 2, False)
        self.assertEqual(s.x.shape,(30,2))
        np.testing.assert_equal(s.x[:,0],np.arange(30))
        self.assertEqual(s.ids,[])
        self.assertEqual(s.subtype[16],"udp")
        with self.assertRaises(ValueError):
            b.materialize(rows(),SPLIT,3,False)
        with self.assertRaises(ValueError):
            b.materialize(rows(),dict(SPLIT,groups=16),2,False)

    def test_weight_conservation(self):
        y = np.tile(np.arange(5),10)
        groups = np.array([1]*40+list(range(2,12)))
        w,meta = b.group_weights(y,groups)
        np.testing.assert_allclose(np.bincount(y,weights=w),np.bincount(y))
        self.assertAlmostEqual(w[-1]/w[4],40**.125)
        self.assertLess(meta["largest_after"],meta["largest_before"])
        with self.assertRaises(ValueError):
            b.group_weights(y[:4],groups[:4])

    def test_only_one_intervention(self):
        config = dict(n_estimators=50,min_samples_leaf=1,max_depth=15,class_weight=None)
        base = dict(configuration=config,forest_class_ids=list(range(5)),model_id="fixture")
        train = b.materialize(rows(),SPLIT,2,False)
        with patch.object(b,"RandomForestClassifier") as rf, patch.object(b,"publish") as publish:
            forest = rf.return_value
            forest.classes_ = np.arange(5)
            for name in ("group","leaf10","depth25"):
                expected = dict(config,**b.ARMS[name])
                forest.get_params.return_value=expected
                b.fit_arm(name,base,train,{},Path("fixture"))
                self.assertEqual(rf.call_args.kwargs,expected)
                self.assertIs(forest.fit.call_args.args[0],train.x)
                self.assertEqual(forest.fit.call_args.kwargs["sample_weight"] is None,name!="group")
                self.assertEqual(publish.call_args.args[3]["trial"],name)
            with self.assertRaises(ValueError):
                b.fit_arm("reference",base,train,{},Path("fixture"))

    def test_tables_and_baseline_guard(self):
        train = b.materialize(rows(),SPLIT,2,False)
        val = b.materialize(rows(100),SPLIT,2,True)
        y = val.y.copy()
        y[1]=0
        y[5]=1
        p = np.eye(5)[y]
        sample = (p,(p*50).astype(int),np.zeros(30),1.)
        times = dict(median_ms=2.,p95_ms=3.)
        cal = dict(brier=.1,group_brier=.1,ece=.2,above_half=dict(missed=1,benign_fpr_accepted=.1))
        manifest = dict(model_id="fixture",model_bytes=128,configuration={},fit_seconds=1.)
        with TemporaryDirectory() as tmp, patch.object(bm,"score",return_value=sample), \
             patch.object(bm,"measure_single",return_value=times),patch.object(bm,"calibration",
             return_value=dict(raw_five=cal,raw_attack=cal,sigmoid_attack=cal)):
            result = bm.evaluate(None,manifest,train,val,Path(tmp),True,lambda s:None)
            self.assertTrue((Path(tmp)/"restricted/predictions.csv").is_file())
            self.assertEqual(result["validation"]["missed_attacks"],1)
            self.assertEqual(result["validation"]["false_positives"],1)
            self.assertEqual(result["validation"]["subtypes"]["syn"]["benign_calls"],1)
            self.assertEqual(result["validation"]["outside_udp"]["rows"],27)
            self.assertIn("sigmoid_attack",bm.render({"reference":result}))
            json.dumps(result,allow_nan=False)
            prior = dict(result,subtypes=result["validation"]["subtypes"])
            b.verify_replay(result,prior)
            with self.assertRaises(ValueError):
                b.verify_replay(result,dict(prior,model_id="other"))

    def test_interrupted_round_preserves_finished_arms(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root/"attempt1"
            dest.mkdir()
            file = dest/"metrics.json"
            b.save(file,dict(model_id="tiny"))
            self.assertIsNone(b.checkpoint(root,"reference"))
            b.save(root/"SUCCESS",dict(attempt=1,files={"metrics.json":b.digest(file)}))
            self.assertEqual(b.checkpoint(root,"reference")["model_id"],"tiny")
            with self.assertRaises(ValueError):
                b.checkpoint(root,"group")
            file.write_text("{}",encoding="utf8")
            with self.assertRaises(ValueError):
                b.checkpoint(root,"reference")
