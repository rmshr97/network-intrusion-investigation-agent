"""Offline synthetic checks, with dummy RF outputs and no fitting or model loading."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

import numpy as np

from detector import leaf20 as trial
from detector import bounded_metrics as metrics
from detector.review_metrics import tree_outputs
from detector.validate import batch_scores


class FakeTree:
    classes_ = np.arange(5)

    def __init__(self, vector):
        self.vector = vector

    def predict_proba(self, values):
        return np.tile(self.vector, (len(values), 1))


class Leaf20Test(unittest.TestCase):
    def test_new_fit_is_leaf_only(self):
        base = dict.fromkeys(("versions", "class_order", "input_features", "feature_names",
                              "training_manifest_sha256", "preparation_sha256", "preprocessing_id",
                              "benign_reference_id", "training_classes", "training_rows", "seed",
                              "weighting", "sample_weight", "native_threads_per_worker"), "same")
        config = dict(min_samples_leaf=10, max_depth=15, n_estimators=50, class_weight=None)
        base.update(configuration=config, model_id="old", forest_class_ids=list(range(5)))
        train = SimpleNamespace(x=np.zeros((5, 2)), y=np.arange(5))
        with patch.object(trial,"RandomForestClassifier") as rf, patch.object(trial,"publish") as send:
            rf.return_value.classes_ = np.arange(5)
            rf.return_value.get_params.return_value = dict(config, min_samples_leaf=20)
            trial.fit(base, train, {}, Path("dummy"))
            self.assertEqual(rf.call_args.kwargs, dict(config,min_samples_leaf=20))
            rf.return_value.fit.assert_called_once_with(train.x,train.y,sample_weight=None)
            result = send.call_args.args[3]
            self.assertEqual(base["configuration"]["min_samples_leaf"],10)
            trial.verify_change(base,result)
            for key in ("training_manifest_sha256","input_features","sample_weight","seed"):
                with self.assertRaises(ValueError):
                    trial.verify_change(base,dict(result,**{key:"changed"}))
            with self.assertRaises(ValueError):
                trial.verify_change(base,dict(result,configuration=dict(config,min_samples_leaf=20,max_depth=25)))

    def test_paired_errors_and_attack_recovery_differ(self):
        y = np.array([0,1,2,3,4])
        old = np.array([0,0,2,0,4])
        new = np.array([2,1,0,4,4])
        self.assertEqual(trial.transitions(y,old,new),
                         dict(changed=4,corrected=1,newly_wrong=2,recovered_attack=2,newly_missed_attack=1))

    def test_synthetic_uncertainty_and_summary(self):
        val = SimpleNamespace(x=np.zeros((30,2)), y=np.arange(30)%5, groups=np.arange(30),
                              subtype=np.tile(["benign","udp","probe","ftp","xss"],6))
        model = SimpleNamespace(classes_=np.arange(5),estimators_=[
            FakeTree([.5,.5,0,0,0]),FakeTree([1.,0.,0.,0.,0.])])
        manifest = dict(model_id="fixture",model_bytes=10,fit_seconds=1.,configuration={})
        cal = dict(brier=.1,group_brier=.2,ece=.1,auc=.55,
                   above_half=dict(missed=1,false_alarms=2,benign_fpr_accepted=.2))
        p,v,t = batch_scores(model,val.x)
        self.assertEqual(tree_outputs(model,val.x)["ties"].sum(),30)
        with patch.object(metrics,"score",return_value=(p,v,t,.1)), \
             patch.object(metrics,"measure_single",return_value=dict(median_ms=1.,p95_ms=2.)), \
             patch.object(metrics,"calibration",return_value=dict(raw_five=cal,raw_attack=cal,sigmoid_attack=cal)):
            result = metrics.evaluate(model,manifest,val,val,None,False,lambda s:None)
        predicted,_ = trial.diagnostics(model,val,result)
        self.assertEqual(result["high_benign"],dict(rows=0,errors=0,error_rate=None))
        runs = dict(leaf10=result,leaf20=result)
        text = trial.report(runs,trial.transitions(val.y,predicted,predicted))
        self.assertIn("leaf10 | leaf20",text)
        self.assertIn("one_minus_margin",text)
        self.assertIn("0 became correct",text)
        json.dumps(runs,allow_nan=False)
        result["validation"]["high_benign_misses"]=1
        with self.assertRaises(ValueError):
            trial.diagnostics(model,val,result)

    def test_existing_directory_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(trial,"setup") as preflight:
            with self.assertRaises(ValueError):
                trial.run(Path(tmp))
            preflight.assert_not_called()
