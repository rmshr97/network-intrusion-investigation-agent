"""Small synthetic checks only. No training or model access."""
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from detector import leaf_sweep as sweep


def fixture(f1=.63, accuracy=.74, size=100, missed=5):
    validation = dict(macro=dict(f1=f1), accuracy=accuracy, outside_udp=dict(macro=dict(f1=.56)),
                      equal_subtype_recall=.5, missed_attacks=missed, high_benign_misses=1,
                      false_positives=4)
    return dict(validation=validation, model_bytes=size, timing=dict(median_ms=2), model_id="dummy",
                calibration=dict(raw_attack=dict(auc=.9), sigmoid_attack=dict(brier=.04)))


class SweepTest(unittest.TestCase):
    def test_only_leaf_setting_changes(self):
        config = dict(min_samples_leaf=20, n_estimators=50, max_depth=15, random_state=42,
                      n_jobs=2, bootstrap=True, class_weight=None, max_features="sqrt")
        base = dict(configuration=config, model_id="previous", sample_weight=dict(method="unit sample weights"))
        train = SimpleNamespace(x="predictors", y="targets")
        self.assertEqual(sweep.NEW, (50, 100))
        for leaf in sweep.NEW:
            with patch.object(sweep, "RandomForestClassifier") as rf, patch.object(sweep, "publish") as send:
                expected = dict(config, min_samples_leaf=leaf)
                rf.return_value.get_params.return_value = expected
                sweep.fit(leaf, base, train, {}, Path("unused"))
                rf.assert_called_once_with(**expected)
                rf.return_value.fit.assert_called_once_with(train.x, train.y, sample_weight=None)
                manifest = send.call_args.args[3]
                self.assertEqual(manifest["configuration"], expected)
                self.assertEqual(manifest["reference_model_id"], "previous")
                self.assertEqual(manifest["trial"], f"leaf{leaf}")
                self.assertEqual(config["min_samples_leaf"], 20)
        with self.assertRaises(ValueError):
            sweep.fit(10, base, train, {}, None)

    def test_quality_then_safety_then_size_ignores_h1(self):
        runs = dict(leaf1=fixture(f1=.61, size=1), leaf10=fixture(accuracy=.73, size=1),
                    leaf20=fixture(), leaf50=fixture(f1=.629, size=90), leaf100=fixture(size=50, missed=9))
        self.assertEqual(sweep.shortlist(runs)["candidate"], "leaf50")
        runs["leaf50"]["h1"] = {"high_minus_zero_error_rate": -.95}
        runs["leaf100"]["h1"] = {"high_minus_zero_error_rate": .99}
        self.assertEqual(sweep.shortlist(runs)["candidate"], "leaf50")
        runs["leaf50"]["validation"]["outside_udp"]["macro"]["f1"] = .51
        self.assertEqual(sweep.shortlist(runs)["candidate"], "leaf20")

    def test_checkpoint_and_resume_protections(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(sweep, "fit") as fitting:
            root = Path(tmp)
            folder = root/"leaf50"
            dest = folder/"attempt1"
            for name in sweep.FILES:
                path = dest/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("{}", encoding="utf-8")
            sweep.save(folder/"SUCCESS", dict(attempt=1, files={k:sweep.digest(dest/k) for k in sweep.FILES}))
            self.assertEqual(sweep.arm(root, 50, None, None, None, None), {})
            (dest/"metrics.json").write_text("changed", encoding="utf-8")
            with self.assertRaises(ValueError):
                sweep.arm(root, 50, None, None, None, None)
            fitting.assert_not_called()
            with self.assertRaises(ValueError):
                sweep.run(root, False)
            sweep.save(root/"SUCCESS", {})
            with self.assertRaises(ValueError):
                sweep.run(root, True)

    def test_roundoff_and_empty_bands(self):
        b = dict(n=10, errors=1, error_rate=.1, band="0", group_weight=2., weighted_error_rate=.1)
        self.assertTrue(sweep.same_bands(dict(bands=[b]), dict(bands=[dict(b, group_weight=2.+1e-15)])))
        self.assertFalse(sweep.same_bands(dict(bands=[b]), dict(bands=[dict(b, errors=2)])))
        h = dict(bands=[b, dict(b, errors=5, error_rate=.5), dict(b, errors=3, error_rate=.3)],
                 high_minus_zero_error_rate=.2, high_minus_zero_weighted_error_rate=.1)
        missing = dict(h, bands=[dict(b, n=0, errors=0, error_rate=None), b, b],
                       high_minus_zero_error_rate=None, high_minus_zero_weighted_error_rate=None)
        text = "\n".join(sweep.h1_report(dict(a=h, b=missing)))
        self.assertIn("Among 1 fits", text)
        self.assertIn("1 had the highest error in the intermediate band", text)
        self.assertIn("unavailable", text)
