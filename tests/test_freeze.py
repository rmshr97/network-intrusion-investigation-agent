"""Tiny offline fixtures. Never fit an estimator or load a real model."""
import csv
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

import numpy as np

from detector import freeze, frozen
from detector.preprocessing import CLASSES


def mapping():
    return dict(method=frozen.METHOD, model_id=frozen.APPROVED, epsilon=frozen.EPS,
                fit_partition="validation", threshold=None, fit_rows=213679, validation_sha256="fixture",
                slope=.75, intercept=1.25)


def rows():
    members, predictions = [], []
    for i, label in enumerate(CLASSES):
        common = dict(record_id=f"r{i}", group_id="123", attack_category="example", attack_type="sample")
        members.append(dict(common, target=label))
        p = {f"score_{x}": str(.8 if x == label else .05) for x in CLASSES}
        predictions.append(dict(common, model_id=frozen.APPROVED, scenario=label, predicted=label,
                                correct="1", **p))
    return members, predictions, dict(rows=5, confusion=np.eye(5, dtype=int).tolist())


class FreezeTest(TestCase):
    def test_order_membership_model_scores_and_raw_decisions(self):
        members, saved, valid = rows()
        benign, attack = freeze.read_scores(members, saved, valid)
        np.testing.assert_array_equal(attack, [False, True, True, True, True])
        np.testing.assert_allclose(benign, [.8, .05, .05, .05, .05])
        for change in (dict(record_id="other"), dict(group_id="wrong"), dict(model_id="other"),
                       dict(scenario="web"), dict(score_benign="nan"), dict(predicted="web"),
                       dict(score_web="0.4"), dict(correct="0")):
            with self.assertRaises(ValueError):
                freeze.read_scores(members, [dict(saved[0], **change), *saved[1:]], valid)
        with self.assertRaises(ValueError):
            freeze.read_scores(members[:-1], saved, valid)
        with self.assertRaises(ValueError):
            freeze.read_scores(members[::-1], saved[::-1], valid)

    def test_binary_fit_contract_mock_only(self):
        benign, attack = freeze.read_scores(*rows())
        dummy = SimpleNamespace(success=True, fun=1., message="mock", x=[.75, 1.25])
        with patch.object(freeze, "minimize", return_value=dummy) as solver:
            output = freeze.fit_mapping(benign, attack, "sample")
            self.assertEqual(output["fit_rows"], 5)
            self.assertEqual(solver.call_args.kwargs["bounds"], [(0., 20.), (-30., 30.)])
            self.assertEqual(solver.call_args.kwargs["method"], "L-BFGS-B")
            self.assertTrue(np.isfinite(solver.call_args.args[0](dummy.x)))
            self.assertTrue(np.isfinite(solver.call_args.kwargs["jac"](dummy.x)).all())
            dummy.success = False
            with self.assertRaises(ValueError):
                freeze.fit_mapping(benign, attack, "sample")

    def test_calibration_is_supplementary_even_when_attack_score_is_high(self):
        scores = dict(zip(CLASSES, [.45, .2, .15, .1, .1]))
        raw = dict(model_id=frozen.APPROVED, preliminary_class="benign", class_scores=scores,
                   tree_disagreement=.22, top_two_gap=.25, tree_votes={"benign":39})
        with patch.object(frozen, "predict_one", return_value=raw):
            result = frozen.predict_frozen((None, mapping(), "example"), {})
        self.assertEqual({k:result[k] for k in raw}, raw)
        self.assertEqual(result["raw_attack_score"], .55)
        self.assertGreater(result["calibrated_attack_score"], .5)
        self.assertEqual(result["freeze_id"], "example")
        self.assertNotIn("decision", result)

    def test_endpoints_and_validation(self):
        scores = frozen.calibrated_attack(np.array([1., .5, 0.]), mapping())
        self.assertTrue(np.isfinite(scores).all() and np.all(np.diff(scores) > 0))
        self.assertAlmostEqual(scores[1], 1/(1+np.exp(-1.25)))
        for key, value in (("slope", 0), ("intercept", np.inf), ("threshold", .5),
                           ("model_id", "other"), ("fit_partition", "test")):
            with self.assertRaises(ValueError):
                frozen.calibrated_attack(.5, dict(mapping(), **{key:value}))
        with self.assertRaises(ValueError):
            frozen.calibrated_attack(-.01, mapping())

    def test_release_identity_and_tamper_before_load(self):
        with TemporaryDirectory() as tmp, patch.object(frozen, "load_detector") as loader:
            root = Path(tmp)
            (root/"detector").mkdir()
            freeze.save(root/"detector/manifest.json", {"model_id":frozen.APPROVED})
            rf_hash = frozen.digest(root/"detector/manifest.json")
            freeze.save(root/"calibration.json", mapping())
            meta = dict(format=1, runtime_sha256=frozen.runtime_hashes(), model_id=frozen.APPROVED,
                        rf_manifest_sha256=rf_hash, calibration_sha256=frozen.digest(root/"calibration.json"),
                        validation_sha256="fixture")
            freeze.save(root/"manifest.json", meta)
            (root/"summary.md").write_text("fixture", encoding="utf-8")
            marker = {k:frozen.digest(root/k) for k in ("manifest.json", "summary.md")}
            marker["freeze_id"] = frozen.freeze_id(meta)
            freeze.save(root/"SUCCESS", marker)
            loader.return_value = (None, {"model_id":frozen.APPROVED}, {}, {})
            with patch.object(frozen, "RF_MANIFEST", rf_hash):
                self.assertEqual(frozen.load_frozen(root)[2], marker["freeze_id"])
                loader.reset_mock()
                freeze.save(root/"calibration.json", dict(mapping(), slope=2))
                with self.assertRaises(ValueError):
                    frozen.load_frozen(root)
                loader.assert_not_called()

    def test_no_overwrite_or_reuse_of_partial_outputs(self):
        with TemporaryDirectory() as tmp, patch.object(freeze, "source_metadata") as metadata:
            root = Path(tmp)/"run"
            root.with_name("run.partial").mkdir()
            with self.assertRaises(ValueError):
                freeze.run(root)
            with self.assertRaises(ValueError):
                freeze.run(Path(tmp))
            metadata.assert_not_called()

    def test_synthetic_publication_keeps_inputs_and_no_private_rows(self):
        members, predictions, valid = rows()
        with TemporaryDirectory() as tmp, ExitStack() as mocks:
            root = Path(tmp)
            (root/"restricted").mkdir()
            member_file = root/"validation.csv"
            score_file = root/freeze.PREDICTIONS
            for path, items in ((member_file, members), (score_file, predictions)):
                with path.open("w", encoding="utf-8", newline="") as stream:
                    writer = csv.DictWriter(stream, fieldnames=list(items[0]))
                    writer.writeheader()
                    writer.writerows(items)
            saved = [frozen.digest(path) for path in (member_file, score_file)]
            cal = dict(brier=(.2**2+4*.05**2)/5, ece=.1, auc=.9)
            result = dict(validation=valid, calibration=dict(raw_attack=cal, sigmoid_attack=cal))
            mocks.enter_context(patch.object(freeze, "ATTEMPT", root))
            mocks.enter_context(patch.object(freeze, "MEMBERS", member_file))
            mocks.enter_context(patch.object(freeze, "source_metadata", return_value=({}, result, *saved)))
            mocks.enter_context(patch.object(freeze, "minimize", return_value=SimpleNamespace(
                success=True, fun=.1, message="mock", x=[1., 0.])))
            mocks.enter_context(patch.object(freeze, "copy_bundle"))
            verify = mocks.enter_context(patch.object(freeze, "verify"))
            mocks.enter_context(patch("builtins.print"))
            out = root/"release"
            freeze.run(out)
            verify.assert_called_once_with(root/"release.partial")
            self.assertFalse((root/"release.partial").exists())
            self.assertEqual({p.name for p in out.iterdir()},
                             {"SUCCESS", "summary.md", "manifest.json", "calibration.json"})
            self.assertEqual(freeze.read(out/"SUCCESS")["freeze_id"],
                             frozen.freeze_id(freeze.read(out/"manifest.json")))
            self.assertEqual(saved, [frozen.digest(path) for path in (member_file, score_file)])
