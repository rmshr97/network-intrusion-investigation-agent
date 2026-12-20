"""Tiny offline arithmetic and orchestration fixtures. No model files or real cases."""
import csv
from contextlib import closing, redirect_stdout
import io
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np

from detector import validate as v
from detector.predict import describe
from detector.preprocessing import CLASSES, FEATURES, TARGET
from detector.validation_metrics import analyse, reliability


class FixedTree:
    def __init__(self, scores, columns=(0, 1, 2, 3, 4)):
        self.classes_ = columns
        self.scores = scores

    def predict_proba(self, rows):
        return np.tile(self.scores, (len(rows), 1))


def double():
    return SimpleNamespace(classes_=[4, 0, 1, 2, 3], estimators_=[
        FixedTree([.49, .51, 0, 0, 0], (2., 1., 0., 3., 4.)),
        FixedTree([0, .51, .49, 0, 0]),
        FixedTree([0, 0, 1, 0, 0]),
    ])


class Tables(unittest.TestCase):
    def test_class_alignment_matches_single_record_interface(self):
        forest = double()
        scores, votes, ties = v.batch_scores(forest, np.zeros((2, 1)))
        ref = describe(forest, [0], "fixture")
        np.testing.assert_allclose(scores[0], list(ref["class_scores"].values()))
        np.testing.assert_array_equal(votes[0], list(ref["tree_votes"].values()))
        self.assertEqual(votes[0].argmax(), 0)
        self.assertEqual(scores[0].argmax(), 1)
        self.assertEqual(ties.sum(), 0)

    def test_metrics_and_band_boundaries(self):
        y = np.array([0, 1, 2, 3, 4, 0])
        scores = np.eye(5)[[0, 1, 2, 3, 4, 1]]
        votes = np.array([[4, 0, 0, 0, 0], [1, 3, 0, 0, 0], [0, 0, 4, 0, 0],
                          [0, 0, 0, 4, 0], [0, 0, 0, 0, 4], [2, 2, 0, 0, 0]])
        stats, cal, unc, _ = analyse(y, scores, votes, np.array([0, 0, 0, 1, 2, 3]),
                                   np.array(CLASSES)[y], np.array(CLASSES)[y], dict.fromkeys(CLASSES, 2))
        self.assertAlmostEqual(stats["accuracy"], 5/6)
        self.assertAlmostEqual(stats["macro"]["precision"], .9)
        self.assertAlmostEqual(stats["macro"]["recall"], .9)
        self.assertAlmostEqual(stats["macro"]["f1"], (3+4/3)/5)
        self.assertEqual(stats["confusion"][0][1], 1)
        self.assertEqual(stats["benign_false_positive_rate"], .5)
        self.assertEqual(stats["vote_ties"], 1)
        self.assertAlmostEqual(stats["group_equal_accuracy"], .75)
        self.assertAlmostEqual(cal["brier"], 2/6)
        self.assertAlmostEqual(cal["training_frequency_brier"], .8)
        self.assertAlmostEqual(cal["top"]["expected_calibration_error"], 1/6)
        self.assertEqual([r["n"] for r in unc["overall"]["bands"]], [4, 1, 1])
        self.assertEqual(unc["overall"]["high_minus_zero_error_rate"], 1)
        self.assertEqual(unc["high_confidence"]["errors"], 1)
        self.assertEqual(unc["gap"][-1]["n"], 6)
        self.assertEqual(sum(r["n"] for r in unc["competition"]), 6)
        self.assertIsNone(unc["by_true_class"]["web"]["high_minus_zero_error_rate"])

    def test_reliability_and_empty_bins(self):
        table = reliability(np.array([0., .5, .9, 1.]), np.array([False, True, False, True]))
        bins = table["bins"]
        self.assertEqual([b["n"] for b in bins], [1, 0, 0, 0, 0, 1, 0, 0, 0, 2])
        self.assertIsNone(bins[1]["observed"])
        self.assertEqual(bins[9]["observed"], .5)

    def test_tie_and_zero_errors(self):
        forest = SimpleNamespace(classes_=list(range(5)), estimators_=[FixedTree([.5, .5, 0, 0, 0])])
        scores, votes, ties = v.batch_scores(forest, np.zeros((1, 1)))
        self.assertEqual(ties[0], 1)
        stats, _, unc, details = analyse(np.array([0]), scores, votes, np.array([1]),
                                         np.array(["benign"]), np.array(["benign"]), dict.fromkeys(CLASSES, 1))
        self.assertEqual(stats["score_ties"], 1)
        self.assertEqual(details["predicted"][0], 0)
        self.assertIsNone(unc["candidates"][0]["fraction_errors_captured"])
        self.assertEqual(unc["overall"]["high_error_rate_vs_zero"], "unavailable")


class ValidationCommand(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "run"
        (self.root / "restricted").mkdir()
        self.enterContext(redirect_stdout(io.StringIO()))
        split = dict(rows=5, groups=5, classes=dict.fromkeys(CLASSES, 1))
        self.manifest = dict(model_id="fixture", versions={}, training_classes=split["classes"],
                             fit_seconds=1, model_bytes=10, sha256={}, benign_reference_id="ref")
        v.save(self.root / "manifest.json", self.manifest)
        v.save(self.root / "schema.json", dict(source_columns=FEATURES))
        with closing(sqlite3.connect(self.root / v.DATABASE)) as db:
            db.execute("CREATE TABLE assigned(rid,component,target,original,subtype,n,part)")
            db.execute("CREATE TABLE source_rows(n,raw)")
            with (self.root / v.VALIDATION).open("w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(["record_id","group_id","target","attack_category","attack_type"])
                for i, source in enumerate(["benign", "ddos", "probe", "bruteforce", "web"]):
                    row = (f"id{i}", i, TARGET[source], source, "fixture")
                    writer.writerow(row)
                    db.execute("INSERT INTO assigned VALUES (?,?,?,?,?,?,'validation')", (*row, i))
                    db.execute("INSERT INTO source_rows VALUES (?,?)",
                               (i, v.json.dumps(["0"]*12 + ["tcp","SF"])))
            # A non-validation decoy must never reach the feature extractor.
            db.execute("INSERT INTO assigned VALUES ('decoy',99,'unknown','unknown','unknown',99,'test')")
            db.execute("INSERT INTO source_rows VALUES (99,'not json')")
            db.commit()
        hashes = {name: v.digest(self.root / name) for name in (v.DATABASE, v.VALIDATION)}
        self.enterContext(patch.object(v, "preflight", return_value=(hashes, split, self.manifest)))
        fitted = {"vocabulary": {"proto":["tcp"], "conn_state":["SF"]}}
        self.loader = self.enterContext(patch.object(v, "load_detector",
                                                    return_value=(double(), self.manifest, fitted, {})))

    def test_only_validation_and_complete_publication(self):
        with patch.object(v, "BATCH", 2):
            v.run_validation(self.root, self.root, self.out)
        hashes = v.read(self.out / "SUCCESS")
        for path, expected in hashes.items():
            self.assertEqual(v.digest(self.out / path), expected)
        self.assertEqual(v.read(self.out / "metrics.json")["rows"], 5)
        self.assertEqual(v.read(self.out / "provenance.json")["partition"], "validation")
        with (self.out / "restricted/predictions.csv").open() as f:
            rows = list(csv.DictReader(f))
        self.assertEqual([r["record_id"] for r in rows], [f"id{i}" for i in range(5)])
        self.assertEqual(rows[1]["attack_category"], "ddos")
        self.assertEqual(rows[1]["scenario"], "denial_of_service")
        with self.assertRaises(FileExistsError):
            v.run_validation(self.root, self.root, self.out)

    def test_mismatched_membership_stops_before_loading(self):
        (self.root / v.VALIDATION).write_text("changed")
        with self.assertRaisesRegex(ValueError, "manifest changed"):
            v.run_validation(self.root, self.root, self.out)
        self.loader.assert_not_called()
        self.assertFalse((self.out / "SUCCESS").exists())

    def test_interrupted_run_never_publishes_success(self):
        with patch.object(v, "render", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                v.run_validation(self.root, self.root, self.out)
        self.assertFalse((self.out / "SUCCESS").exists())
