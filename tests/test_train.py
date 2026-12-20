"""Stage 05 doubles only. Never fit or deserialize a model in these tests."""
import csv
from contextlib import closing, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from detector import predict, train
from detector.preprocessing import CLASSES, FEATURES, NUMERIC, TARGET


class TreeDouble:
    def __init__(self, scores, columns=(0, 1, 2, 3, 4)):
        self.scores = scores
        self.classes_ = columns

    def predict_proba(self, rows):
        return [self.scores]


def fake_forest():
    return SimpleNamespace(classes_=list(range(5)), n_features_in_=16,
                           estimators_=[TreeDouble([0.51, 0.49, 0, 0, 0]),
                                        TreeDouble([0.51, 0.49, 0, 0, 0]),
                                        TreeDouble([0, 1, 0, 0, 0])])


class Scores(unittest.TestCase):
    def test_average_and_votes_disagree(self):
        info = predict.describe(fake_forest(), [0]*16, "double")
        self.assertEqual(info["preliminary_class"], "denial_of_service")
        self.assertAlmostEqual(info["class_scores"]["denial_of_service"], 0.66)
        self.assertEqual(info["tree_votes"]["benign"], 2)
        self.assertAlmostEqual(info["top_two_gap"], 0.32)
        self.assertAlmostEqual(info["tree_disagreement"], 1/3)
        self.assertEqual(list(info["class_scores"]), list(CLASSES))

    def test_class_alignment_and_ties(self):
        forest = fake_forest()
        forest.classes_ = [4, 0, 2, 1, 3]
        forest.estimators_ = [TreeDouble([0.5, 0.5, 0, 0, 0], (3., 1., 0., 2., 4.))]
        info = predict.describe(forest, [], "double")
        self.assertEqual(info["score_leaders"], ["benign", "denial_of_service"])
        self.assertEqual(info["preliminary_class"], "benign")
        self.assertEqual(info["tree_votes"]["benign"], 1)
        self.assertEqual(info["tied_tree_count"], 1)
        self.assertEqual(info["top_two_gap"], 0)
        forest.estimators_ = [TreeDouble([1, 0, 0, 0, 0]), TreeDouble([0, 1, 0, 0, 0])]
        info = predict.describe(forest, [], "double")
        self.assertEqual(info["vote_leaders"], ["benign", "web"])
        self.assertEqual(info["tree_disagreement"], .5)

    def test_wrong_inputs_rejected(self):
        with self.assertRaisesRegex(ValueError, "14 features"):
            predict.predict_one(None, {"attack_category": "dos"})
        with self.assertRaisesRegex(ValueError, "class indices"):
            predict.class_indices([0, 1, 2, 3, 3])
        with self.assertRaisesRegex(ValueError, "positive"):
            train.configuration({}, 0, 15, 2, 42)


class Training(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.out = self.root / "training"
        self.bundle = self.out / "detector"
        (self.root / "restricted").mkdir()
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch("detector.train.versions", return_value={"python": "fixture"}))
        self.enterContext(patch("detector.predict.versions", return_value={"python": "fixture"}))
        self.loader = self.enterContext(patch("detector.predict.pickle.load", return_value=fake_forest()))
        self.enterContext(patch("detector.train.pickle.dump",
                                side_effect=lambda obj, f, protocol: f.write(b"double")))
        self.fitter = self.enterContext(patch("detector.train.fit_cpu", side_effect=self.fake_fit))
        # Only train.csv exists. A validation decoy in the private DB must never
        # be selected or parsed. There is no held-out manifest in this fixture.
        with closing(sqlite3.connect(self.root / train.DATABASE)) as db:
            db.execute("CREATE TABLE assigned(rid, target, part, n)")
            db.execute("CREATE TABLE source_rows(n, raw)")
            with (self.root / train.TRAIN).open("w", newline="") as f:
                w = csv.writer(f)
                w.writerow(["record_id", "target"])
                for i, label in enumerate(CLASSES):
                    w.writerow([str(i), label])
                    db.execute("INSERT INTO assigned VALUES (?,?,'train',?)", (str(i), label, i))
                    db.execute("INSERT INTO source_rows VALUES (?,?)",
                               (i, json.dumps([str(i)]*12 + ["tcp", "SF", "private"])))
            db.execute("INSERT INTO assigned VALUES ('decoy','web','validation',100)")
            db.execute("INSERT INTO source_rows VALUES (100,'invalid')")
            db.commit()
        h = train.digest(self.root / train.TRAIN)
        weights = dict.fromkeys(CLASSES, 1)
        leakage = dict(checks_passed=True, protected_cross_partition_keys=dict.fromkeys(train.PROTECTED, 0))
        names = list(NUMERIC) + ["proto=tcp", "proto:unknown", "conn_state=SF", "conn_state:unknown"]
        self.meta = {
            "classes.json": dict(order=CLASSES, mapping=TARGET),
            "schema.json": dict(features=FEATURES, source_columns=[*FEATURES, "uid"]),
            "provenance.json": {"scripts": {"preprocessing.py": train.digest(
                Path(train.__file__).with_name("preprocessing.py"))}},
            "preprocessing.json": dict(fit_partition="train", training_rows=5,
                class_weights=weights, training_manifest_sha256=h, fill=dict.fromkeys(FEATURES, 0),
                vocabulary={"proto": ["tcp"], "conn_state": ["SF"]},
                output_features=[{"name": k} for k in names]),
            "benign_reference.json": {"training_manifest_sha256": h, "fit_partition": "train",
                                      "reference_id": "benign-only", "global": {"rows": 1}},
            "leakage.json": leakage,
            "summary.json": dict(status="COMPLETE", leakage=leakage, training_manifest_sha256=h,
                                 allocation=dict(errors=[], splits={"train": dict(rows=5, classes=weights)})),
        }
        self.seal()

    def seal(self):
        for name, value in self.meta.items():
            train.write_json(self.root / name, value)
        train.write_json(self.root / "SUCCESS", {k: train.digest(self.root / k)
                         for k in (*self.meta, train.TRAIN, train.DATABASE)})

    def fake_fit(self, rows, split, width, config, log):
        data = list(rows)
        self.assertEqual([label for _, label in data], list(range(5)))
        self.assertEqual([x[0] for x, _ in data], list(range(5)))
        self.assertEqual(width, 16)
        self.assertEqual(config["random_state"], 42)
        return fake_forest(), 0.25

    def run_double(self):
        return train.run_training(self.root, self.out, trees=3)

    def test_training_artifacts_and_compatibility(self):
        manifest = self.run_double()
        self.assertEqual(manifest["fit_seconds"], .25)
        self.assertEqual(manifest["model_bytes"], len(b"double"))
        self.assertEqual(manifest["benign_reference_id"], "benign-only")
        detector = predict.load_detector(self.bundle)
        row = dict.fromkeys(FEATURES, "0")
        result = predict.predict_one(detector, dict(row, record_id="opaque"))
        self.assertEqual(result["model_id"], manifest["model_id"])
        self.assertIn("SUCCESS", (self.out / "progress.log").read_text())
        with self.assertRaises(FileExistsError):
            self.run_double()
        self.loader.reset_mock()
        with patch("detector.predict.versions", return_value={}):
            with self.assertRaisesRegex(ValueError, "versions"):
                predict.load_detector(self.bundle)
        (self.bundle / "forest.pkl").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Artifact mismatch"):
            predict.load_detector(self.bundle)
        self.loader.assert_not_called()

    def test_leakage_blocks_fit(self):
        self.meta["leakage.json"]["protected_cross_partition_keys"]["uid"] = 1
        self.seal()
        with self.assertRaisesRegex(ValueError, "overlap"):
            self.run_double()
        self.fitter.assert_not_called()

    def test_missing_manifest_member_rejected(self):
        with closing(sqlite3.connect(self.root / train.DATABASE)) as db:
            db.execute("UPDATE assigned SET part='validation' WHERE n=1")
            db.commit()
        self.seal()
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.run_double()
        self.assertFalse(self.bundle.exists())

    def test_interruption_leaves_no_success(self):
        self.loader.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_double()
        self.assertFalse(self.bundle.exists())
        self.assertFalse((self.out / "incomplete/SUCCESS").exists())
        self.assertIn("STOP", (self.out / "progress.log").read_text())
