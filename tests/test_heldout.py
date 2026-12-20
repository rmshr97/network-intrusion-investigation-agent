"""Only synthetic observations, private temporary directories and fixed tree doubles."""
from contextlib import closing, redirect_stdout
import csv
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import numpy as np

from detector.frozen import APPROVED, METHOD
from detector.predict import ASSETS, digest
from detector.preprocessing import CLASSES, FEATURES
from evidence.tools import FREEZE_ID
from heldout import __main__ as job, scoring
from heldout.results import read_lines
from heldout.selection import select
from heldout.storage import encode, read


class Tree:
    classes_ = list(range(5))

    def predict_proba(self, vectors):
        return np.tile([.375, .375, .125, .125, 0.], (len(vectors), 1))


def fixture(root):
    (root/"restricted").mkdir()
    (root/"schema.json").write_bytes(encode(dict(source_columns=list(FEATURES))))
    with closing(sqlite3.connect(root/scoring.DATABASE)) as db, (root/scoring.MEMBERS).open(
            "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["record_id", "group_id", "target", "attack_category", "attack_type"])
        db.execute("CREATE TABLE assigned(n,rid,component,target,original,subtype,part)")
        db.execute("CREATE TABLE source_rows(n,raw)")
        for i in range(51):
            db.execute("INSERT INTO source_rows VALUES (?,?)",
                       (i, json.dumps([str(i)]+["0"]*11+["udp","S0"])))
            meta = [f"{i:032x}", i//2, CLASSES[i%5], ("benign","dos","probe","bruteforce","web")[i%5],
                    "PRIVATE_SENTINEL"]
            db.execute("INSERT INTO assigned VALUES (?,?,?,?,?,?,?)",
                       [i, *meta, "test" if i<50 else "train"])
            if i<50:
                writer.writerow(meta)
        db.commit()
    split = dict(rows=50, groups=25, classes=dict.fromkeys(CLASSES,10))
    leak = dict(checks_passed=True, protected_cross_partition_keys=dict.fromkeys(
        ("component","exact","flow","rid","signature","transformed","uid"), 0))
    (root/"leakage.json").write_bytes(encode(leak))
    (root/"summary.json").write_bytes(encode(dict(status="COMPLETE", leakage=leak,
        allocation=dict(errors=[], splits=dict(test=split)))))
    hashes = dict.fromkeys(ASSETS, "fixture")
    hashes["restricted/train.csv"] = "train"
    (root/"SUCCESS").write_bytes(encode(hashes))
    inputs = {k:digest(root/k) for k in (scoring.MEMBERS,scoring.DATABASE,"summary.json",
                                         "SUCCESS","schema.json","leakage.json")}
    model = dict(sha256=hashes, preparation_sha256=inputs[scoring.DATABASE],
                 training_manifest_sha256="train", model_id=APPROVED)
    calibration = dict(method=METHOD, model_id=APPROVED, epsilon=1e-12, threshold=None,
                       fit_partition="validation", slope=2., intercept=1.)
    plan = dict(selection=dict(seed=42), calibration=calibration, inputs=inputs, base=dict(rf_id=APPROVED))
    forest = SimpleNamespace(classes_=list(range(5)), estimators_=[Tree() for _ in range(50)])
    fitted = dict(vocabulary=dict(proto=["udp"], conn_state=["S0"]))
    return plan, ((forest,model,fitted,None),calibration,FREEZE_ID)


class HeldOut(unittest.TestCase):
    def test_strata_order_and_difficulty(self):
        y = np.arange(60)%5
        p = (y + (np.arange(60)>=30))%5
        ids = [f"{i:032x}" for i in range(60)]
        args = ids,y,p,np.arange(60)/60,np.arange(60)
        ordered, audit = select(*args)
        self.assertEqual((ordered, audit), select(*args))
        self.assertTrue(set(range(5)) | set(range(30,35)) <= set(ordered))
        self.assertEqual([s["selected"] for s in audit["strata"]], [4]*10)
        self.assertEqual([c["order"] for c in audit["cases"]], ["AB","BA"]*20)

    def test_no_errors_and_shortage(self):
        y = np.arange(23)%5
        ids = [f"{i:032x}" for i in range(23)]
        ordered, report = select(ids,y,y,np.ones(23),np.zeros(23))
        self.assertEqual(len(ordered),23)
        self.assertTrue(report["no_misclassifications"])
        self.assertFalse(report["h3_contrast_defined"])
        with self.assertRaises(ValueError):
            select(ids[:19], y[:19], y[:19], np.ones(19), np.ones(19))

    def test_resume_integrity_and_isolation(self):
        with TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp)
            plan, release = fixture(root)
            home, cases = root/"private", root/"safe"/"observations.jsonl"
            args = home,cases,root,root,plan,"fixture"
            original = scoring.batch_scores
            with patch.object(job,"load_frozen",return_value=release), patch.object(scoring,"BATCH",25):
                with patch.object(scoring,"batch_scores",side_effect=[original(
                        release[0][0], np.ones((25,1))), RuntimeError("interrupted")]):
                    with self.assertRaises(RuntimeError):
                        job.run(*args)
                self.assertFalse(cases.exists())
                self.assertFalse((home/"SUCCESS").exists())
                with patch.object(scoring,"batch_scores",wraps=original) as spy:
                    job.run(*args)
                    job.run(*args)
                    self.assertEqual(spy.call_count,1)
            metrics = read(home/"metrics.json")
            self.assertEqual(metrics["full"]["rows"], 50)
            self.assertEqual(metrics["full"]["correct"], 10)
            self.assertEqual(metrics["paired_rf"]["rows"], 40)
            self.assertEqual(metrics["h1"]["score_ties"], 50)
            self.assertEqual(metrics["h1"]["tied_tree_predictions"], 2500)
            self.assertIsNone(metrics["h1"]["overall"]["high_minus_zero_error_rate"])
            self.assertNotEqual(metrics["binary"]["raw"]["brier"],metrics["binary"]["sigmoid"]["brier"])
            self.assertEqual(len(read_lines(cases)), 40)
            self.assertTrue(all(set(c)=={"record_id",*FEATURES} for c in read_lines(cases)))
            self.assertNotIn("PRIVATE_SENTINEL",cases.read_text())
            cases.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                job.run(*args)

    def test_wrong_membership(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture(root)
            path = root/scoring.MEMBERS
            path.write_text(path.read_text().replace("benign","probe"))
            with self.assertRaises(ValueError):
                list(scoring.observations(root))
