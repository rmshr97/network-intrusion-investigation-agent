"""Offline Stage 08 checks with a hand-written tree, synthetic cases and a miniature corpus."""
from contextlib import closing, redirect_stdout
import csv
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from detector.frozen import APPROVED, EPS, METHOD
from detector.preprocessing import CLASSES, FEATURES, Columns
from evidence import contracts, knowledge as kb, tool_check as driver, tools
from evidence.__main__ import dispatch
from test_evidence import case, fixtures, tiny_tree


class SelectorTests(unittest.TestCase):
    def test_select_by_first_verified_id_excludes_private_columns(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            members = root/driver.VALIDATION
            members.parent.mkdir(parents=True)
            export = root/"predictions.csv"
            row = case()
            cols = ["target",*FEATURES]
            kb.write(root/"schema.json",dict(source_columns=cols))
            with closing(sqlite3.connect(root/driver.DATABASE)) as db:
                db.executescript("CREATE TABLE assigned(n INTEGER, rid TEXT, part TEXT);"
                                 "CREATE TABLE source_rows(n INTEGER,raw TEXT);")
                raw = json.dumps(["private",*[row[k] for k in FEATURES]])
                db.execute("INSERT INTO source_rows VALUES(1,?)",(raw,))
                db.execute("INSERT INTO assigned VALUES(1,?,'validation')",(row["record_id"],))
                db.commit()
            for path, fields in [(members,dict(record_id=row["record_id"],target="private")),
                                 (export,dict(synthetic_prediction(),correct="private",scenario="private"))]:
                with path.open("w",encoding="utf-8",newline="") as f:
                    writer = csv.DictWriter(f,fieldnames=list(fields))
                    writer.writeheader()
                    writer.writerow(fields)
            release = dict(validation_sha256=driver.digest(members), predictions_sha256=driver.digest(export))
            with patch.object(driver,"PREP",root), patch.object(driver,"SAVED",export):
                self.assertEqual(driver.validation_inputs(release),(row,synthetic_prediction()))
                export.write_text("changed", encoding="utf-8")
                with self.assertRaisesRegex(ValueError,"Changed validation"):
                    driver.validation_inputs(release)


def synthetic_release():
    col = Columns()
    for i in range(13):
        col.add([0.,0.,1.]+[0.]*9+[("tcp","udp","icmp","other")[i%4], "SF" if not i else f"S{i}"])
    prep = col.preprocessing()
    ref = dict(reference_id="fixture", population="fixture", fit_partition="train",
               minimum_protocol_rows=100, protocol_support={"tcp":4}, by_protocol={})
    ref["global"] = col.reference()
    names = [c["name"] for c in prep["output_features"]]
    manifest = dict(model_id=APPROVED, class_order=list(CLASSES), feature_names=names)
    t = tiny_tree()
    t.feature[0] = 3  # Make the root's opposing contribution distinct from duration.
    # The fixture case takes the left, left, right path. No model is fitted or loaded.
    tree = SimpleNamespace(tree_=t, classes_=range(5), predict_proba=lambda x: t.value[8])
    forest = SimpleNamespace(estimators_=[tree]*50, classes_=range(5), n_features_in_=len(names))
    mapping = dict(method=METHOD, epsilon=EPS, model_id=APPROVED, fit_partition="validation",
                   threshold=None, slope=.75, intercept=1.25)
    return (forest, manifest, prep, ref), mapping, tools.FREEZE_ID


def synthetic_prediction():
    saved = dict(record_id=case()["record_id"], model_id=APPROVED, predicted=CLASSES[1],
                 runner_up="benign", top_score="0.9", gap="0.8", tied_trees="0", disagreement="0")
    for c, score, votes in zip(CLASSES, [.1,.9,0,0,0], [0,50,0,0,0], strict=True):
        saved["score_"+c] = str(score)
        saved["votes_"+c] = str(votes)
    return saved


class CheckTests(unittest.TestCase):
    def setUp(self):
        self.release = synthetic_release()
        self.saved = synthetic_prediction()
        self.source = next(d for d in kb.read(kb.SOURCES) if d["id"] == "mitre-t1046")
        index = kb.compile_index(fixtures()+[self.source])
        self.enterContext(patch.object(contracts, "INDEX_ID", "kb-"+kb.fingerprint(index)[:24]))
        self.enterContext(patch.object(tools, "_index", return_value=index))
        self.enterContext(patch.object(tools, "_release", return_value=self.release))
        self.enterContext(patch.object(tools, "_reference", return_value=self.release[0][3]))
        self.enterContext(patch.object(driver, "metadata", return_value=({},self.source)))
        self.enterContext(patch.object(driver, "load_frozen", return_value=self.release))
        self.enterContext(patch.object(driver, "validation_inputs", return_value=(case(),self.saved)))
        self.cli = self.enterContext(patch.object(driver.subprocess, "run", side_effect=self.fixture_cli))
        self.out = Path(self.enterContext(TemporaryDirectory()))/"check"
        self.enterContext(redirect_stdout(StringIO()))

    def fixture_cli(self, argv, **options):
        tool = argv[-1]
        self.assertEqual(argv[1:-1], ["-B","-m","evidence"])
        envelope = json.loads(options["input"])
        self.assertEqual(envelope, dict(observation=case(),arguments=contracts.ARGS[tool]))
        result = dispatch(tool,envelope)
        return SimpleNamespace(returncode=0,stdout=json.dumps(result,allow_nan=False).encode())

    def test_complete_receipt_and_integrity(self):
        success = driver.run(self.out)
        summary = kb.read(self.out/"summary.json")
        self.assertTrue(success,summary)
        self.assertEqual(self.cli.call_count,4)
        self.assertEqual(len(summary["checks"]),7)
        self.assertGreater(summary["checks"]["explain"]["positive"],0)
        self.assertGreater(summary["checks"]["explain"]["negative"],0)
        driver.verify(self.out)
        self.assertEqual(self.cli.call_count,4)
        with self.assertRaises(ValueError):
            driver.run(self.out)
        (self.out/"evidence.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(ValueError):
            driver.verify(self.out)

    def test_saved_tie_mismatch_blocks_only_dependent_explanation(self):
        self.saved["tied_trees"] = "1"
        self.assertFalse(driver.run(self.out))
        checks = kb.read(self.out/"summary.json")["checks"]
        self.assertEqual(checks["detect"]["status"],"FAIL")
        self.assertIn("Tie count",checks["detect"]["reason"])
        self.assertEqual(checks["explain"]["status"],"SKIPPED")
        self.assertEqual(checks["retrieve"]["status"],"PASS")
        self.assertFalse((self.out/"SUCCESS").exists())
        self.assertFalse((self.out/"evidence.json").exists())

    def test_reject_semantic_changes_even_with_new_evidence_id(self):
        row = case()
        obs = tools.inspect_traffic(row,detail="full")
        det = tools.run_detector(row)
        exp = tools.explain_prediction(row)
        hit = tools.retrieve_knowledge(row,query="T1046",limit=1)
        def reseal(tool, original):
            body = dict(original)
            body.pop("evidence_id")
            if tool != "detect":
                body.pop("record_id")
            return tools.evidence(contracts.PREFIX[tool],row,body)
        obs["observations"]["duration"]["unit"] = "seconds"
        with self.assertRaisesRegex(ValueError,"units"):
            contracts.check_inspection(row,reseal("inspect",obs),self.release[0][3])
        for bad in [dict(det,calibrated_attack_score=0),dict(det,group_id="private"),
                    dict(det,freeze_id="wrong"),dict(det,class_scores=dict(reversed(list(det["class_scores"].items()))))]:
            with self.assertRaises(ValueError):
                contracts.check_detector(row,reseal("detect",bad),self.release,self.saved)
        exp["sums_by_input"][0]["contribution"] *= -1
        with self.assertRaisesRegex(ValueError,"Signed"):
            contracts.check_explanation(row,reseal("explain",exp),det,self.release[0])
        hit["passages"][0]["source_id"] = "wrong"
        with self.assertRaisesRegex(ValueError,"citation"):
            contracts.check_retrieval(row,reseal("retrieve",hit),self.source)

    def test_disagreement_extremes_do_not_gate_or_add_calls(self):
        # Identical raw class means with unanimous votes or a five-way split.
        # Only a caller can request more detail. The CLI consumes no earlier detector result.
        row = case()
        for d in (0.,.8):
            tree = self.release[0][0].estimators_[0]
            def voter(i):
                scores = [0.]*5
                scores[i] = 1.
                return SimpleNamespace(classes_=tree.classes_,predict_proba=lambda x:[scores])
            self.release[0][0].estimators_ = [voter(i) for i in range(5)]*10 if d else [
                SimpleNamespace(classes_=tree.classes_,predict_proba=lambda x:[[.2]*5])]*50
            with patch.object(tools,"_reference",return_value=self.release[0][3]) as ref:
                result = dispatch("detect",dict(observation=row))
                self.assertEqual(result["tree_disagreement"],d)
                self.assertEqual(result["preliminary_class"],"benign")
                ref.assert_not_called()
                follow = dispatch("inspect",dict(observation=row,arguments=dict(fields=["duration"])))
                ref.assert_called_once()
                if not d:
                    first = follow
                else:
                    self.assertEqual(first, follow)

    def test_projection_only_returns_validation_attributes(self):
        cols = ["attack_type",*reversed(FEATURES),"group_id"]
        raw = json.dumps(["private",*[case()[k] for k in reversed(FEATURES)],"secret"])
        with closing(sqlite3.connect(":memory:")) as db:
            db.executescript("CREATE TABLE assigned(n INTEGER, rid TEXT, part TEXT);"
                             "CREATE TABLE source_rows(n INTEGER,raw TEXT);")
            db.execute("INSERT INTO source_rows VALUES(1,?)",(raw,))
            db.execute("INSERT INTO assigned VALUES(1,?,'validation')",(case()["record_id"],))
            self.assertEqual(driver.project(db,cols,case()["record_id"]),case())
            db.execute("UPDATE assigned SET part='train'")
            with self.assertRaises(ValueError):
                driver.project(db,cols,case()["record_id"])


if __name__ == "__main__":
    unittest.main()
