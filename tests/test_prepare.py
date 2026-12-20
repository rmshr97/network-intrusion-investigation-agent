"""Only tiny synthetic records. No paths to the real audit or dataset."""
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from detector.audit import EXPECTED
from detector.partition import allocate
from detector.prepare import digest, prepare
from detector.preprocessing import (CLASSES, FEATURES, NUMERIC, TARGET, fit_training,
                                    parse, transform)


def record(i):
    category = list(TARGET)[i % 6]
    return {**dict.fromkeys(EXPECTED, "0"), "uid": f"private-{i}", "src_ip": "192.0.2.1",
            "dst_ip": "192.0.2.2", "src_port": str(i+1000), "dst_port": "80",
            "duration": str(i+1), "proto": "tcp", "ip_proto": "6", "conn_state": "SF",
            "attack_category": category, "attack_type": "icmp" if category == "dos" else "other",
            "traffic_type": str(int(category != "benign"))}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


class PreparationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "input.csv"
        self.out = self.root / "out"
        self.rows = [record(i) for i in range(240)]
        # Form a transitive chain via UID, reversed flow, and feature equality.
        self.rows[1]["uid"] = self.rows[0]["uid"]
        self.rows[2].update(src_ip="192.0.2.2", dst_ip="192.0.2.1",
                            src_port="80", dst_port=self.rows[1]["src_port"])
        self.rows[3]["duration"] = "3.00"
        self.rows += [self.rows[1].copy(), dict(self.rows[1], attack_category="ddos")]
        self.write_source()

    def write_source(self):
        with self.source.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=sorted(EXPECTED))
            writer.writeheader()
            writer.writerows(self.rows)
        h = digest(self.source)
        audit = dict(provenance=dict(network=dict(sha256=h)), network=dict(
            rows=len(self.rows), exact_duplicates=dict(excess_rows=1)))
        (self.root / "counts.json").write_text(json.dumps(audit))
        (self.root / "SUCCESS").write_text(h)

    def execute(self, out=None):
        with redirect_stdout(io.StringIO()):
            prepare(self.source, self.root, out or self.out)

    def test_end_to_end(self):
        self.execute()
        summary = read(self.out / "summary.json")
        self.assertEqual(summary["dedup"]["exact_copies"], 1)
        self.assertEqual(summary["dedup"]["representatives"], 241)
        self.assertEqual(summary["conflicts"]["original"]["mixed_vectors"], 2)
        self.assertEqual(summary["conflicts"]["target"]["mixed_vectors"], 1)
        self.assertFalse(any(summary["leakage"]["protected_cross_partition_keys"].values()))
        self.assertEqual(summary["leakage"]["shared_address_pairs"], 1)
        manifests = {}
        for part in ("train", "validation", "test"):
            with (self.out / "restricted" / f"{part}.csv").open() as f:
                rows = list(csv.DictReader(f))
            self.assertEqual({r["target"] for r in rows}, set(CLASSES))
            for row in rows:
                manifests[int(row["source_record"])] = (part, row)
        self.assertEqual(len(manifests), 241)
        chain = [manifests[i] for i in (1, 2, 3, 4, 242)]
        self.assertEqual(len({(p, r["group_id"]) for p, r in chain}), 1)
        self.assertEqual(manifests[2][1]["multiplicity"], "2")
        self.assertEqual(manifests[2][1]["attack_type"], "icmp")
        self.assertEqual(manifests[2][1]["protocol_screen"], "review")
        self.assertEqual(manifests[242][1]["attack_category"], "ddos")
        self.assertEqual(manifests[242][1]["target"], "denial_of_service")
        with closing(sqlite3.connect(self.out / "restricted/preparation.sqlite")) as db:
            self.assertEqual(db.execute("SELECT * FROM copies").fetchall(), [(241, 2)])
        with (self.out / "cases/observations.csv").open() as f:
            reader = csv.DictReader(f)
            self.assertEqual(reader.fieldnames, ["record_id", *FEATURES])
            observed = list(reader)
        self.assertEqual({r["record_id"] for r in observed},
                         {r["record_id"] for _, r in manifests.values()})
        self.assertEqual(len(observed), 241)
        self.assertTrue(all(len(r["record_id"]) == 32 for r in observed))
        self.assertNotIn("private-", str(observed))
        self.assertNotIn("192.0.2.", str(observed))
        train = [(parse(self.rows[n-1]), r["target"]) for n, (p, r) in manifests.items() if p=="train"]
        fitted, ref = fit_training(train)
        self.assertEqual(fitted["fill"], read(self.out / "preprocessing.json")["fill"])
        self.assertEqual(ref["global"], read(self.out / "benign_reference.json")["global"])
        self.assertEqual(read(self.out / "classes.json")["mapping"], TARGET)
        self.assertTrue((self.out / "SUCCESS").exists())

    def test_resume_and_determinism(self):
        with patch("detector.prepare.plan", side_effect=InterruptedError("fixture stop")):
            with self.assertRaises(InterruptedError):
                self.execute()
        self.assertFalse((self.out / "SUCCESS").exists())
        with patch("detector.prepare.ingest", side_effect=AssertionError("unexpected restart")):
            self.execute()
        self.execute()
        other = self.root / "repeat"
        self.execute(other)
        for filename in ("restricted/train.csv", "restricted/validation.csv", "restricted/test.csv",
                         "cases/observations.csv", "preprocessing.json", "benign_reference.json"):
            self.assertEqual(digest(self.out / filename), digest(other / filename))
        (self.out / "restricted/test.csv").write_text("damaged")
        with self.assertRaisesRegex(ValueError, "changed"):
            self.execute()

    def test_invalid_input_or_grouping(self):
        self.source.write_text("changed")
        with self.assertRaisesRegex(ValueError, "differs"):
            self.execute()
        for row in self.rows:
            row["uid"] = "single-group"
        self.write_source()
        with self.assertRaisesRegex(ValueError, "allocation failed"):
            self.execute()
        self.assertEqual(read(self.out / "summary.json")["status"], "BLOCKED")
        self.assertFalse((self.out / "SUCCESS").exists())
        self.assertFalse((self.out / "cases").exists())

    def test_missing_class(self):
        _, info = allocate([(i, (1, 1, 1, 1, 0)) for i in range(30)])
        self.assertTrue(any("web" in text for text in info["errors"]))

    def test_rare_class_in_only_three_groups(self):
        _, info = allocate([(i, (1, 1, 1, 1, int(i < 3))) for i in range(180)])
        self.assertEqual(info["errors"], [])
        for split in info["splits"].values():
            self.assertEqual(split["classes"]["web"], 1)

    def test_training_only_transform(self):
        values = [parse(record(i)) for i in range(105)]
        values[0][0] = None
        fitted, ref = fit_training(zip(values, ["benign"]*101 + list(CLASSES[1:])))
        self.assertEqual(fitted["fill"]["duration"], 53.5)
        self.assertEqual(ref["by_protocol"]["tcp"]["rows"], 101)
        self.assertEqual(ref["global"]["fields"]["duration"]["missing"], 1)
        unknown = parse(dict(record(4), proto="udp", duration="-"))
        vector = transform(unknown, fitted)
        self.assertEqual(vector[0], 53.5)
        self.assertEqual(vector[len(NUMERIC):], [0, 1, 1, 0])
        self.assertNotIn("udp", fitted["vocabulary"]["proto"])

    def test_transformed_overlap_blocks_publication(self):
        with patch("detector.prepare.transform", return_value=[1.0]):
            with self.assertRaisesRegex(ValueError, "Cross-partition"):
                self.execute()
        self.assertEqual(read(self.out / "leakage.json")["protected_cross_partition_keys"]["transformed"], 1)
        self.assertFalse((self.out / "SUCCESS").exists())
        self.assertFalse((self.out / "cases/observations.csv").exists())
