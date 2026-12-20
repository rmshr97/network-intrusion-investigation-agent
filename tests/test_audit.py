"""Small synthetic checks only. No real input paths are read."""
import csv
import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path

from detector.audit import EXPECTED, protocol_check, run


class AuditTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.csv = self.root / "fixture.csv"
        self.output = self.root / "output"
        base = dict(uid="private-uid", src_ip="192.0.2.1", dst_ip="192.0.2.2",
                    src_port="8000", dst_port="80", proto="tcp", ip_proto="6",
                    duration="1.5", service="-", history="weird,\nvalue", traffic_type="1",
                    attack_category="dos", attack_type="syn")
        self.rows = [base, base, dict(base, attack_type="icmp"),
                     dict(base, uid="other", attack_category="ddos"),
                     dict(base, uid="", src_ip="192.0.2.3", attack_category="benign",
                          attack_type="none", traffic_type="0"),
                     dict(base, uid="last", proto="udp", ip_proto="6", duration="NaN",
                          attack_type="udp")]
        with self.csv.open("w", encoding="utf-8-sig", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=sorted(EXPECTED))
            writer.writeheader()
            writer.writerows(self.rows)

    def audit(self, radio=None):
        with redirect_stdout(io.StringIO()):
            run(self.csv, radio, self.output)
        raw = (self.output / "counts.json").read_text(encoding="utf-8")
        data = json.loads(raw)
        summary = (self.output / "summary.md").read_text(encoding="utf-8")
        for token in ("private-uid", "192.0.2.", "weird"):
            self.assertNotIn(token, raw + summary)
        self.assertEqual((self.output / "SUCCESS").read_text().strip(),
                         data["provenance"]["network"]["sha256"])
        self.assertEqual(len(list(self.output.iterdir())), 3)
        return data

    def test_network_counts_and_redaction(self):
        data = self.audit()
        self.assertIsNone(data["radio"])
        net = data["network"]
        self.assertEqual(net["rows"], 6)
        self.assertEqual(net["columns"]["duration"]["missing"], 1)
        self.assertEqual(net["columns"]["duration"]["inferred"], "real")
        self.assertEqual(net["classes"]["traffic_type"], {"0": 1, "1": 5})
        self.assertEqual(len(net["joint_labels"]), 5)
        self.assertEqual(net["exact_duplicates"]["excess_rows"], 1)
        self.assertEqual(net["exact_duplicates"]["rows_in_repeated_sets"], 2)
        self.assertEqual(net["protocol_checks"], dict(review=1, consistent=4,
                         unassessed=1, protocol_number_conflicts=1))
        self.assertEqual([net["duplicates"][k]["rows_in_conflicts"] for k in
                          ("all_nonlabels", "without_uid", "behaviour")], [3, 4, 5])
        self.assertEqual(net["duplicates"]["behaviour"]["conflicts_by_label"]["traffic_type"], 1)
        uid = net["groups"]["uid"]
        self.assertEqual(uid["distinct_groups"], 3)
        self.assertEqual(uid["excess_rows"], 2)
        self.assertEqual(uid["rows_with_missing_key"], 1)
        self.assertEqual(uid["groups_with_multiple_label_triples"], 1)
        self.assertEqual(uid["by_label"]["attack_category"]["groups_per_class"],
                         {"dos": 2, "ddos": 1})
        self.assertIsNone(net["independent_captures_per_class"])
        self.assertIsNone(net["time"]["overlap"])
        with self.assertRaises(FileExistsError):
            run(self.csv, None, self.output)

    def test_radio_overlap_is_unknown(self):
        radio = self.root / "test radio.db"
        with closing(sqlite3.connect(radio)) as db:
            db.execute("CREATE TABLE lower_layer_data(cellid, ue_id, rnti, timestamp REAL)")
            db.executemany("INSERT INTO lower_layer_data VALUES (1,?,?,?)", [
                (1, "A", 1700000000010), (1, "A", 1700000000000),
                (1, "A", 1700000000010), (2, "A", 1700000000010),
                (1, "B", 1700000000030), (1, None, None)])
            db.commit()
        before = radio.read_bytes()
        stats = self.audit(radio)["radio"]
        self.assertEqual(before, radio.read_bytes())
        self.assertEqual(stats["clock"]["possible_unix_unit"], "milliseconds")
        self.assertEqual(stats["sample_intervals"]["min_ticks"], 10)
        self.assertEqual(stats["coverage"]["invalid_time"], 1)
        self.assertEqual(stats["ambiguous_radio_keys"]["repeated_device_ticks"], 1)
        self.assertEqual(stats["ambiguous_radio_keys"]["ticks_with_multiple_devices"], 1)
        self.assertEqual(stats["device_mapping"]["pairs_with_multiple_rntis"], 1)
        self.assertEqual(stats["device_mapping"]["pairs_with_multiple_ue_ids"], 1)
        self.assertIsNone(stats["overlap"])
        self.assertEqual(stats["linkage"], "unavailable")

    def test_bad_record_stops_without_success(self):
        with self.csv.open("a") as f:
            f.write("bad,row\n")
        with self.assertRaisesRegex(ValueError, "column count"):
            self.audit()
        self.assertFalse((self.output / "SUCCESS").exists())

    def test_no_forced_protocol_for_ambiguous_names(self):
        for attack in ("probe", "tcp_udp", "http", "none"):
            self.assertEqual(protocol_check(attack, "udp", "17"), ("unassessed", False))
        self.assertEqual(protocol_check("tcp_ack", "udp", "17"), ("review", False))
        self.assertEqual(protocol_check("syn", "tcp", "NaN"), ("consistent", False))

    def test_schema_drift_and_empty_csv_stop(self):
        self.csv.write_text("uid,timestamp\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Header differs"):
            self.audit()
        self.output = self.root / "second"
        self.csv.write_text(",".join(sorted(EXPECTED)) + "\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "no records"):
            self.audit()

    def test_missing_radio_not_created(self):
        missing = self.root / "absent.db"
        with self.assertRaises(FileNotFoundError):
            self.audit(missing)
        self.assertFalse(missing.exists())
        self.assertFalse((self.output / "SUCCESS").exists())
