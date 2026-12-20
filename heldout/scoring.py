"""Read only the test assignment and compute both attack scores in the RF pass."""
from contextlib import closing
import csv
from io import BytesIO
from itertools import batched, zip_longest
import json
import sqlite3

import numpy as np

from detector.frozen import calibrated_attack
from detector.predict import ASSETS, check, digest
from detector.preprocessing import CLASSES, FEATURES, TARGET, parse, transform
from detector.validate import batch_scores
from .storage import publish, read, sha

DATABASE = "restricted/preparation.sqlite"
MEMBERS = "restricted/test.csv"
BATCH = 4096


def inputs(prep, model, plan, log):
    expected = plan["inputs"]
    for name, checksum in expected.items():
        log("Checking " + name)
        check(digest(prep/name) == checksum, "Preparation changed: " + name)
    hashes = read(prep/"SUCCESS")
    summary = read(prep/"summary.json")
    leakage = read(prep/"leakage.json")
    check(summary["status"] == "COMPLETE" and not summary["allocation"]["errors"]
          and summary["leakage"] == leakage and leakage["checks_passed"] is True
          and leakage["protected_cross_partition_keys"] == dict.fromkeys(
              ("component", "exact", "flow", "rid", "signature", "transformed", "uid"), 0),
          "Preparation checks failed")
    check(model["preparation_sha256"] == expected[DATABASE]
          and model["training_manifest_sha256"] == hashes["restricted/train.csv"]
          and all(model["sha256"][k] == hashes[k] for k in ASSETS),
          "Preparation differs from frozen training source")
    return summary["allocation"]["splits"]["test"]


def observations(prep):
    columns = read(prep/"schema.json")["source_columns"]
    check(len(columns) == len(set(columns)), "Duplicate source fields")
    fields = ", ".join(f"json_extract(raw, '$[{columns.index(k)}]')" for k in FEATURES)
    sql = f"""SELECT rid,component,target,original,subtype,{fields}
              FROM assigned JOIN source_rows USING(n) WHERE part='test' ORDER BY rid"""
    uri = (prep/DATABASE).resolve().as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db, (prep/MEMBERS).open(
            encoding="utf-8", newline="") as f:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=FILE")
        previous = ""
        for row, member in zip_longest(db.execute(sql), csv.DictReader(f, strict=True)):
            check(row is not None and member is not None, "Test length mismatch")
            rid, group, label, category, subtype, *values = row
            expected = tuple(member[k] for k in ("record_id", "group_id", "target",
                                                  "attack_category", "attack_type"))
            check((rid, str(group), label, category, subtype) == expected and rid > previous
                  and TARGET[category] == label, "Test membership mismatch")
            previous = rid
            case = dict(zip(FEATURES, values, strict=True), record_id=rid)
            yield case, group, CLASSES.index(label), category, subtype


def block_predictions(folder, number, identity, block, release):
    """An immutable checkpoint binds each committed batch to the design and ordered IDs."""
    detector, mapping, _ = release
    forest, _, fitted, _ = detector
    ids = [r[0]["record_id"] for r in block]
    key = sha(json.dumps([identity, number, ids]).encode())
    prefix = f"{number:06d}-"
    existing = list(folder.glob(prefix+"*.npz"))
    if existing:
        check(len(existing) == 1, "Ambiguous checkpoint")
        path = existing[0]
        check(path.stem == prefix+digest(path), "Damaged checkpoint")
        with np.load(path, allow_pickle=False) as z:
            check(z["key"].item() == key, "Checkpoint design or input changed")
            return tuple(z[k] for k in ("scores", "votes", "ties", "raw", "adjusted"))
    vectors = np.asarray([transform(parse(row[0]), fitted) for row in block], dtype=np.float32)
    scores, votes, ties = batch_scores(forest, vectors)
    benign = scores[:, CLASSES.index("benign")]
    raw, adjusted = 1 - benign, calibrated_attack(benign, mapping)
    buf = BytesIO()
    np.savez(buf, key=key, scores=scores, votes=votes, ties=ties, raw=raw, adjusted=adjusted)
    data = buf.getvalue()
    publish(folder/(prefix+sha(data)+".npz"), data)
    return scores, votes, ties, raw, adjusted


def collect(prep, split, release, folder, identity, log):
    folder.mkdir(exist_ok=True)
    n = split["rows"]
    ids, categories, subtypes, features = [], [], [], []
    groups = np.empty(n, dtype=np.int64)
    y, ties = (np.empty(n, dtype=np.int32) for _ in range(2))
    scores = np.empty((n, len(CLASSES)))
    votes = np.empty_like(scores, dtype=np.int32)
    raw, adjusted = np.empty(n), np.empty(n)
    offset = 0
    for number, block in enumerate(batched(observations(prep), BATCH)):
        end = offset + len(block)
        check(end <= n, "Unexpected test rows")
        for j, (case, group, label, category, subtype) in enumerate(block, offset):
            ids.append(case["record_id"])
            groups[j], y[j] = group, label
            categories.append(category)
            subtypes.append(subtype)
            # Keep just feature strings in memory until the sample is chosen.
            features.append(tuple(case[k] for k in FEATURES))
        sl = slice(offset, end)
        scores[sl], votes[sl], ties[sl], raw[sl], adjusted[sl] = block_predictions(
            folder, number, identity, block, release)
        offset = end
        log(f"Committed test rows {end:,}/{n:,}")
    check(offset == n and len(np.unique(groups)) == split["groups"]
          and {c:int((y == j).sum()) for j,c in enumerate(CLASSES)} == split["classes"]
          and np.all(votes.sum(axis=1) == 50) and np.allclose(scores.sum(axis=1), 1)
          and np.array_equal(raw, 1-scores[:, CLASSES.index("benign")])
          and np.isfinite(adjusted).all() and ((0 <= adjusted) & (adjusted <= 1)).all(),
          "Test totals or RF output mismatch")
    return dict(ids=ids, groups=groups, y=y, scores=scores, votes=votes, ties=ties,
                original=np.asarray(categories), subtype=np.asarray(subtypes),
                features=features, raw=raw, adjusted=adjusted)
