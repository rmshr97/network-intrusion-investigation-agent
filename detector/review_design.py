"""Development-only input audit. Candidate fields and grouping keys never enter the RF."""
from contextlib import closing
import json
import sqlite3

import numpy as np

from detector.partition import Components
from detector.predict import check
from detector.preprocessing import CLASSES, MISSING, NUMERIC, transform
from detector.reassess import FLOATS

EXTRA = ("service", "history", "missed_bytes", "ip_proto", "src_port", "dst_port")


def grouping(uid, vector, flow, y, subtype, validation):
    """Simulate one label-blind split of existing development members. No new manifest."""
    n = len(y)
    links = Components(n)
    for i, (a, b) in enumerate(zip(uid, vector, strict=True)):
        links.join(i, int(a))
        links.join(i, int(b))
    roots = np.fromiter((links.root(i) for i in range(n)), dtype=np.int32, count=n)
    sizes = np.bincount(roots)
    order = np.random.default_rng(42).permutation(np.flatnonzero(sizes))
    cut = int(np.argmin(np.abs(np.cumsum(sizes[order])-validation.sum())))+1
    take = np.zeros(n, dtype=bool)
    take[order[:cut]] = True
    proposed = take[roots]
    check(np.array_equal(proposed, proposed[uid]) and np.array_equal(proposed, proposed[vector]),
          "UID or predictor protection failed")

    def overlap(mask):
        train = np.bincount(flow[~mask], minlength=n)
        val = np.bincount(flow[mask], minlength=n)
        shared = (train > 0) & (val > 0)
        def tv(a):
            left = np.bincount(a[~mask], minlength=int(a.max())+1)/(~mask).sum()
            right = np.bincount(a[mask], minlength=len(left))/mask.sum()
            return float(abs(left-right).sum()/2)
        return dict(train=int((~mask).sum()), validation=int(mask.sum()),
                    shared_tuples=int(shared.sum()), validation_tuples=int((val > 0).sum()),
                    exposed_train_rows=int(train[shared].sum()), exposed_validation_rows=int(val[shared].sum()),
                    class_tv=tv(y), subtype_tv=tv(subtype))
    original = overlap(validation)
    check(not original["shared_tuples"], "Original tuple overlap")
    return dict(original=original, simulated=overlap(proposed),
                simulated_groups=len(order), simulated_max_group=int(sizes.max()))


def collision_errors(vector, y):
    """Minimum in-sample mistakes of any one-label lookup on these exact vectors."""
    pair, count = np.unique(vector.astype(np.int64)*len(CLASSES)+y, return_counts=True)
    best = np.zeros(int(vector.max())+1, dtype=np.int32)
    np.maximum.at(best, pair//len(CLASSES), count)
    return int(len(y)-best.sum())


def candidate_audit(vector, extras, y, val):
    result = {}
    base = {k: collision_errors(vector[mask], y[mask]) for k, mask in (("train", ~val), ("validation", val))}
    for field, a in extras.items():
        # Code zero represents a missing marker. Nominal codes never leave the audit.
        train = np.bincount(a[~val], minlength=int(a.max())+1)
        valid = np.bincount(a[val], minlength=len(train))
        entry = dict(distinct_train=int((train[1:] > 0).sum()), distinct_validation=int((valid[1:] > 0).sum()),
                     missing_train=int(train[0]), missing_validation=int(valid[0]),
                     unseen_validation=int(valid[1:][train[1:] == 0].sum()),
                     tv=float(abs(train/train.sum()-valid/valid.sum()).sum()/2))
        # Dense codes keep the count array bounded even for high-cardinality history strings.
        _, refined = np.unique(vector.astype(np.int64)*len(train)+a, return_inverse=True)
        for k, mask in (("train", ~val), ("validation", val)):
            entry[k+"_collision_reduction"] = base[k]-collision_errors(refined[mask], y[mask])
        result[field] = entry
    return dict(base_collision_errors=base, candidates=result)


def read_development(path, columns, prep, n, audit):
    """Reconstruct float32 RF inputs from the verified stage 04 predictor signatures."""
    width = len(prep["output_features"])
    x = np.empty((n, width), np.float32)
    val = np.empty(n, bool)
    y, subtype = (np.empty(n, np.int32) for _ in range(2))
    group = np.empty(n, np.int64)
    names, categories = {}, {}
    fields = ""
    if audit:
        uid, vector, flow = (np.empty(n, np.int32) for _ in range(3))
        key_maps = [{}, {}, {}]
        extras = {k: np.empty(n, np.int32) for k in EXTRA}
        dictionaries = {k: {} for k in EXTRA}
        fields = ",uid,flow," + ",".join(f"json_extract(raw, '$[{columns.index(k)}]')" for k in EXTRA)
    join = " JOIN source_rows USING(n)" if audit else ""
    sql = f"""SELECT part,component,target,subtype,signature{fields}
              FROM assigned{join} WHERE part IN ('train','validation') ORDER BY id"""
    total = 0
    pos = len(NUMERIC)
    end = pos+FLOATS.size
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=FILE")
        for i, (part, g, label, sub, sig, *rest) in enumerate(db.execute(sql)):
            check(i < n and not any(sig[:pos]), "Unexpected row count or missing numeric predictors")
            val[i], group[i], y[i] = part == "validation", g, CLASSES.index(label)
            subtype[i] = names.setdefault(sub, len(names))
            suffix = sig[end:]
            if suffix not in categories:
                values = [0.]*pos + json.loads(suffix)
                categories[suffix] = transform(values, prep)[pos:]
            x[i, :pos] = FLOATS.unpack_from(sig, pos)
            x[i, pos:] = categories[suffix]
            if audit:
                # Equal signatures necessarily map to equal transformed values.
                # These are stage 04 encodings, not newly fitted simulation transforms.
                for arr, mapping, key in zip((uid, vector, flow), key_maps, (rest[0], x[i].tobytes(), rest[1])):
                    arr[i] = mapping.setdefault(key, i)
                for k, value in zip(EXTRA, rest[2:], strict=True):
                    token = str(value).strip()
                    d = dictionaries[k]
                    extras[k][i] = 0 if token.lower() in MISSING else d.setdefault(token, len(d)+1)
            total += 1
            if total % 100000 == 0:
                print(f"Read {total:,}/{n:,} development rows", flush=True)
    check(total == n and np.isfinite(x).all(), "Development matrix mismatch")
    design = {}
    if audit:
        del key_maps, dictionaries
        print("Simulating UID and vector isolation without moving rows", flush=True)
        design["grouping"] = grouping(uid, vector, flow, y, subtype, val)
        print("Checking excluded fields for information loss and shift", flush=True)
        design["features"] = candidate_audit(vector, extras, y, val)
    return x, y, val, group, np.asarray(list(names))[subtype], design
