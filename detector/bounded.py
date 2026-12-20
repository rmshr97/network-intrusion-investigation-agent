"""Bounded, one-factor RF comparisons. Manual execution only, with per-arm checkpoints."""
import argparse
import csv
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path
import platform
import time

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from threadpoolctl import threadpool_limits

from detector.bounded_metrics import evaluate, render
from detector.predict import check, digest, load_detector, versions
from detector.preprocessing import CLASSES, FEATURES, TARGET
from detector.train import TRAIN, preparation_metadata, training_rows, configuration, publish
from detector.validate import (ROOT, DATABASE, VALIDATION, preflight, validation_rows, read, save)

PREP = ROOT/"local/prepare/stage04"
BASE = ROOT/"local/reassessment/rfnone/train/detector"
REVIEW = ROOT/"local/reassessment/review50"
ARMS = {"reference": {}, "group": {}, "leaf10": {"min_samples_leaf": 10}, "depth25": {"max_depth": 25}}
SCRIPTS = ("bounded.py", "bounded_metrics.py", "train.py", "validate.py", "predict.py",
           "preprocessing.py", "validation_metrics.py", "review_metrics.py")


@dataclass
class Sample:
    x: np.ndarray
    y: np.ndarray
    groups: np.ndarray
    subtype: np.ndarray
    ids: list
    original: list


def log(message):
    print(message, flush=True)


def inputs():
    hashes, val, base = preflight(PREP, BASE)
    meta, _, train, names = preparation_metadata(PREP)
    check(base["model_id"] == "rf-e879fe1b41a5342a9bfcbef3" and base["versions"] == versions()
          and base["weighting"] == "none" and base["input_features"] == list(FEATURES)
          and base["feature_names"] == names and base["class_order"] == list(CLASSES)
          and base["configuration"] == configuration(meta["preprocessing.json"],50,15,2,42,"none"),
          "Unexpected baseline settings")
    check(digest(REVIEW/"review.json") == read(REVIEW/"SUCCESS")["review.json"], "Review50 changed")
    prior = read(REVIEW/"review.json")
    check(prior["manifest_sha256"] == digest(BASE/"manifest.json")
          and prior["validation_sha256"] == hashes[VALIDATION], "Reference inputs changed")
    for key in (TRAIN, VALIDATION, DATABASE):
        log(f"Verifying stage 04 {key}")
        check(digest(PREP/key) == hashes[key], f"Changed preparation input {key}")
    return hashes, meta, train, val, base, prior


def train_members(meta):
    # training_rows verifies ID and label in the same ordered, fingerprinted manifest.
    with (PREP/TRAIN).open(encoding="utf-8",newline="") as f:
        for pair,row in zip_longest(training_rows(PREP,meta),csv.DictReader(f,strict=True)):
            check(pair is not None and row is not None, "Training metadata mismatch")
            values, label = pair
            check(CLASSES[label] == row["target"] == TARGET[row["attack_category"]], "Training order mismatch")
            yield None, int(row["group_id"]), label, row["attack_category"], row["attack_type"], values


def materialize(rows, split, width, validation):
    n = split["rows"]
    sample = Sample(np.empty((n,width), np.float32), np.empty(n,np.int32), np.empty(n,np.int64),
                    np.empty(n,object), [], [])
    total, subtypes = 0, {}
    for i,(rid,group,y,original,subtype,values) in enumerate(rows):
        check(i<n and len(values)==width and TARGET[original]==CLASSES[y], "Bad development row")
        sample.x[i] = values
        sample.y[i],sample.groups[i] = y,group
        sample.subtype[i] = subtypes.setdefault(subtype, subtype)
        if validation:
            sample.ids.append(rid)
            sample.original.append(original)
        total += 1
        if total % 100000 == 0:
            log(f"Loaded {total:,}/{n:,} rows")
    check(total == n and np.isfinite(sample.x).all()
          and len(np.unique(sample.groups)) == split["groups"]
          and np.bincount(sample.y,minlength=len(CLASSES)).tolist()==[split["classes"][k] for k in CLASSES],
          "Development population mismatch")
    return sample


def group_weights(y, groups):
    """Mild inverse component-size adjustment. Preserve each class's training mass."""
    _, codes, sizes = np.unique(groups, return_inverse=True, return_counts=True)
    raw = sizes[codes].astype(float)**(-1/8)
    class_size = np.bincount(y, minlength=len(CLASSES))
    check(class_size.min()>0, "Missing training class")
    w = raw*(class_size/np.bincount(y, weights=raw))[y]
    check(np.isfinite(w).all() and w.min()>0 and np.allclose(np.bincount(y,weights=w),class_size),
          "Unexpected training weight mass")
    giant = codes == sizes.argmax()
    return w, dict(method="component_size^(-1/8), normalised within each training class",
                   minimum=float(w.min()), maximum=float(w.max()), largest_before=float(giant.mean()),
                   largest_after=float(w[giant].sum()/w.sum()),
                   effective_rows=float(w.sum()**2/np.dot(w,w)),
                   class_mass=np.bincount(y,weights=w).tolist())


def fit_arm(arm, base, train, hashes, destination):
    check(arm in ARMS and arm != "reference", "Reference must never be refitted")
    config = dict(base["configuration"], **ARMS[arm])
    w, representation = None, {"method":"unit sample weights"}
    if arm == "group":
        w, representation = group_weights(train.y,train.groups)
    forest = RandomForestClassifier(**config)
    with threadpool_limits(limits=1):
        start = time.perf_counter()
        forest.fit(train.x, train.y, sample_weight=w)
        elapsed = time.perf_counter()-start
    check(all(forest.get_params()[k]==v for k,v in config.items())
          and list(forest.classes_) == base["forest_class_ids"], "Changed model settings")
    # Reuse only invariant provenance and asset metadata. publish supplies new model hashes and ID.
    manifest = {k:v for k,v in base.items() if k not in ("model_id","sha256","model_bytes")}
    manifest.update(configuration=config, training_code_sha256=digest(Path(__file__)),
                    fit_seconds=elapsed, platform=platform.platform(), cpu=platform.processor(),
                    trial=arm, reference_model_id=base["model_id"], sample_weight=representation,
                    evaluation="Strict validation results saved separately in the bounded round.")
    publish(PREP, destination, forest, manifest, hashes, log)
    return destination/"detector"


def verify_replay(result, prior):
    check(result["model_id"] == prior["model_id"], "Reference ID changed")
    for key in ("training","validation"):
        check(result[key]["confusion"] == prior[key]["confusion"] and
              abs(result[key]["brier"]-prior[key]["brier"])<1e-10, "Reference replay mismatch")
    check(result["validation"]["subtypes"] == prior["subtypes"], "Reference subtype mismatch")
    check(abs(result["calibration"]["sigmoid_attack"]["brier"]
              - prior["calibration"]["sigmoid_attack"]["brier"]) < 1e-6, "Calibration replay mismatch")


def checkpoint(arm_dir, arm):
    if not (arm_dir/"SUCCESS").is_file():
        return None
    marker = read(arm_dir/"SUCCESS")
    number = marker["attempt"]
    check(type(number) is int and number>0, "Bad checkpoint")
    attempt = arm_dir/f"attempt{number}"
    expected = {"metrics.json"}
    if arm != "reference":
        expected.update(("detector/manifest.json","detector/SUCCESS","detector/forest.pkl",
                         "restricted/predictions.csv","restricted/confident_errors.json"))
    check(set(marker["files"])==expected and all(digest(attempt/k)==marker["files"][k] for k in expected),
          f"Changed checkpoint for {arm}")
    return read(attempt/"metrics.json")


def execute(out, resume):
    check(not (out/"SUCCESS").exists(), "Completed round already exists")
    if resume:
        check((out/"plan.json").is_file(), "No saved round plan")
    else:
        check(not out.exists(), "Choose a new run name or explicitly resume an incomplete run")
    hashes, meta, train_split, val_split, base, prior = inputs()
    plan = dict(arms=ARMS, reference=digest(BASE/"manifest.json"), review=digest(REVIEW/"review.json"),
                inputs={k:hashes[k] for k in (TRAIN,VALIDATION,DATABASE)}, versions=versions(),
                code={k:digest(Path(__file__).with_name(k)) for k in SCRIPTS})
    if resume:
        check(read(out/"plan.json")==plan, "Round inputs or implementation changed")
    else:
        out.mkdir(parents=True, exist_ok=False)
        save(out/"plan.json",plan)
    width = len(base["feature_names"])
    log("Loading verified training rows in the original order")
    train = materialize(train_members(meta),train_split,width,False)
    log("Loading the original validation members")
    val = materialize(validation_rows(PREP,meta["preprocessing.json"]),val_split,width,True)
    check(not np.intersect1d(train.groups,val.groups).size,"Component overlap")
    results = {}
    for arm in ARMS:
        path = out/arm
        path.mkdir(exist_ok=True)
        completed = checkpoint(path,arm)
        if completed is not None:
            log(f"Verified completed arm {arm}")
            results[arm] = completed
            continue
        number = 1
        while (path/f"attempt{number}").exists():
            number += 1
        dest = path/f"attempt{number}"
        dest.mkdir()
        log(f"Starting {arm}, attempt {number}")
        bundle = BASE if arm=="reference" else fit_arm(arm,base,train,hashes,dest)
        forest, manifest, _, _ = load_detector(bundle)
        check(manifest["configuration"] == dict(base["configuration"],**ARMS[arm])
              and manifest["training_manifest_sha256"] == hashes[TRAIN]
              and manifest["preprocessing_id"] == base["preprocessing_id"], "Trial mismatch")
        result = evaluate(forest,manifest,train,val,dest,arm!="reference",log)
        del forest
        if arm=="reference":
            verify_replay(result,prior)
        result.update(sample_weight=manifest.get("sample_weight",{"method":"unit sample weights"}),
                      detector=str(bundle.relative_to(ROOT)), manifest_sha256=digest(bundle/"manifest.json"))
        save(dest/"metrics.json",result)
        files = ["metrics.json"]
        if arm!="reference":
            files.extend(["detector/manifest.json","detector/SUCCESS","detector/forest.pkl",
                          "restricted/predictions.csv","restricted/confident_errors.json"])
        save(dest/"complete.json",dict(attempt=number,files={k:digest(dest/k) for k in files}))
        (dest/"complete.json").rename(path/"SUCCESS")
        results[arm]=result
        log(f"Completed {arm} · validation macro F1 {result['validation']['macro']['f1']:.2%}")
    save(out/"comparison.json", results)
    (out/"summary.md").write_text(render(results),encoding="utf-8")
    save(out/"SUCCESS.partial",{k:digest(out/k) for k in ("plan.json","summary.md","comparison.json")})
    (out/"SUCCESS.partial").rename(out/"SUCCESS")
    log(f"SUCCESS: {out/'summary.md'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run",required=True)
    parser.add_argument("--resume",action="store_true")
    args = parser.parse_args()
    if not args.run.isalnum():
        parser.error("Use a new alphanumeric name")
    execute(ROOT/"local/reassessment"/args.run,args.resume)


if __name__=="__main__":
    main()
