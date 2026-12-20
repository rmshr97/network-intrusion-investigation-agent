"""Load a trusted local RF bundle and describe one preliminary classification."""
import hashlib
from importlib.metadata import version
import json
import math
from pathlib import Path
import pickle
import platform

from detector.preprocessing import CLASSES, FEATURES, NUMERIC, CATEGORICAL, TARGET, parse, transform

ASSETS = ("preprocessing.json", "benign_reference.json", "schema.json", "classes.json")
PACKAGES = ("numpy", "scipy", "scikit-learn", "joblib", "threadpoolctl")
MODEL = "forest.pkl"


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def versions():
    return {"python": platform.python_version(), **{name: version(name) for name in PACKAGES}}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def feature_names(preprocessor):
    names = list(NUMERIC)
    for key in CATEGORICAL:
        names.extend(f"{key}={v}" for v in preprocessor["vocabulary"][key])
        names.append(f"{key}:unknown")
    check(names == [f["name"] for f in preprocessor["output_features"]],
          "Preprocessor column order differs from the transformer")
    return names


def check_assets(assets, train_sha):
    prep, ref = assets["preprocessing.json"], assets["benign_reference.json"]
    check(assets["classes.json"] == {"order": list(CLASSES), "mapping": TARGET},
          "Class mapping mismatch")
    check(assets["schema.json"]["features"] == list(FEATURES), "Unexpected raw features")
    for obj in (prep, ref):
        check(obj["fit_partition"] == "train" and obj["training_manifest_sha256"] == train_sha,
              "Asset is not bound to this training partition")
    check(set(prep["fill"]) == set(FEATURES), "Unexpected imputer schema")
    return feature_names(prep)


def class_indices(values):
    """The RF sees integer target IDs. A tree sees indices into forest.classes_."""
    check(len(values) == len(CLASSES) and set(values) == set(range(len(CLASSES))),
          "Unexpected class indices")
    return [int(i) for i in values]


def check_forest(forest, manifest):
    check(class_indices(forest.classes_) == manifest["forest_class_ids"], "RF class order changed")
    check(forest.n_features_in_ == len(manifest["feature_names"]), "RF feature count mismatch")
    check(len(forest.estimators_) == manifest["configuration"]["n_estimators"], "Tree count mismatch")
    for tree in forest.estimators_:
        class_indices(tree.classes_)


def model_id(hashes):
    return "rf-" + hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()[:24]


def load_detector(bundle):
    """Only use locally trusted files. Consistency hashes cannot authenticate pickle."""
    root = Path(bundle)
    return read_verified_bundle(root, (root / "SUCCESS").read_text().strip())


def read_verified_bundle(root, checksum):
    """Used for both pre-publication round-trip checks and completed bundles."""
    manifest_file = root / "manifest.json"
    check(checksum == digest(manifest_file),
          "Missing or mismatched model completion marker")
    m = json.loads(manifest_file.read_text(encoding="utf-8"))
    check(m["format"] == 1 and m["estimator"] == "RandomForestClassifier", "Unknown model format")
    check(m["versions"] == versions(), "Training and runtime versions differ")
    check(m["preprocessing_code_sha256"] == digest(Path(__file__).with_name("preprocessing.py")),
          "Transformer implementation changed")
    hashes = m["sha256"]
    check(m["model_id"] == model_id(hashes), "Model identifier mismatch")
    for name in (*ASSETS, MODEL):
        check(digest(root / name) == hashes[name], f"Artifact mismatch: {name}")
    assets = {name: json.loads((root / name).read_text(encoding="utf-8")) for name in ASSETS}
    names = check_assets(assets, m["training_manifest_sha256"])
    check(names == m["feature_names"] and m["class_order"] == list(CLASSES),
          "Incompatible label or feature order")
    check(m["benign_reference_id"] == assets["benign_reference.json"]["reference_id"]
          and m["preprocessing_id"] == hashes["preprocessing.json"], "Reference identifier mismatch")
    check((root / MODEL).stat().st_size == m["model_bytes"], "Model size mismatch")
    # All metadata and digest checks precede deserialization.
    with (root / MODEL).open("rb") as f:
        forest = pickle.load(f)
    check_forest(forest, m)
    return forest, m, assets["preprocessing.json"], assets["benign_reference.json"]


def maxima(values):
    best = max(values)
    return [i for i, value in enumerate(values) if value == best]


def describe(forest, vector, identifier):
    """One traversal per tree. Average scores and count top choices separately."""
    order = class_indices(forest.classes_)
    totals, votes = [0.0] * len(CLASSES), [0] * len(CLASSES)
    tied_trees = 0
    trees = len(forest.estimators_)
    check(trees > 0, "Empty forest")
    for tree in forest.estimators_:
        scores = [0.0] * len(CLASSES)
        columns = class_indices(tree.classes_)
        for j, value in zip(columns, tree.predict_proba([vector])[0], strict=True):
            scores[order[j]] = float(value)
        check(all(math.isfinite(p) and 0 <= p <= 1 for p in scores)
              and math.isclose(sum(scores), 1.0, abs_tol=1e-8), "Invalid tree probabilities")
        for i, p in enumerate(scores):
            totals[i] += p
        winners = maxima(scores)
        votes[winners[0]] += 1
        tied_trees += len(winners) > 1

    means = [s / trees for s in totals]
    winners = maxima(means)
    top, runner_up = sorted(means, reverse=True)[:2]
    return {
        "model_id": identifier, "preliminary_class": CLASSES[winners[0]],
        "class_scores": dict(zip(CLASSES, means)), "top_two_gap": top - runner_up,
        "tree_count": trees, "tree_votes": dict(zip(CLASSES, votes)),
        "tree_disagreement": 1 - max(votes) / trees,
        "score_leaders": [CLASSES[i] for i in winners],
        "vote_leaders": [CLASSES[i] for i in maxima(votes)],
        "tied_tree_count": tied_trees, "tie_rule": "first exact maximum in saved class order",
        "interpretation": "Scenario classification requires corroboration. "
                          "Disagreement is not a calibrated error probability.",
    }


def predict_one(detector, observation):
    """Accept one case with the exact stage 04 CSV schema. No file or split selection."""
    check(set(observation) == {"record_id", *FEATURES}, "Expected opaque ID and 14 features only")
    forest, manifest, fitted, _reference = detector
    result = describe(forest, transform(parse(observation), fitted), manifest["model_id"])
    return {"record_id": observation["record_id"], **result}
