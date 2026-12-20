"""Read the final, locally trusted RF and its supplementary binary calibration."""
import hashlib
import json
import math
from pathlib import Path

import numpy as np
from scipy.special import expit

from detector.predict import check, digest, load_detector, predict_one

APPROVED = "rf-00f4367e59de22ca43c75434"
RF_MANIFEST = "ccb21e1d85efbae4c38c45fac43a66a05bd1332c3d0ead45bb3e4b4e5de55874"
EPS = 1e-12
METHOD = "sigmoid_on_attack_log_odds_v1"


def attack_logit(benign):
    """Same endpoint floors as the component-separated validation analysis."""
    p = np.asarray(benign, dtype=float)
    check(np.isfinite(p).all() and (p >= 0).all() and (p <= 1).all(), "Invalid raw benign score")
    return np.log(np.maximum(1-p, EPS)) - np.log(np.maximum(p, EPS))


def check_map(mapping):
    check(mapping["method"] == METHOD and mapping["epsilon"] == EPS
          and mapping["model_id"] == APPROVED and mapping["fit_partition"] == "validation"
          and mapping["threshold"] is None, "Unexpected calibration specification")
    a, b = mapping["slope"], mapping["intercept"]
    check(all(type(v) in (int, float) and math.isfinite(v) for v in (a, b))
          and 0 < a <= 20 and -30 <= b <= 30, "Invalid or constant calibration")


def calibrated_attack(benign, mapping):
    check_map(mapping)
    return expit(mapping["slope"] * attack_logit(benign) + mapping["intercept"])


def runtime_hashes():
    return {k: digest(Path(__file__).with_name(k)) for k in ("predict.py", "preprocessing.py", "frozen.py")}


def freeze_id(manifest):
    encoded = json.dumps(manifest, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return "freeze-" + hashlib.sha256(encoded).hexdigest()[:24]


def load_frozen(root):
    """Verify the release before deserialising the pinned, trusted local forest."""
    root = Path(root)
    marker = json.loads((root/"SUCCESS").read_text(encoding="utf-8"))
    for name in ("manifest.json", "summary.md"):
        check(digest(root/name) == marker[name], f"Changed release file {name}")
    metadata = json.loads((root/"manifest.json").read_text(encoding="utf-8"))
    check(metadata["format"] == 1 and marker["freeze_id"] == freeze_id(metadata)
          and metadata["runtime_sha256"] == runtime_hashes(), "Release identity or runtime changed")
    check(metadata["model_id"] == APPROVED and metadata["rf_manifest_sha256"] == RF_MANIFEST
          == digest(root/"detector/manifest.json"), "Wrong RF bundle")
    check(digest(root/"calibration.json") == metadata["calibration_sha256"], "Changed calibration")
    mapping = json.loads((root/"calibration.json").read_text(encoding="utf-8"))
    check_map(mapping)
    check(mapping["fit_rows"] == 213679 and mapping["validation_sha256"] == metadata["validation_sha256"],
          "Calibration membership changed")
    detector = load_detector(root/"detector")
    check(detector[1]["model_id"] == APPROVED, "Unexpected forest")
    return detector, mapping, marker["freeze_id"]


def predict_frozen(release, observation):
    """Preserve every RF output field. Never threshold or re-rank the original five scores."""
    detector, mapping, identifier = release
    raw = predict_one(detector, observation)
    check(raw["model_id"] == mapping["model_id"], "Calibration belongs to another RF")
    benign = raw["class_scores"]["benign"]
    return {**raw, "freeze_id": identifier, "raw_attack_score": 1 - benign,
            "calibrated_attack_score": float(calibrated_attack(benign, mapping)),
            "calibration_method": METHOD}
