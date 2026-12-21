"""Separate new measurements from the immutable study. No original pilot receipts required."""
import csv
import math
import pickle
from pathlib import Path

from benchmark import binding
from detector.predict import ASSETS, MODEL, check, digest, versions
from heldout.storage import encode, publish, read, sha

ROOT = binding.ROOT
REF = Path(__file__).parent / "reference"
PREP = ROOT / "local/prepare/stage04"
WORK = ROOT / "local/replication"
TEST = WORK / "test"
CASES = WORK / "cases/observations.jsonl"
BATCH = WORK / "benchmark"
CSV_SHA = "656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9"
OBS_SHA = "f64c637f1aa3323f50904206ec8435d5231517ab1464323ff47ad59b227fa55b"
TEST_SHA = "97f9071ea6e0e666038827ff10bdbfe822bf6f5c61ca7852818c062adb8503da"


def reference():
    from detector.frozen import freeze_id
    plan = read(ROOT / "heldout/design.json")
    check(sha(encode(plan)) == binding.DESIGN == (ROOT / "heldout/design.sha256").read_text().strip(),
          "Published design differs")
    for key, expected in plan["dependencies"].items():
        if key.startswith("local/freeze/leaf50v1/"):
            path = REF / key.removeprefix("local/freeze/leaf50v1/")
        elif key.startswith("local/"):
            continue
        else:
            path = ROOT / key
        check(digest(path) == expected, "Changed reference dependency: " + key)
    model = read(REF / "detector/manifest.json")
    release = read(REF / "manifest.json")
    marker = read(REF / "SUCCESS")
    check(freeze_id(release) == marker["freeze_id"] == plan["base"]["freeze_id"]
          and digest(REF / "summary.md") == marker["summary.md"]
          and digest(REF / "detector/manifest.json") == (REF / "detector/SUCCESS").read_text().strip()
          and model["configuration"] == plan["forest"] and model["model_id"] == plan["base"]["rf_id"]
          and read(REF / "calibration.json") == plan["calibration"], "Release metadata mismatch")
    return plan, model, release


def reconstruct():
    """Fit on training only. Restore historical metadata only for a byte-identical model."""
    from detector import freeze, train, validate
    from detector.frozen import load_frozen
    from evidence.tool_check import RELEASE, SAVED
    plan, model, release = reference()
    meta, hashes, split, names = train.preparation_metadata(PREP)
    check(versions() == model["versions"], "Use the exact published Python and package versions")
    check(meta["provenance.json"]["source"]["sha256"] == CSV_SHA, "Wrong network dataset")
    for name, expected in {train.TRAIN: model["training_manifest_sha256"],
                           validate.VALIDATION: release["validation_sha256"],
                           train.DATABASE: model["preparation_sha256"],
                           **{k: model["sha256"][k] for k in ASSETS}}.items():
        check(digest(PREP / name) == hashes[name] == expected, "Preparation differs: " + name)

    proof = WORK / "fit.json"
    if not RELEASE.exists():
        check(not proof.exists(), "Existing fit record without a release")
        stage = RELEASE.with_name("replica.partial")
        stage.mkdir(parents=True, exist_ok=False)
        forest, seconds = train.fit_cpu(train.training_rows(PREP, meta), split, len(names),
                                        plan["forest"], print)
        data = pickle.dumps(forest, protocol=5)
        check(sha(data) == model["sha256"][MODEL], "Rebuilt forest differs. No release installed.")
        publish(stage / "detector" / MODEL, data)
        for name in ASSETS:
            publish(stage / "detector" / name, (PREP / name).read_bytes())
        for name in ("manifest.json", "summary.md", "SUCCESS", "calibration.json",
                     "detector/manifest.json", "detector/SUCCESS"):
            publish(stage / name, (REF / name).read_bytes())
        load_frozen(stage)
        publish(proof, encode(dict(fit_seconds=seconds, forest_sha256=sha(data),
                                   preparation_receipt=digest(PREP / "SUCCESS"),
                                   source=digest(Path(__file__)))))
        stage.rename(RELEASE)
    check(proof.is_file() and read(proof)["preparation_receipt"] == digest(PREP / "SUCCESS")
          and read(proof)["forest_sha256"] == model["sha256"][MODEL],
          "Use a fresh clone for reconstruction. Existing study artifacts are protected.")
    load_frozen(RELEASE)
    # Tool verification consumes the original validation CSV format, including votes.
    validation = WORK / "validation"
    if not (validation / "SUCCESS").exists():
        validate.run_validation(PREP, RELEASE / "detector", validation)
    rebuilt = validation / "restricted/predictions.csv"
    check(digest(rebuilt) == release["predictions_sha256"], "Validation predictions differ")
    with (PREP / validate.VALIDATION).open(encoding="utf-8", newline="") as members, \
            rebuilt.open(encoding="utf-8", newline="") as predictions:
        benign, attack = freeze.read_scores(csv.DictReader(members, strict=True),
                                            csv.DictReader(predictions, strict=True),
                                            read(validation / "metrics.json"))
    mapping = freeze.fit_mapping(benign, attack, release["validation_sha256"])
    check(all(math.isclose(mapping[k], value, abs_tol=1e-10, rel_tol=0)
              if k in ("slope", "intercept") else mapping[k] == value
              for k, value in plan["calibration"].items()), "Reconstructed sigmoid differs")
    publish(WORK / "calibration.json", encode(mapping))
    if not SAVED.exists():
        publish(SAVED, rebuilt.read_bytes())
    check(digest(SAVED) == release["predictions_sha256"], "Saved validation predictions differ")
    print("RECONSTRUCTED", model["model_id"], "new timing", proof)


def test_plan():
    plan, _, _ = reference()
    proof = read(WORK / "fit.json")
    check(proof["preparation_receipt"] == digest(PREP / "SUCCESS")
          and proof["source"] == digest(Path(__file__)), "Reconstruction changed")
    # Provenance includes the source path, mtime and audit time. Keep all membership pins.
    for name in ("summary.json", "SUCCESS"):
        plan["inputs"][name] = digest(PREP / name)
    plan["dependencies"] = {k: v for k, v in plan["dependencies"].items()
                            if not k.startswith(("local/pilot/", "local/llm/", "local/knowledge/"))}
    for path in ("replication/protocol.py", "replication/__main__.py", "detector/train.py",
                 "detector/freeze.py", "local/replication/fit.json", "local/replication/calibration.json"):
        plan["dependencies"][path] = digest(ROOT / path)
    for path, expected in plan["dependencies"].items():
        check(digest(ROOT / path) == expected, "Replication dependency differs: " + path)
    plan["replication_of"] = binding.ID
    return plan, "replication-" + sha(encode(plan))[:24]


def evaluate():
    from heldout.__main__ import run, RELEASE
    plan, identity = test_plan()
    run(TEST, CASES, PREP, RELEASE, plan, identity)
    check(digest(TEST / "predictions.csv") == TEST_SHA and digest(CASES) == OBS_SHA,
          "Held-out predictions or selected inputs differ from the study")
    print("TEST REPRODUCED", identity)


def experiment():
    """Bind the original 40 label-free inputs to a new deployment and session history."""
    from agent.trace import identity
    from evidence import knowledge
    from local_llm.adapter import decode
    plan, identifier = test_plan()
    receipt = read(TEST / "SUCCESS")
    check(receipt["manifest_id"] == identifier and read(TEST / "design.json") == plan
          and digest(TEST / "design.json") == receipt["files"]["design.json"] == sha(encode(plan))
          and receipt["files"]["predictions.csv"] == TEST_SHA
          and digest(CASES) == receipt["observations_sha256"] == OBS_SHA, "Changed evaluation")
    rows = [decode(line) for line in CASES.read_bytes().splitlines()]
    base = identity()
    code = base.pop("code")
    check(all(plan["dependencies"].get("agent/" + k) == v for k, v in code.items())
          and binding.LIMITS == plan["limits"] and binding.VERSION == plan["release"]
          and binding.PKG == plan["channel"] and binding.INTERVAL == plan["sample_interval"]
          and len(rows) == 40 and base == plan["base"]
          and knowledge.fingerprint(knowledge.load_index()) == plan["index_sha256"]
          and digest(ROOT / "local/energy/cc333/Lib/site-packages/codecarbon/core/windows_emi.py")
          == plan["energy_reader"], "Deployment, index or meter differs from the original")
    manifest = dict(stage=13, design_id=identifier, design_sha256=sha(encode(plan)),
                    receipt_sha256=digest(TEST / "SUCCESS"), cases_sha256=OBS_SHA,
                    schedule=binding.schedule(rows), rf_id=base["rf_id"], freeze_id=base["freeze_id"],
                    calibration_sha256=digest(binding.RELEASE / "calibration.json"),
                    policy_version=plan["release"], model=base, hardware=plan["hardware"],
                    power_scheme=binding.SCHEME, channel=plan["channel"], energy_reader=plan["energy_reader"],
                    limits=plan["limits"], interval=plan["sample_interval"], cache=plan["cache"],
                    clock=plan["clock"], code={p.name: digest(p) for p in sorted((ROOT / "benchmark").glob("*.py"))})
    return manifest, {r["record_id"]: r for r in rows}
