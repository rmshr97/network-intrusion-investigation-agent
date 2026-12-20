"""Frozen single-run entry point. No alternate model, membership or sampling switches."""
import argparse
from datetime import datetime, timezone
from pathlib import Path

from detector.frozen import APPROVED, load_frozen
from detector.predict import check, digest
from detector.preprocessing import CLASSES, FEATURES
from evidence.tools import FREEZE_ID
from .results import export, validate_export
from .scoring import collect, inputs
from .storage import encode, exclusive, publish, read, sha

ROOT = Path(__file__).resolve().parents[1]
DESIGN = ROOT/"heldout/design.json"
HOME = ROOT/"local/heldout/stage12"
CASES = ROOT/"local/cases/stage12/observations.jsonl"
PREP = ROOT/"local/prepare/stage04"
RELEASE = ROOT/"local/freeze/leaf50v1"


def design(expected):
    plan = read(DESIGN)
    checksum = sha(encode(plan))
    identity = "stage12-" + checksum[:24]
    check(checksum == DESIGN.with_suffix(".sha256").read_text().strip()
          and identity == expected, "Wrong or altered design")
    check(plan["base"]["rf_id"] == APPROVED and plan["base"]["freeze_id"] == FREEZE_ID
          and plan["features"] == list(FEATURES) and plan["classes"] == list(CLASSES),
          "Unapproved release or schema")
    for name, value in plan["dependencies"].items():
        check(digest(ROOT/name) == value, "Changed dependency: " + name)
    check(digest(PREP/"SUCCESS") == plan["inputs"]["SUCCESS"], "Preparation receipt changed")
    return plan


def receipt(home, cases, identity):
    paths = [home/k for k in ("design.json", "summary.json", "metrics.json", "components.csv",
                             "selection.json", "paired_rf.csv", "predictions.csv")]
    paths.extend(sorted((home/"batches").glob("*.npz")))
    return dict(manifest_id=identity, observations_sha256=digest(cases),
                files={p.relative_to(home).as_posix():digest(p) for p in paths})


def verify(home, cases, identity, plan):
    saved = read(home/"SUCCESS")
    check(saved == receipt(home, cases, identity) and read(home/"design.json") == plan,
          "Receipt verification failed")
    summary = read(home/"summary.json")
    check(summary["manifest_id"] == identity, "Wrong result identity")
    for key, value in summary.items():
        print(key, value)
    print("STAGE12 VERIFIED", identity, flush=True)


def run(home, cases, prep, release_path, plan, identity):
    def log(message):
        line = f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {message}"
        with (home/"progress.log").open("a", encoding="utf-8") as f:
            print(line, file=f)
        print(line, flush=True)

    home.mkdir(parents=True, exist_ok=True)
    with exclusive(home/"run.lock"):
        if not (home/"SUCCESS").exists():
            if not (home/"design.json").exists():
                check(not cases.exists() and not any(p.name != "run.lock" and p.suffix != ".partial"
                          for p in home.iterdir()), "Unbound existing results")
            publish(home/"design.json", encode(plan))
            log("Bound frozen manifest " + identity)
            release = load_frozen(release_path)
            model = release[0][1]
            check(release[2] == FREEZE_ID and model["model_id"] == APPROVED
                  and release[1] == plan["calibration"], "Release mismatch")
            split = inputs(prep, model, plan, log)
            log("Reading test assignment and recovering committed batches")
            data = collect(prep, split, release, home/"batches", identity, log)
            log("Writing evaluator results and allowlisted cases")
            summary = export(home, cases, data, plan, identity)
            validate_export(home, cases, summary)
            publish(home/"summary.json", encode(summary))
            publish(home/"SUCCESS", encode(receipt(home, cases, identity)))
        verify(home, cases, identity, plan)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("evaluate", "verify"))
    parser.add_argument("--design", required=True)
    args = parser.parse_args()
    plan = design(args.design)
    if args.action == "verify":
        verify(HOME, CASES, args.design, plan)
    else:
        run(HOME, CASES, PREP, RELEASE, plan, args.design)


if __name__ == "__main__":
    main()
