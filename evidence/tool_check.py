"""Manual Stage 08 CLI check on one validation member. No agent, labels or test selection."""
import argparse
from contextlib import closing
import csv
import json
import math
import sqlite3
import subprocess
import sys

from detector.frozen import APPROVED, calibrated_attack, freeze_id, load_frozen
from detector.predict import digest
from detector.preprocessing import CLASSES, FEATURES, TARGET
from detector.validate import DATABASE, VALIDATION, preflight
from evidence import knowledge as kb
from evidence.__main__ import dispatch, unique
from evidence.contracts import (ARGS, INDEX_ID, QUERY, ContractError, adjusted, check, check_detector,
                                check_explanation, check_inspection, check_retrieval)
from evidence.tools import FREEZE_ID, RELEASE, validate_case

ROOT = kb.ROOT
PREP = ROOT/"local/prepare/stage04"
SAVED = ROOT/"local/reassessment/leafsweep01/leaf50/attempt1/restricted/predictions.csv"
OUTPUT = ROOT/"local/tool_check"
EXPECTED = {"benign":3, "denial_of_service":6, "probe":5, "bruteforce":3, "web":5}
HINTS = {
    "provenance":"Check Stage 04 and leaf50v1 markers, model versions and the Stage 07 manifest.",
    "validation":"Check ordered validation membership, read-only projection and saved leaf50 export.",
    "inspect":"Check observation units, training reference, missing values and protocol fallback.",
    "detect":"Check the original winner, scores, votes, ties, gap and separate sigmoid score.",
    "explain":"Check the DET link, raw target, transformed columns, root mean and signed sums.",
    "retrieve":"Check the verified BM25-v2 release and the T1046 detection-strategy passage.",
    "boundaries":"Check allowed arguments, opaque IDs, sigmoid endpoints and diagnostic-only disagreement.",
}


def metadata():
    """Check small manifests and source metadata. No weight, index or record loading."""
    root = kb.directory("stage07")
    info = kb.read(root/"manifest.json")
    check(kb.read(root/"SUCCESS") == {"manifest_sha256":kb.fingerprint(info)}
          and info["index_id"] == INDEX_ID == "kb-"+info["index_sha256"][:24]
          and info["version"] == "bm25-v2" and info["coverage"] == EXPECTED
          and info["attack_ids"] == sorted(kb.ATTACK_IDS), "Knowledge metadata mismatch")
    docs = kb.reviewed_sources()
    check(len(docs) == len(info["sources"]) == 22, "Missing knowledge sources")
    for source, record in zip(docs, info["sources"], strict=True):
        check(kb.fingerprint(source) == record["source_sha256"] and kb.passage_id(source) == record["passage_id"]
              and all(record[k] == source[k] for k in ("id","topic","title","url","locator","publisher","checked"))
              and source.get("attack") == record.get("attack"), "Knowledge provenance mismatch")
    source = next(d for d in docs if d.get("attack",{}).get("technique") == QUERY)
    marker, release = kb.read(RELEASE/"SUCCESS"), kb.read(RELEASE/"manifest.json")
    hashes, _, model = preflight(PREP, RELEASE/"detector")
    check(marker["freeze_id"] == freeze_id(release) == FREEZE_ID == "freeze-aa10fa1c79d376a0e80c6936"
          and release["model_id"] == model["model_id"] == APPROVED == "rf-00f4367e59de22ca43c75434"
          and digest(RELEASE/"manifest.json") == marker["manifest.json"]
          and digest(RELEASE/"calibration.json") == release["calibration_sha256"]
          and release["validation_sha256"] == hashes[VALIDATION]
          and model["class_order"] == list(CLASSES) and model["input_features"] == list(FEATURES)
          and kb.read(RELEASE/"detector/classes.json") == dict(order=list(CLASSES), mapping=TARGET),
          "Wrong freeze, class map or validation reference")
    return release, source


def project(db, columns, rid):
    """The trusted selector projects only approved fields for a known validation ID."""
    check(len(set(columns)) == len(columns) and set(FEATURES) <= set(columns), "Invalid source schema")
    fields = ", ".join(f"json_extract(raw, '$[{columns.index(k)}]')" for k in FEATURES)
    sql = f"""SELECT rid,{fields} FROM assigned JOIN source_rows USING(n)
              WHERE rid=? AND part='validation' LIMIT 2"""
    rows = db.execute(sql, (rid,)).fetchall()
    check(len(rows) == 1, "Expected exactly one validation member")
    case = dict(zip(("record_id", *FEATURES), rows[0], strict=True))
    validate_case(case)
    return case


def validation_inputs(release):
    # Membership and original predictions stay inside this verification process.
    members = PREP/VALIDATION
    check(digest(members) == release["validation_sha256"] and digest(SAVED) == release["predictions_sha256"],
          "Changed validation manifest or prediction export")
    with members.open(encoding="utf-8", newline="") as f:
        rid = next(csv.DictReader(f, strict=True))["record_id"]
    with SAVED.open(encoding="utf-8", newline="") as f:
        first = next(csv.DictReader(f, strict=True))
    check(first["record_id"] == rid and first["model_id"] == APPROVED, "Ordered opaque IDs differ")
    keys = ["record_id","model_id","predicted","runner_up","top_score","gap","disagreement","tied_trees"]
    saved = {k:first[k] for k in keys + [prefix+c for prefix in ("score_","votes_") for c in CLASSES]}
    uri = (PREP/DATABASE).resolve().as_uri()+"?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        case = project(db, kb.read(PREP/"schema.json")["source_columns"], rid)
    return case, saved


def call(tool, case):
    """Run the exact public CLI. No evaluator-side data on argv or stdin."""
    validate_case(case)
    request = dict(observation=case, arguments=ARGS[tool])
    process = subprocess.run([sys.executable, "-B", "-m", "evidence", tool], cwd=ROOT,
                             input=kb.canonical(request).encode("utf-8"),
                             capture_output=True, timeout=120, check=False)
    check(process.returncode == 0, f"{tool} CLI failed with exit code {process.returncode}")
    return json.loads(process.stdout, object_pairs_hook=unique)


def boundaries(mapping):
    # A contract test only. No controller or simulated agent decision is scored here.
    for p in (0., .5, 1.):
        check(math.isclose(float(calibrated_attack(p,mapping)), adjusted(p,mapping), rel_tol=1e-12),
              "Sigmoid endpoint mismatch")
    case = dict.fromkeys(FEATURES, "0") | dict(record_id="a"*32, proto="tcp", conn_state="SF")
    validate_case(case)
    for extra in ("target","attack_type","group_id","split","correct","selection_reason","source_record","path"):
        try:
            validate_case({**case,extra:"fixture"})
        except ValueError:
            continue
        raise ValueError("Unexpected observation field accepted")
    for d in (0., .8):
        for tool in ARGS:
            try:
                dispatch(tool, dict(observation=case, arguments={**ARGS[tool],"tree_disagreement":d}))
            except ValueError:
                continue
            raise ValueError("Unexpected disagreement control input accepted")
    return dict(endpoint_checks=3, private_fields_rejected=8, disagreement_action_argument=False,
                scope="Fixed tool calls only. Agent policy remains untested.")


def record(results, name, fn):
    print(f"Checking {name}", flush=True)
    try:
        details = fn()
        results[name] = {"status":"PASS", **details}
    except Exception as exc:
        # Do not copy exception strings containing private paths, case values or subprocess data.
        reason = str(exc) if isinstance(exc, ContractError) else ""
        results[name] = dict(status="FAIL", error=type(exc).__name__, reason=reason, remedy=HINTS[name])
    print(f"{name} {results[name]['status']}", flush=True)


def exercise():
    results = {name:dict(status="SKIPPED", reason="Prerequisite failed") for name in HINTS}
    context, outputs = {}, {}

    def provenance():
        release, source = metadata()
        context.update(release=release, source=source, loaded=load_frozen(RELEASE))
        return dict(rf=APPROVED, freeze=FREEZE_ID, index=INDEX_ID, coverage=EXPECTED,
                    techniques=sorted(kb.ATTACK_IDS))

    def selection():
        case, saved = validation_inputs(context["release"])
        context.update(case=case, saved=saved)
        return dict(record_id=case["record_id"], approved_predictors=len(FEATURES))

    record(results, "provenance", provenance)
    if results["provenance"]["status"] == "PASS":
        record(results, "validation", selection)
    if results["validation"]["status"] == "PASS":
        case, loaded = context["case"], context["loaded"]
        validators = {
            "inspect":lambda x:check_inspection(case,x,loaded[0][3]),
            "detect":lambda x:check_detector(case,x,loaded,context["saved"]),
            "explain":lambda x:check_explanation(case,x,outputs["detect"],loaded[0]),
            "retrieve":lambda x:check_retrieval(case,x,context["source"]),
        }
        for tool, validate in validators.items():
            if tool == "explain" and "detect" not in outputs:
                continue
            def execute():
                result = call(tool,case)
                details = validate(result)
                outputs[tool] = result
                return dict(evidence_id=result["evidence_id"], **details)
            record(results, tool, execute)
        record(results, "boundaries", lambda:boundaries(loaded[1]))
    passed = all(v["status"] == "PASS" for v in results.values())
    return dict(status="PASS" if passed else "FAIL", checks=results,
                scope="One validation case. No LLM, policy evaluation, correctness scoring or test cases."), outputs


def render(summary):
    lines = ["# Stage 08 · "+summary["status"], "", summary["scope"], "",
             "Contract | Status | Detail", "---|---|---"]
    checks = summary["checks"]
    for name, item in checks.items():
        detail = item.get("evidence_id", item.get("scope",""))
        if item["status"] != "PASS":
            detail = " ".join(str(item.get(k,"")) for k in ("error","reason","remedy"))
        elif name == "provenance":
            detail = f'{sum(item["coverage"].values())} passages and {len(item["techniques"])} ATT&CK identifiers'
        elif name == "validation":
            detail = f'One opaque ID and {item["approved_predictors"]} approved fields'
        lines.append(f"{name} | {item['status']} | {detail}")
    if checks["provenance"]["status"] == "PASS":
        lines += ["", f"{APPROVED} · {FREEZE_ID} · {INDEX_ID}"]
    if checks["inspect"]["status"] == "PASS":
        obs = checks["inspect"]
        lines += ["", f"Checked {obs['fields']} units and training comparisons. Missing values {obs['missing']}."]
    if checks["detect"]["status"] == "PASS":
        det = checks["detect"]
        lines += ["", f"Preliminary winner {det['winner']}. Five scores, votes, gap and ties preserved. "
                  f"Raw attack score {det['raw_attack']:.8g}, supplementary sigmoid {det['calibrated_attack']:.8g}."]
    if checks["explain"]["status"] == "PASS":
        x = checks["explain"]
        lines += ["", f"Raw {x['target']} score {x['raw_score']:.10f}. TreeSHAP absolute error "
                  f"{x['absolute_error']:.3g} at tolerance {x['tolerance']:.0e}."]
    if checks["retrieve"]["status"] == "PASS":
        hit = checks["retrieve"]
        lines += ["", f"Verified {hit['source_id']} · {hit['passage_id']}."]
    lines += ["", "Duration remains in dataset units. The fixed T1046 query checks citation fidelity only.",
              "No tool can decide escalation. A future agent's behaviour requires a separate check."]
    return "\n".join(lines)+"\n"


def run(out):
    check(not out.exists(), "Preserve the existing run and choose a fresh name")
    out.mkdir(parents=True)
    summary, outputs = exercise()
    kb.write(out/"summary.json", summary)
    (out/"summary.md").write_text(render(summary), encoding="utf-8")
    if summary["status"] != "PASS":
        print(f"FAILED · inspect {out/'summary.md'}", flush=True)
        return False
    kb.write(out/"evidence.json", outputs)
    kb.write(out/"complete", {k:digest(out/k) for k in ("summary.json","summary.md","evidence.json")})
    (out/"complete").rename(out/"SUCCESS")
    print(f"SUCCESS · {out/'summary.md'}", flush=True)
    return True


def verify(out):
    files = kb.read(out/"SUCCESS")
    check(set(files) == {"summary.json","summary.md","evidence.json"}
          and all(digest(out/key) == checksum for key,checksum in files.items()), "Changed check outputs")
    summary = kb.read(out/"summary.json")
    check(summary["status"] == "PASS" and set(summary["checks"]) == set(HINTS)
          and all(x["status"] == "PASS" for x in summary["checks"].values()), "Incomplete tool check")
    check(summary["checks"]["provenance"]["freeze"] == FREEZE_ID
          and summary["checks"]["provenance"]["rf"] == APPROVED
          and summary["checks"]["provenance"]["index"] == INDEX_ID, "Different release")
    outputs = kb.read(out/"evidence.json")
    rid = summary["checks"]["validation"]["record_id"]
    check(set(outputs) == set(ARGS) and all(
          outputs[k]["record_id"] == rid and outputs[k]["evidence_id"] == summary["checks"][k]["evidence_id"]
          for k in ARGS), "Evidence identifiers differ from summary")
    check((out/"summary.md").read_text(encoding="utf-8") == render(summary), "Summary text mismatch")
    print("VERIFIED · saved Stage 08 outputs and all seven PASS statuses")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", default="stage08")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    if not args.run.isalnum() or len(args.run) > 40:
        parser.error("Use a short alphanumeric run name")
    root = OUTPUT/args.run
    if args.verify_only:
        verify(root)
    elif not run(root):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
