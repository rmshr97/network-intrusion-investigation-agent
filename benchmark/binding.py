"""Authenticate local inputs against the pre-test commitments. Never open evaluator results."""
from pathlib import Path
import os
import platform

from agent.controller import LIMITS
from agent.trace import identity
from detector.predict import check, digest
from detector.preprocessing import FEATURES
from energy.emi import PKG
from evidence import knowledge as kb
from evidence.tools import RELEASE, validate_case
from heldout.storage import encode, read, sha
from local_llm import config as cfg
from local_llm.adapter import decode
from pilot.meter import INTERVAL
from pilot.policies import VERSION

ROOT = cfg.ROOT
HOME = ROOT/"local/benchmark/stage13"
ID = "stage12-e626459d5c94fcc096660c69"
DESIGN = "e626459d5c94fcc096660c69359df95dc548c6c9d65ae2a20c12e438ad709692"
RECEIPT = "c7115a99add722338d3bb30d187092c6040eef13bee34a6732fc6f4130b802e8"
SCHEME = "381b4222-f694-41f0-9685-ff5bb260df2e"
SYNTHETIC = dict.fromkeys(FEATURES,"0") | dict(record_id="0"*32,proto="tcp",conn_state="SF")


def schedule(rows):
    for case in rows:
        validate_case(case)
    ids = [c["record_id"] for c in rows]
    check(len(set(ids)) == len(ids) and SYNTHETIC["record_id"] not in ids, "Duplicate or reserved ID")
    return [dict(slot=f"{i+1:02d}{policy}", case_id=c["record_id"], policy=policy,
                 observation=kb.fingerprint(c))
            for i,c in enumerate(rows) for policy in ("AB" if i%2==0 else "BA")]


def binding():
    plan = read(ROOT/"heldout/design.json")
    check(sha(encode(plan)) == DESIGN == (ROOT/"heldout/design.sha256").read_text().strip(),
          "Frozen design changed")
    for name, checksum in plan["dependencies"].items():
        check(digest(ROOT/name) == checksum, "Changed frozen dependency: "+name)
    receipt = ROOT/"local/heldout/stage12/SUCCESS"
    check(digest(receipt) == RECEIPT, "Unexpected Stage 12 receipt")
    proof = read(receipt)
    data = (ROOT/"local/cases/stage12/observations.jsonl").read_bytes()
    check(proof["manifest_id"] == ID and proof["files"]["design.json"] == DESIGN
          and sha(data) == proof["observations_sha256"], "Wrong case export or design")
    rows = [decode(line) for line in data.decode("utf-8").splitlines()]
    check(len(rows) == 40, "Expected the 40 fixed observations")
    tasks = schedule(rows)

    base = identity()
    code = base.pop("code")
    check(all(plan["dependencies"].get("agent/"+k)==v for k,v in code.items())
          and base == plan["base"] and LIMITS == plan["limits"] and VERSION == plan["release"]
          and INTERVAL == plan["sample_interval"] and PKG == plan["channel"], "Policy binding differs")
    rf = read(RELEASE/"manifest.json")
    check(read(RELEASE/"SUCCESS")["freeze_id"] == cfg.FREEZE and rf["model_id"] == cfg.RF
          and read(RELEASE/"calibration.json") == plan["calibration"]
          and digest(RELEASE/"calibration.json") == rf["calibration_sha256"], "Release mismatch")
    check(kb.fingerprint(kb.load_index()) == plan["index_sha256"], "Index changed")
    reader = ROOT/"local/energy/cc333/Lib/site-packages/codecarbon/core/windows_emi.py"
    check(digest(reader)==plan["energy_reader"], "Windows EMI reader changed")
    manifest = dict(stage=13, design_id=ID, design_sha256=DESIGN, receipt_sha256=RECEIPT,
                    cases_sha256=sha(data), schedule=tasks, rf_id=cfg.RF, freeze_id=cfg.FREEZE,
                    calibration_sha256=rf["calibration_sha256"], policy_version=VERSION,
                    model=base, hardware=plan["hardware"], power_scheme=SCHEME,
                    channel=PKG, energy_reader=plan["energy_reader"],
                    limits=LIMITS, interval=INTERVAL, cache=plan["cache"], clock=plan["clock"],
                    code={f.name:digest(f) for f in sorted(Path(__file__).parent.glob("*.py"))})
    return manifest,{c["record_id"]:c for c in rows}


def live_preflight():
    import winreg
    from agent.__main__ import deployment
    from local_llm.__main__ import backend, weights
    from agent.grounding import assets, sources

    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
        cpu = winreg.QueryValueEx(key,"ProcessorNameString")[0].strip()
    check("i5-10310U" in cpu and os.cpu_count()==8 and platform.machine().upper()=="AMD64",
          "Unexpected CPU or architecture")
    check(digest(backend()) == read(cfg.HOME/"ready.json")["server_sha256"], "Server mismatch")
    weights()  # Check local checksum only. Never fetch a replacement.
    deployment(True)
    assets()
    sources()
    return dict(cpu=cpu, logical=os.cpu_count(), system=platform.platform())
