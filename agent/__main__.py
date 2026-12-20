"""Run one development investigation, or validate its saved record without a server."""
import argparse
from contextlib import closing
import csv
from hashlib import sha256
import json
import re
import sqlite3

from detector.predict import digest
from evidence import knowledge as kb
from evidence.tool_check import PREP, VALIDATION, DATABASE, project
from local_llm import config as cfg
from local_llm.__main__ import prerequisites, readiness
from local_llm.adapter import SCHEMA, SYSTEM, encode, require
from .trace import execute, verify


def deployment(live):
    prerequisites()
    v = kb.read(cfg.HOME/"verified.json")
    r = kb.read(cfg.HOME/"ready.json")
    check = r["readiness"]
    require(v["status"]=="VERIFIED" and v["readiness"] is None and r==dict(v,status="READY",readiness=check)
            and all(r[k]==value for k,value in cfg.metadata().items())
            and r["prompt_sha256"]==sha256(encode([SYSTEM,SCHEMA]).encode()).hexdigest()
            and check["served_model"]==cfg.ALIAS and check["health"]=="ok" and check["context"]==cfg.CONTEXT
            and check["slots"]==1 and check["build_info"]=="b13550-60623daf3"
            and check["template_sha256"]=="4e9918361c284a93880606d182d64da6a9fe97cdc1f5c5a78c1c8840444246fc",
            "Unexpected local deployment")
    if live:
        require(readiness()==check,"Running server differs from Stage 09")


def validation_case():
    # Only a verified validation ID reaches the read-only projection. No prediction export is read.
    manifest = kb.read(cfg.ROOT/"local/freeze/leaf50v1/manifest.json")
    members = PREP/VALIDATION
    require(digest(members)==manifest["validation_sha256"] and
            digest(PREP/"schema.json")==kb.read(PREP/"SUCCESS")["schema.json"],"Changed preparation")
    with members.open(encoding="utf-8",newline="") as f:
        rid = next(csv.DictReader(f,strict=True))["record_id"]
    require(rid==kb.read(cfg.ROOT/"local/tool_check/stage08/summary.json")["checks"]["validation"]["record_id"],
            "Different validation member")
    uri = (PREP/DATABASE).resolve().as_uri()+"?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri,uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        return project(db,kb.read(PREP/"schema.json")["source_columns"],rid)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=["run","verify"])
    parser.add_argument("--run",default="stage10")
    args = parser.parse_args()
    require(re.fullmatch(r"stage10[a-zA-Z0-9]{0,24}",args.run),"Use stage10 plus an alphanumeric retry suffix")
    path = cfg.ROOT/"local/agent"/args.run
    if args.mode=="verify":
        deployment(False)
        result = verify(path)
    else:
        require(not path.exists(),"Existing run preserved. Verify it or choose a fresh suffix.")
        deployment(True)
        result = execute(path,validation_case())
    require(result["case_id"]==kb.read(cfg.ROOT/"local/tool_check/stage08/summary.json")["checks"]["validation"]["record_id"],
            "Not the authorised development case")
    print(json.dumps(result,indent=2),flush=True)
    print("TRACE VERIFIED",path)
    if result["status"]!="complete":
        raise SystemExit("INCOMPLETE. Review the saved trace and summary before any retry.")


if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,RuntimeError,OSError,sqlite3.Error,TypeError,StopIteration) as exc:
        raise SystemExit(f"Stage 10 stopped. {exc}") from None
