"""Operator commands for the pinned Windows CPU deployment. No inference or background launch."""
import argparse
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from zipfile import ZipFile, BadZipFile

from . import config as cfg
from .adapter import SCHEMA, SYSTEM, encode, request, require


def digest(path):
    with path.open("rb") as f:
        return file_digest(f,"sha256").hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def prerequisites():
    root = cfg.ROOT/"local"
    check = root/"tool_check/stage08"
    receipt = read(check/"SUCCESS")
    summary = read(check/"summary.json")
    p = summary["checks"]["provenance"]
    require(receipt["summary.json"] == digest(check/"summary.json") and summary["status"] == "PASS"
            and set(summary["checks"]) == {"provenance","validation","inspect","detect","explain","retrieve","boundaries"}
            and all(v["status"]=="PASS" for v in summary["checks"].values()), "Stage 08 verification mismatch")
    freeze = root/"freeze/leaf50v1"
    marker = read(freeze/"SUCCESS")
    require(p["freeze"] == marker["freeze_id"] == cfg.FREEZE
            and marker["manifest.json"] == digest(freeze/"manifest.json")
            and p["rf"] == read(freeze/"manifest.json")["model_id"] == cfg.RF
            and p["index"] == read(root/"knowledge/stage07/manifest.json")["index_id"] == cfg.INDEX,
            "Unexpected detector or knowledge release")


def asset(name, url, expected, acquire):
    target = cfg.HOME/name
    if not target.exists() and acquire:
        cfg.HOME.mkdir(exist_ok=True, parents=True)
        # A fresh staging path keeps interrupted transfers and verified files separate.
        work = Path(tempfile.mkdtemp(prefix="transfer-",dir=cfg.HOME))
        partial = work/(name+".partial")
        print("Downloading", name, flush=True)
        curl = Path(os.environ["SystemRoot"])/"System32/curl.exe"
        subprocess.run([str(curl),"-q","--fail","--location","--proto","=https","--proto-redir","=https",
                        "--connect-timeout","30","--retry","2","--output",str(partial),url],check=True)
        require(digest(partial)==expected, f"Incorrect SHA-256 for {name}. Preserve the partial transfer.")
        partial.rename(target)
        work.rmdir()
    else:
        require(target.is_file(), f"Missing {name}. Run its acquisition command first.")
        require(digest(target)==expected, f"SHA-256 mismatch for {name}. Preserve it outside the active directory.")
    print("SHA-256 OK",name,expected,flush=True)
    return target


def backend(acquire=False):
    archive = asset(cfg.ARCHIVE,cfg.ARCHIVE_URL,cfg.ARCHIVE_SHA,acquire)
    folder = cfg.HOME/cfg.BUILD
    with ZipFile(archive) as z:
        files = {Path(entry.filename):entry for entry in z.infolist() if not entry.is_dir()}
        require(all(not k.anchor and ".." not in k.parts and ":" not in str(k) for k in files),
                "Unsafe archive path")
        servers = [k for k in files if k.name == "llama-server.exe"]
        require(len(servers)==1,"Expected exactly one server executable")
        if not folder.exists() and acquire:
            work = Path(tempfile.mkdtemp(prefix="unpack-",dir=cfg.HOME))
            z.extractall(work, members=list(files.values()))
            work.rename(folder)
        require(folder.is_dir(), "Backend missing. Run backend setup.")
        on_disk = {f.relative_to(folder) for f in folder.rglob("*") if f.is_file()}
        require(on_disk == set(files),"Extracted file list changed")
        for path,entry in files.items():
            with z.open(entry) as f:
                require(digest(folder/path) == file_digest(f,"sha256").hexdigest(), "Extracted file changed")
    return folder/servers[0]


def weights(acquire=False):
    return asset(cfg.WEIGHT,cfg.WEIGHT_URL,cfg.WEIGHT_SHA,acquire)


def readiness():
    require(request("/health",timeout=10)["status"]=="ok", "Server not ready")
    models = request("/v1/models",timeout=10)["data"]
    require([m["id"] for m in models] == [cfg.ALIAS], "Wrong model alias or multiple models")
    props = request("/props",timeout=10)
    require(Path(props["model_path"]).resolve() == (cfg.HOME/cfg.WEIGHT).resolve(),
            "Server loaded another model path")
    require(re.search(r"(?<!\d)"+cfg.BUILD[1:]+r"(?!\d)",props["build_info"]), "Unexpected server build")
    require(props["total_slots"] == 1 and props["default_generation_settings"]["n_ctx"] == cfg.CONTEXT,
            "Unexpected concurrency or context size")
    template = props["chat_template"]
    require(isinstance(template,str) and template.strip(), "Missing chat template")
    return dict(health="ok", served_model=cfg.ALIAS, build_info=props["build_info"],
                context=cfg.CONTEXT, slots=1, template_sha256=sha256(template.encode()).hexdigest())


def report(status, model, server, live=None):
    data = dict(status=status, **cfg.metadata(), model_bytes=model.stat().st_size,
                server_sha256=digest(server), prompt_sha256=sha256(encode([SYSTEM,SCHEMA]).encode()).hexdigest(),
                hardware_target="Windows x64, i5-10310U, 4 cores, 8 logical, 15.71 GiB RAM, CPU only",
                readiness=live, generation_tested=False)
    path = cfg.HOME/(status.lower()+".json")
    if path.exists():
        require(read(path)==data, "Previous report differs. Preserve it separately before retrying.")
    else:
        with path.open("x",encoding="utf-8") as f:
            json.dump(data,f,indent=2,allow_nan=False)
    print(status, cfg.ALIAS, cfg.BUILD, cfg.FREEZE, path, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("backend","weights","verify","serve","ready"))
    step = parser.parse_args().step
    prerequisites()
    if step == "backend":
        print("BACKEND OK",backend(True))
    elif step == "weights":
        print("WEIGHTS OK",weights(True))
    else:
        server, model = backend(), weights()
        if step == "serve":
            # Run synchronously in this terminal. Ignore inherited llama.cpp option overrides.
            env = {k:v for k,v in os.environ.items() if not k.upper().startswith(("LLAMA_","GGML_"))}
            print(f"Starting foreground server on {cfg.HOST}:{cfg.PORT}. Stop with Ctrl+C.",flush=True)
            subprocess.run([str(server),"--model",str(model),*cfg.SERVER],env=env,cwd=server.parent,check=True)
        elif step == "ready":
            report("READY",model,server,readiness())
        else:
            report("VERIFIED",model,server)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        raise SystemExit(130)
    except (KeyError,ValueError,TypeError,OSError,RuntimeError,subprocess.CalledProcessError,BadZipFile) as exc:
        raise SystemExit(f"Stage 09 failed. {exc}") from None
