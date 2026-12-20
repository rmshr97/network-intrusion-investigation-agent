"""Stage 09. One deployment contract for both future policies."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT/"local"/"llm"/"stage09"
RF = "rf-00f4367e59de22ca43c75434"
FREEZE = "freeze-aa10fa1c79d376a0e80c6936"
INDEX = "kb-6edc95de99c85d6ec6391db6"
REPO = "Qwen/Qwen2.5-1.5B-Instruct-GGUF"
REVISION = "dd26da440ef0330c47919d1ecae0966d24022222"
WEIGHT = "qwen2.5-1.5b-instruct-q5_k_m.gguf"
WEIGHT_URL = f"https://huggingface.co/{REPO}/resolve/{REVISION}/{WEIGHT}"
WEIGHT_SHA = "b46661073c18e5b56a41fa320975f866a00def1ff08feef4718e013258896f8c"
BUILD = "b13550"
ARCHIVE = f"llama-{BUILD}-bin-win-cpu-x64.zip"
ARCHIVE_URL = f"https://github.com/ggml-org/llama.cpp/releases/download/{BUILD}/{ARCHIVE}"
ARCHIVE_SHA = "fe0184fee1711ef5035bc44c5f2d84eb6dbdc9f895d71e5372e10749d66c70ff"
HOST, PORT = "127.0.0.1", 18089
ALIAS = f"{WEIGHT[:-5]}-{WEIGHT_SHA[:12]}"
PROMPT_VERSION = "network-action-v1"
CONTEXT, THREADS, TIMEOUT = 4096, 4, 120
GENERATION = dict(temperature=0.0, top_k=1, top_p=1.0, min_p=0.0, repeat_penalty=1.0,
                  seed=42, max_tokens=256, stream=False, cache_prompt=False)
SERVER = ["--host", HOST, "--port", str(PORT), "--alias", ALIAS, "--ctx-size", str(CONTEXT),
          "--threads", str(THREADS), "--threads-batch", str(THREADS), "--parallel", "1",
          "--gpu-layers", "0", "--fit", "off", "--offline", "--no-webui", "--no-context-shift",
          "--cache-ram", "0", "--no-warmup"]


def metadata():
    return dict(rf_id=RF, freeze_id=FREEZE, index_id=INDEX, model=REPO, alias=ALIAS,
                revision=REVISION, parameters="1.54B", quantisation="Q5_K_M", license="Apache-2.0",
                weight_url=WEIGHT_URL, weight_sha256=WEIGHT_SHA, weight_path=(HOME/WEIGHT).relative_to(ROOT).as_posix(),
                backend="llama.cpp", build=BUILD, backend_license="MIT", archive_url=ARCHIVE_URL,
                archive_sha256=ARCHIVE_SHA, server_args=list(SERVER), prompt_version=PROMPT_VERSION,
                generation=GENERATION.copy(), timeout_seconds=TIMEOUT)
