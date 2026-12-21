# Metacognitive Regulation of Computational Resources in Evidence-Based Network Intrusion Investigation

[Research report (PDF)](output/pdf/REPORT.pdf) · [Markdown report](REPORT.md) · [Published evidence](submission/README.md) · [Demonstration video (03B)](NetsLab-Investigation-03B-Live-OBS-Uncut.mp4) · [Evidence replay (02B)](DEMO.md)

This study compares two ways of presenting security evidence to a local language model. Baseline A exposes standard tool responses. Adaptive B uses progressive disclosure and tracks missing evidence, contradictions and competing explanations. Both use the same five-class Random Forest (RF), traffic reference, TreeSHAP implementation, offline BM25 corpus and resource limits. The controller can endorse the preliminary RF classification or abstain.

![Data flow from a network record through the controller, model and tools to independent evaluation](figures/architecture.svg)

## Hypotheses and results

The [frozen research design](heldout/design.json) specifies the hypotheses and evaluation rules. The detector achieved **77.98% accuracy and 67.71% macro F1** on 213,679 held-out records. Computational constraints limited the agent comparison to five of 40 scheduled cases, below the required minimum of 20. Brute force and web were absent as true scenarios.

| Hypothesis | Evaluation | Finding |
|---|---|---|
| **H1 · Detector error (secondary)** | Does RF error increase as trees disagree more? | **No consistent support.** Held-out error was 1.26%, 24.76% and 21.63% across increasing disagreement bands. Error-ranking AUROC was 0.4612 by record and 0.4953 with equal component weight. |
| **H2 · Computational efficiency and investigation quality (primary)** | Does progressive disclosure reduce mean CPU package energy per attempted investigation while preserving detection and justification quality? | **Inconclusive.** On three complete pairs, mean energy fell from 1,179.86 J to 856.46 J (27.41%). All eight completed investigations abstained. Two attempts were interrupted. |
| **H3 · Adaptive allocation of effort (secondary)** | Does adaptive B request additional evidence more often on RF errors than on correct RF predictions? | **Inconclusive.** None of the eight completed investigations offered an eligible follow-up. Neither policy requested additional evidence. The interrupted request histories are unknown. |

The [verified reduced scores](submission/results/scores.json) cover 213,679 records for H1, all ten agent attempts for quality and three complete pairs for energy. The [attempt outcomes](submission/results/decisions.json) distinguish interruptions from abstentions. Both policies had zero decision coverage. The human factual audit remains incomplete, so unsupported-claim rates are unknown. Validation motivated the secondary status of H1. Evidence sufficiency, contradictions and competing explanations guide escalation.

### Controlled explanation outage

The [separate diagnostic](submission/results/comparison.json) repeated 01B with explanation disabled. All other evidence and RF scores matched the original. After the initial failure and one retry, the controller marked the investigation incomplete, declared the missing evidence and omitted the original attribution claim. Both runs withheld classification. [Structural validation](submission/results/validation.json) resolved all 28 diagnostic references. The retry was the only permitted action, so independent recognition of the failure by the model cannot be established. This intervention is excluded from the hypothesis results.

## Inspect the published results without training

From PowerShell, clone the repository and run the standard-library preview with Python 3.10 or newer.

```powershell
git clone https://github.com/rmshr97/network-intrusion-investigation-agent.git
Set-Location .\network-intrusion-investigation-agent
py -3 -B .\submission\replay.py --preview
```

The preview checks [02B](submission/02B/sha256.json) and reads the [attempt log](submission/resource-log.json). The two measured policies must share the case and session for each [included pair](reduced.json). The [detector metrics](submission/detector-test.json) and [validation comparisons](submission/validation.md) are separate from the agent sample.

The repository excludes `local/`, input datasets, credentials, model binaries and most private traces. The interrupted runs and original machine timings cannot be recreated from a clone. The commands below reconstruct the detector and its test inputs, then optionally collect **a new experiment** under a separate identity. No historical receipt is required from a previous checkout.

## Verify the original reduced collection

The original workstation retains the private inputs and completed reduced outputs. These commands check the existing receipts offline. A fresh clone supports the published replay above and the independent reproduction below. The incomplete benchmark has no full-batch receipt.

```powershell
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $py -B -m scoring verify --reduced
& $py -B -m diagnostic verify --reduced
```

The original collection used `& $py -B -m scoring run --reduced` to replay the records offline and score them against [the reduced scope](reduced.json). A separate live investigation used `& $py -B -m diagnostic run --reduced` with the verified local server. It requires a new diagnostic output directory and refuses to overwrite the completed investigation. The command `& $py -B -m scoring diagnostic --reduced` attached its results separately. The `diagnostic` field in the original scores records the state at scoring time. The verified attachment preserves the later outcome without changing the primary scores.

The private score directory is `local/score/stage15-reduced/`. Factual review requires a human assessment of the masked packets and completion of `audit-review.csv` in that directory. After review, `& $py -B -m scoring audit --reduced` aggregates the worksheet. Only eight reports are available. The two interrupted investigations lack complete reports.

## Environment and input data

Use native Windows x64 PowerShell, Git, the Python launcher with **CPython 3.14.7 x64**, and a local NTFS volume with room for the CSV, SQLite work files, models and evidence. The original system had 15.71 GiB RAM. The metered benchmark also checks the CPU and power plan described below. Use the repository root for all commands. Run each command only after the preceding one succeeds. The short run names are fixed directory identifiers consumed by the software.

```powershell
py -3.14 -m venv .venv
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $py -B -c "import sys,struct; assert sys.version_info[:3] == (3,14,7) and struct.calcsize('P') == 8"
& $py -m pip install --only-binary=:all: -r .\requirements.txt
& $py -m pip check
& $py -B -c "from replication.protocol import reference; print(reference()[1]['model_id'])"
New-Item -ItemType Directory -Force -Path .\data\raw
```

Download **Network_Dataset.csv** from [NetsLab-5GORAN-IDD, version 4](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd/versions/4) and place the unmodified, extracted file in `data/raw/`. Sign in to Kaggle if required. The SHA-256 below identifies the study copy. The release mapping was based on cache metadata. Lower-layer telemetry was excluded because record alignment could not be verified independently of labels.

```powershell
$csv = (Resolve-Path .\data\raw\Network_Dataset.csv).Path
$expected = '656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9'
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $csv).Hash -ne $expected) { throw 'Unexpected network CSV' }
& $py -B -m detector.audit --csv "$csv"
$audits = @(Get-ChildItem .\local\audit -Directory | Where-Object {
    $marker = Join-Path $_.FullName 'SUCCESS'
    (Test-Path -LiteralPath $marker) -and ((Get-Content -Raw -LiteralPath $marker).Trim() -eq $expected)
} | Sort-Object Name -Descending)
if ($audits.Count -eq 0) { throw 'No completed audit for this CSV' }
$audit = $audits[0].FullName
& $py -B -m detector.prepare --csv "$csv" --audit "$audit" --run stage04
```

The audit records 1,723,817 rows. Preparation removes 83,635 exact copies and preserves conflicting observations. Shared UIDs, identical predictor vectors and bidirectional five-tuples define connected groups. Inspect `local/prepare/stage04/summary.json` and `leakage.json` in that directory. Expect seven protected overlap counts of zero and 1,212,824 training, 213,679 validation and 213,679 test rows. Only the training split supplies preprocessing parameters and benign reference statistics.

## Reconstruct the selected detector and evaluate it

```powershell
& $py -B -m replication model
& $py -B -m replication test
```

- `model` checks the CSV provenance, preparation database, split files and training assets. It trains the selected RF once with 50 trees, uniform weighting, depth 15, minimum leaf size 50, square-root feature sampling, two workers and seed 42. The forest must match `rf-00f4367e59de22ca43c75434` byte for byte.
- [Release metadata](replication/reference/manifest.json) records the original run. The reconstruction installs the matching bundle and published sigmoid in `local/freeze/leaf50v1/`. It regenerates the validation predictions, verifies their digest, refits the sigmoid on validation alone and checks the coefficients. The tool verifier consumes the checked CSV under `local/reassessment/leafsweep01/leaf50/attempt1/restricted/`. The new fit time and coefficients are in `local/replication/fit.json` and `local/replication/calibration.json`. The original timing in the release manifest remains historical.
- `test` uses the [frozen design](heldout/design.json) with fresh provenance. It checks the original test membership, prediction digest and 40 selected inputs. Results are in `local/replication/test/metrics.json`. The agent receives only opaque IDs and the 14 allowlisted fields from `local/replication/cases/observations.jsonl`. Evaluator labels, raw identifiers, subtypes and selection reasons remain separate.

A digest mismatch stops reconstruction. Check the package versions, file bytes, line endings and input release before continuing. Preserve partial outputs and use a clean checkout for an independent restart. The historical freeze and collection entry points verify original run receipts and are unsuitable for new measurements.

## Build the evidence tools and start the local model

The index builds offline from the [22 attributed passages](evidence/sources.json). The acquisition commands use Windows `curl.exe` and verify the pinned [server and model hashes](local_llm/config.py). Only acquisition needs network access after package and data installation.

```powershell
& $py -B -m evidence.knowledge --run stage07
& $py -B -m evidence.knowledge --run stage07 --verify-only
& $py -B -m evidence.tool_check --run stage08
& $py -B -m evidence.tool_check --run stage08 --verify-only
& $py -B -m local_llm backend
& $py -B -m local_llm weights
& $py -B -m local_llm verify
```

Expect index `kb-6edc95de99c85d6ec6391db6` and seven passing tool checks. These cover provenance, validation membership, inspection, detection, explanation, retrieval and input boundaries. Explanations reconstruct the raw winning score. The calibrated binary score has no decision threshold. A retrieved technique provides context only.

In a **second PowerShell window** at the repository root, keep this foreground server running during live model calls.

```powershell
.\.venv\Scripts\python.exe -B -m local_llm serve
```

Back in the first window, confirm readiness on `127.0.0.1:18089`. If the shell was reopened, restore `$py` as shown here.

```powershell
$py = (Resolve-Path .\.venv\Scripts\python.exe).Path
& $py -B -m local_llm ready
```

The server uses Qwen2.5-1.5B-Instruct Q5_K_M, four CPU threads, one slot, a 4,096-token context and seed 42. No GPU or remote inference service is used. Stop the server with Ctrl+C after the last live operation.

## Measure energy and reproduce the validation pilot

Install the meter separately to preserve the detector environment. Use mains power and the Windows Balanced power plan. Minimise unrelated activity. The [measurement protocol](energy/README.md) explains the counter scope and limitations.

```powershell
& $py -B -m venv .\local\energy\cc333
$meter = (Resolve-Path .\local\energy\cc333\Scripts\python.exe).Path
& $meter -m pip install --only-binary=:all: -r .\energy\requirements-win-py314.txt
& $meter -m pip check
& $meter -B -m energy.emi probe
powercfg.exe /getactivescheme
```

Metered runs require `PASS`, `windows_emi` and three positive `RAPL_Package0_PKG` increments. Without this channel, the published replay and detector analysis remain available. The held-out runner requires an Intel Core i5-10310U with eight logical processors, AMD64 Windows and Balanced plan `381b4222-f694-41f0-9685-ff5bb260df2e`.

The following optional pilot uses validation cases only. It reproduces the initial investigation, paired pilot and metered repeat in that order. The metered repeat depends on the first pilot's saved schedule.

```powershell
& $py -B -m agent run --run stage10
& $py -B -m agent verify --run stage10
& $py -B -m pilot run --run stage11
& $py -B -m pilot verify --run stage11
& $py -B -m energy run --run stage11emi01
& $py -B -m energy verify --run stage11emi01
```

## Collect and score an independent paired experiment

This expensive option runs the full prespecified **40-case schedule with 80 assigned investigations**. The sensitivity subset takes the first two cases for each combination of true class and RF correctness, giving 20 cases. The published comparison was curtailed after five cases and has no full-batch receipt. New sessions have their own model outputs, timings and counter readings. Never combine them with the historical sample.

```powershell
& $py -B -m replication run
& $py -B -m replication verify
& $py -B -m scoring run --replication
& $py -B -m scoring verify --replication
```

After an interruption use `& $py -B -m replication resume` with the same deployment, then verify before scoring. Checkpoints are under `local/replication/benchmark/`. The scorer replays the sealed traces before joining labels. Review `local/replication/scores/summary.md` and `scores.json`. For the separate explanation-outage diagnostic, keep the server running and execute the following after the standard batch.

```powershell
& $py -B -m diagnostic run --replication
& $py -B -m diagnostic verify --replication
& $py -B -m scoring diagnostic --replication
```

The diagnostic comparison is excluded from standard metrics. Factual review requires a human reviewer. Use the masked packets in `local/replication/scores/packets/` and edit only review columns of `audit-review.csv` in the scores directory. Count supported, contradicted and insufficiently supported atomic claims, including uncited facts once. Enter three nonnegative counts for reviewed claim rows, assess optional requests in `followup_relevance` and judge abstention on the relevant “other and uncited” row with `yes`, `no` or `unclear`. Preserve the fixed columns, keys and UTF-8 encoding. Aggregate with `& $py -B -m scoring audit --replication`. An incomplete review cannot establish factual support.

## Optional detector comparisons

To repeat the exploratory validation study, use a separate checkout prepared through the data preparation step. These commands recreate the candidate fits and [leaf-size comparison](submission/validation.md). They share output paths with the reconstruction, so keep the two workflows separate. The held-out partition plays no role in selection.

```powershell
& $py -B -m detector.train --prepared .\local\prepare\stage04 --run stage05 --trees 50 --depth 15 --jobs 2 --seed 42
& $py -B -m detector.validate --run stage06
& $py -B -m detector.reassess --run links
& $py -B -m detector.weight_trial --weighting none --run rfnone
& $py -B -m detector.weight_trial --weighting sqrt --run rfsqrt
& $py -B -m detector.review --run review50
& $py -B -m detector.review --trial trees100 --run reviewtrees100
& $py -B -m detector.bounded --run bounded01
& $py -B -m detector.leaf20 --run leaf20
& $py -B -m detector.leaf_sweep --run leafsweep01
```

## Attribution and licences

- F. Abed Zadeh, A. Civciss, V. Ravihansa, C. Sandeepa and M. Liyanage, [NetsLab-5GORAN-IDD descriptor](https://doi.org/10.1109/IEEEDATA.2025.3614167). The [supplied dataset metadata](https://doi.org/10.34740/kaggle/dsv/12757426) specifies [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Derived results reflect deduplication, grouping, feature restriction and the DoS/DDoS merge.
- [Qwen weights](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/tree/dd26da440ef0330c47919d1ecae0966d24022222) use Apache-2.0. [llama.cpp b13550](https://github.com/ggml-org/llama.cpp/releases/tag/b13550) uses the [MIT licence](https://github.com/ggml-org/llama.cpp/blob/b13550/LICENSE). The meter uses [CodeCarbon 3.3.3](https://pypi.org/project/codecarbon/3.3.3/).
- The corpus records source URLs, locators and limitations for NIST, OWASP, RFC and MITRE material. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. [MITRE ATT&CK licence](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).
- The [report](REPORT.md) documents the study design, references, incomplete requirements and limitations.
