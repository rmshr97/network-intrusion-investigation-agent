# Evidence-based network intrusion investigation

[Scientific report](REPORT.md) · [Two-minute replay](DEMO.md) · [Saved evidence](submission/README.md) · [Render the PDF](#render-the-report) · [Build the ZIP](#package-the-submission)

From the Git root, run `python -B submission/replay.py` with Python 3.10 or later. The replay reads the published [02B trace](submission/02B/trace.jsonl) and [A/B measurements](submission/resource-log.json) offline. No model or dataset is required.

**Final collection status.** The required 20-case minimum was unmet. Computational and submission-time constraints limited collection to five held-out cases assigned to both policies. Eight of ten attempts completed with all four tools. All eight abstained. Only 02–04 have valid paired energy. Mean CPU package consumption was 1,179.86 J for A and 856.46 J for B. H2 and H3 are inconclusive. H1 showed a positive endpoint difference with a higher intermediate error rate.

The report uses saved Stage 12 results and the previously checked Stage 13 records. No Stage 15 export, completed factual audit or separate diagnostic comparison was present at handoff. The recorded example is 02B. Its assessment, four actual receipts, 31 resolved references and raw trace are included by the packaging commands. The repository remote is [GitHub](https://github.com/rmshr97/network-intrusion-investigation-agent). Assessor access and the video link remain unconfirmed.

**For submission, go directly to [Stage 16](#stage-16).** The preceding sections describe reproducibility and recovery on a suitably provisioned machine. Do not repeat experiments, run additional checks or resume the curtailed collection for this handoff. Source alone cannot recreate private measurements. The commands below assume PowerShell at the Git root.

## Setup

The [measurement notes](energy/README.md) document the separate Windows EMI environment. Keep the validation pilot separate from test results.

Use 64-bit CPython 3.14.7 for setup. From the repository root in PowerShell, with that interpreter on PATH and no existing project environment, run

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -V
```

This stage uses only the standard library. Keep the individual `Network_Dataset.csv` from [NetsLab-5GORAN-IDD](https://www.kaggle.com/datasets/netslabdemo/netslab-5g-oran-idd) outside version control. The development copy is in KaggleHub's version 4 cache. Its header matches the local metadata. Independent verification of the release and file contents is pending.

## Stage 02 · private dataset audit

Use PowerShell from the Git root with the existing CPython 3.14.7 virtual environment. No installation, network access or activation is needed. Keep the inputs unchanged during the run. Allow free space on the project and Windows temporary drives for a scratch SQLite database and disk sorts. The exact peak is unknown.

```powershell
$cache = Join-Path $env:USERPROFILE '.cache\kagglehub\datasets\netslabdemo\netslab-5g-oran-idd\versions\4'
.\.venv\Scripts\python.exe -B -m detector.audit --csv "$cache\Network_Dataset.csv" --radio-db "$cache\Lower_Layer_Data.db"
```

The optional `--radio-db` flag includes the available radio summary in this job. Omit that flag and its value for a network-only run. The script prints the unique UTC output directory, fingerprint and radio phases, progress every 50,000 network records, each duplicate definition and each grouping key. Disk sorts can be quiet. Expect a final `SUCCESS` line and these private files in `local/audit/<UTC timestamp>/`:

- `summary.md` contains the readable findings and interpretation limits.
- `counts.json` contains counts, warnings, schema, file fingerprints, script hashes and versions. It includes local paths and label data.
- `SUCCESS` contains the CSV SHA-256 after consistency checks and both writes. This confirms completion only.

If interrupted or a check fails, preserve the error and incomplete directory. Ignore runs without a complete marker. Check input paths, free space and database availability. Rerun from the beginning after resolving the cause. Each invocation creates a fresh directory. A radio-specific failure occurs before the CSV scan. For that case the network-only command in the same PowerShell session is

```powershell
.\.venv\Scripts\python.exe -B -m detector.audit --csv "$cache\Network_Dataset.csv"
```

Treat all audit outputs and interrupted scratch directories as private. Keep them out of prompts for the runtime agent, retrieval, model inputs and public commits.

### Reading the counts

- The audit expects the 26 known network columns. It stops on schema drift, malformed records, empty data or unexpected label/protocol cardinality. Candidate missing markers are listed in JSON. Type profiles describe observed strings. No data are imputed or deleted.
- Exact duplicates match every parsed field as text. Excess counts omit the first copy. Conflicting vectors have at least two distinct raw label triples. The three projections retain all non-label fields, omit UID, or omit UID plus both IPs and ports. None selects a training feature set.
- Group counts exclude missing keys. A shared key contributes to each class it touches. Purity measures how many rows belong to repeated keys seen with just one class. A unique ID cannot demonstrate independence. The directed five-tuple consists of both addresses, both ports and protocol.
- The protocol screen looks for explicit TCP, UDP, ICMP or TCP flag tokens in attack_type. It checks the protocol number separately. Review discrepancies in context. Do not infer malicious intent from a scenario name.
- Radio intervals use positive tick differences sorted within cell, UE and RNTI combinations. Repeated device ticks and simultaneous devices are counted separately. The network summary has no event clock. Unknown overlap and independent capture counts are recorded as null.

Run the synthetic tests with `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v`.

## Stage 04 · prepare the approved five-class dataset

From the repository root in PowerShell with the existing CPython 3.14.7 virtual environment, run the following block once. It needs no installation, network or radio database. Allow several GiB of free space for SQLite and temporary disk sorts on the project and Windows temporary drives. Peak usage and duration on the real dataset are unknown.

```powershell
$csv = Join-Path $env:USERPROFILE '.cache\kagglehub\datasets\netslabdemo\netslab-5g-oran-idd\versions\4\Network_Dataset.csv'
.\.venv\Scripts\python.exe -B -m detector.prepare --csv "$csv" --audit .\local\audit\20261220T113526291604Z --run stage04
```

The command verifies the audited CSV hash, then announces each phase. It prints counts every 100,000 rows during ingestion, deduplication, training statistics and export. Sorting, linking, allocation and checksum steps can be quiet. Expect a final SUCCESS line.

### Inspect the small summary

```powershell
$run = '.\local\prepare\stage04'
Get-Content "$run\summary.txt"
Test-Path "$run\SUCCESS"
```

Require COMPLETE, a final SUCCESS line, a True marker check, all five classes in each split and zero protected overlap counts. Shared address pairs are reported separately. An early failure may precede summary creation. The marker is written last and contains file hashes.

### Recovery

After an interruption or disk-space failure, preserve the run directory, resolve the cause and repeat the **same preparation block**. The last unfinished phase restarts. Export and verification repeat together. A completed run rechecks file hashes. Do not run two copies in the same directory. For a changed script, source or environment, preserve the old run and investigate before starting a fresh one. For an intentional clean retry use `--run stage04retry` and inspect `.\local\prepare\stage04retry`. A different input must have a matching completed audit.

If the allocation or leakage check reports BLOCKED, keep the error, summary, group report and leakage report if present. Do not use partial files or bypass the checks. The same data and seed will reproduce a structural failure.

### Outputs in the private run directory

| File | Use |
|---|---|
| `summary.txt`, `summary.json` | Sizes, class and group counts, mixed-vector diagnostics, coding flags, protocol checks and remaining risks |
| `group_report.json`, `leakage.json` | Whole-group allocation and checks on shared keys, exact rows and transformed inputs |
| `restricted/train.csv`, `restricted/validation.csv`, `restricted/test.csv` | Membership, targets, original category and subtype, multiplicity, source record, group and diagnostic flags |
| `restricted/preparation.sqlite` | Private checkpoints, parsed source observations and duplicate ledger. The `copies` table maps extra data-record numbers to the first representative. Record numbering starts at 1 after the header. |
| `cases/observations.csv` | Opaque ID and 14 original observations, ordered by ID. Only release the requested record to future investigation tools. |
| `classes.json`, `schema.json`, `preprocessing.json` | Target mapping, input order, fill values, vocabulary, transformed feature mapping and training weights |
| `benign_reference.json` | Training-only reference, support and sparse-protocol fallback |
| `provenance.json`, `SUCCESS` | Input, software and artifact fingerprints |

Never give the agent unrestricted access to the run tree, manifests or source files. Use the transform in `detector/preprocessing.py` with the saved parameters. Join truth only by record ID in the authorised training or evaluation partition.

The five targets are `benign`, `denial_of_service` (both `dos` and `ddos`), `probe`, `bruteforce` and `web`. Deduplication compares all original parsed fields before mapping. Distinct contradictory rows remain. Linked UIDs, bidirectional five-tuples and identical predictor values stay together. Allocation uses seed 42, whole groups and approximate class balance. The run stops on missing classes, fewer than 20 test groups, an overall split more than five percentage points from 70/15/15, or protected overlap. These are implementation checks. True session boundaries remain unknown. No active-learning pool or radio join is created.

## Stage 05 · original bounded Random Forest training

From the Git root in PowerShell, use the existing 64-bit CPython 3.14.7 virtual environment. Keep stage 04 unchanged. This stage uses one CPU Random Forest and does no validation or test scoring.

### Install the pinned dependencies once

```powershell
.\.venv\Scripts\python.exe -m pip install --only-binary=:all: -r .\requirements.txt
if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
.\.venv\Scripts\python.exe -m pip check
if ($LASTEXITCODE -ne 0) { throw 'Dependency check failed' }
```

This step needs package index access. Expect pip to report a consistent environment. If a binary wheel cannot be resolved, keep the error and return to stage 05 before training.

### Train once

```powershell
.\.venv\Scripts\python.exe -B -m detector.train --prepared .\local\prepare\stage04 --run stage05 --trees 50 --depth 15 --jobs 2 --seed 42
```

The program verifies the stage 04 marker and the files used for fitting. It reads the training membership only, checks ordered IDs and labels against the restricted training manifest, and applies the saved transformation. Expect progress in `local/train/stage05/progress.log` plus console messages. SQLite ordering and hashing can be quiet. The log shows every 100,000 prepared rows, fit start and end, bundle checks and final status. Tree-building messages go to the console.

### Inspect the completed run

```powershell
$run = '.\local\train\stage05'
Get-Content "$run\progress.log" -Tail 5
if (!(Test-Path "$run\detector\SUCCESS")) { throw 'No completed detector' }
$manifest = "$run\detector\manifest.json"
if ((Get-FileHash $manifest -Algorithm SHA256).Hash -ne (Get-Content "$run\detector\SUCCESS" -Raw).Trim()) { throw 'Manifest mismatch' }
Get-Content $manifest -Raw | ConvertFrom-Json | Select-Object model_id,training_rows,fit_seconds,model_bytes,class_order
```

Expect 1,212,824 training rows for this preparation. `detector/manifest.json` records the estimator, versions, configuration, seed, class and feature order, artifact identifiers, fit time in seconds and forest size in bytes. The same directory holds `forest.pkl`, `classes.json`, `schema.json`, `preprocessing.json` and `benign_reference.json`. Require the final `detector/SUCCESS` marker and a matching manifest. It is published only after a local compatibility and reload check. Use only trusted local pickle artifacts. File hashes detect changes but cannot establish trust.

### Recover from an interruption

Preserve the old directory. If there is no completed detector, first resolve the error and then **restart from scratch** under a fresh name. The command refuses an existing run directory. There is no tree-level resume.

```powershell
.\.venv\Scripts\python.exe -B -m detector.train --prepared .\local\prepare\stage04 --run stage05retry --trees 50 --depth 15 --jobs 2 --seed 42
```

For the retry set `$run = '.\local\train\stage05retry'` in the inspection block. If preparation or integrity checks fail, keep the error and the progress log for review. Do not override the checks. Never supply the training manifest or private database to the agent.

### Prediction interface

`detector.predict.load_detector(bundle_path)` expects the completed detector directory. `predict_one(detector, observation)` takes one dictionary with `record_id` and the 14 original CSV feature strings. No target or split field is accepted. Record IDs do not enter the predictor. The interface produces a preliminary class, all five scores, the leading score gap, votes, ties and disagreement. Stage 05 supplies no evaluation command.

The forest score for each class is the mean of its per-tree probabilities. Hard votes give each tree one top choice. The predicted class maximises the mean score. Ties use the first class in the saved order. Disagreement is one minus the largest vote fraction. A unanimous forest can share the same error. Interpret the output as a scenario hypothesis requiring corroboration.

To repeat the offline orchestration checks without model fitting, run `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_train.py -v`.

## Stage 06 · original validation only

Use the existing training environment from the Git root in PowerShell. Keep the trusted `local/train/stage05/detector/` bundle and `local/prepare/stage04/` unchanged. No installation, network access or refit is needed.

```powershell
.\.venv\Scripts\python.exe -B -m detector.validate --run stage06
```

The command checks the frozen bundle and preparation, fingerprints the validation manifest and shared SQLite file, then queries validation members only. Integrity checks and SQLite ordering may be quiet. Expect console messages and `local/validation/stage06/progress.log` with counts every 4,096 rows, a final partial batch and a SUCCESS line for 213,679 rows. The model ID should be `rf-2864360859c8ba607edc95a6`. The test manifest stays closed. No partition selector is available.

### Read the summary

```powershell
$run = '.\local\validation\stage06'
if (!(Test-Path "$run\SUCCESS")) { throw 'Validation incomplete. Inspect progress.log.' }
Get-Content "$run\summary.md" -Encoding UTF8
```

The private run directory contains the following outputs. The SUCCESS marker is written last and records their hashes.

| File | Contents |
|---|---|
| `summary.md` | Classification, confusion matrix, reliability, disagreement, score gap, confident mistakes and candidate workload |
| `metrics.json` | Counts, class metrics, ties, confusion, group sensitivity, original category and subtype error rates |
| `reliability.json` | Top-score and one-vs-rest reliability, binned calibration errors and Brier comparison |
| `uncertainty.json` | H1 by class and score, score gaps, competing predictions and candidate escalation screens |
| `provenance.json` | Chosen model, versions, timings, artifact identifiers and validation input checksums |
| `restricted/predictions.csv` | Validation IDs, original labels, mapped truth, predictions, scores and votes for offline analysis |
| `restricted/confident_errors.json` | Up to ten highest-scoring errors from distinct linked groups, with a separate ≥0.90 indicator |

Keep these files out of agent inputs, retrieval and public commits. Use the summary and aggregate JSON files for scientific review. Original training artifacts are reused in place. No calibrated scores or final escalation rules are produced.

### Recovery

Keep any failed directory and inspect `progress.log`. An incomplete run has no valid SUCCESS marker. If interrupted, restart from the beginning with a fresh name.

```powershell
.\.venv\Scripts\python.exe -B -m detector.validate --run stage06retry
```

For that retry inspect `.\local\validation\stage06retry`. If integrity, version or membership checks fail, preserve the error for stage 06 review before retrying. Do not bypass checks or retrain.

The classification matrix has true scenarios on rows and predictions on columns. Macro averages weight the five classes equally. Each score is the original forest mean. The probability gap is the largest score minus the next largest. Disagreement uses the largest fraction of top tree votes. These variables describe different aspects of a prediction. Bins and workload screens are descriptive. Additional investigation may still be required on unanimous cases.

Offline fixture tests use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_validate.py -v`.

## Detector selection history

For provenance, the commands between the initial validation and the final freeze are listed below. They depend on the original private outputs and write-once run names. The submitted forest comes from the leaf sweep. These are historical commands, already completed.

```powershell
.\.venv\Scripts\python.exe -B -m detector.reassess --run links
.\.venv\Scripts\python.exe -B -m detector.weight_trial --weighting none --run rfnone
.\.venv\Scripts\python.exe -B -m detector.weight_trial --weighting sqrt --run rfsqrt
.\.venv\Scripts\python.exe -B -m detector.review --run review50
.\.venv\Scripts\python.exe -B -m detector.review --trial trees100 --run reviewtrees100
.\.venv\Scripts\python.exe -B -m detector.bounded --run bounded01
.\.venv\Scripts\python.exe -B -m detector.leaf20 --run leaf20
.\.venv\Scripts\python.exe -B -m detector.leaf_sweep --run leafsweep01
```

## Final calibration and freeze

The approved 50-tree RF is `rf-00f4367e59de22ca43c75434` from `local/reassessment/leafsweep01/leaf50/attempt1/detector/`. It uses 14 predictors, depth 15, minimum leaf size 50 and uniform weights. This handoff assumes the verified local sweep, its restricted validation predictions and the original Stage 04 validation membership. Use the existing pinned environment. No setup, retraining or detector tuning is required.

From the Git root in PowerShell run once

```powershell
.\.venv\Scripts\python.exe -B -m detector.freeze --run leaf50v1
```

Expect source and membership checks, progress every 50,000 rows, one binary calibration fit, a copy of the original RF assets and a verified release. This uses the saved predictions for all 213,679 validation records. It does not open the shared database or any held-out file. After SUCCESS, independently check the saved release without fitting again

```powershell
.\.venv\Scripts\python.exe -B -m detector.freeze --run leaf50v1 --verify-only
if ($LASTEXITCODE -eq 0) { Get-Content .\local\freeze\leaf50v1\summary.md -Encoding UTF8 }
```

Require VERIFIED with the same freeze ID and RF ID, 213,679 validation records and a top-level `SUCCESS` in `local/freeze/leaf50v1/`. Keep this directory private. It contains a byte-for-byte `detector/` bundle, `calibration.json`, `manifest.json`, `summary.md` and `SUCCESS`. The freeze ID binds the calibration, RF, runtime code and provenance. A digest detects changes in trusted local artifacts. Only load locally trusted bundles.

Use `detector.frozen.load_frozen(release_root)` and `predict_frozen(release, observation)` for the confirmed release. The original mean-score winner, scores, vote distribution and tie rule are unchanged. The raw attack score equals one minus the benign score. A sigmoid adjusts its log odds using one slope and intercept fitted to validation scenarios. The raw RF remains the explanation target. The adjusted score is supplementary and has no action threshold. Earlier five-fold validation estimates use mappings fitted on other components. The final mapping sees all validation labels, so an independent assessment remains pending. Keep the mapping fixed across policies. No disagreement-based escalation.

If interrupted, preserve any `.partial` directory. If the final directory exists, verify it first. If incomplete, resolve the cause and change both commands and the summary path to `leaf50v2`. Never reuse or remove an existing run, bypass an integrity error, or repeat a successful fit. Confirm the verified release and ID before Stage 07. Offline synthetic checks use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_freeze.py -v`.

## Stage 07

The user confirmed release `freeze-aa10fa1c79d376a0e80c6936` of RF `rf-00f4367e59de22ca43c75434`. Leave the completed release in `local/freeze/leaf50v1/`. Use the existing virtual environment. The tools need no new package, online service, model fitting or data preparation.

### Manual knowledge preparation

The amended [source collection](evidence/sources.json) contains 22 short quotations from NIST CSRC, RFC Editor, OWASP and MITRE ATT&CK. It retains the original 14 passage IDs. Each entry gives the source, locator, link and date checked. Link markup and whitespace are normalised. Seven MITRE entries include a technique ID, technique URL and version of the quoted source. The T1046 quotation comes from the official detection strategy [DET0376](https://attack.mitre.org/detectionstrategies/DET0376/), separate from the methodological digest.

| Source | Investigation question and limit |
|---|---|
| [T1498](https://attack.mitre.org/techniques/T1498/) and [T1498.001](https://attack.mitre.org/techniques/T1498/001/) | Are packet or byte counts unusual for the protocol? ICMP health checks, UDP telemetry and legitimate high demand can resemble abnormal traffic. A single exchange cannot establish flooding or service impact. |
| [T1046](https://attack.mitre.org/techniques/T1046/) and [T1595](https://attack.mitre.org/techniques/T1595/) | Could a rejected exchange be monitoring or inventory work? Service discovery and external scanning require different context. Timing, destinations and authorisation are missing. |
| [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html) | TCP fingerprinting needs packet detail absent here. A brief exchange cannot identify the operating system. |
| [T1110](https://attack.mitre.org/techniques/T1110/) | Is there evidence of authentication failures? Check service logs and legitimate retries. A transport failure alone cannot answer this. |
| [T1190](https://attack.mitre.org/techniques/T1190/) | Can an HTTP error be explained by a faulty client? Exposure, request content and resulting host activity need independent verification. |
| [T1499.002](https://attack.mitre.org/techniques/T1499/002/) | Is HTTP demand exhausting a service? Check concurrency and server health. Request depth alone cannot establish resource exhaustion. |

These questions are editorial. Each result keeps `excerpt`, `analyst_limitation` and `analyst_review` distinct. Only the excerpt quotes the cited source. The review lists approved fields to inspect, an indicator to check, a legitimate alternative and possible corroboration. Logs, packet headers, service health and related events mentioned as checks are unavailable unless independently supplied. Do not describe them as observed. A match cannot prove an attack or establish intent. Unresolved ambiguity may require abstention.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. [MITRE ATT&CK licence](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/). Preserve the copyright designation and licence with redistributed copies.

From the Git root in PowerShell use the existing environment to check coverage, prepare the manifest and build the local BM25 index in one offline operation.

```powershell
.\.venv\Scripts\python.exe -B -m evidence.knowledge --run stage07
```

After SUCCESS, verify and inspect the small outputs

```powershell
.\.venv\Scripts\python.exe -B -m evidence.knowledge --run stage07 --verify-only
if ($LASTEXITCODE -eq 0) {
    Get-Content .\local\knowledge\stage07\summary.md -Encoding UTF8
    Get-Content .\local\knowledge\stage07\manifest.json -Encoding UTF8
}
```

Expect the same `kb-` identifier at SUCCESS and VERIFIED. Require `index.json`, `manifest.json`, `summary.md` and `SUCCESS`. Check `bm25-v2`, seven ATT&CK IDs, 6 denial-of-service, 5 probe, 3 brute-force, 5 web and 3 benign or alternative-context passages. Topic tags are for coverage review only. No radio linkage is available.

Preserve any older v1 index or partial run. If `stage07` is occupied by v1 or incomplete, use `stage07retry` in both commands and output paths. A completed v2 run needs verification only. Resolve integrity failures without bypassing checks. Record the confirmed ID and operator-selected name for subsequent retrieval. Never index fixtures or add private predictions, labels, class-specific case paths, prompts or research notes.

### Independent tool interfaces

Each CLI reads one UTF-8 JSON object on standard input, limited to 16 KiB, and emits one JSON result. Provide `observation` with exactly the 32-character opaque `record_id` and 14 Stage 04 feature strings from one isolated observation. Optional `arguments` is an object. The trusted caller supplies the observation. The agent chooses only allowed arguments. No split, labels, source files or user-selected class are accepted. Use operator option `--index-run` for an approved retry. There is no case lookup service. Do not send the mixed-partition CSV directly. These are interfaces for subsequent use, not additional jobs for Stage 07.

| CLI suffix after `.\.venv\Scripts\python.exe -B -m evidence` | Function in `evidence.tools` | Allowed arguments and results |
|---|---|---|
| `inspect` | `inspect_traffic` | Optional `fields` list and `detail` of `summary` or `full`. Reports observed values, units, missingness, reference counts, numeric percentiles and categorical frequencies. |
| `detect` | `run_detector` | No arguments. Reports raw winner, five scores, gap, votes, ties, disagreement, both attack scores and RF and freeze IDs. |
| `explain` | `explain_prediction` | No arguments. Independently recomputes the winner, links its detector evidence ID and explains its raw score. Preserve this computation in resource measurements. |
| `retrieve` | `retrieve_knowledge` | Required `query` of up to 200 printable characters, optional `limit` from 1 to 5. Reports passage IDs, citations, text, matching terms, ranking scores and a separate limitation. |

An evidence ID combines the tool prefix with a digest of the observation and payload. It identifies content, not individual call attempts. Future traces must also record investigation and call IDs. The original RF and sigmoid share evidence. No score changes the winner or controls escalation. A retrieval `no_match` is an evidence gap. Do not cite it or count it as a supporting passage. A targeted query or focused network field expansion can address a specific gap. Missing mandatory evidence leaves the investigation incomplete.

Traffic references use observed, unweighted benign training records. Protocol frequency uses the global reference. Other fields use the matching protocol at support ≥100, falling back to global statistics with a reason. Compare numeric fields with the median and p05–p95 range. Missing values remain missing during inspection. The local schema does not verify the duration time unit. No temporal window, traffic rate, session or peer behaviour is inferred.

The [TreeSHAP implementation](evidence/treeshap.py) uses saved weighted training covers for the branch probabilities of unknown features. It explains the unmodified mean RF class score. Repeated splits on one transformed field are combined on each path. For every leaf and feature, integrate the marginal contribution over inclusion probabilities using eight-point Gauss–Legendre quadrature. At depth ≤15 the polynomial degree is ≤14, so this is exact up to numerical roundoff. Verify tree roots, observed leaves and both transformed and aggregated reconstructions at absolute tolerance 1e−8. The 14 input sums combine 31 transformed attributions. These sums do not separately recompute Shapley values for grouped players. Positive and negative values describe support and opposition on the raw score scale. They do not demonstrate real-world causality.

BM25 uses k1=1.2 and b=0.75 over the title, excerpt, curated keywords and public technique identifiers. Sub-technique identifiers remain whole. Neither record attributes, ground truth, editorial advice nor source topic tags participate in ranking. Only the explicit query is searched. Results have case-bound evidence IDs and a content-derived index ID. The manifest records the version and source hashes. Passage IDs bind the source ID, URL, locator and quotation, so changing analyst notes changes the index ID while preserving citations. Ties resolve by passage ID. No runtime network access is required.

Offline synthetic tests use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_evidence.py -v`. The validation-case check follows below.

## Stage 08

Use PowerShell at the Git root and the existing pinned Windows x64 CPython 3.14.7 environment. Keep the original `local/prepare/stage04`, `local/reassessment/leafsweep01/leaf50/attempt1`, `local/freeze/leaf50v1` and `local/knowledge/stage07` in place. No installation, refit or index rebuild is needed. Use only the locally trusted release. Hashes detect changes but cannot authenticate an untrusted pickle.

Run this once to exercise the four public tool CLIs on a single validation case.

```powershell
.\.venv\Scripts\python.exe -B -m evidence.tool_check --run stage08
```

Watch for `Checking` followed by `PASS` for provenance, validation, inspect, detect, explain, retrieve and boundaries. Each CLI has a 120-second timeout. After `SUCCESS` verify the saved files and display the readable result.

```powershell
.\.venv\Scripts\python.exe -B -m evidence.tool_check --run stage08 --verify-only
if ($LASTEXITCODE -eq 0) {
    Get-Content .\local\tool_check\stage08\summary.md -Encoding UTF8
}
```

Require `VERIFIED`, all seven statuses `PASS` and a raw TreeSHAP reconstruction error at most 1e−8. Verification checks saved digests, release IDs, case and evidence links, the rendered summary and statuses without calling the tools again. Return `local/tool_check/stage08/summary.md` and `summary.json`. Keep `evidence.json` local. The `SUCCESS` marker binds all three files. The summary is an operator record and must stay out of agent prompts.

The checker verifies validation membership and saved leaf50 prediction hashes. It takes the first opaque validation ID in manifest order, projects only that ID and 14 fields through a read-only validation filter and sends this observation plus fixed arguments to each CLI. No file path or label goes into the request. Each result must match its expected schema and case-bound evidence ID. The fixed T1046 query checks the text and provenance of a known passage independently of case contents. A pass says nothing about this case's true class, agent behaviour or predictive quality.

On failure inspect the recorded reason and remedy using `Get-Content .\local\tool_check\stage08\summary.md -Encoding UTF8`. A failed prerequisite leaves dependent checks `SKIPPED`. No failed run earns `SUCCESS`. If interrupted, verify first when a marker exists. Otherwise preserve the directory, resolve the issue and replace `stage08` with `stage08retry` in both commands and output paths. Never overwrite outputs or bypass a failed integrity check.

Optional offline fixture tests use

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_evidence.py -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_freeze.py -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_tool_check.py -v
```

## Stage 09

Both policies used the [pinned local deployment](local_llm/config.py) on Windows x64 with an Intel i5-10310U, four physical cores, eight logical processors and 15.71 GiB RAM. The 1.29 GB model ran entirely on the CPU. The following setup steps are for a new environment.

| Component | Fixed choice |
|---|---|
| Model | [Qwen2.5-1.5B-Instruct-GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF), 1.54B parameters, Apache-2.0, [revision dd26da4](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/commit/dd26da440ef0330c47919d1ecae0966d24022222) |
| Weights | [Q5_K_M GGUF](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/dd26da440ef0330c47919d1ecae0966d24022222/qwen2.5-1.5b-instruct-q5_k_m.gguf) at `local/llm/stage09/qwen2.5-1.5b-instruct-q5_k_m.gguf`. [Published SHA-256](https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/blob/main/qwen2.5-1.5b-instruct-q5_k_m.gguf) `b46661073c18e5b56a41fa320975f866a00def1ff08feef4718e013258896f8c` |
| Backend | [llama.cpp b13550](https://github.com/ggml-org/llama.cpp/releases/tag/b13550), [MIT](https://github.com/ggml-org/llama.cpp/blob/b13550/LICENSE), [Windows CPU x64 archive and digest](https://github.com/ggml-org/llama.cpp/releases/expanded_assets/b13550). SHA-256 `fe0184fee1711ef5035bc44c5f2d84eb6dbdc9f895d71e5372e10749d66c70ff` |
| Local identity | `qwen2.5-1.5b-instruct-q5_k_m-b46661073c18`. Run metadata includes `freeze-aa10fa1c79d376a0e80c6936`, the RF and the index ID. |
| Inference | Four CPU threads for prompt and generation, zero GPU layers, one slot, 4096 context, no automatic fitting, context shift or startup warm-up. RAM prompt cache disabled. |
| Requests | [network-action-v1](local_llm/adapter.py), embedded chat template, schema-constrained JSON, greedy decoding, temperature 0, top-k 1, top-p 1, min-p 0, repetition penalty 1, seed 42, maximum 256 new tokens, no streaming or prompt reuse. Request timeout up to 120 seconds. |

Use two PowerShell terminals at the Git root with the existing x64 CPython 3.14.7 virtual environment. Leave the verified Stage 06–08 inputs in place. The setup uses Windows `curl.exe` over HTTPS. There are no Python dependency changes. Only acquisition needs internet access.

**Terminal A · setup and verify**

```powershell
.\.venv\Scripts\python.exe -B -m local_llm backend
if ($LASTEXITCODE -eq 0) { .\.venv\Scripts\python.exe -B -m local_llm weights }
if ($LASTEXITCODE -eq 0) { .\.venv\Scripts\python.exe -B -m local_llm verify }
```

The first step installs a portable CPU build locally. The second acquires the single GGUF. Both reuse existing hash-verified files. Expect curl progress on missing downloads, two `SHA-256 OK` checks, `BACKEND OK`, `WEIGHTS OK` and finally `VERIFIED`. The last step checks all extracted files against the verified ZIP, verifies the weights and records `local/llm/stage09/verified.json`. It performs no generation.

**Terminal A · start separately after VERIFIED**

```powershell
.\.venv\Scripts\python.exe -B -m local_llm serve
```

Keep this foreground terminal open. When the server reports listening on `127.0.0.1:18089` and the model has loaded, use Terminal B. The server is loopback-only. Keep the port private.

**Terminal B · readiness**

```powershell
.\.venv\Scripts\python.exe -B -m local_llm ready
if ($LASTEXITCODE -eq 0) {
    Get-Content .\local\llm\stage09\ready.json -Encoding UTF8
}
```

Require `READY` with the same model alias, build and RF freeze. This command rechecks files and makes one GET each to `/health`, `/v1/models` and `/props`. It checks model path, alias, build, one slot, 4096-token context and presence of a chat template. The report records the template hash. No case or generation is sent. Readiness establishes availability only. It does not validate output quality, throughput, evidence use or an agent policy.

**Terminal A · shutdown**

Press `Ctrl+C` in the foreground server terminal. Confirm the process exits and PowerShell returns. Do not terminate other server processes by name.

**Recovery.** Preserve existing files. A failed transfer or unpack goes in a separate staging directory. Resolve connectivity or disk space and repeat setup to reuse verified assets. For a corrupt final file or changed extraction, first preserve the affected item outside the active directory. Never bypass a checksum mismatch. If the port is occupied, resolve the conflict before starting the pinned server. HTTP 503 can indicate loading. Reissue `ready` once loading completes. A different build, model, template receipt or path requires investigation. Return the error and any saved report. The two JSON reports are local snapshots and cannot prove a server is still running.

The [adapter](local_llm/adapter.py) accepts parsed observations, missing fields, verified detector evidence, trusted case-only notes keyed by evidence IDs and conflicting ID pairs. The caller must exclude evaluator records and sanitise free text. Only validated proposals are returned. The adapter never dispatches actions. The future controller must independently check mandatory tools, budgets, evidence and completion. Metered tokens are retained even for rejected output. Unmetered failures are counted separately. A timeout ends the client attempt and cannot guarantee immediate backend cancellation.

Offline fixtures use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_local_llm.py -v`. All real assets and reports remain under Git-ignored `local/llm/stage09/`.

## Stage 10

One development case only. The [entry point](agent/__main__.py) verifies both Stage 09 reports, the live alias, build, context, template and one serving slot. It uses the same first opaque validation ID as Stage 08 and projects the 14 approved fields through a read-only validation filter. No evaluator export, selection rationale, labels, validation results or test inputs enter model requests.

Use the existing verified environment in PowerShell at the Git root. Leave the Stage 04, 06–09 artifacts unchanged. No setup or acquisition is needed.

**Terminal A** · If the verified server is no longer listening, start it in the foreground.

```powershell
.\.venv\Scripts\python.exe -B -m local_llm serve
```

**Terminal B** · Once the model is loaded, run one live validation investigation. This checks the server against the saved Stage 09 report first.

```powershell
.\.venv\Scripts\python.exe -B -m agent run --run stage10
```

Expect call IDs, tool names, attempt types, status and evidence IDs. Allow quiet intervals during local generation. Do not run multiple pilots simultaneously. After the run, use `Ctrl+C` in Terminal A to stop the server if you started it.

**Offline verification** · Run in Terminal B without restarting the server.

```powershell
.\.venv\Scripts\python.exe -B -m agent verify --run stage10
Get-Content .\local\agent\stage10\validation.json -Encoding UTF8
Get-Content .\local\agent\stage10\incident.md -Encoding UTF8
```

Require `TRACE VERIFIED`, `structural_validation` of `PASS`, `required_tools_passed` true, `status` of `complete` and no missing tools. A completed investigation may abstain. An incomplete run can have a valid trace and still exit nonzero. Retain its results for diagnosis. A structural pass leaves factual review pending.

Keep the private directory `local/agent/stage10/` intact. It contains `assessment.json`, `incident.md`, `claims.json`, `summary.json`, `trace.jsonl`, `validation.json` and the `SUCCESS` file receipt. The receipt binds files even for a recorded incomplete run. If interrupted or incomplete, preserve the directory and share the error. For a justified rerun after diagnosis, replace `stage10` with `stage10retry` in both agent commands and output paths. If the preflight failed before any directory was created, resolve the server or identity error and reuse the original command. Never replace a run or bypass identity checks.

### Investigation contract

- [Actions](agent/actions.py) use `network-investigation-v1` with the Stage 09 generation settings. The model receives the protocol and state preview, compact observed comparisons, preliminary scores, signed attribution extremes, short knowledge excerpts, gaps, alternatives, budget and allowable actions. It proposes one action with validated arguments and a short public purpose. No private reasoning or extra summarisation call is requested.
- [Control](agent/controller.py) permits inspection, detection and retrieval in any order, with explanation available after a successful detector call. Each uses the [Stage 07 CLI](#independent-tool-interfaces). A search miss leaves retrieval pending. Only a fresh successful execution of every required tool in this investigation can satisfy completion. Cache keys bind the case, normalised arguments, tool, policy version, RF, freeze and index. Cached returns link to their original call and evidence ID. The cache is discarded after each run.
- [Monitoring](agent/state.py) updates support, conflicts and alternatives after every result. It distinguishes missing input from an unrequested comparison. Only potentially informative comparisons and topical retrieval refinements remain available after mandatory calls. The model can request them or abstain. A supported provisional result requires an explicit finish action. Material unresolved gaps lead to insufficient evidence. The controller withholds disagreement from model prompts and logs it separately. Neither attack score sets a decision threshold.
- The provisional limits are eight tool attempts including cache hits, eleven model calls, 32,768 combined tokens, 600 seconds, 120 seconds per model request, 90 seconds per tool and one retry after a failure per name. Each new model request reserves a full 4,096-token slot. An unmetered error stops further calls. Review actual use in `summary.json`. The investigation clock covers the action loop including tools and their local startup. It excludes deployment, preflight, final rendering and offline replay. No energy or comparative findings follow from the pilot.
- [Assessment](agent/report.py) builds findings, source references and a proportionate response from successful evidence. Review priority describes triage urgency. The [trace verifier](agent/trace.py) replays the logged proposals and evidence, accounting for budgets, state transitions, failed attempts, original and cached calls, attribution reconstruction, scores and citation ownership. It compares reports against regenerated output. It uses small local assets and the same code version. Preserve the original code for replay. File hashes establish consistency, without authenticating the person or process that produced the trace.

Optional fixture checks

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_agent.py -v
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_local_llm.py -v
```

## Stage 11

This user-run development comparison uses the verified Stage 10 deployment and four live tools. It introduces no test-set access or model changes.

Use PowerShell at the Git root in the existing environment. Keep the laptop plugged in with a stable power plan. Close other compute-heavy tasks and use the local model exclusively. No installation or detector preparation is needed.

**Terminal A** · If the verified server is no longer running, start it and leave it open until the pilot ends.

```powershell
.\.venv\Scripts\python.exe -B -m local_llm serve
```

**Terminal B** · After the model loads, start the paired validation pilot once.

```powershell
.\.venv\Scripts\python.exe -B -m pilot run --run stage11
```

Expect a separate synthetic warm-up, then numbered slots `01A`, `01B`, `02B`, `02A`, `03A`, `03B`, `04B` and `04A`. The console prints model and tool calls, outcomes and checkpoints. Generation can be quiet. A completed batch prints `PILOT SAVED`. An individual checkpoint may record an incomplete investigation. Preserve such results.

**Recovery only** · If interrupted, keep the folder intact, resolve the error and restart the server if necessary. Use the following command in Terminal B.

```powershell
.\.venv\Scripts\python.exe -B -m pilot resume --run stage11
```

Resume checks the manifest and receipts, skips closed attempts and uses a fresh attempt directory for unfinished work. It warms the model once for a new session. Interrupted directories remain for audit. Changed inputs, code or hashes require investigation. Never erase an attempt or selectively rerun a poor outcome.

**Offline verification** · Stop a server you started using `Ctrl+C` in Terminal A. Then use Terminal B.

```powershell
.\.venv\Scripts\python.exe -B -m pilot verify --run stage11
Get-Content .\local\pilot\stage11\summary.md -Encoding UTF8
```

Require `VERIFIED` and review completion counts, failed actions, missing measurements, session changes and quality denominators. Verification replays the recorded requests without generation. It uses the original local assets and the validation-only membership file. Keep `local/pilot/stage11/` private. Return the summary and any errors. The raw logs remain available there.

### Pilot plan

[Selection and schedule](pilot/__main__.py) reuse the Stage 10 unresolved case, then take two other validation components in opaque-ID order. Within the first 64 distinct components, prefer the first new observation with a missing approved field if one is available. The remaining case is the first other component. No target is used to choose cases. The first case repeats with policy order reversed. The first three pairs provide the main description. Repetition checks variability and does not add an independent case. This is a targeted feasibility sample.

[Both policies](pilot/policies.py) share model, weights, template, seed, sampling, tools, action schema, cache rules, evidence gates, budgets and output schema. The model chooses the order, inspection fields, detail, query, result count and eligible follow-ups. A shared list of reviewed search topics and action-specific purpose strings prevents an invented score threshold or a request for case scores from a public source. Purpose strings describe the permitted function. They do not establish internal reasoning. Both arms record low outgoing packet or IP-byte counts as counterevidence to the high-volume hypothesis.

- **A** receives standard relevant reference statistics, the 14 input-level signed effects, and titles, text and limitations of returned passages. It receives the available actions without a separate monitoring narrative.
- **B** receives compact comparisons, attribution extremes, short excerpts from up to two prioritised sources and explicit alternatives, unresolved questions and evidence gaps. It can request missing comparisons or a refined search. The same options are available to A. Both may abstain. Do not force additional requests. Compare these complete policies without attributing differences to a single mechanism.

### Measurement and logs

`manifest.json` binds inputs, code, selection, schedule and limits. `sessions/<id>/` holds power and process metadata and the separate warm-up. `attempts.jsonl` lists the eight designated attempts with their relative directories. Under each `<slot>/<attempt>/`, inspect `trace.jsonl` for model-visible messages, schema, proposals and actual full tool results. `memory.jsonl` contains raw process samples in bytes. `resources.json` records elapsed time, peaks, sample counts, host activity and missing energy. The assessment, incident report, claims, state summary and structural validation sit beside them. `summary.json` contains paired differences, descriptive variation, repeat sensitivity, completion, quality and H3 counts. `summary.md` is the readable overview. `SUCCESS` receipts protect run consistency.

The [monitor](pilot/meter.py) times submission through report writing, trace replay and validation. This includes all model and CLI time, tool startup, monitoring, logging, retries and failures. Deployment, input selection, training, synthetic warm-up, final resource-file writes and aggregation are separate. Fresh investigation caches, no prompt reuse and a shared resident server are used. The operating-system file cache is left warm. Record whether a pair straddles a restart. Host busy fraction covers all processes.

Sample driver, verified server and active tool working sets about every 200 ms. Report the maximum simultaneous sum. Shared pages may count twice and short peaks can be missed. Review partial samples. An inaccessible server makes the combined peak unavailable. Other processes, the OS and dedicated GPU memory are outside that process scope. The original run has no joule readings. Windows EMI was subsequently verified in an isolated environment. Use the separate [metered repeat](energy/README.md) for concurrent CPU package readings. Latency and tokens cannot establish energy savings.

[Aggregation](pilot/summary.py) uses B minus A for matched measurements, including incomplete attempts. Report the number of usable pairs and a complete-pair sensitivity. Count failed metered model calls. Unknown token totals stay missing. Include all assigned cases in exact-class accuracy, coverage and four-tool success. Undecided cases count as misses. Conditional accuracy uses definite decisions only. False alarms use all benign cases. Reference resolution uses emitted references. Unrepresented classes leave five-class macro F1 undefined. Manually audit factual support separately.

Before any test evaluation, the proposed maximum absolute loss is 0.05 each for accuracy, macro F1 and coverage and the maximum increase is 0.05 each for benign false alarms and unsupported claims. Allow no decline in mandatory-tool success or citation resolution. Missing denominators preclude claims of preservation. H3 counts discretionary requests separately from acquisition and revision, excludes mandatory calls, repeated requests and repairs, and uses offline RF-correct and RF-error denominators. The controller never receives correctness. These pilots cannot establish H2, H3 or calibration quality.

Offline fixtures use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_pilot.py -v`.

## Stage 12

**One offline evaluator job.** Review the [frozen manifest](heldout/design.json) and [digest](heldout/design.sha256) before opening the test partition. ID `stage12-e626459d5c94fcc096660c69` is the first 24 hexadecimal digits of the SHA-256 of the indented JSON encoding with a final LF, prefixed by `stage12-`. The evaluator checks the full digest and the supplied ID. Keep this checkout, existing CPython 3.14.7 project environment, verified Stage 04 preparation, leaf50v1 release and pilot receipts unchanged. Allow space for SQLite temporary sorting, prediction files and checkpoints. No model server, EMI process, package installation or external connection is needed.

Open Windows PowerShell in the repository root containing `heldout` and `.venv`. Run once after reviewing the design.

```powershell
.\.venv\Scripts\python.exe -B -m heldout evaluate --design stage12-e626459d5c94fcc096660c69
```

The first lines bind a write-once copy of the design and check inputs. Hashing the original SQLite file and sorting the test assignment can take time. Progress appears every 4,096 test rows in the console and `local/heldout/stage12/progress.log`. Only the evaluator joins the read-only Stage 04 test assignment to its original scenario metadata. The signed-off seven separation checks, training assets, ordered membership, row totals, groups, calibration and release identity must match. No fit or new cutoff is permitted. Each batch traverses the trees once in saved order and computes both aggregate scores. Committed batches are reused.

**Success** requires `STAGE12 VERIFIED stage12-e626459d5c94fcc096660c69` and `local/heldout/stage12/SUCCESS`. Expect 40 unique cases, five classes and a target of 20 RF errors and 20 RF successes, subject to availability. The console reports achieved counts and limitations. The following independent file check reads saved outputs and does no scoring.

```powershell
.\.venv\Scripts\python.exe -B -m heldout verify --design stage12-e626459d5c94fcc096660c69
```

Keep `local/heldout/stage12/` evaluator-only. It holds the bound design, progress, batches, integrity receipt and these results.

| File | Contents |
|---|---|
| `summary.json` | ID, full and paired counts, H3 availability |
| `metrics.json` | Full and selected RF confusion matrices, support, macro and per-class metrics, subtype errors, binary reliability and discrimination, full-test H1 breakdowns |
| `predictions.csv` | Full private membership, original labels, winner, correctness, five scores and vote counts, tie information, disagreement and both attack scores |
| `components.csv` | H1 counts and errors in each band and high-minus-zero contrast per linked group |
| `selection.json` | Private selection reasons, strata, component coverage, order and H3 counts |
| `paired_rf.csv` | Exact selected rows of the full prediction file, verified against it |

`local/cases/stage12/observations.jsonl` is the sole case export for later use. It contains only an opaque ID and 14 approved strings per record, in the frozen paired order. The runner must verify the receipt before use and pass only the current observation to the harness. Keep private files outside agent and tool inputs. The separation is by process role and fixed interfaces. These directories inherit local account permissions. No agent is launched here. Every future standard case still requires a live RF call.

**Recovery.** After interruption, leave all files intact and rerun the same `evaluate` command with the same ID. Committed batches are checked and reused. An interrupted uncommitted batch may need recomputation. Completed runs verify only. Do not start concurrent runs, delete checkpoints, create alternative samples or bypass a mismatch. If a digest or membership check fails, preserve the failure and diagnose the discrepancy before continuing. Return only the manifest ID, counts, limitation flags and verification status. The existing unmetered pilot and metered replication remain separate.

Synthetic offline checks use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_heldout.py -v`. They use temporary databases and fixed tree doubles.

## Stage 13

**Collection closed early. Do not start, resume or extend the benchmark.** Computational and submission-time constraints curtailed the intended 20-case evaluation to the first five cases of the frozen 40-case schedule. The exercise minimum and class coverage requirements remain unmet. [Original runner](benchmark/__main__.py) and [frozen design](heldout/design.json) remain intact for provenance. There is no full batch completion receipt.

From the repository root in Windows PowerShell use the existing project virtual environment. This read-only command checks the [approved receipt list](reduced.json), session warm-ups, original schedule, slot files, traces, all required evidence and measured resources. It does not write to the collection or invoke a model.

```powershell
.\.venv\Scripts\python.exe -B -m reduced
```

Require `REDUCED VERIFIED`, five attempted cases, eight completed investigations and three valid pairs. Preserve the input folder on any discrepancy. The interrupted 01A and 05B records stay in the ten-attempt denominator. Keep the measured energy of their completed counterparts. Only 02–04 enter paired resource contrasts. The attempted sample lacks brute force and web. The complete pairs also lack denial of service. Neither the pilot nor a warm-up can replace a missing investigation.

## Stage 14

Run this separate diagnostic once if time permits. It requires the verified prefix and original local server configuration. It cannot fill a standard slot. The offline Stage 15 analysis is independent and can run first. If the diagnostic is omitted, disclose the unmet requirement.

**Terminal A** · Keep the pinned local server open. If you stopped it, start it again.

```powershell
.\.venv\Scripts\python.exe -B -m local_llm serve
```

**Terminal B** · Run one diagnostic. It compares automatically with the saved standard trace.

```powershell
.\.venv\Scripts\python.exe -B -m diagnostic run --reduced
```

Expect the selected slot, real action dispatches and outcomes, then `DIAGNOSTIC SAVED` with a comparison status. A failed `explain` call is intentional. The controller may allow one retry. A normal evidence-removal result has status `incomplete` and decision `insufficient_evidence`. If the standard investigation abstained, a changed limitation may be the only judgement change.

**Offline check** · No endpoint or new inference is needed.

```powershell
.\.venv\Scripts\python.exe -B -m diagnostic verify --reduced
Get-Content .\local\diagnostic\stage14-reduced\comparison.md -Encoding UTF8
Get-Content .\local\diagnostic\stage14-reduced\validation.json -Encoding UTF8
```

`DIAGNOSTIC VERIFIED` confirms replay and file consistency. Inspect the status and evidence separately.

- `MATCHED` means the fault was exercised and successful non-explanation outputs matched the control. The controller can still force a retry or stop.
- `CONFOUNDED` means the explanation failed and the live detector matched, but another evidence output changed or was missing. Report that difference.
- `INCONCLUSIVE` means the outage was never exercised or no live detector was available. A detector mismatch, stale citation, unbounded retry or invalid report stops verification. Preserve the failed record.

Selection follows frozen order. Prefer B and the first completed investigation where explanation succeeded after the three other tools. If none, take the first complete B. Only if no complete B exists apply the same rule to A. The rule does not use decisions, labels, disagreement or quality. A fresh investigation starts with no cached evidence. The diagnostic intercepts every explanation dispatch before the CLI. Other tools still execute normally. The model receives only its current case and permitted evidence. No control scores, SHAP values or diagnosis are supplied.

Keep `local/diagnostic/stage14-reduced/` private. `manifest.json` binds the selection, release, calibration, observation and control receipt. `trace.jsonl` preserves actual prompts, parsed proposals, failed calls and state changes. `assessment.json`, `claims.json`, `incident.md` and `summary.json` are frozen-renderer outputs. Use the manifest for diagnostic scope. `comparison.json` and `comparison.md` distinguish observable model behaviour from deterministic qualification and checks. `validation.json` records structural replay. `CAPTURED` and `SUCCESS` bind the raw and final files respectively. No diagnostic enters standard scores, energy measurements or discretionary-request counts.

**Recovery** · If preflight failed before any diagnostic directory was created, fix the prerequisite and repeat `run`. If `CAPTURED` exists but finalisation was interrupted, complete only the offline comparison and verify.

```powershell
.\.venv\Scripts\python.exe -B -m diagnostic finalize --reduced
.\.venv\Scripts\python.exe -B -m diagnostic verify --reduced
```

An existing diagnostic is never overwritten. Without a sealed capture, preserve any partial folder and report the error. Do not retry the live case to obtain a preferred response. Offline synthetic tests use `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_diagnostic.py -v`.

## Stage 15

Offline scoring uses the existing environment, saved Stage 12 predictions and ten original slot receipts. No endpoint or new inference is needed. Use the reduced flag on every command. Standard full-batch checks remain in place for their original scope.

```powershell
.\.venv\Scripts\python.exe -B -m scoring run --reduced
if ($LASTEXITCODE -ne 0) { throw 'Preserve the export and inspect the first error.' }
.\.venv\Scripts\python.exe -B -m scoring verify --reduced
if ($LASTEXITCODE -ne 0) { throw 'Verification failed.' }
Get-Content .\local\score\stage15-reduced\summary.md -Encoding UTF8
```

Watch for replay, full-test statistics, packet preparation and `STAGE15 VERIFIED` with 5 attempted cases and 3 valid pairs. If interrupted repeat the same reduced scoring command. Existing files must match. After success rerunning verifies only. Never replace raw records or change the original benchmark configuration to obtain a full receipt.

Keep `local/score/stage15-reduced/` private. The reduced export contains the following files.

- `scores.json` and `decisions.json` retain all attempts, missingness and the RF comparison on five cases. `matched3.json` restricts the descriptive comparison to 02–04. `resource-log.json` retains all available measurements and missing records. `disagreement.svg` covers the original full RF partition.
- `sample/` contains 02B, the first complete investigation in the first complete pair, with the incident report, assessment, claims, trace, validation and resources. Review and redact before sharing.
- Edit only `audit-review.csv`. Import as UTF-8 CSV with every column treated as text. Keep `audit-template.csv` sealed. Open each relative `packet` under the export directory. Avoid inspecting `private-key.json`, labels, scores and the sample during review. Policy may still be inferable.

### Human review

Review all eight available reports across five cases. The two interrupted investigations have no reports and remain missing. Preserve all rows and the first six columns. Inspect each packet against observations, attribution signs and target, cited passages, plausible alternatives, uncertainty and limitations. Record notes in the matching columns.

1. Split each finding into independently checkable facts. Enter three nonnegative integers in `supported`, `contradicted` and `insufficient_support`. Use zeros explicitly, including three zeros for a row with no checkable facts. Count each fact once per report. A contradiction conflicts with evidence. Insufficient support means the available evidence cannot establish the claim. Disagreement with a scenario label alone establishes neither.
2. On `other and uncited` include any remaining checkable assertions in the report, including omitted citations. For a completed abstention record `yes`, `no` or `unclear` under `abstention_necessary` based on the available evidence. Explain the decision in `notes`. Leave this field blank elsewhere.
3. On `optional request` leave the three claim counts empty. Enter a `followup_relevance` note describing the actual gap, contradiction or alternative addressed, or why it was irrelevant or unclear. Compare the question, dispatch timeline, result and provisional change. A request alone establishes no benefit.

Save as UTF-8 CSV. Aggregate separately after review.

```powershell
.\.venv\Scripts\python.exe -B -m scoring audit --reduced
```

Expect `AVAILABLE REPORTS REVIEWED` once all eight reports have been judged or `AUDIT PENDING` if review is incomplete. The two absent reports keep the full audit unavailable. Report `available_report_rate` with its numerator and denominator by policy. Inspect `audits/<worksheet hash prefix>/result.json`. Each worksheet version has a separate folder. H2 remains inconclusive.

### Separate Stage 14 attachment

After [Stage 14](#stage-14) has completed and verified, attach its offline comparison once. This command never launches a diagnostic.

```powershell
.\.venv\Scripts\python.exe -B -m scoring diagnostic --reduced
```

After `DIAGNOSTIC SEPARATE` inspect `local/score/stage15-reduced/diagnostic/comparison.md`. If pending, leave the diagnostic explicitly outstanding. Attachment never changes standard scores.

## Stage 16

### Demonstration

Follow [DEMO.md](DEMO.md) for the two-minute silent replay. The recorded [case](submission/02B/incident.md), [validation](submission/02B/validation.json), [trace](submission/02B/trace.jsonl) and [comparison](submission/README.md) are available without local model weights. This cannot substitute for a live demonstration. In the extracted package use `python -B .\submission\replay.py` with Python 3.10 or later.

```powershell
.\.venv\Scripts\python.exe -B .\submission\replay.py
```

### Render the report

Use PowerShell 7 in the repository root. If `ConvertFrom-Markdown` is unavailable in Windows PowerShell, open `pwsh -NoProfile` first. Microsoft Edge is installed at the path below. Fill in the author identification if required and add the actual video URL to REPORT.md when available. Confirm repository access. The commands do not publish anything. They create a new timestamped directory and use no model or dataset.

```powershell
$ErrorActionPreference = 'Stop'
$dest = Join-Path $PWD ('local\submission-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $dest | Out-Null
$html = Join-Path $dest 'REPORT.html'
$pdf = Join-Path $dest 'REPORT.pdf'
$css = @'
<meta charset="utf-8"><title>Energy and evidence in network investigation</title>
<style>
@page{size:A4;margin:15mm 16mm}
body{font:10.3pt/1.31 "Segoe UI",Arial,sans-serif;color:#192f43;margin:0}
h1,h2,h3{color:#104560;line-height:1.14;break-after:avoid}
h1{font-size:23pt;margin:0 0 8pt}h2{break-before:page;font-size:18pt;margin:0 0 10pt}
h3{font-size:13pt;margin:10pt 0 4pt}p,ul,ol{margin:6pt 0}li{margin:3pt 0}
a{color:#006468}table{font-size:9.2pt;border-collapse:collapse;width:100%;margin:7pt 0}
th,td{text-align:left;border-bottom:1px solid #b3c7d1;padding:3pt 4pt}
th{color:white;background:#15475b}tr:nth-child(even){background:#edf4f6}
tr,pre{break-inside:avoid}pre{padding:7pt;background:#edf4f6;color:#064d58}
code{font:9pt/1.2 Consolas,monospace;overflow-wrap:anywhere}
*{print-color-adjust:exact}
</style>
'@
$body = (ConvertFrom-Markdown -Path .\REPORT.md).Html
if ($body -notmatch '<table') { throw 'Markdown table support is required. Use PowerShell 7.' }
Set-Content -LiteralPath $html -Value ($css + $body) -Encoding utf8
$edge = 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
$uri = ([uri]$html).AbsoluteUri
$profileDir = Join-Path $dest 'print-profile'
$printArgs = @('--headless','--disable-gpu','--no-first-run','--no-pdf-header-footer',('--user-data-dir="{0}"' -f $profileDir),('--print-to-pdf="{0}"' -f $pdf),$uri)
Start-Process -FilePath $edge -ArgumentList $printArgs -WindowStyle Hidden -Wait
Get-Item -LiteralPath $pdf | Select-Object FullName,Length
```

Open the file shown by the command. Check for clipped tables and inspect both figures. Count the pages preceding References. The main text targets five A4 pages and the maximum is six. If automatic printing fails, open `$html` in Edge and use Print → Save as PDF, paper A4, browser headers and footers disabled. Save to `$pdf`. The HTML and browser profile remain outside the archive.

### Package the submission

In the same session after inspecting the PDF, run the block below once. The sample includes an opaque record, the 14 observations, actual prompts and evidence. Review these materials for the intended recipient before sharing. The files are copied explicitly. The ZIP excludes datasets, weights, environments, personal notes, the remaining traces and the browser profile.

```powershell
$ErrorActionPreference = 'Stop'
$bundle = Join-Path $dest 'network-intrusion-investigation-agent'
$zip = Join-Path $dest 'submission.zip'
if (-not (Test-Path -LiteralPath $pdf -PathType Leaf)) { throw 'Render the PDF first.' }
New-Item -ItemType Directory -Path $bundle | Out-Null
Copy-Item -LiteralPath $pdf, '.\REPORT.md', '.\README.md', '.\DEMO.md', '.\requirements.txt', '.\reduced.json', '.\reduced.py', '.\submission_check.py' -Destination $bundle
foreach ($name in 'agent','benchmark','detector','diagnostic','energy','evidence','heldout','local_llm','pilot','scoring','tests') {
    $target = New-Item -ItemType Directory -Path (Join-Path $bundle $name)
    Get-ChildItem -LiteralPath $name -File -Filter '*.py' | Copy-Item -Destination $target.FullName
}
Copy-Item -LiteralPath .\evidence\sources.json -Destination "$bundle\evidence"
Copy-Item -LiteralPath .\heldout\design.json, .\heldout\design.sha256 -Destination "$bundle\heldout"
Copy-Item -LiteralPath .\energy\requirements-win-py314.txt, .\energy\README.md -Destination "$bundle\energy"
$evidence = New-Item -ItemType Directory -Path "$bundle\submission"
$case = New-Item -ItemType Directory -Path "$bundle\submission\02B"
foreach ($file in 'README.md','replay.py','resource-log.json','pilot-resources.jsonl','validation.md','detector-test.json') {
    Copy-Item -LiteralPath ".\submission\$file" -Destination $evidence.FullName
}
foreach ($file in 'incident.md','assessment.json','trace.jsonl','claims.json','validation.json','resources.json','sha256.json') {
    Copy-Item -LiteralPath ".\submission\02B\$file" -Destination $case.FullName
}
Compress-Archive -LiteralPath $bundle -DestinationPath $zip
Get-FileHash -LiteralPath $zip -Algorithm SHA256
Get-Item -LiteralPath $zip | Select-Object FullName,Length
```

The archive contains the PDF, Markdown, source, pinned dependencies, configuration, knowledge corpus, replay, case 02B, detector summaries and raw resource logs. The held-out log retains 05B as interrupted. Pilot observations are separate. The video is linked separately. If a command fails, preserve the partial folder, correct the issue and rerun from the rendering block to obtain a fresh destination. Inspect the ZIP before submission.

For a future completed reduced score export only, `.\.venv\Scripts\python.exe -B -m submission_check` displays the offline inventory. It is unnecessary for this report and requires Stage 15 outputs.

Optional offline regression check after collection uses `.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_scoring.py -v`. It uses synthetic records in temporary directories.
