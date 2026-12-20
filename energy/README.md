# Stage 11 energy measurement

Use native Windows PowerShell at the repository root. CodeCarbon 3.3.3 is already installed in the separate `local/energy/cc333` environment. Leave the original eight attempts in `local/pilot/stage11` untouched. Plug the laptop in, keep a stable power plan and minimise other activity. The original pilot ran on battery. Compare A and B within the new run only.

**Optional diagnostic** · The installed reader has already passed. Repeat this check if the session or permissions change.

```powershell
.\local\energy\cc333\Scripts\python.exe -B -m energy.emi probe
```

Require `PASS`, `windows_emi` and `RAPL_Package0_PKG` with three positive increments. A blocked sandbox is not sufficient evidence of missing hardware. There is no silent estimation fallback.

**Terminal A** · Start the verified server only if stopped.

```powershell
.\.venv\Scripts\python.exe -B -m local_llm serve
```

**Terminal B** · Once the server has loaded, start the metered validation repeat.

```powershell
.\.venv\Scripts\python.exe -B -m energy run --run stage11emi01
```

Expect a separate synthetic warm-up, `Meter ready`, eight numbered checkpoints with CPU package joules and `ENERGY SAVED`. The driver verifies the original code and inputs, repeats AB, BA, AB, BA with the same three cases and a reversed repeat, and records new model outputs. Generations and timings may differ. No previous classifications are reused.

**Recovery only** · If interrupted, keep the entire directory. Resolve the error, restore the same server and power settings and run

```powershell
.\.venv\Scripts\python.exe -B -m energy resume --run stage11emi01
```

Completed attempts are reused. A new session warms up separately. A pair split across sessions is flagged. If the configuration changed, preserve the original and use a new name such as `stage11emi02` for a fresh complete run.

**Offline verification** · Use `Ctrl+C` in Terminal A if you started the server, then run in Terminal B

```powershell
.\.venv\Scripts\python.exe -B -m energy verify --run stage11emi01
Get-Content .\local\pilot\stage11emi01\summary.md -Encoding UTF8
```

Require `ENERGY VERIFIED`. Preserve `local/pilot/stage11emi01/` including `summary.json`, `attempts.jsonl` and each attempt's `resources.json`. Review the three first pairs, reversed repeat, completion, per-pair energy differences, power setting, coverage, exact decisions and factual support before considering a test design.

## Evidence and boundaries

[CodeCarbon 3.3.3](https://pypi.org/project/codecarbon/3.3.3/) was installed without changing the RF environment. The Windows sandbox enumerated one device but could not read it. Outside that sandbox the offline tracker selected [Windows EMI](https://docs.codecarbon.io/3.3/explanation/methodology/). Three positive counter windows and a separate integration check passed. The local diagnostic records are `local/energy/emi-probe.json` and `local/energy/emi-integration.json`. Probe power and joules describe diagnostics only.

The separate reader imports the pinned WindowsEMI implementation once and reads cumulative CPU package energy before submission and after validation, without starting an emissions tracker per case. It excludes setup, model loading, warm-up and cross-case aggregation. It includes host CPU activity during inference, retrieval, tool startup, logging, state updates, report writing, verification and background activity. Its memory footprint is outside the original driver, server and tool working-set scope. IPC adds a small boundary interval. The reader rejects a difference exceeding 0.5 seconds between measurement and application intervals.

Store absolute picowatt-hours, 100 ns counter times, timestamps, kWh and joules. Cross-check ΔpWh × 3.6 × 10⁻⁹ against CodeCarbon CPU kWh × 3,600,000. Reject unexpected channels, negative or stalled deltas, clock drift and implausible power. Use just the package channel. Adding PP0 or PP1 would double count overlapping domains. Do not add DRAM or modelled RAM. This is hardware-reported package energy, without external wall-meter calibration or isolation of the agent's process. Display, storage, external power losses and other system components are outside the stated scope. Claim no whole-laptop savings.

## Historical sensitivity calculation

`local/energy/stage11-estimate.json` uses the original per-attempt Windows host busy fraction and seconds. To reproduce it use `.\.venv\Scripts\python.exe -B -m energy estimate`. The [Intel i5-10310U specification](https://www.intel.com/content/www/us/en/products/sku/201892/intel-core-i510310u-processor-6m-cache-up-to-4-40-ghz/specifications.html) lists 15 W TDP and 10 W and 25 W configurable settings. TDP is a scenario parameter, not a reading. For elapsed time t and mean busy fraction u, the machine-mode curve in the installed CodeCarbon 3.3.3 CPU implementation gives t × TDP × (0.1 + 0.9u³) when evaluated once at the mean. This approximates a single aggregate window and cannot reproduce interval sampling. The program also evaluates t × TDP × (0.1 + 0.9u). For any load between zero and one, the cube of the mean is a lower bound on the mean cube, and the mean load is an upper bound. These are mathematical limits within the assumed model. They are neither empirical uncertainty intervals nor bounds on actual consumption.

For the first three cases the cubic plug-in gives A 412.70 J and B 366.58 J. The linear sensitivity gives 1,060.52 J and 913.17 J. At nominal TDP the admissible difference under unknown within-run load variation ranges from −693.93 J to +500.47 J. The sign is unresolved. Do not substitute either calculation for concurrent counter readings.

## Contingency and reproduction

Hardware EMI works on this computer. No HWiNFO installation is required. If the counter becomes inaccessible, first repeat the probe in native PowerShell. If it still fails, the [official HWiNFO64 distribution](https://www.hwinfo.com/download/) has [licensing conditions](https://www.hwinfo.com/licenses/). Where permitted, use Sensors-only mode with English headers, enable CSV logging of a single `CPU Package Power [W]` column at 1 s intervals, and start recording before the new pilot. Stop logging after the last slot. Keep one uninterrupted file, using local wall time. Record power settings. Do not combine sources.

```powershell
.\.venv\Scripts\python.exe -B -m pilot run --run stage11hw01
.\.venv\Scripts\python.exe -B -m pilot verify --run stage11hw01
.\.venv\Scripts\python.exe -B -m energy hwinfo --run stage11hw01 --csv .\local\energy\hwinfo.csv
```

Use `--month-first` for US dates and `--offset-minutes 330` only if the sensor log uses UTC+05:30. The importer uses the machine's local time by default. It interpolates boundary power and integrates watts over seconds, rejecting duplicate columns, inadequate temporal coverage, invalid readings and gaps over three seconds. Unmetered trace timestamps approximate submission. This contingency has fixture coverage only. Never apply a new log to old runs.

On a different Windows x64 CPython 3.14 installation only, recreate the isolated environment as follows.

```powershell
.\.venv\Scripts\python.exe -B -m venv local\energy\cc333
.\local\energy\cc333\Scripts\python.exe -m pip install --only-binary=:all: -r .\energy\requirements-win-py314.txt
.\local\energy\cc333\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p test_energy.py -v
```
