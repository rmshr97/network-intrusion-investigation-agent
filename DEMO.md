# Two-minute replay of held-out investigation 02B

The [published trace](submission/02B/trace.jsonl) records the first completed investigation in a fully measured pair. The demonstration checks the sample hashes and displays the evidence in chronological order. It uses Python 3.10 or newer and the standard library. From the repository root in PowerShell, run either the timed replay or the immediate preview.

```powershell
py -3 -B .\submission\replay.py
```

```powershell
py -3 -B .\submission\replay.py --preview
```

The timed version starts on Enter. An 80-column terminal with 26 visible lines accommodates each screen. Playback intervals provide reading time. The reported call times refer to the original execution. This replay performs no live inference, tool calls or energy measurements.


| Playback time | Screen |
|---|---|
| 0:00–0:12 | Original Qwen model, CPU environment and recorded request |
| 0:12–0:26 | Inspect packets and IP bytes against benign TCP traffic |
| 0:26–0:43 | Retrieve two excerpts from the five saved matches |
| 0:43–0:56 | Compare the five Random Forest scores |
| 0:56–1:10 | Show the largest signed TreeSHAP contributions |
| 1:10–1:28 | Read the abstention, four citations, alternative and response |
| 1:28–1:41 | Show structural validation, factual review status and cost |
| 1:41–2:00 | H2 energy and quality for baseline A and adaptive B, followed by H3 additional evidence requests |

The [published evidence](submission/README.md) separates the three paired energy measurements (H2) from additional evidence requests (H3). The secondary analysis of tree disagreement and RF error (H1) uses the full held-out detector partition.
