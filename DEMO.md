# Two-minute replay of held-out investigation 02B

Run this from the repository root in PowerShell. Only Python's standard library and the checked-in files are needed. On another machine with Python 3.10 or newer on PATH, use `python` in place of the virtual environment executable.

```powershell
.\.venv\Scripts\python.exe -B .\submission\replay.py
```

Maximize the terminal and leave at least 80 columns and 26 rows visible. At the ready prompt, use Snipping Tool → Record → New. Select just the terminal area, turn off both microphone and system audio and start capture. Press Enter once. Stop capture at the end prompt, save the MP4 outside the repository, then press Enter to exit. Add `--preview` to inspect the screens immediately without timing or recording.

Every screen identifies the replay. The two-minute schedule gives reading time. The call offsets show the original execution times. This demonstrates saved evidence and does not perform the live submission or tool execution requested in Part 5.

| Recording time | Screen |
|---|---|
| 0:00–0:12 | Original Qwen model, CPU environment and recorded request |
| 0:12–0:26 | Inspect packets and IP bytes against benign TCP traffic |
| 0:26–0:43 | Retrieve two excerpts from the five saved matches |
| 0:43–0:56 | Compare the five Random Forest scores |
| 0:56–1:10 | Show the largest signed TreeSHAP contributions |
| 1:10–1:28 | Read the abstention, four citations, alternative and response |
| 1:28–1:41 | Show structural validation, factual review status and cost |
| 1:41–2:00 | Compare baseline A and adaptive B on three complete pairs |

See the [saved investigation and A/B results](submission/README.md) for the files and comparison method.
