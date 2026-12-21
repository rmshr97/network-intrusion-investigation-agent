"""Timed playback of a single published investigation. Standard library only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from statistics import mean
from textwrap import fill
import time


HERE = Path(__file__).resolve().parent
CASE = HERE / "02B"


def read(path):
    return json.loads(path.read_bytes())


def comparison():
    rows = {r["slot"]: r for r in read(HERE / "resource-log.json")}
    pairs = read(HERE.parent / "reduced.json")["complete_pairs"]
    for pair in pairs:
        a, b = rows[pair + "A"], rows[pair + "B"]
        if a["case_id"] != b["case_id"] or a["session"] != b["session"]:
            raise ValueError("Mismatched pair " + pair)
    lines = ["H2  /  Means for pairs 02–04         Baseline A    Adaptive B"]
    for label, key, unit in [
        ("CPU package energy (J)", "energy_j", 1),
        ("End-to-end time (s)", "seconds", 1),
        ("Peak working set (MiB)", "peak_bytes", 2**20),
        ("Input tokens", "prompt_tokens", 1),
        ("Output tokens", "completion_tokens", 1),
    ]:
        line = f"{label:<33}"
        for policy in "AB":
            arm = [rows[p + policy] for p in pairs]
            value = mean((r if key in r else r["resources"])[key] for r in arm)
            line += f"{value / unit:14,.2f}"
        lines.append(line)
    return [*lines, "", "Both policies used four model calls and four tools per complete run.",
            "Five cases attempted, below the required 20. 01A and 05B stopped early.",
            "All eight completed runs abstained. Decision coverage was zero.",
            "H2 inconclusive. Mean CPU package energy fell 27.41% with B.",
            "Quality preservation could not be established.",
            "H3 inconclusive. No additional evidence requests were observed."]


def sequence():
    for name, digest in read(CASE / "sha256.json").items():
        if hashlib.sha256((CASE / name).read_bytes()).hexdigest() != digest:
            raise ValueError("Sample file differs from saved receipt: " + name)
    trace = [json.loads(line) for line in (CASE / "trace.jsonl").read_bytes().splitlines()]
    opened = trace[0]
    report = read(CASE / "assessment.json")
    valid = read(CASE / "validation.json")
    cost = read(CASE / "resources.json")
    if any(e["investigation_id"] != valid["investigation_id"] for e in [*trace, report]):
        raise ValueError("Investigation ID mismatch")
    yield 0, "Original environment and held-out request", [
        trace[1]["arguments"]["model"], "llama.cpp b13550  |  Windows x64  |  Core i5-10310U  |  4 CPU threads",
        "", "02B   Adaptive policy   /   First complete pair",
        "Case  " + opened["case_id"], "Open  " + opened["timestamp"],
        "Input " + opened["case"]["proto"].upper() + "   " + opened["case"]["conn_state"],
        "", "Recorded request   " + trace[1]["arguments"]["messages"][0]["content"].split(".")[0] + ".",
        "Playback uses saved events. All call offsets refer to the original run."]

    calls = {}
    for start, end in zip(trace[1:-1:2], trace[2:-1:2], strict=True):
        if start["call_id"] != end["call_id"] or end["status"] != "success":
            raise ValueError("Unexpected call record")
        if start["name"] != "model":
            calls[start["name"]] = start, end
    if list(calls) != ["inspect", "retrieve", "detect", "explain"]:
        raise ValueError("Unexpected tool order")
    for offset, (name, (start, end)) in zip([12, 26, 43, 56], calls.items()):
        result = end["outcome"]["result"]
        lines = [f"+{start['at']:7.3f}s   CALL     {start['call_id']}",
                 f"+{end['at']:7.3f}s   SUCCESS  {result['evidence_id']}", ""]
        if name == "inspect":
            lines += [f"Benign TCP training reference, n = {result['protocol_support']:,}",
                      "", "Field                Observed       Median       Comparison"]
            for field in ["src_pkts", "dst_pkts", "src_ip_bytes", "dst_ip_bytes"]:
                o = result["observations"][field]
                lines.append(f"{field:<20}{o['value']:>8,.0f}{o['reference']['p50']:>13,.0f}"
                             f"       {o['comparison']['status']}")
            lines += ["", "This flow alone cannot establish a sustained flood."]
        elif name == "retrieve":
            lines += ["Query   " + result["query"], "First two of five local matches"]
            for p in result["passages"][:2]:
                lines += ["", p["publisher"] + "   " + p["passage_id"], p["excerpt"]]
            lines += ["", result["passages"][0]["analyst_limitation"]]
        elif name == "detect":
            lines += [result["model_id"], "Preliminary class   " + result["preliminary_class"], ""]
            for label, score in sorted(result["class_scores"].items(), key=lambda x: -x[1]):
                lines.append(f"{label:<22}{score:.6f}")
            lines += ["", f"Top two scores differ by {result['top_two_gap']:.6f}.",
                      "The detector suggests a scenario. Intent remains uncertain."]
        else:
            lines += ["TreeSHAP   /   Raw class score for " + result["target_class"],
                      f"Reference   {result['reference_value']:.6f}     "
                      f"Score with all features   {result['reconstructed_score']:.6f}",
                      "", "Largest absolute contributions             Effect on score"]
            for item in result["sums_by_input"][:4]:
                lines.append(f"{item['feature']:<43}{item['contribution']:+.6f}")
            lines += ["", "Positive values raise the score. Negative values lower it.",
                      "These contributions explain the prediction. They cannot prove cause."]
        yield offset, name.upper() + "   /   " + start["purpose"], lines

    finding = report["findings"][-1]
    yield 70, "Final assessment   /   " + report["decision"], [
        finding["claim_id"] + "   " + report["justification"], "",
        "Cited evidence", *finding["evidence_ids"], "",
        report["limitations"][1], report["alternative_explanations"][0], "",
        "Recommended response", report["response"]]
    yield 88, "Saved validation and resources   /   02B", [
        "Investigation  " + valid["investigation_id"], "",
        "Structural validation   " + valid["structural_validation"],
        f"Resolved references     {valid['resolved']} of {valid['emitted']}",
        f"Missing tools           {len(valid['missing_tools'])}",
        "Human factual review    " + valid["factual_review"], "",
        f"End-to-end time         {cost['seconds']:.2f} seconds",
        f"CPU package energy      {cost['energy_j']:.2f} J  (Windows EMI)",
        "", "The validator checks execution and citations. Factual review is separate."]
    yield 101, "Held-out results   /   Paired comparison", comparison()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", action="store_true", help="Print every screen immediately")
    preview = parser.parse_args().preview
    frames = list(sequence())
    if not preview:
        os.system("cls" if os.name == "nt" else "clear")
        input("02B  |  SAVED REPLAY  |  Press Enter to begin.  ")
    origin = time.monotonic()
    for offset, title, lines in frames:
        if not preview:
            time.sleep(max(0, origin + offset - time.monotonic()))
            os.system("cls" if os.name == "nt" else "clear")
        heading = f"REPLAY   /   SAVED EXECUTION   /   NO LIVE INFERENCE      {offset//60:02}:{offset%60:02}  /  02:00"
        print("\n".join(fill(line, 76) for line in [heading, "=" * 76, "", title, "", *lines]),
              flush=True)
    if not preview:
        time.sleep(max(0, origin + 120 - time.monotonic()))
        input("\nEnd of replay. Press Enter to close.  ")


if __name__ == "__main__":
    main()
