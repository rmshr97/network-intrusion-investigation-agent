"""Independent evidence calls. Read a single case envelope as UTF-8 JSON on stdin."""
import argparse
import json
import sys

from evidence.knowledge import require
from evidence.tools import explain_prediction, inspect_traffic, retrieve_knowledge, run_detector

TOOLS = {"inspect": (inspect_traffic, {"fields", "detail"}), "detect": (run_detector, set()),
         "explain": (explain_prediction, set()), "retrieve": (retrieve_knowledge, {"query", "limit"})}


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate key")
    return obj


def dispatch(tool, envelope, index_run="stage07"):
    require(tool in TOOLS, "Unknown tool")
    require(type(envelope) is dict and set(envelope) in ({"observation"}, {"observation","arguments"}),
            "Invalid envelope")
    args = envelope.get("arguments", {})
    fn, allowed = TOOLS[tool]
    require(type(args) is dict and set(args) <= allowed, "Unrecognised arguments")
    if tool == "retrieve":
        require("query" in args, "Missing query")
        return fn(envelope["observation"], **args, index_run=index_run)
    return fn(envelope["observation"], **args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=TOOLS)
    parser.add_argument("--index-run", default="stage07", help="Operator-selected knowledge release")
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(16385)
        require(len(raw) <= 16384, "Input too large")
        envelope = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
        result = dispatch(args.tool, envelope, args.index_run)
        print(json.dumps(result, allow_nan=False))
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, IndexError, RecursionError, OverflowError):
        # Never echo paths, untrusted fields, raw input or Python exceptions to the agent.
        print(json.dumps({"error":"invalid_input_or_unverified_evidence", "tool":args.tool}), file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
