"""Reconstruct the detector or collect a new replication, without using historical run IDs."""
import argparse
from heldout.storage import exclusive
from .protocol import BATCH, experiment, evaluate, reconstruct


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("model", "test", "run", "resume", "verify"))
    action = parser.parse_args().action
    if action == "model":
        reconstruct()
    elif action == "test":
        evaluate()
    else:
        from benchmark.__main__ import batch
        plan, cases = experiment()
        if action == "run":
            BATCH.mkdir(parents=True, exist_ok=False)
        if not BATCH.is_dir():
            parser.error("No replication batch exists.")
        with exclusive(BATCH / "run.lock"):
            batch(BATCH, action, plan, cases)


if __name__ == "__main__":
    main()
