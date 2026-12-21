"""One controlled intervention, with offline replay and no benchmark writes."""
import argparse
from time import perf_counter

from agent.controller import run_tool
from benchmark import binding
from detector.predict import check, digest
from evidence.knowledge import fingerprint
from heldout.storage import encode, exclusive, publish, read
from local_llm.adapter import Adapter
from pilot import trial
from .control import prepare, prepare_reduced
from .compare import compare, render

HOME = binding.ROOT/"local/diagnostic/stage14"
REDUCED = HOME.with_name("stage14-reduced")
RAW = ("trace.jsonl","assessment.json","claims.json","summary.json","incident.md","manifest.json")


class ExplanationUnavailable(Exception):
    """The ordinary controller records this fault as unavailable."""


class Outage:
    clock = staticmethod(perf_counter)

    def __init__(self):
        self.start = self.clock()

    def tool(self,name,args,case,timeout):
        if name=="explain":
            raise ExplanationUnavailable()
        return run_tool(name,args,case,timeout)


def capture(home, manifest, case):
    home.mkdir(parents=True, exist_ok=False)
    publish(home/"manifest.json",encode(manifest))
    # The frozen loop creates a new investigation ID, session and empty cache.
    # Blocked calls never produce a successful result that could enter that cache.
    trial.live(home,case,manifest["task"]["policy"],fingerprint(manifest),Outage(),Adapter())
    publish(home/"CAPTURED",encode({name:digest(home/name) for name in RAW}))


def finish(home, manifest, case, control, verify):
    check(read(home/"manifest.json")==manifest and
          read(home/"CAPTURED")=={name:digest(home/name) for name in RAW},
          "Diagnostic inputs or captured files changed")
    verdict,result = compare(control,home,case,manifest)
    products = {"validation.json":encode(verdict),"comparison.json":encode(result),
                "comparison.md":render(result).encode("utf-8")}
    for name,data in products.items():
        if not verify:
            publish(home/name,data)
        check((home/name).read_bytes()==data,"Changed diagnostic comparison")
    mark = dict(diagnostic_id=fingerprint(manifest),status=result["comparison"],
                files={k:digest(home/k) for k in ("CAPTURED",*products)})
    if not verify:
        publish(home/"SUCCESS",encode(mark))
    check(read(home/"SUCCESS")==mark, "Diagnostic receipt mismatch")
    print("DIAGNOSTIC VERIFIED" if verify else "DIAGNOSTIC SAVED", result["comparison"],
          manifest["task"]["slot"],home/"comparison.md",flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode",choices=("run","verify","finalize"))
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--reduced",action="store_true",help="Use the verified curtailed collection")
    scope.add_argument("--replication",action="store_true",help="Independent full replication")
    args = parser.parse_args()
    mode = args.mode
    home = REDUCED if args.reduced else HOME
    if args.replication:
        from replication import protocol
        home = protocol.WORK/"diagnostic"
        manifest,case,control = prepare(protocol.BATCH,replica=True)
    else:
        manifest,case,control = (prepare_reduced if args.reduced else prepare)(binding.HOME)
    print("Verified control",manifest["task"]["slot"],home,flush=True)
    if mode=="run":
        check(not home.exists(),"Existing diagnostic preserved. Verify it or finalize a sealed capture.")
        binding.live_preflight()
        capture(home,manifest,case)
    check((home/"CAPTURED").is_file(), "No sealed capture. Preserve all partial files for diagnosis.")
    if mode=="verify":
        finish(home,manifest,case,control,True)
    else:
        with exclusive(home/"finalize.lock"):
            finish(home,manifest,case,control,(home/"SUCCESS").exists())


if __name__=="__main__":
    main()
