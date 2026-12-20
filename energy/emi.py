"""Use the isolated CodeCarbon installation. Report CPU package joules only."""
import json
import math
from importlib.metadata import version
import sys
import time

from .analysis import check

PKG = "RAPL_Package0_PKG"
CC = "3.3.3"


def validate_window(item):
    check(item["backend"]=="windows_emi" and item["channel"]==PKG and item["version"]==CC,
          "Unexpected energy backend")
    a,b = item["start"],item["end"]
    elapsed = b["monotonic"]-a["monotonic"]
    counter_s = (b["time_100ns"]-a["time_100ns"])*1e-7
    delta = b["energy_pWh"]-a["energy_pWh"]
    check(delta>0 and elapsed>0 and counter_s>0,"Counter stalled or reset")
    check(abs(elapsed-counter_s)<=max(.35,.03*elapsed),"Counter time drift or sleep")
    check(abs(b["utc"]-a["utc"]-elapsed)<.5,"Wall clock changed during measurement")
    joules = item["cpu_kWh"]*3_600_000
    check(math.isclose(joules,delta*3.6e-9,rel_tol=1e-9) and 0<joules/counter_s<=150,
          "Invalid channel delta, conversion or package power")
    return dict(joules=joules,counter_seconds=counter_s,watts=joules/counter_s,
                measurement_seconds=elapsed)


class Package:
    def __init__(self):
        check(version("codecarbon")==CC,"Expected CodeCarbon 3.3.3")
        from codecarbon.core import windows_emi as emi
        self.devices = emi.list_emi_device_paths()
        check(emi.is_emi_available(),"No readable EMI channel. Run in native Windows PowerShell.")
        self.meter = emi.WindowsEMI(emi_include_dram=False)
        keys = [(p,i,names[i]) for p,names,ids in self.meter._devices for i in ids]
        check(len(keys)==1 and keys[0][2]==PKG,"Expected just one CPU package channel")
        self.key = keys[0][:2]
        self.channels = [n for p,names,ids in self.meter._devices for n in names]
        self.start = None

    def snapshot(self):
        energy,ticks = self.meter._last_measurements[self.key]
        return dict(energy_pWh=energy,time_100ns=ticks,utc=time.time(),monotonic=time.perf_counter())

    def begin(self):
        check(self.start is None,"Window already active")
        self.meter.start()
        self.start = self.snapshot()
        return self.start

    def finish(self):
        from codecarbon.core.units import Time
        check(self.start is not None,"No window")
        details = self.meter.get_cpu_details(Time.from_seconds(time.perf_counter()-self.start["monotonic"]))
        raw = dict(version=CC,backend="windows_emi",channel=PKG,start=self.start,end=self.snapshot(),
                   cpu_kWh=details["Processor Energy Delta_0(kWh)"])
        self.start = None
        return dict(**raw,**validate_window(raw))


def probe():
    import psutil
    from codecarbon import OfflineEmissionsTracker
    from codecarbon.external.hardware import CPU
    meter = Package()
    # Only the CPU energy field is used. Country is a placeholder for the offline API.
    tracker = OfflineEmissionsTracker(country_iso_code="IND",tracking_mode="machine",
              save_to_file=False,save_to_api=False,save_to_prometheus=False,save_to_logfire=False,
              rapl_include_dram=False,measure_power_secs=1,log_level="error",
              allow_multiple_runs=True,output_methods=[],pue=1.)
    tracker.start()
    samples = []
    try:
        modes = [h._mode for h in tracker._hardware if isinstance(h,CPU)]
        check(modes==["windows_emi"],"Offline tracker did not select EMI")
        for _ in range(3):
            meter.begin()
            busy = psutil.cpu_percent(interval=1)
            samples.append(dict(**meter.finish(),host_busy_percent=busy))
    finally:
        tracker.stop()
    total = tracker.final_emissions_data.cpu_energy*3_600_000
    check(total>0 and math.isfinite(total),"Missing offline CPU reading")
    return dict(status="PASS",version=CC,backend=modes[0],devices=len(meter.devices),channels=meter.channels,
                selected=PKG,samples=samples,tracker_cpu_J=total,scope="Diagnostic only. No policy inference.",
                utc=time.time())


def serve():
    meter = Package()
    print(json.dumps(dict(ready=PKG,version=CC)),flush=True)
    for line in sys.stdin:
        cmd = line.strip()
        check(cmd in ("begin","finish"),"Invalid meter request")
        print(json.dumps(getattr(meter,cmd)(),allow_nan=False),flush=True)


if __name__=="__main__":
    if sys.argv[1:]==["serve"]:
        serve()
    elif sys.argv[1:]==["probe"]:
        print(json.dumps(probe(),indent=2,allow_nan=False))
    else:
        raise SystemExit("Use probe or serve")
