"""CPU sensor calculations and the separate measurement harness, with fake counters."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from energy import emi, rerun
from energy.__main__ import estimate
from energy.analysis import integrate
from energy.hwinfo import parse
from pilot.meter import Monitor
from evidence import knowledge as kb
from local_llm import adapter
import test_pilot as base


def window():
    before = dict(time_100ns=10000000,energy_pWh=100,monotonic=0.,utc=8000.)
    after = dict(time_100ns=30000000,energy_pWh=5000000100,monotonic=2.,utc=8002.)
    return dict(version="3.3.3",backend="windows_emi",channel=emi.PKG,start=before,end=after,cpu_kWh=5e-6)


class EnergyTest(unittest.TestCase):
    def test_full_paired_receipts_with_fake_counters(self):
        fx = base.PilotTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        env = dict(server_pid=123,power_scheme="fixture",ac="plugged in",driver_pid=456)
        session = dict(env,id="synthetic")
        folder = fx.home/"sessions"/session["id"]
        folder.mkdir(parents=True)
        kb.write(folder/"environment.json",env)
        kb.write(folder/"warmup.json",{})
        cases = {x*32:dict(fx.row,record_id=x*32) for x in "abc"}
        plan = dict(schedule=rerun.pilot.schedule(list(cases)))
        kb.write(fx.home/"manifest.json",plan)
        mid = kb.fingerprint(plan)
        class FixtureMeter(base.FakeMonitor):
            def __init__(self,server,exchange):
                super().__init__(server)
            def finish(self):
                data = super().finish()
                data["seconds"] = 1.99
                raw = window()
                raw.update(emi.validate_window(raw))
                return dict(data,energy_j=raw["joules"],package_counter=raw)
        with patch.object(rerun,"environment",return_value=env),patch.object(rerun,"Meter",FixtureMeter), \
             patch.object(adapter,"request",side_effect=fx.replies(fx.steps)*8) as send, \
             patch.object(rerun.pilot,"evaluator",return_value=dict.fromkeys(cases,"denial_of_service")):
            for task in plan["schedule"]:
                rerun.attempt(fx.home/task["slot"],task,cases[task["case_id"]],mid,session,None)
            rerun.close(fx.home,plan,cases,False)
            rerun.close(fx.home,plan,cases,True)
            self.assertEqual(send.call_count,40)
            s = kb.read(fx.home/"summary.json")
            self.assertEqual(s["cpu_package"]["first"]["n"],3)
            self.assertEqual(s["cpu_package"]["all"]["n"],4)
            self.assertAlmostEqual(s["cpu_package"]["first"]["mean_B_J"],18)
            self.assertEqual(s["delta_first"]["energy_j"]["mean"],0)

    def test_channel_and_unit_crosscheck(self):
        v = emi.validate_window(window())
        self.assertAlmostEqual(v["joules"],18)
        self.assertAlmostEqual(v["watts"],9)
        for key,value in (("cpu_kWh",.01),("channel","RAPL_Package0_DRAM"),("backend","cpu_load")):
            with self.assertRaises(ValueError):
                emi.validate_window(dict(window(),**{key:value}))
        for key,val in (("time_100ns",10000000),("energy_pWh",80),("utc",8020)):
            row = window()
            row["end"][key] = val
            with self.assertRaises(ValueError):
                emi.validate_window(row)

    def test_meter_boundary_and_replay(self):
        raw = window()
        raw.update(emi.validate_window(raw))
        calls = []
        def fake(command):
            calls.append(command)
            return raw["start"] if command=="begin" else raw
        meter = rerun.Meter(None,fake)
        with patch.object(Monitor,"begin",side_effect=lambda:calls.append("submission")), \
             patch.object(Monitor,"finish",side_effect=lambda:calls.append("validated") or dict(seconds=1.99)):
            meter.begin()
            data = meter.finish()
        self.assertEqual(calls,["begin","submission","validated","finish"])
        rerun.validate_cost(data)
        with self.assertRaises(ValueError):
            rerun.validate_cost(dict(data,seconds=1.0))
        with self.assertRaises(ValueError):
            rerun.validate_cost(dict(data,energy_j=1.0))

    def test_log_integration_and_gaps(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"sensors.csv"
            path.write_text("Date;Time;CPU Package Power [W];Core Power [W]\n"
                            "21.12.2026;00:00:00.000;1,0;8\n21.12.2026;00:00:01.000;3,0;8\n"
                            "21.12.2026;00:00:02.000;5,0;8\n",encoding="utf-8")
            samples = parse(path,offset=330)
            t = samples[0][0]
            self.assertAlmostEqual(integrate(samples,t+.5,t+1.5,3),3)
            with self.assertRaises(ValueError):
                integrate(samples,t-1,t+1,3)
            with self.assertRaises(ValueError):
                integrate(samples,t,t+1,.5)
            path.write_text("Date,Time,Core Power [W]\n",encoding="utf-8")
            with self.assertRaises(ValueError):
                parse(path)

    def test_first_pair_and_repeat_sensitivity(self):
        rows = [dict(slot=str(i),case_id="case",policy=p,ac="battery",host_busy_fraction=.5,seconds=t)
                for i,(p,t) in enumerate(zip("ABBA",[100,90,120,95]))]
        original = deepcopy(rows)
        report = estimate(rows)
        self.assertEqual(report["mean_load_cubic"]["first"]["n"],1)
        self.assertEqual(report["mean_load_cubic"]["all"]["n"],2)
        self.assertAlmostEqual(report["mean_load_cubic"]["first"]["percent_of_A_change"],-10.)
        lo,hi = report["possible_paired_difference_J_under_cubic"]
        self.assertLess(lo,0)
        self.assertGreater(hi,0)
        self.assertEqual(rows,original)
