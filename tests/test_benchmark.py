"""Tiny synthetic warm-ups, paired slots and interrupted sessions. No endpoint or subprocess."""
from contextlib import nullcontext
from copy import deepcopy
from unittest.mock import patch
import unittest

from benchmark import __main__ as app, record, binding
from benchmark.record import SamplingMeter
from pilot.meter import Monitor
from energy.emi import validate_window
from evidence.knowledge import fingerprint
from heldout.storage import read
from local_llm import adapter
import test_pilot as base
from test_energy import window


class Meter(base.FakeMonitor):
    def __init__(self,server,exchange):
        super().__init__(server)

    def finish(self):
        metrics = super().finish()
        for row in self.rows:
            row["on_ac"] = True
        raw = window()
        raw.update(validate_window(raw))
        return dict(metrics,seconds=1.99,energy_j=18.,package_counter=raw)


class Benchmark(unittest.TestCase):
    def setUp(self):
        fx = base.PilotTests()
        self.addCleanup(fx.doCleanups)
        fx.setUp()
        self.fx = fx
        self.home = fx.home
        self.cases = {k*32:dict(fx.row,record_id=k*32) for k in "ab"}
        self.plan = dict(design_id="synthetic",schedule=binding.schedule(list(self.cases.values())))
        self.env = dict(ac="plugged in",power_scheme=binding.SCHEME,server_pid=123,driver_pid=456)
        self.enterContext(patch.object(record,"environment",return_value=self.env))
        self.enterContext(patch.object(record,"Monitor",base.FakeMonitor))
        self.enterContext(patch.object(record,"SamplingMeter",Meter))
        self.enterContext(patch.object(app,"live_preflight",return_value={}))
        self.enterContext(patch.object(app,"worker",return_value=nullcontext(None)))
        self.enterContext(patch.object(app,"require_power",return_value=self.env))
        self.steps = fx.replies(fx.steps)
        # Synthetic all-zero warm-up reaches the common low-volume abstention gate.
        self.warm = self.steps[:-1]*2

    def execute(self,mode="run"):
        app.batch(self.home,mode,self.plan,self.cases)

    def test_order_and_contract(self):
        self.assertEqual([t["slot"] for t in self.plan["schedule"]],["01A","01B","02B","02A"])
        rows = list(self.cases.values())
        with self.assertRaises(ValueError):
            binding.schedule([rows[0],rows[0]])
        with self.assertRaises(ValueError):
            binding.schedule([dict(rows[0],target="probe")])
        with self.assertRaises(ValueError):
            binding.schedule([binding.SYNTHETIC])
        self.assertFalse(record.stable(dict(self.env,ac="battery"),self.env))

    def test_complete_resume_replay_integrity(self):
        with patch.object(adapter,"request",side_effect=self.warm+self.steps*4) as req:
            self.execute()
            self.execute("resume")
            self.execute("verify")
            self.assertEqual(req.call_count,28)
        result = read(self.home/"summary.json")
        self.assertEqual(result["matched_energy_pairs"],2)
        self.assertEqual(result["policies"]["B"]["resources"]["energy_j"]["n"],2)
        self.assertEqual(result["policies"]["A"]["all_tools"],2)
        self.assertEqual(result["policies"]["A"]["stops"],{"finish":2})
        self.assertEqual(result["benchmark_id"],fingerprint(self.plan))
        first = self.home/"slots"/"01A"
        (first/"resources.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.execute("resume")

    def test_session_split_and_binding(self):
        real = app.measure
        def stop(folder,*args):
            if folder.name=="01B":
                raise KeyboardInterrupt
            return real(folder,*args)
        with patch.object(app,"measure",side_effect=stop), patch.object(
                adapter,"request",side_effect=self.warm+self.steps):
            with self.assertRaises(KeyboardInterrupt):
                self.execute()
        original = (self.home/"slots/01A/SUCCESS").read_bytes()
        with self.assertRaises(ValueError):
            app.batch(self.home,"resume",dict(self.plan,revision=2),self.cases)
        cases = deepcopy(self.cases)
        cases["a"*32]["src_bytes"]="66"
        with self.assertRaises(ValueError):
            app.batch(self.home,"resume",self.plan,cases)
        with patch.object(adapter,"request",side_effect=self.warm+self.steps*3) as req:
            self.execute("resume")
            self.assertEqual(req.call_count,23)
        self.assertEqual(original,(self.home/"slots/01A/SUCCESS").read_bytes())
        self.assertEqual(read(self.home/"summary.json")["invalid_energy_pairs"],["01"])

    def test_inflight_and_incomplete_remain_in_denominator(self):
        with patch.object(adapter,"request",side_effect=self.warm+[KeyboardInterrupt()]):
            with self.assertRaises(KeyboardInterrupt):
                self.execute()
        with patch.object(adapter,"request",side_effect=self.warm+[TimeoutError()]+self.steps*2) as req:
            self.execute("resume")
            self.assertEqual(req.call_count,19)
        self.execute("verify")
        s = read(self.home/"summary.json")
        self.assertEqual(s["slots"],4)
        self.assertEqual(s["policies"]["A"]["interrupted"],1)
        self.assertEqual(s["policies"]["B"]["incomplete"],1)
        self.assertEqual(s["policies"]["B"]["resources"]["tokens"]["n"],1)
        self.assertEqual(s["matched_energy_pairs"],1)

    def test_boundary_pause_preserves_both_pairs(self):
        pause = self.home/"PAUSE"
        real = app.measure
        def request(folder,*args):
            if folder.name=="01A":
                pause.touch()
            return real(folder,*args)
        with patch.object(app,"measure",side_effect=request), patch.object(
                adapter,"request",side_effect=self.warm+self.steps*2):
            self.execute()
        self.assertTrue((self.home/"slots/01B/SUCCESS").exists())
        self.assertFalse((self.home/"slots/02B").exists())
        pause.rename(self.home/"paused-once")
        with patch.object(adapter,"request",side_effect=self.warm+self.steps*2):
            self.execute("resume")
        s = read(self.home/"summary.json")
        self.assertEqual((s["sessions"],s["matched_energy_pairs"]),(2,2))

    def test_counter_error_preserves_latency(self):
        def disconnected(name):
            raise OSError()
        meter = SamplingMeter(123,disconnected)
        meter.before = {"monotonic":1}
        with patch.object(record,"Monitor",Monitor), patch.object(Monitor,"finish",return_value=dict(seconds=3.5)):
            result = meter.finish()
        record.check_resources(result)
        self.assertIsNone(result["energy_j"])
        self.assertEqual(result["seconds"],3.5)
        self.assertEqual(result["counter_error"],"OSError")
