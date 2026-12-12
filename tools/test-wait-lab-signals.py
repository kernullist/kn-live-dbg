"""Exercise the approved parent signal and recover each result from private checkpoints."""
import argparse
import base64
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE / "test-wait-lab-operation.py"))
from owned_module_benchmark import encoded, sha
import wait_lab_journal as lab
from wait_claim_references import effect


# Faults are confined to a fresh test controller. The normal CLI never
# accepts an injectable action, a thread identity or a synthetic sample.
FAULT = r"""
import ctypes,os,runpy,sys
fault, script = sys.argv[1:3]
sys.argv = sys.argv[2:]
app = runpy.run_path(script)
from wait_lab_signal_capture import ParentSignal
original = ParentSignal.observe
def intercept(self, *args):
    sampler = self.sampler
    if fault == "generation":
        times = sampler.times
        def wrong(handle, created, *rest):
            ok = times(handle, created, *rest)
            created._obj.dwLowDateTime ^= 1
            return ok
        sampler.times = wrong
    if fault == "object":
        self.clock.compare = lambda *a: False
    if fault == "api":
        def deny(*args):
            ctypes.set_last_error(5)
            return 0
        self.release_one = deny
    if fault == "unavailable":
        self.sampler, self.error = None, 127
    if fault == "close":
        close = sampler.close
        def denied(handle):
            assert close(handle)
            ctypes.set_last_error(6)
            return 0
        sampler.close = denied
    data = original(self, *args)
    if fault == "interrupt" and data["call"]["success"]:
        os._exit(87)
    return data
ParentSignal.observe = intercept
raise SystemExit(app["main"]())
"""


class Signals(unittest.TestCase):
    def setUp(self):
        self.lab = BASE["Operations"]()
        self.addCleanup(self.lab.doCleanups)
        self.lab.exe, self.lab.digest = self.exe, sha(self.exe.read_bytes())
        self.lab.setUp()

    def run_fault(self, name, code):
        cmd = self.lab.cmd("run", *self.lab.dispatch)
        proc = subprocess.run([*BASE["PY"], "-c", FAULT, name, *cmd[len(BASE["PY"]):]],
                              stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
        self.assertEqual((proc.returncode, proc.stderr), (code, b""), (name, proc.stderr, proc.stdout[-250:]))
        if code == 87:
            self.assertEqual(proc.stdout, b"")
            return
        return json.loads(proc.stdout)

    def retained(self, report):
        files = [path.read_bytes() for path in self.lab.paths if path.exists()]
        self.assertEqual(sha(files[-1]), report["head_sha256"])
        self.assertEqual(len(files), len(report["checkpoints"]))
        for raw in files:
            self.assertEqual(json.loads(raw)["schema"], "kn.lab_wait_checkpoint.v2")
            self.assertTrue(BASE["PUBLIC"]("renamed.txt", raw))
        self.assertEqual(lab.evaluate(files, report["scope"])[0], report)
        return [json.loads(raw) for raw in files]

    def test_real_intervals_and_slot_replay(self):
        for mode, objects, slot, selected, probes in (
            ("any", ["auto:0", "manual:0", "sem:0:2"], 0, [0], [[258]] * 3),
            ("any", ["auto:0", "manual:0"], 1, [1], [[258], [0, 0]]),
            ("any", ["sem:0:1"] * 16, 15, [15], [[258]] * 16),
            ("all", ["manual:1", "auto:0"], 1, [0, 1], [[0, 0], [258]]),
            ("all", ["manual:0", "sem:3:4"], 0, [0, 1], [[0, 0], [0, 0, 258]]),
            ("all", ["auto:1", "sem:0:1", "sem:1:1"], 1, [0, 1, 2], [[258]] * 3),
        ):
            with self.subTest(mode=mode, slot=slot, objects=objects):
                s = self.lab
                initial = s.prepare(mode, objects, 4000, slot)
                self.assertEqual(initial["schema"], "kn.lab_wait_status.v2")
                self.assertIsNone(initial["parent_signal"])
                report = s.call("run", *s.dispatch)
                self.assertEqual(report["request_sha256"], initial["request_sha256"])
                self.assertTrue(report["effect_verified"])
                self.assertEqual(report["engine_returned"]["selected"], selected)
                self.assertEqual(report["witness"]["probe_results"], probes)
                self.assertEqual(report["witness"]["close_win32"], [0] * (2*len(objects)))
                data = self.retained(report)
                native = base64.b64decode(data[4]["payload"]["journal_base64"], validate=True)
                plan, *_, wait, after, close, end = map(json.loads, native.splitlines())
                self.assertEqual(wait["kind"], "wait_return")
                actor, signal = report["parent"], report["parent_signal"]
                self.assertGreater(int(actor["thread_created"]), 0)
                self.assertNotEqual(actor["pid"], plan["pid"])
                self.assertEqual((actor["boot_id"], actor["qpc_hz"]), (plan["boot_id"], plan["qpc_hz"]))
                self.assertEqual(signal["intent_sha256"], sha(b"".join(native.splitlines(keepends=True)[:6])))
                self.assertEqual(signal["binding"]["thread_created"], plan["thread_created"])
                self.assertEqual(signal["binding"]["thread_id"], plan["tid"])
                self.assertTrue(signal["applied"] and signal["qualified"])
                self.assertFalse(signal["kernel_waker_identified"])
                self.assertEqual(signal["thread_close_win32"], 0)
                call = signal["call"]
                self.assertEqual(call["caller"], actor)
                semaphore = objects[slot].startswith("sem:")
                self.assertEqual((call["slot"], call["action"], call["previous_count"]),
                                 (slot, "release_one", 0) if semaphore else (slot, "set_event", None))
                samples = signal["waiting_samples"]
                self.assertEqual([item["sample"]["thread_row"]["thread_state"] for item in samples], [5, 5])
                self.assertLess(int(wait["begin_qpc"]), int(samples[-1]["begin_qpc"]))
                self.assertLessEqual(int(samples[-1]["end_qpc"]), int(call["begin_qpc"]))
                returned = int(wait["end_qpc"])
                self.assertGreater(returned, int(call["begin_qpc"]))
                self.assertEqual(signal["wait_return_delta_ticks"], dict(
                    lower=str(max(0, returned-int(call["end_qpc"]))), upper=str(returned-int(call["begin_qpc"]))))
                self.assertEqual(s.call("status", *s.operation, "--head", report["head_sha256"]), report)
                other = (slot+1) % len(objects)
                investigation = s.call("investigate", *s.operation, "--head", report["head_sha256"], "--slot", str(other))
                self.assertEqual(investigation["parent_signal"], signal)
                self.assertEqual(investigation["journal_investigation"],
                                 lab.READER["investigate"](native, sha(native), other, lab.READER["MAX_LINES"]))
                self.assertTrue(BASE["PUBLIC"]("report.txt", encoded(investigation)))
                s.call("run", *s.dispatch, code=2)

    def test_plan_and_approval(self):
        s = self.lab
        args = ["--exe", s.exe, "--sha256", s.digest]
        for mode, objects, timeout, index in (
            ("any", ["auto:0"], 0, "0"), ("any", ["manual:1"], 100, "0"),
            ("any", ["auto:0", "sem:1:3"], 100, "0"), ("all", ["auto:0", "manual:0"], 100, "1"),
            ("all", ["sem:1:1"], 100, "0"), ("any", ["auto:0"], 100, "1"),
            ("all", ["sem:0:1"], 100, "-1"), ("any", ["sem:0:1"], 100, "00x"),
        ):
            s.call("prepare", *args, "--mode", mode, "--timeout-ms", str(timeout),
                   *BASE["flags"](objects), "--signal-slot", index, code=2)
        s.call("prepare", *args, "--mode", "any", "--timeout-ms", "100", "--object", "auto:0",
               "--signal-slot", "0", "--signal-slot", "0", code=2)
        self.assertEqual(list(s.store.iterdir()), [])
        first = s.prepare("any", ["auto:0", "auto:0"], 1000, 0)
        second = s.prepare("any", ["auto:0", "auto:0"], 1000, 1)
        self.assertNotEqual(first["request_sha256"], second["request_sha256"])
        s.call("run", *s.dispatch[:-1], first["request_sha256"], code=2)
        s.call("run", *s.dispatch, "--signal-slot", "0", code=2)
        self.assertFalse(s.paths[1].exists())

    def test_only_one_signal_controller(self):
        self.lab.prepare("any", ["auto:0"], 4000, 0)
        self.lab.check_one_admission()

    def test_no_automatic_retry_after_signal(self):
        s = self.lab
        for phase, expected in (("interrupt", "unknown_outcome"), ("engine_returned", "effect_unverified")):
            s.prepare("any", ["auto:0"], 4000, 0)
            if phase == "interrupt":
                self.run_fault(phase, 87)
            else:
                s.call("run", *s.dispatch, fault=(phase, "exit"), code=87)
            report = s.call("status", *s.operation, code=1)
            self.assertEqual(report["state"], expected)
            self.assertFalse(report["automatic_retry"] or report["effect_verified"])
            self.assertEqual(report["parent_signal"] is None, phase == "interrupt")
            self.retained(report)
            s.call("run", *s.dispatch, code=2)
            s.call("investigate", *s.operation, "--head", report["head_sha256"], "--slot", "0", code=1)
            self.assertEqual(s.call("status", *s.operation, code=1), report)

    def test_suppressed_failed_and_short_wait(self):
        s = self.lab
        for fault, expected in (("generation", "generation_mismatch"), ("object", "object_unconfirmed"),
                                ("unavailable", "api_unavailable"), ("api", "unconfirmed_call"),
                                ("close", "unconfirmed_call"), ("short", None)):
            with self.subTest(fault=fault):
                s.prepare("any", ["sem:0:1"], 1 if fault == "short" else 700, 0)
                report = s.call("run", *s.dispatch, code=1) if fault == "short" else self.run_fault(fault, 1)
                self.retained(report)
                self.assertFalse(report["effect_verified"])
                signal = report["parent_signal"]
                self.assertFalse(signal["applied"] or signal["qualified"])
                self.assertIsNone(signal["wait_return_delta_ticks"])
                if expected:
                    self.assertEqual(signal["outcome"], expected)
                if fault == "api":
                    self.assertEqual(signal["call"]["win32"], 5)
                elif fault == "close":
                    self.assertEqual(signal["thread_close_win32"], 6)
                else:
                    self.assertIsNone(signal["call"])
                self.assertEqual(report["engine_returned"]["status"], "satisfied" if fault == "close" else "timeout")
                self.assertEqual(effect(report["request"], report["witness"], signal), ("signal_unconfirmed", None))
                s.call("run", *s.dispatch, code=2)

    def test_recomputed_chain_and_time_boundaries(self):
        s = self.lab
        s.prepare("any", ["auto:0", "sem:0:4"], 4000, 1)
        report = s.call("run", *s.dispatch)
        rows = self.retained(report)
        native = base64.b64decode(rows[4]["payload"]["journal_base64"])
        wait = json.loads(native.splitlines()[6])

        def replay(changed):
            records = []
            for i, item in enumerate(changed):
                if i:
                    item["previous_sha256"] = sha(records[-1])
                if i == 1:
                    item["payload"]["approval_sha256"] = sha(records[0])
                records.append(encoded(item))
            return lab.evaluate(records, report["scope"])[0]

        for path, value in (
            ((0, "payload", "signal", "max_signals"), True),
            ((0, "payload", "signal", "consecutive_waiting"), 1),
            ((0, "payload", "role"), lab.ROLE),
            ((1, "payload", "parent", "boot_id"), None),
            ((1, "payload", "parent", "qpc_hz"), "1"),
            ((2, "schema"), lab.SCHEMA),
            ((4, "payload", "signal", "intent_sha256"), "f"*64),
            ((4, "payload", "signal", "binding", "thread_created"), "1"),
            ((4, "payload", "signal", "samples", -1, "sample", "thread_row", "thread_state"), 1),
            ((4, "payload", "signal", "samples", -1, "sample", "after", "result"), 0),
            ((4, "payload", "signal", "samples", -2, "interval_wait", "result"), 0),
            ((4, "payload", "signal", "gate_qpc"), "1"),
            ((4, "payload", "signal", "call", "caller", "thread_created"), "1"),
            ((4, "payload", "signal", "call", "slot"), 0),
            ((4, "payload", "signal", "call", "action"), "set_event"),
            ((4, "payload", "signal", "call", "previous_count"), 1),
            ((4, "payload", "signal", "call", "success"), 1),
            ((4, "payload", "signal", "call", "end_qpc"), "0"),
            ((4, "payload", "signal", "call"), None),
            ((4, "payload", "signal", "thread_close_win32"), None),
        ):
            with self.subTest(path=path):
                changed = copy.deepcopy(rows)
                field = changed
                for name in path[:-1]:
                    field = field[name]
                field[path[-1]] = value
                with self.assertRaises(ValueError):
                    replay(changed)

        changed = copy.deepcopy(rows)
        receipt = changed[4]["payload"]["signal"]
        receipt["call"]["end_qpc"] = str(int(wait["end_qpc"])+1)
        result = replay(changed)
        self.assertTrue(result["effect_verified"])
        self.assertEqual(result["parent_signal"]["wait_return_delta_ticks"]["lower"], "0")
        receipt["gate_qpc"] = receipt["call"]["begin_qpc"] = wait["end_qpc"]
        result = replay(changed)
        self.assertFalse(result["effect_verified"])
        self.assertEqual(result["parent_signal"]["outcome"], "outside_wait_or_unreturned")
        self.assertIsNone(result["parent_signal"]["wait_return_delta_ticks"])
        # Parent probes do not borrow the child's timestamp verdict.
        self.assertEqual(effect(result["request"], result["witness"], result["parent_signal"]),
                         ("observed_decrement", dict(selected=[1], consumed=[1])))
        for field, value in (("probe_results", [[258], [0, 258]]), ("close_win32", [0, 0, 0, 6])):
            changed = copy.deepcopy(rows)
            changed[5]["payload"][field] = value
            self.assertFalse(replay(changed)["effect_verified"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    Signals.exe = parser.parse_args().exe.resolve(strict=True)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Signals)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
