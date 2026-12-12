"""Run private local wait operations against an explicitly selected Windows build."""
import argparse
import base64
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles
from wait_lab_journal import evaluate
from wait_lab_store import owner_sid

TOOL = HERE / "wait-lab-operation.py"
PRIVACY = runpy.run_path(str(HERE / "test-evidence-privacy.py"))
PUBLIC = runpy.run_path(str(HERE / "validate-public-content.py"))["inspect"]
PY = [sys.executable, "-I", "-B"]

# Test processes stop at an observed publication boundary. The production
# command exposes no pause, injected result or force-retry option.
FAULT = r"""
import os,runpy,subprocess,sys
phase, action, script = sys.argv[1:4]
sys.argv = sys.argv[3:]
app = runpy.run_path(script)
operation = app["Operation"]
original = operation.append
if action == "late":
    launch = subprocess.Popen
    def start(*args, **kwargs):
        global worker
        worker = launch(*args, **kwargs)
        return worker
    subprocess.Popen = start
if action == "changed_object":
    fixtures = app["Fixtures"]
    create = fixtures.create
    def different_initial_state(self, states):
        create(self, [{**states[0], "signaled": False}, *states[1:]])
    fixtures.create = different_initial_state
def intercept(self, label, data):
    if label == phase and action == "before":
        os.write(2, f"ready {os.getpid()} {os.getppid()}\n".encode("ascii"))
        sys.stdin.buffer.read(1)
    if label == phase and action == "fail_flush":
        def fail(fd):
            raise OSError("controlled flush failure")
        os.fsync = fail
    if label == phase and action == "wrong_generation":
        data["child"]["process_created"] = "1"
    result = original(self, label, data)
    if label == phase and action == "exit":
        os._exit(87)
    if label == phase and action == "late":
        worker.wait(timeout=13)
    if label == phase and action == "hold":
        os.write(2, str(data["child"]["pid"]).encode() + b"\n")
        sys.stdin.buffer.read(1)
    return result
operation.append = intercept
raise SystemExit(app["main"]())
"""


def pin(data):
    return hashlib.sha256(data).hexdigest()


def encode(item):
    return (json.dumps(item, separators=(",", ":")) + "\n").encode("ascii")


def flags(slots):
    return [part for item in slots for part in ["--object", item]]


class Operations(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="kn-lab-op-")
        self.addCleanup(root.cleanup)
        self.folder = Path(root.name)
        self.store = self.folder / "실험 기록"
        result = self.call("init")
        self.assertEqual(result["principal_sha256"], pin(owner_sid().encode("ascii")))

    def cmd(self, command, *args, fault=None):
        harness = ["-c", FAULT, *fault] if fault else []
        return [*PY, *harness, TOOL, command, "--store", self.store, *args]

    def call(self, command, *args, code=0, fault=None):
        proc = subprocess.run(self.cmd(command, *args, fault=fault), stdin=subprocess.DEVNULL,
                              capture_output=True, timeout=45)
        self.assertEqual(proc.returncode, code, (command, proc.stderr[-500:], proc.stdout[-200:]))
        self.assertFalse(proc.stderr)
        if code == 87:
            self.assertFalse(proc.stdout)
            return
        result = json.loads(proc.stdout)
        if code == 2:
            self.assertEqual(result, dict(schema="kn.lab_wait_error.v1", state="unavailable", automatic_retry=False))
        return result

    def prepare(self, mode="any", slots=("auto:1", "sem:2:4"), timeout=0, signal=None):
        action = [] if signal is None else ["--signal-slot", str(signal)]
        report = self.call("prepare", "--exe", self.exe, "--sha256", self.digest, "--mode", mode,
                           "--timeout-ms", str(timeout), *flags(slots), *action)
        self.assertEqual(report["state"], "prepared")
        key = report["scope"]["operation"]
        self.paths = [self.store / f"{key}-{n}.knlab" for n in range(6)]
        self.operation = ["--operation", key]
        self.check = ["--approve", report["request_sha256"]]
        self.dispatch = [*self.operation, "--exe", self.exe, *self.check]
        self.assertEqual(pin(self.paths[0].read_bytes()), report["request_sha256"])
        return report

    def test_effects_reopen_and_original_claims(self):
        for mode, slots, selected, probes in (
            ("any", ["manual:1", "sem:3:4"], [0], [[0, 0], [0, 0, 0, 258]]),
            ("all", ["auto:1", "sem:2:3", "manual:1"], [0, 1, 2], [[258], [0, 258], [0, 0]]),
            ("all", ["auto:1", "sem:0:1"], [], [[0, 258], [258]]),
            ("any", ["auto:0", "sem:1:2"], [1], [[258], [258]]),
            ("all", ["sem:16:16"] * 16, list(range(16)), [[0] * 15 + [258]] * 16),
        ):
            with self.subTest(mode=mode, slots=slots):
                initial = self.prepare(mode, slots, 15)
                report = self.call("run", *self.dispatch)
                self.assertEqual(report["state"], "verified")
                self.assertFalse(report["automatic_retry"])
                self.assertEqual(report["engine_returned"]["selected"], selected)
                self.assertEqual(report["engine_returned"]["approval_bytes"], len("approve ") + 32 + 1)
                self.assertEqual(report["engine_returned"]["approval_errno"], 0)
                self.assertEqual(report["engine_returned"]["status"], "satisfied" if selected else "timeout")
                self.assertEqual(report["witness"]["probe_results"], probes)
                self.assertEqual(report["witness"]["close_win32"], [0] * (2 * len(slots)))
                self.assertEqual(report["witness"]["probe_win32"], [0] * len(slots))
                self.assertEqual(report["request_sha256"], initial["request_sha256"])
                self.assertEqual(report["scope"], initial["scope"])
                self.assertNotEqual(report["parent"], report["child"])
                self.assertEqual(self.call("status", *self.operation, "--head", report["head_sha256"]), report)
                previous = None
                raw = [p.read_bytes() for p in self.paths]
                for path, data in zip(self.paths, raw):
                    row = json.loads(data)
                    self.assertEqual(row["previous_sha256"], previous)
                    self.assertTrue(PUBLIC(path.name, data))
                    self.assertTrue(PUBLIC("detached.txt", data))
                    PRIVACY["acl"](path, owner_sid())
                    previous = pin(data)
                self.assertEqual(previous, report["head_sha256"])
                native = base64.b64decode(json.loads(raw[4])["payload"]["journal_base64"], validate=True)
                self.assertEqual(report["journal_sha256"], pin(native))
                self.assertEqual(json.loads(native.splitlines()[0])["pid"], report["child"]["pid"])
                self.assertEqual(b"".join(native.splitlines(keepends=True)[:4]),
                                 base64.b64decode(json.loads(raw[3])["payload"]["journal_base64"]))
                restored = self.call("investigate", *self.operation, "--head", previous, "--slot", "0")
                with tempfile.TemporaryDirectory(dir=self.folder) as d:
                    original = Path(d) / "original.jsonl"
                    original.write_bytes(native)
                    reference = subprocess.check_output([sys.executable, "-B", HERE / "replay-wait-objects.py",
                                                         original, "--sha256", pin(native), "--slot", "0",
                                                         "--investigate"], timeout=20)
                self.assertEqual(json.loads(reference), restored)
                self.call("run", *self.dispatch, code=2)
                self.assertEqual(raw, [p.read_bytes() for p in self.paths])

    def test_invalid_input_and_approval(self):
        self.call("init", code=2)
        options = ["--exe", self.exe, "--sha256", self.digest, "--mode", "any", "--timeout-ms", "0"]
        for invalid in ([], ["auto:2"], ["sem:1:17"], ["sem:2:1"], ["sem:00:1"], ["manual:1"] * 17, ["named:example"]):
            self.call("prepare", *options, *flags(invalid), code=2)
        self.call("prepare", *options, "--object", "auto:0", "--exe", self.exe, code=2)
        self.call("prepare", "--exe", self.exe, "--sha256", "a"*64, *options[4:], "--object", "auto:1", code=2)
        self.assertFalse(list(self.store.iterdir()))
        old = self.prepare()
        plan = self.prepare()
        self.assertNotEqual(old["request_sha256"], plan["request_sha256"])
        self.call("run", *self.operation, "--exe", self.exe, "--approve", old["request_sha256"], code=2)
        self.call("run", *self.dispatch, "--approve", plan["request_sha256"], code=2)
        self.call("run", *self.dispatch, "--object", "auto:1", code=2)
        copy = self.folder / "same bytes.exe"
        shutil.copyfile(self.exe, copy)
        self.call("run", *self.operation, "--exe", copy, *self.check, code=2)
        self.call("status", *self.operation, "--head", old["request_sha256"], code=2)
        self.call("status", "--operation", "../untrusted", code=2)
        self.assertEqual(self.call("status", *self.operation, code=1), plan)
        self.assertFalse(self.paths[1].exists())
        self.assertTrue(self.call("run", *self.dispatch)["effect_verified"])

    def pause(self, phase, action):
        p = subprocess.Popen(self.cmd("run", *self.dispatch, fault=(phase, action)),
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        def finish():
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)
            for stream in (p.stdin, p.stdout, p.stderr):
                stream.close()
        self.addCleanup(finish)
        guard = threading.Timer(40, p.kill)
        self.addCleanup(guard.cancel)
        guard.start()
        return p

    def test_one_concurrent_admission(self):
        self.prepare()
        self.check_one_admission()

    def check_one_admission(self):
        contenders = [self.pause("admitted", "before") for _ in range(2)]
        identities = []
        files = WindowsFiles()
        for p in contenders:
            ready, controller, parent = p.stderr.readline().split()
            self.assertEqual(ready, b"ready")
            # On Windows a venv can put a launcher between Popen and the interpreter.
            self.assertIn(p.pid, (int(controller), int(parent)))
            identities.append(files.process_identity(int(controller)))
        self.assertNotEqual(identities[0], identities[1])
        self.assertFalse(self.paths[1].exists())
        for p in contenders:
            p.stdin.write(b"x")
            p.stdin.flush()
        results = [p.communicate(timeout=30) for p in contenders]
        self.assertEqual(sorted(p.returncode for p in contenders), [0, 2], results)
        status = self.call("status", *self.operation)
        for p, identity, (out, err) in zip(contenders, identities, results, strict=True):
            self.assertFalse(err)
            if p.returncode == 0:
                self.assertEqual(identity, {k: status["parent"][k] for k in ("pid", "process_created")})
                self.assertEqual(json.loads(out), status)
            else:
                self.assertEqual(json.loads(out)["state"], "unavailable")
        self.call("run", *self.dispatch, code=2)

    def test_recover_each_interruption(self):
        for n, (phase, state) in enumerate((
            ("admitted", "unknown_outcome"), ("started", "unknown_outcome"),
            ("dispatched", "unknown_outcome"), ("engine_returned", "effect_unverified"),
            ("effect_checked", "verified"),
        ), 1):
            with self.subTest(phase=phase):
                self.prepare()
                self.call("run", *self.dispatch, code=87, fault=(phase, "exit"))
                status = self.call("status", *self.operation, code=int(n < 5))
                self.assertEqual(status["state"], state)
                self.assertEqual(status["effect_verified"], n == 5)
                self.assertFalse(status["automatic_retry"])
                self.assertEqual(len(status["checkpoints"]), n + 1)
                self.assertEqual(status["checkpoints"][-1]["phase"], phase)
                self.assertEqual(status["head_sha256"], pin(self.paths[n].read_bytes()))
                self.assertEqual(status["engine_returned"] is None, n < 4)
                self.assertEqual(status["witness"] is None, n != 5)
                self.call("run", *self.dispatch, code=2)
                self.assertEqual([path.exists() for path in self.paths], [i <= n for i in range(6)])
                inv = self.call("investigate", *self.operation, "--head", status["head_sha256"], "--slot", "0",
                                code=2 if n < 3 else int(n == 3))
                if n >= 3:
                    self.assertEqual(inv["replay_status"] == "complete", n >= 4)

    def test_terminated_parent_and_owned_child(self):
        self.prepare()
        p = self.pause("started", "hold")
        pid = int(p.stderr.readline())
        f = WindowsFiles()
        handle = f.open_process(0x101000, False, pid)
        self.assertTrue(handle)
        try:
            wait = PRIVACY["api"](PRIVACY["k"], "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
            identity = json.loads(self.paths[2].read_bytes())["payload"]["child"]
            self.assertEqual(f.process_identity(pid, process_handle=handle), identity)
            self.assertEqual(wait(handle, 0), 258)
            p.kill()
            p.wait(timeout=10)
            self.assertEqual(wait(handle, 4000), 0)
        finally:
            self.assertTrue(f.close(handle))
        self.assertEqual(self.call("status", *self.operation, code=1)["state"], "unknown_outcome")
        self.call("run", *self.dispatch, code=2)

    def test_lost_result_stream(self):
        self.prepare()
        with subprocess.Popen(self.cmd("run", *self.dispatch), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, stdin=subprocess.DEVNULL) as p:
            p.stdout.close()
            self.assertEqual(p.wait(timeout=30), 3)
            self.assertFalse(p.stderr.read())
        self.assertTrue(self.call("status", *self.operation)["effect_verified"])
        self.call("run", *self.dispatch, code=2)

    def test_expired_offer_retains_skipped_wait(self):
        self.prepare()
        report = self.call("run", *self.dispatch, code=1, fault=("dispatched", "late"))
        self.assertEqual(report["state"], "wait_skipped")
        self.assertFalse(report["effect_verified"])
        self.assertIsNone(report["engine_returned"]["approval_bytes"])
        self.assertGreater(report["engine_returned"]["approval_errno"], 0)
        self.assertEqual(report["witness"]["probe_results"], [[0, 258], [0, 0, 258]])
        self.assertEqual(self.call("status", *self.operation, code=1), report)
        raw = base64.b64decode(json.loads(self.paths[4].read_bytes())["payload"]["journal_base64"])
        self.assertEqual([json.loads(r)["kind"] for r in raw.splitlines()][4:],
                         ["wait_decision", "wait_skipped", "close", "end"])
        self.call("run", *self.dispatch, code=2)

    def test_failed_publication_and_wrong_generation(self):
        self.prepare()
        self.call("run", *self.dispatch, code=2, fault=("admitted", "fail_flush"))
        self.assertEqual([p.exists() for p in self.paths], [True, True, False, False, False, False])
        self.call("run", *self.dispatch, code=2)
        self.paths[1].write_bytes(b"")
        self.call("status", *self.operation, code=2)
        self.call("run", *self.dispatch, code=2)
        self.assertEqual(self.paths[1].read_bytes(), b"")
        for fault in ("wrong_generation", "changed_object"):
            self.prepare()
            self.call("run", *self.dispatch, code=2, fault=("started", fault))
            status = self.call("status", *self.operation, code=1)
            if fault == "wrong_generation":
                self.assertEqual(status["child"]["process_created"], "1")
            self.assertEqual(status["checkpoints"][-1]["phase"], "started")
            self.assertIsNone(status["journal_sha256"])
            self.assertEqual(status["state"], "unknown_outcome")
            self.call("run", *self.dispatch, code=2)
        self.prepare()
        self.call("run", *self.dispatch, code=2, fault=("dispatched", "fail_flush"))
        status = self.call("status", *self.operation, code=1)
        self.assertEqual(status["state"], "unknown_outcome")
        self.assertIsNone(status["engine_returned"])
        self.call("run", *self.dispatch, code=2)

    def test_mismatch_and_pin(self):
        plan = self.prepare()
        final = self.call("run", *self.dispatch)
        self.call("status", *self.operation, "--head", plan["head_sha256"], code=2)
        self.call("investigate", *self.operation, "--head", final["head_sha256"], "--slot", "2", code=2)
        last = self.paths[5]
        raw = last.read_bytes()
        for changes in (dict(probe_results=[[0, 258], [0, 0, 258]]), dict(close_win32=[0, 6, 0, 0]),
                        dict(probe_results=[[0xffffffff], [0, 0, 258]], probe_win32=[6, 0])):
            row = json.loads(raw)
            row["payload"].update(changes)
            last.write_bytes(encode(row))
            self.call("status", *self.operation, "--head", final["head_sha256"], code=2)
            revised = self.call("status", *self.operation, code=1)
            self.assertEqual(revised["state"], "verification_failed")
            self.assertFalse(revised["effect_verified"])
        last.write_bytes(raw)
        for n, key, name, value in (
            (0, "scope", "encrypted", int(plan["scope"]["encrypted"])), (1, "scope", "principal_sha256", "1"*64),
            (2, "payload", "image_binding", "changed"), (3, "payload", "journal_sha256", "2"*64),
            (4, "payload", "journal_base64", "YQ=="), (4, "payload", "approval_bytes", 1),
            (5, None, "previous_sha256", "a"*64),
            (5, None, "clock_ns", "1"), (5, "payload", "probe_results", [[258], [False, 0, 258]]),
        ):
            path = self.paths[n]
            original = path.read_bytes()
            row = json.loads(original)
            target = row[key] if key else row
            target[name] = value
            path.write_bytes(encode(row))
            self.call("status", *self.operation, code=2)
            path.write_bytes(original)
        gap = self.paths[3].rename(self.folder / "missing.knlab")
        self.call("status", *self.operation, code=2)
        self.call("run", *self.dispatch, code=2)
        gap.rename(self.paths[3])
        self.assertEqual(self.call("status", *self.operation), final)

    def test_checkpoint_subsets_and_native_prefixes(self):
        self.prepare()
        final = self.call("run", *self.dispatch)
        scope = final["scope"]
        records = [p.read_bytes() for p in self.paths]
        states = {1: "prepared", 3: "unknown_outcome", 7: "unknown_outcome", 15: "unknown_outcome",
                  31: "effect_unverified", 63: "verified"}
        for mask in range(64):
            subset = [data for i, data in enumerate(records) if mask & (1 << i)]
            if mask in states:
                self.assertEqual(evaluate(subset, scope)[0]["state"], states[mask])
            else:
                with self.assertRaises(ValueError):
                    evaluate(subset, scope)

        # Remove one mandatory field from the final record of each prefix.
        # There is no subsequent hash link to reject these edits for us.
        def omissions(obj):
            for key in obj:
                yield {k: v for k, v in obj.items() if k != key}
                if isinstance(obj[key], dict):
                    for revised in omissions(obj[key]):
                        yield {**obj, key: revised}
        for n, data in enumerate(records):
            for item in omissions(json.loads(data)):
                with self.assertRaises(ValueError):
                    evaluate(records[:n] + [encode(item)], scope)

        # Keep even the final witness, and relink it to a partial native log.
        receipt, witness = map(json.loads, records[4:])
        payload = receipt["payload"]
        lines = base64.b64decode(payload["journal_base64"]).splitlines(keepends=True)
        self.assertEqual(len(lines), 10)
        for count in range(4, 11):
            native = b"".join(lines[:count])
            payload.update(journal_sha256=pin(native), journal_base64=base64.b64encode(native).decode("ascii"))
            witness["previous_sha256"] = pin(encode(receipt))
            report, recovered = evaluate(records[:4] + [encode(receipt), encode(witness)], scope)
            self.assertEqual(recovered, native)
            expected = "unknown_outcome" if count < 7 else "effect_unverified" if count < 10 else "verified"
            self.assertEqual(report["state"], expected)

    def test_private_store_and_output_sinks(self):
        self.prepare()
        original = self.paths[0].read_bytes()
        self.assertTrue(PUBLIC("private.knlab", b""))
        for command, arguments in (("run", self.dispatch), ("status", self.operation), ("prepare", ["--help"])):
            for sink in ("stderr", "stdout"):
                with self.paths[0].open("ab") as output:
                    sinks = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    sinks[sink] = output
                    p = subprocess.run(self.cmd(command, *arguments), timeout=20, **sinks)
                    self.assertEqual(p.returncode, 3)
                self.assertEqual(self.paths[0].read_bytes(), original)
                self.assertFalse(self.paths[1].exists())
        link = self.folder / "alias"
        os.link(self.paths[0], link)
        self.call("status", *self.operation, code=2)
        self.call("run", *self.dispatch, code=2)
        link.unlink()
        self.assertEqual(self.call("status", *self.operation, code=1)["state"], "prepared")
        first = self.store
        self.store = self.folder / "second"
        self.call("init")
        moved = self.paths[0].rename(self.store / self.paths[0].name)
        self.call("status", *self.operation, code=2)
        moved.rename(self.paths[0])
        self.store = first
        broad = f"D:P(A;;FA;;;{owner_sid()})(A;;FA;;;SY)(A;;FR;;;WD)"
        PRIVACY["replace_acl"](self.paths[0], broad)
        self.call("run", *self.dispatch, code=2)
        self.assertFalse(self.paths[1].exists())
        self.prepare()
        Path(str(self.paths[0]) + ":extra").write_bytes(b"example")
        self.call("status", *self.operation, code=2)
        self.prepare()
        PRIVACY["replace_acl"](self.store, broad)
        self.call("status", *self.operation, code=2)
        self.call("run", *self.dispatch, code=2)
        self.assertFalse(self.paths[1].exists())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    Operations.exe = parser.parse_args().exe.resolve(strict=True)
    Operations.digest = pin(Operations.exe.read_bytes())
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Operations)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
