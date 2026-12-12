"""Verify ordered trial accounting against signed Windows dispatches and independent arithmetic."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
EXECUTION = runpy.run_path(str(HERE / "test-claim-execution.py"))
PY, sha, pin, encoded, inspect, sign = (EXECUTION[k] for k in ("PY", "sha", "pin", "encoded", "inspect", "sign"))
launch = EXECUTION["BASE"]["launch"]
COUNTERS = ("user_100ns", "kernel_100ns", "read_operations", "write_operations", "other_operations",
            "read_bytes", "written_bytes", "other_bytes")
INJECT = """
import runpy, sys
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
import claim_cost_capture as capture
original = capture.read_job
calls = []
def simulate(job, kind, output):
    calls.append(kind)
    return 5 if CONDITION else original(job, kind, output)
capture.read_job = simulate
runpy.run_path(sys.argv[0], run_name='__main__')
"""


def register(s, first, roles=None, code=0, extra=()):
    if roles is None:
        roles = ["cpu" if name == "real" else "probe" for name in s.f.labels]
    flags = [v for role in roles for v in ("--worker-receipt", role)]
    reply = s.invoke("register", *s.folder, *s.signing, "--plan", s.f.path, "--sources", s.f.records,
                     *flags, "--cost-first-arm", str(first), *extra, code=code)
    if code == 2:
        s.assertFalse(s.store.exists())
        return
    path = s.store / "registration.knclaims"
    s.reg = ["--registration-sha256", pin(path)]
    s.assertEqual(reply["registration_sha256"], s.reg[1])
    registration = json.loads(path.read_bytes())
    s.verify(registration)
    s.assertEqual(registration["schema"], "kn.claim_execution_registration.v3")
    s.assertEqual(registration["body"]["cost_plan"], reply["cost_plan"])
    s.assertEqual(reply["cost_plan"]["first_arm"], first)
    s.assertEqual(reply["worker_receipts"], roles)


def controlled(s, script, i, j, code):
    command = s.command("run", *s.approval(i, j))
    raw = launch([*PY, "-c", script, *command[len(PY):]], (code,))
    return json.loads(raw) if raw else None


class Costs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as root:
            cls.journal = subprocess.check_output([cls.args.exe, "--io-lifecycle", "100", root], timeout=20)

    def setUp(self):
        self.s = EXECUTION["Recorded"]()
        self.addCleanup(self.s.doCleanups)
        self.s.args = self.args
        self.s.raw = {"quiet": self.journal}
        self.s.setUp()

    def test_order_and_pair_arithmetic(self):
        s = self.s
        s.configure(("A", "C"), (1, 5))
        register(s, 2)
        stale = s.approval(1, 1)
        chain = s.reg[1]
        last_end = 0
        observations = {}
        for index, (i, j) in enumerate(((1, 2), (1, 1), (2, 1), (2, 2)), 1):
            if index == 2:
                s.invoke("run", *stale, code=2)
                self.assertFalse((s.store / "1-1.admission.knclaims").exists())
            execution = s.invoke("run", *s.approval(i, j), code=(0, 1))["execution"]
            slot = {k: json.loads((s.store / f"{i}-{j}.{k}.knclaims").read_bytes()) for k in ("admission", "returned")}
            offer = slot["admission"]["body"]["offer"]
            self.assertEqual(offer["schema"], "kn.claim_execution_offer.v3")
            self.assertEqual(offer["order"], dict(position=index, prefix_sha256=chain, skipped=0, lost=0))
            self.assertEqual(execution["order"], offer["order"])
            chain = sha(encoded([chain, i, j, slot]))
            receipt = slot["returned"]
            self.assertEqual(receipt["schema"], "kn.claim_execution_return.v2")
            record = receipt["body"]["cost"]
            self.assertTrue(inspect("renamed.txt", encoded(record)))
            self.assertEqual(record, execution["cost"]["observation"])
            self.assertEqual(execution["cost"]["state"], "measured")
            self.assertGreaterEqual(int(record["begin_ns"]), last_end)
            last_end = int(record["end_ns"])
            before, after = record["before"], record["after"]
            self.assertEqual((before["total"], before["active"], after["active"]), (1, 1, 1))
            self.assertIn(after["total"], (3, 4, 5))
            expected = {k: int(after[k]) - int(before[k]) for k in COUNTERS}
            expected.update(peak_job_bytes=int(record["peak_job_bytes"]), elapsed_ns=int(receipt["body"]["process"]["elapsed_ns"]),
                            window_ns=last_end-int(record["begin_ns"]))
            self.assertGreater(expected["peak_job_bytes"], 0)
            self.assertGreater(expected["read_operations"], 0)
            self.assertGreaterEqual(expected["window_ns"], expected["elapsed_ns"])
            self.assertEqual({k: str(v) for k, v in expected.items()}, execution["cost"]["metrics"])
            observations[i, j] = expected
        costs = s.snapshot()["costs"]
        self.assertTrue(costs["complete"])
        overall = costs["overall"]
        self.assertEqual(costs["by_family"], dict(io=overall))
        self.assertEqual(overall["paired"]["scope"], "probe")
        self.assertEqual(overall["paired"]["eligible"], dict(numerator=2, denominator=2, value=1))
        for key in expected:
            for j in (1, 2):
                metric = overall["arms"][j-1]["metrics"][key]
                values = [observations[i, j][key] for i in (1, 2)]
                self.assertEqual(metric["coverage"], dict(numerator=2, denominator=2, value=1))
                if key == "peak_job_bytes":
                    self.assertEqual(metric["maximum"], str(max(values)))
                    self.assertNotIn("sum", metric)
                else:
                    self.assertEqual(metric["sum"], str(sum(values)))
            diff = [observations[i, 2][key] - observations[i, 1][key] for i in (1, 2)]
            self.assertEqual(overall["paired"]["arm2_minus_arm1"][key],
                             dict(sum=str(sum(diff)), median_twice=str(sum(diff))))
            for group, value in zip(overall["by_first_arm"], reversed(diff), strict=True):
                self.assertEqual(group["paired"]["arm2_minus_arm1"][key],
                                 dict(sum=str(value), median_twice=str(2*value)))

    def test_lost_and_skipped(self):
        s = self.s
        s.configure(("A", "B"), (1, 5))
        register(s, 1)
        lost = EXECUTION["INTERRUPT"].replace("response['choice']", "response['response']['choice']")
        self.assertIsNone(controlled(s, lost, 1, 1, 86))
        preview = s.invoke("preview", *s.target(2, 2))["offer"]["order"]
        self.assertEqual((preview["position"], preview["skipped"], preview["lost"]), (3, 1, 1))
        s.invoke("run", *s.approval(2, 2), code=(0, 1))
        for j in (1, 2):
            s.invoke("preview", *s.target(1, j), code=2)
        report = s.snapshot(1)
        self.assertFalse(report["costs"]["complete"])
        result = report["costs"]["overall"]
        self.assertEqual(result["arms"][0]["outcomes"], dict(unknown=1, not_recorded=1))
        self.assertIsNone(result["arms"][0]["metrics"]["elapsed_ns"]["sum"])
        self.assertEqual(result["arms"][1]["measured"], dict(numerator=1, denominator=2, value=0.5))
        self.assertEqual(result["paired"]["eligible"], dict(numerator=0, denominator=2, value=0))
        self.assertIsNone(result["paired"]["arm2_minus_arm1"]["elapsed_ns"])

    def test_partial_queries_keep_answers(self):
        s = self.s
        s.configure(("A", "B"), (1,))
        register(s, 1)
        for j, condition in enumerate(("kind == 8 and len(calls) == 2", "kind == 9"), 1):
            result = controlled(s, INJECT.replace("CONDITION", condition), 1, j, 1)
            self.assertEqual(result["execution"]["state"], "answered")
            self.assertTrue(result["execution"]["worker"])
        report = s.snapshot(1)
        self.assertTrue(report["worker_execution_authenticated"])
        self.assertFalse(report["complete"] or report["costs"]["complete"])
        first, second = report["costs"]["overall"]["arms"]
        self.assertEqual(first["accounting"], dict(query_failed=1))
        self.assertEqual(second["accounting"], dict(peak_unavailable=1))
        self.assertIsNone(first["metrics"]["read_bytes"]["sum"])
        self.assertGreater(int(second["metrics"]["read_bytes"]["sum"]), 0)
        for arm in (first, second):
            self.assertGreater(int(arm["metrics"]["elapsed_ns"]["sum"]), 0)
            self.assertIsNone(arm["metrics"]["peak_job_bytes"]["maximum"])
            self.assertEqual(arm["metrics"]["peak_job_bytes"]["coverage"]["numerator"], 0)

    def test_timeout(self):
        s = self.s
        s.configure(("A",), (1,))
        register(s, 1)
        result = controlled(s, EXECUTION["EXPIRE"], 1, 1, 1)
        self.assertEqual(result["execution"]["state"], "timeout")
        costs = s.snapshot(1)["costs"]["overall"]
        self.assertIsNone(costs["paired"])
        self.assertEqual(costs["arms"][0]["outcomes"], dict(timeout=1))
        self.assertEqual(costs["arms"][0]["measured"]["numerator"], 1)

    def test_launch_failure_and_options(self):
        s = self.s
        s.f.exe.write_bytes(b"not an executable fixture")
        s.configure(("A",), (1,))
        register(s, 1, [], 2)
        register(s, 2, code=2)
        register(s, 1, code=2, extra=("--cost-first-arm", "1"))
        register(s, 1)
        s.invoke("run", *s.approval(), code=1)
        result = s.snapshot(1)["costs"]["overall"]["arms"][0]
        self.assertEqual(result["outcomes"], dict(launch_error=1))
        self.assertEqual(result["measured"]["numerator"], 1)
        self.assertGreater(int(result["metrics"]["elapsed_ns"]["sum"]), 0)

    def test_replay_rejects_inconsistent_signed_measurements(self):
        s = self.s
        s.configure(("A",), (1, 5))
        register(s, 1)
        for i in (1, 2):
            s.invoke("run", *s.approval(i), code=(0, 1))
        expected = s.snapshot()
        package = s.f.package
        saved = package.read_bytes()

        def changed(change, code=2):
            envelope = json.loads(saved)
            first, second = envelope["body"]["trials"]
            observation = second["returned"]["body"]["cost"]
            change(first, observation)
            sign(s.key, second["returned"])
            sign(s.key, envelope)
            package.write_bytes(encoded(envelope))
            return s.invoke("replay", *s.replay_options(), code=code)

        changed(lambda first, c: first.update(returned=None))
        changed(lambda first, c: first.update(admission=None, returned=None))
        changed(lambda first, c: c.update(controller=first["returned"]["body"]["cost"]["controller"]))
        changed(lambda first, c: c.update(begin_ns=first["returned"]["body"]["cost"]["begin_ns"]))
        changed(lambda first, c: c.update(end_ns=str(int(c["begin_ns"])+1)))
        changed(lambda first, c: c.update(peak_win32=5))
        changed(lambda first, c: c["before"].update(total=True))
        changed(lambda first, c: c["after"].update(total=2))
        changed(lambda first, c: c["before"].update(win32=6))
        changed(lambda first, c: c["after"].update(user_100ns="01"))
        changed(lambda first, c: c["after"].update(read_bytes="0"))
        changed(lambda first, c: c["before"].update(other_bytes=str(1 << 64)))
        for key, value in (("active", 2), ("total", 6)):
            result = changed(lambda first, c: c["after"].update({key: value}), code=1)
            summary = result["costs"]["overall"]["arms"][0]
            self.assertEqual(summary["accounting"], dict(measured=1, unexpected_population=1))
            self.assertEqual(summary["metrics"]["read_bytes"]["coverage"]["numerator"], 1)
        package.write_bytes(saved)
        self.assertEqual(s.invoke("replay", *s.replay_options()), expected)

    def test_changed_boot(self):
        s = self.s
        s.configure(("A",), (1,))
        register(s, 1)
        script = INJECT.replace("CONDITION", "False").replace(
            "capture.read_job = simulate", "capture.Windows.boot = lambda self: 'ff' * 16")
        result = controlled(s, script, 1, 1, 2)
        self.assertEqual(result, EXECUTION["ERROR"])
        self.assertFalse((s.store / "1-1.admission.knclaims").exists())
        s.invoke("run", *s.approval(), code=(0, 1))
        self.assertTrue(s.snapshot()["costs"]["complete"])

    def test_cpu_and_probe_are_not_compared(self):
        if not self.args.worker:
            self.skipTest("provide the optional local inference files")
        fixture = runpy.run_path(str(HERE / "test-claim-references.py"))["References"]
        fixture.args = self.args
        fixture.setUpClass()
        r = fixture()
        self.addCleanup(r.doCleanups)
        r.setUp()
        r.mixed(("real", "A"))
        r.freeze()
        s = r.s
        register(s, 1)
        choices = []
        for i in range(1, 7):
            for j in ((1, 2) if i % 2 else (2, 1)):
                execution = s.invoke("run", *s.approval(i, j), code=(0, 1))
                self.assertEqual(execution["execution"]["cost"]["state"], "measured")
                if j == 1:
                    choices.append(execution["assessment"]["response"]["choice"])
        signed = s.snapshot()
        comparison = r.call("adjudicate", *s.common(), *r.flags, *s.replay_options())
        self.assertEqual(comparison["execution"], signed)
        costs = signed["costs"]
        self.assertTrue(costs["complete"] and signed["worker_execution_authenticated"])
        self.assertEqual(costs["overall"]["paired"], dict(scope="different_roles", eligible=dict(
            numerator=0, denominator=6, value=0)))
        for family, n in (("io", 3), ("wait", 2), ("wct", 1)):
            group = costs["by_family"][family]
            self.assertNotIn("arm2_minus_arm1", group["paired"])
            for arm in group["arms"]:
                self.assertEqual(arm["measured"], dict(numerator=n, denominator=n, value=1))
        print("CPU", "".join(choices), "6 recorded prompts, plus 6 probes")
        print("CPU job metrics", costs["overall"]["arms"][0]["metrics"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "probe", "worker", "model"):
        parser.add_argument("--" + name, type=Path, required=name in ("exe", "probe"))
    parser.add_argument("--worker-sha256")
    args = parser.parse_args()
    if len({bool(args.worker), bool(args.model), bool(args.worker_sha256)}) != 1:
        parser.error("provide --worker, --worker-sha256 and --model together")
    for key, value in vars(args).items():
        if isinstance(value, Path):
            setattr(args, key, value.resolve(strict=True))
    Costs.args = args
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Costs)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
