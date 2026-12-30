"""Independent limits, phase, interrupted series and saved pressure replay checks."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).with_name("idle_load_campaign.py").resolve()
C = runpy.run_path(str(TOOL))
METRICS = C["METRICS"]
LIMITS = dict(zip(METRICS, (20, 40, 10, 2)))
INPUT = None


def observed(gaps=(20,), reads=(31, 35, 40), waits=(10,), backlog=2):
    return dict(outcome="observed", idle_measurements=dict(zip(METRICS, (gaps, reads, waits, [backlog]))),
                idle_image_waves=[dict(content_ready_phase=phase, ready_to_read_us=i, page_to_read_us=value)
                                  for i, (phase, value) in enumerate(zip(C["PHASES"], reads), 1)])


class Limits(unittest.TestCase):
    def test_inclusive_limits_and_exceedances(self):
        passing = C["aggregate"]([observed(), observed(waits=())], LIMITS)
        self.assertTrue(passing["complete"])
        self.assertEqual(passing["verdict"], "within_limits")
        self.assertEqual(passing["idle_load_metrics"]["writer_wait_us"]["empty_slots"], [2])
        rows = [dict(outcome="missing"), observed(), observed((21, 22), (41, 42, 43), (11,), 3)]
        result = C["aggregate"](rows, LIMITS)
        self.assertEqual(result["verdict"], "exceeded")
        self.assertFalse(result["complete"])
        self.assertEqual(result["unobserved_slots"], [1])
        self.assertEqual(result["exceeded_slots"], [3])
        for key, over in zip(METRICS, (2, 3, 1, 1)):
            self.assertEqual(result["idle_load_metrics"][key]["over_limit"], over)
            self.assertEqual(result["idle_load_metrics"][key]["exceeded_slots"], [3])
        self.assertEqual(result["idle_load_metrics"]["page_to_read_us"]["p50"], 40)
        self.assertEqual(result["idle_content_groups"]["extra_turn"]["page_to_read_us"]["over_limit"], 1)
        self.assertIsNone(result["idle_content_groups"]["boundary"]["ready_to_read_us"]["p99"])

    def test_absence_is_not_zero(self):
        for before in ([observed(waits=())], [dict(outcome="invalid")]):
            result = C["aggregate"](before, LIMITS)
            self.assertEqual(result["verdict"], "inconclusive")
            self.assertFalse(result["complete"])
            self.assertIsNone(result["idle_load_metrics"]["writer_wait_us"]["maximum"])

    def test_condition_return_and_extra_poll(self):
        load = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))
        ops = [("poll", 1, 2), ("writer_start", 2, 3), ("poll", 4, 5), ("poll", 9, 11),
               ("poll", 24, 25), ("poll", 40, 41)]
        load["stream"] = lambda t: ops
        waits = [dict(entry_us="6", return_us="8", wake="notice"),
                 dict(entry_us="15", end_wake_us="19", return_us="22", wake="timeout")]
        windows = [dict(after_turn="1", deadline_ms="1", wait_requests=waits),
                   dict(after_turn="3", deadline_ms=None,
                        wait_requests=[dict(entry_us="35", return_us="35", wake="expired")])]
        trial = dict(jobs=[], analysis_turns=[{}, dict(end_us="14"), {}], idle_windows=windows)
        report = dict(idle_timing=dict(ordinary_poll_gap_us=load["dist"]([20, 16])), writer_wait=load["dist"]([]),
                      preparation_waves=[dict(wave=i, ready_to_read_us=1) for i in (1, 2, 3)],
                      scheduled_images=[dict(wave=i, page_to_read_us=8) for i in (1, 2, 3)], shutdown_pops=2)
        for ticks, expected in [((10, 17, 20), ["extra_turn", "condition_wait", "other"]),
                                ((9, 14, 19), ["boundary"] * 3),
                                ((7, 13, 35), ["condition_wait", "extra_turn", "other"])]:
            trial["preparation_waves"] = [{}] + [dict(wave=str(i), content=dict(ready_us=str(v)))
                                                for i, v in enumerate(ticks, 1)]
            values, waves = C["measurements"](load, trial, report)
            self.assertEqual(values["poll_gap_us"], [20, 16])
            self.assertEqual([w["content_ready_phase"] for w in waves], expected)
        report["writer_wait"] = load["dist"]([0])
        with self.assertRaises(ValueError):
            C["measurements"](load, trial, report)


class Campaign(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="kn-idle-series-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "private pressure"
        self.exe = Path(sys.executable)

    def call(self, action, *args, status=0):
        result = subprocess.run([sys.executable, "-I", "-B", str(TOOL), action, "--directory", str(self.root),
                                 *map(str, args)], capture_output=True, timeout=90)
        self.assertEqual(result.returncode, status, result.stderr.decode(errors="replace"))
        if result.stdout:
            return json.loads(result.stdout)

    def register(self, count=2, limits=LIMITS, version=11):
        self.digest = C["create"](self.root, self.exe, count, limits, version)
        self.plan = C["validate_plan"](C["document"](self.root / C["PLAN"], self.digest))
        self.options = ["--plan-sha256", self.digest]

    def attempt(self, slot, data):
        C["raw_path"](self.root, slot).write_bytes(data)
        C["publish"](C["outcome_path"](self.root, slot), dict(schema="kn.idle_load_attempt.v1", slot=slot,
                     plan_sha256=self.digest, outcome="recorded", receipt_sha256=C["sha"](data)))

    def freeze(self):
        return [*self.options, "--snapshot-sha256", self.call("snapshot", *self.options)["snapshot_sha256"]]

    def test_bad_plans_and_preexisting_data(self):
        for count, limits in ((0, LIMITS), (33, LIMITS), (True, LIMITS), (2, dict(LIMITS, writer_wait_us=-1)),
                              (2, dict(LIMITS, shutdown_pops=2070)), (2, dict(LIMITS, poll_gap_us=False))):
            with self.assertRaises(ValueError):
                self.register(count, limits)
        self.register()
        original = (self.root / C["PLAN"]).read_bytes()
        with self.assertRaises(FileExistsError):
            self.register()
        self.call("run", "--plan-sha256", "0" * 64, "--exe", self.exe, status=1)
        self.assertEqual(list(self.root.iterdir()), [self.root / C["PLAN"]])
        self.assertEqual((self.root / C["PLAN"]).read_bytes(), original)
        (self.root / C["PLAN"]).write_bytes(original.replace(b'"attempts":2', b'"attempts":1,"attempts":2'))
        self.call("snapshot", *self.options, status=1)
        self.call("snapshot", "--plan-sha256", C["sha"]((self.root / C["PLAN"]).read_bytes()), status=1)

    def test_version_binding(self):
        self.call("create", "--receipt-version", 3, "--attempts", 1, "--exe", self.exe, status=2)
        self.register()
        self.assertEqual(self.plan["receipt_schema"], "kn.idle_load_test.v11")
        self.assertEqual(self.plan["schema"], "kn.idle_load_plan.v8")
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v10"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v7"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v9"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v6"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v8"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v5"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v7"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v4"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v6"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v3"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v5"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v2"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, receipt_schema="kn.idle_load_test.v4"))
        with self.assertRaises(ValueError):
            C["validate_plan"](dict(self.plan, schema="kn.idle_load_plan.v1"))

    def test_failed_attempts_and_one_shot(self):
        self.register()
        args = [*self.options, "--exe", self.root / "missing.exe"]
        self.assertEqual(self.call("run", *args, status=2), dict(planned=2, recorded=0))
        self.call("run", *args, status=1)
        opts = self.freeze()
        self.call("snapshot", *self.options, status=1)
        result = self.call("evaluate", *opts, status=2)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["unobserved_slots"], [1, 2])
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]], ["unavailable"] * 2)
        self.call("evaluate", *opts[:-1], "0" * 64, status=1)
        snapshot = self.root / C["SNAPSHOT"]
        wrong = json.loads(snapshot.read_bytes())
        wrong["idle_load_attempts"].reverse()
        snapshot.write_bytes(C["encoded"](wrong))
        self.call("evaluate", *opts[:-1], C["sha"](snapshot.read_bytes()), status=1)
        wrong["idle_load_attempts"].pop()
        snapshot.write_bytes(C["encoded"](wrong))
        self.call("evaluate", *opts[:-1], C["sha"](snapshot.read_bytes()), status=1)

    def test_binary_timeout_and_output_collisions(self):
        self.register()
        capture = C["capture"]
        digest = self.plan["binary_sha256"]
        dest = C["raw_path"](self.root, 1)
        with patch.object(subprocess, "run") as launch:
            self.assertEqual(capture(dest, self.exe, "0" * 64), ("binary_mismatch", None))
            dest.write_bytes(b"preserve")
            self.assertEqual(capture(dest, self.exe, digest), ("unavailable", None))
            self.assertEqual(dest.read_bytes(), b"preserve")
            launch.assert_not_called()
            launch.side_effect = subprocess.TimeoutExpired("fixture", 1)
            self.assertEqual(capture(self.root / "timeout", self.exe, digest), ("timed_out", None))
            launch.side_effect = None
            launch.return_value.returncode = 1
            self.assertEqual(capture(self.root / "failed", self.exe, digest), ("failed", None))
            launch.return_value.returncode = 0
            self.assertEqual(capture(self.root / "empty", self.exe, digest), ("invalid_size", None))
            hashes = iter([digest, "1" * 64])
            with patch.dict(capture.__globals__, binary=lambda path: next(hashes)):
                self.assertEqual(capture(self.root / "changed", self.exe, digest), ("binary_mismatch", None))

    def test_partial_ledger_is_frozen(self):
        self.register(4)
        self.attempt(2, b'{"schema":0,"schema":1}')
        self.attempt(3, b"broken")
        self.attempt(4, b"incomplete")
        opts = self.freeze()
        self.call("run", *self.options, "--exe", self.exe, status=1)
        self.attempt(1, b"too late")
        C["raw_path"](self.root, 3).write_bytes(b"substituted")
        C["raw_path"](self.root, 4).unlink()
        result = self.call("evaluate", *opts, status=2)
        self.assertEqual(result["unobserved_slots"], [1, 2, 3, 4])
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]],
                         ["missing", "invalid", "digest_mismatch", "unreadable"])

    def test_saved_input(self):
        if INPUT is None:
            self.skipTest("supply --input for the native replay control")
        raw = INPUT
        data = json.loads(raw)
        self.register(6, version=int(data["schema"].split(".v")[-1]))
        self.attempt(2, raw)
        self.attempt(3, raw)
        self.attempt(4, b" " + raw)
        self.attempt(5, C["encoded"](dict(data, schema="kn.idle_load_test.v3")))
        self.attempt(6, C["encoded"](dict(data, mode="handoff")))
        result = self.call("evaluate", *self.freeze(), status=2)
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]],
                         ["missing", "observed", "duplicate", "duplicate", "invalid", "invalid"])
        self.assertEqual(result["verdict"], "exceeded")
        self.assertEqual(result["observed"], 1)
        self.assertEqual(result["exceeded_slots"], [2])

    def test_saved_input_measured_limits(self):
        if INPUT is None:
            self.skipTest("supply --input for native metric coverage")
        raw = INPUT
        report = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))["read"](raw)
        limits = dict(poll_gap_us=report["idle_timing"]["ordinary_poll_gap_us"]["max_us"],
                      page_to_read_us=max(w["page_to_read_us"] for w in report["scheduled_images"]),
                      writer_wait_us=report["writer_wait"]["max_us"], shutdown_pops=report["shutdown_pops"])
        measured = limits["writer_wait_us"] is not None
        version = int(report["schema"].split(".v")[-1])
        # Without a wait, even the smallest possible limit must stay
        # unmeasured. Preserve the original null in the expected maxima.
        self.register(1, limits if measured else dict(limits, writer_wait_us=0), version)
        self.attempt(1, raw)
        result = self.call("evaluate", *self.freeze(), status=0 if measured else 2)
        self.assertEqual(result["verdict"], "within_limits" if measured else "inconclusive")
        self.assertEqual(result["complete"], measured)
        waits = result["idle_load_metrics"]["writer_wait_us"]
        self.assertEqual(waits["empty_slots"], [] if measured else [1])
        self.assertEqual(waits["samples"] > 0, measured)
        self.assertEqual(waits["over_limit"], 0)
        self.assertEqual(result["schema"], f"kn.idle_load_evaluation.v{version - 3}")
        entry = result["idle_load_results"][0]
        self.assertEqual(entry.get("page_volume_space"), report.get("page_volume_space"))
        if "page_volume_space" in report:
            self.assertEqual(result["page_volume_ranges"]["recordings"], 1)
            for endpoint, sample in report["page_volume_space"].items():
                self.assertEqual(result["page_volume_ranges"][endpoint]["samples"], int(sample is not None))
        self.assertEqual("metadata_application" in entry, version >= 11)
        if version >= 11:
            self.assertEqual(entry["metadata_application"], report["metadata_application"])
        if version == 11:
            reader = runpy.run_path(str(TOOL.with_name("analyze-writer-wait.py")))
            replay = reader["inspect"](raw, "pressure")
            self.assertFalse(replay["controlled"])
            self.assertEqual({k: replay["maxima"][k] for k in limits}, limits)
            self.assertEqual(replay["maxima"]["run_wait_us"], waits["total"])
            with self.assertRaises(ValueError):
                reader["inspect"](raw, "pressure-wait")
        self.assertEqual("first_budget_check" in entry, version >= 10)
        if version >= 10:
            self.assertEqual(entry["first_budget_check"], report["first_budget_check"])
        self.assertEqual("ring_publication" in entry, version >= 9)
        if version >= 9:
            self.assertEqual(entry["ring_publication"], report["ring_publication"])
        self.assertEqual("queue_refill" in entry, version >= 8)
        if version >= 8:
            self.assertEqual(entry["queue_refill"], report["idle_timing"]["queue_refill"])
        self.assertEqual("backlog_retry" in entry, version >= 7)
        if version >= 7:
            self.assertEqual(entry["backlog_retry"], report["idle_timing"]["backlog_retry"])
        self.assertEqual("shutdown_timing" in entry, version >= 6)
        if version >= 6:
            self.assertEqual(entry["shutdown_timing"], report["shutdown_timing"])
            self.assertEqual(entry["shutdown_timing"]["final_cleanup"]["removals"], limits["shutdown_pops"])
        for wave in entry["idle_image_waves"]:
            self.assertEqual("admission_intervals_us" in wave, version >= 5)
            if version >= 5:
                self.assertEqual(sum(wave["admission_intervals_us"].values()), wave["page_to_read_us"])
        self.assertEqual({k: v["maximum"] for k, v in result["idle_load_metrics"].items()}, limits)
        self.assertEqual(sum(v["ready_to_read_us"]["samples"] for v in result["idle_content_groups"].values()), 3)


if __name__ == "__main__":
    if not C["FILES"]["safe_outputs"](sys.argv[1:]):
        sys.exit(1)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", type=Path, help="private ordinary v4 through v11 pressure recording")
    parser.add_argument("--sha256", type=str.lower, help="saved SHA-256 of the ordinary recording")
    options, remaining = parser.parse_known_args()
    if options.input is not None:
        INPUT = C["read_bytes"](options.input, C["MAX_BYTES"])
    if options.sha256 is not None and (INPUT is None or C["sha"](INPUT) != options.sha256):
        parser.error("expected --input matching the saved SHA-256")
    unittest.main(argv=[sys.argv[0], *remaining])
