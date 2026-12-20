"""Controls for the serialized wake and shutdown readings on the owned fixture."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


TOOL = Path(__file__).resolve().with_name("analyze-pressure-wakes.py")
M = runpy.run_path(str(TOOL))
C = M["C"]
SAVED = None


def call(seen=True, notified=15, wake=20):
    post = dict(kind="fill", posted_us="10", notify_us=str(notified)) if notified else None
    return dict(entry_us="10", return_us="26", reason="notice", wake="fill" if post else "timeout",
                notice_handoff=dict(first_post=post, observed_at_wake=seen, wake_us=str(wake)))


def sample(**overrides):
    result = dict(gate_request_us="11", gate_acquired_us="12", posted_at_entry=False, notify_return_us="17")
    result.update(overrides)
    return result


class WakeChecks(unittest.TestCase):
    def test_notification_after_consumer_took_gate(self):
        row, spans = M["gate_parts"](call(), sample())
        self.assertEqual(row["wait_gate"], dict(posted_at_entry=False, gate_request_delay_us=1,
                         gate_acquisition_us=1, gate_to_wake_us=8, notify_call_us=2))
        self.assertEqual(spans, dict(notify_call=(15, 17), after_notify_return=(17, 20)))
        costs = M["notice_costs"](spans, [(10, 16, 15), (18, 22, 18)])
        self.assertEqual(costs["notify_call"], dict(duration_us=2, writer_overlap_us=1, writer_excess_overlap_us=1))
        self.assertEqual(costs["after_notify_return"], dict(duration_us=3, writer_overlap_us=2,
                                                           writer_excess_overlap_us=2))

    def test_already_posted_does_not_count_gate_acquisition_twice(self):
        row, parts = M["gate_parts"](call(notified=10), sample(posted_at_entry=True, notify_return_us="11"))
        self.assertTrue(row["wait_gate"]["posted_at_entry"])
        self.assertEqual(parts, dict(notify_call=(10, 11), before_gate_acquired=(11, 12),
                                     after_notify_return=(12, 20)))
        self.assertEqual(sum(b - a for a, b in parts.values()), 10)

    def test_same_tick_preserves_both_possible_serializations(self):
        for ready in (True, False):
            row, spans = M["gate_parts"](call(notified=12), sample(posted_at_entry=ready, notify_return_us="12"))
            self.assertIs(row["wait_gate"]["posted_at_entry"], ready)
            self.assertEqual("before_gate_acquired" in spans, ready)
        with self.assertRaises(ValueError):
            M["gate_parts"](call(notified=12), sample(posted_at_entry=True, notify_return_us="13"))

    def test_relock_only_publication_and_no_publication(self):
        row, spans = M["gate_parts"](call(False, 20), sample(notify_return_us="23"))
        self.assertFalse(row["observed_at_wake"])
        self.assertEqual(row["wait_gate"]["notify_call_us"], 3)
        self.assertFalse(spans)
        for item in (call(False, None), dict(entry_us="10", return_us="26", end_wake_us="20", reason="end")):
            row, spans = M["gate_parts"](item, sample(notify_return_us=None))
            self.assertNotIn("notify_call_us", row["wait_gate"])
            self.assertFalse(spans)
        self.assertEqual(M["gate_parts"](call(), None)[1], dict(unprofiled=(15, 20)))

    def test_contradictions_and_noncanonical_readings(self):
        for record, value in ((call(), sample(notify_return_us=None)), (call(), sample(posted_at_entry=0)),
                              (call(), sample(posted_at_entry=True)), (call(), sample(gate_acquired_us="015")),
                              (call(), sample(gate_request_us="13")), (call(), sample(notify_return_us="14")),
                              (call(), sample(notify_return_us="21")), (call(False, 19), sample(notify_return_us="21")),
                              (call(False, 20), sample(notify_return_us="27")), (call(False, None), sample()),
                              (call(), sample(unknown=1))):
            with self.subTest(value=value), self.assertRaises(ValueError):
                M["gate_parts"](record, value)

    def test_tied_admissions_clipped_by_locked_join_counts(self):
        ticks = [5, 7, 7, 7, 9]
        self.assertEqual(M["stop_range"](ticks, 7, 7, 2, 3),
                         dict(bracket_us=0, retained_before_min=2, retained_before_max=3))
        self.assertEqual(M["stop_range"](ticks, 6, 8, 1, 5),
                         dict(bracket_us=2, retained_before_min=1, retained_before_max=4))
        with self.assertRaises(ValueError):
            M["stop_range"](ticks, 8, 8, 0, 2)

    def test_first_excess_is_strict_and_can_follow_deadline(self):
        trial = dict(diagnostic_fill_depth="128", analysis_turns=[{}, dict(end_us="10")],
                     idle_windows=[dict(after_turn="1", deadline_ms="1", wait_requests=[
                         dict(entry_us="12", deadline_us="30", reason="end", end_wake_us="40")])])
        source = dict(terminal_backlog=dict(shutdown_boundaries=dict(wait_request=1)))
        ticks = [15] * 127 + [30] * 129
        info = M["final_wait"](trial, source, ticks)
        self.assertTrue(info["turn_spent"])
        self.assertEqual(info["fill_member"]["before_deadline_us"], 0)
        self.assertIsNone(info["over_limit_member"])
        extra = M["final_wait"](trial, source, ticks + [32])["over_limit_member"]
        self.assertEqual(extra, dict(after_turn_us=22, after_wait_entry_us=20, before_deadline_us=-2, before_wake_us=8))
        self.assertIsNone(M["final_wait"](trial, dict(terminal_backlog=dict(shutdown_boundaries=None)), ticks))


class NativeChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if SAVED is None:
            raise unittest.SkipTest("supply --input for the native wake recording")
        cls.path, cls.pin = SAVED
        cls.raw = C["read_bytes"](Path(cls.path), C["MAX_BYTES"])
        if C["sha"](cls.raw) != C["pin"](cls.pin):
            raise ValueError("wrong test input digest")
        cls.data = json.loads(cls.raw.decode("utf-8-sig"))
        if cls.data["mode"] != M["PROFILE"]:
            raise ValueError("expected the native gate fixture")

    def test_cli_replays_all_active_requests(self):
        args = [sys.executable, "-I", "-B", str(TOOL), "--input", self.path, self.pin]
        proc = subprocess.run(args, capture_output=True, timeout=180, check=True)
        result = json.loads(proc.stdout)
        self.assertEqual(result["schema"], "kn.pressure_wakes.v1")
        row, = result["wake_recordings"]
        self.assertEqual(row["receipt_sha256"], self.pin)
        trial = self.data["runs"][1]
        calls = [c for w in trial["idle_windows"] for c in w["wait_requests"]]
        active = [c for c in calls if c["wake"] != "expired"]
        self.assertEqual(row["expired_requests"], len(calls) - len(active))
        for record, item in zip(active, row["gate_observations"], strict=True):
            hand = record.get("notice_handoff", {})
            if hand.get("observed_at_wake"):
                start = int(hand["first_post"]["notify_us"])
                self.assertEqual(sum(p["duration_us"] for p in item["notify_parts"].values()),
                                 int(hand["wake_us"]) - start)
            else:
                self.assertFalse(item["notify_parts"])
        self.assertIsNotNone(row["stop_bounds"])

    def test_reject_wrong_hash_reuse_and_alias(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        group = ["--input", self.path, self.pin]
        for suffix in ([*group[:2], "0" * 64], group + group):
            result = subprocess.run(args + suffix, capture_output=True, timeout=180)
            self.assertEqual((result.returncode, result.stdout), (1, b""))
        with tempfile.TemporaryDirectory(prefix="kn-wake-") as temp:
            path = Path(temp) / "saved.txt"
            path.write_bytes(b"test")
            with path.open("ab") as output:
                result = subprocess.run(args + ["--input", str(path), C["sha"](b"test")],
                                        stdout=output, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual((result.returncode, result.stderr, path.read_bytes()), (1, b"", b"test"))

    def test_reject_probe_annotations_outside_requests(self):
        for target in (0, 1, 2, 3):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            gate = next(c["wait_gate"] for w in trial["idle_windows"] for c in w["wait_requests"] if "wait_gate" in c)
            data["runs"][target]["wait_gate"] = gate
            with self.subTest(target=target), self.assertRaisesRegex(ValueError, "probe fields"):
                M["analyze"](C["encoded"](data), set())
        trial = self.data["runs"][1]
        data = deepcopy(self.data)
        data["runs"][0]["jobs"][0]["capture_stop_begin_us"] = trial["stop_stores"]["capture_stop_begin_us"]
        with self.assertRaisesRegex(ValueError, "probe fields"):
            M["analyze"](C["encoded"](data), set())

    def test_reject_missing_extra_and_mislabeled_clocks(self):
        for fault in ("missing", "extra", "wrong_schema", "legacy", "capture", "writer", "stop", "base"):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            sample = next(c for w in trial["idle_windows"] for c in w["wait_requests"] if "wait_gate" in c)
            if fault == "missing":
                del sample["wait_gate"]
            elif fault == "extra":
                sample["wait_gate"]["unknown"] = "0"
            elif fault == "wrong_schema":
                data["schema"] = "kn.idle_load_test.v11"
            elif fault == "legacy":
                data.update(mode=M["BASE"], schema="kn.idle_load_test.v11")
            elif fault in ("capture", "writer"):
                trial["stop_stores"][fault + "_stop_begin_us"] = "0"
            elif fault == "stop":
                del trial["stop_stores"]
            else:
                trial["shutdown_queue"]["writer_joined"]["depth"] = "999"
            with self.subTest(fault=fault), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", nargs=2, metavar=("RECORDING", "SHA256"))
    SAVED = parser.parse_args().input
    unittest.main(argv=[sys.argv[0]], verbosity=2)
