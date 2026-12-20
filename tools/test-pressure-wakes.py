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
SAVED = UNLOCK = RESUME = None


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


class ReleaseChecks(unittest.TestCase):
    def test_unlock_before_tied_or_after_wake(self):
        for stamp in (17, 19, 20, 24, 26):
            gate = sample(gate_released_us=str(stamp))
            row, parts = M["gate_parts"](call(), gate)
            end = min(stamp, 20)
            self.assertEqual(row["wait_gate"]["wake_minus_release_us"], 20 - stamp)
            self.assertEqual(row["wait_gate"]["notify_unlock_us"], stamp - 17)
            self.assertEqual(parts, dict(notify_call=(15, 17), unlock_bracket=(17, end), released_to_wake=(end, 20)))
            self.assertEqual(M["progress_window"](call(), gate, True), ("post_release", end, 20))

    def test_entry_predicate_bounds_unlock_and_is_excluded(self):
        gate = sample(posted_at_entry=True, notify_return_us="11", gate_released_us="25")
        item = call(notified=10)
        _, parts = M["gate_parts"](item, gate)
        self.assertEqual(parts, dict(notify_call=(10, 11), unlock_bracket=(11, 12),
                                     before_gate_acquired=(12, 12), released_to_wake=(12, 20)))
        self.assertIsNone(M["progress_window"](item, gate, True))

    def test_relock_only_no_post_and_end(self):
        gate = sample(notify_return_us="23", gate_released_us="24")
        item = call(False, 20)
        self.assertFalse(M["gate_parts"](item, gate)[1])
        self.assertIsNone(M["progress_window"](item, gate, False))
        gate = sample(notify_return_us=None, gate_released_us=None)
        self.assertFalse(M["gate_parts"](call(False, None), gate)[1])
        self.assertIsNone(M["progress_window"](call(False, None), gate, False))
        for due, first in ((10, 12), (15, 15), (20, 20), (21, 20)):
            item = dict(reason="end", deadline_us=str(due), end_wake_us="20")
            self.assertEqual(M["progress_window"](item, gate, False), ("end_deadline", first, 20))

    def test_invalid_release_and_nullability(self):
        for stamp in (None, "16", "27", 18, False, "019"):
            with self.subTest(stamp=stamp), self.assertRaises(ValueError):
                M["gate_parts"](call(), sample(gate_released_us=stamp))
        with self.assertRaises(ValueError):
            M["gate_parts"](call(False, None), sample(notify_return_us=None, gate_released_us="20"))

    def test_excess_intersections_exclude_outside_and_tied_readings(self):
        rows = [(12, 13, 1), (14, 15, 1), (18, 19, 2), (21, 22, 5), (25, 26, 2)]
        indexed = ([], []), (rows, [v[0] for v in rows]), ([], [])
        spans = [(10, 20, 14), (21, 27, 21), (28, 50, 28)]
        item = M["resume_window"]("end_deadline", 10, 28, spans, indexed)
        self.assertEqual(item["consumer_progress"]["state_counts"]["ready"], 2)
        self.assertEqual(item["writer_excess_overlap_us"], 12)
        first, second = item["writer_excess_intervals"]
        self.assertEqual((first["start_offset_us"], second["end_offset_us"]), (4, 17))
        for part in (first, second):
            state = part["consumer_progress"]
            self.assertEqual(state["state_counts"]["ready"], 0)
            self.assertEqual(state["state_counts"]["running"], 1)
            self.assertEqual(state["interior_state_samples"][0]["end_offset_us"], 5)

    def test_whole_queries_and_adjacent_successes_only(self):
        ticks = [(8, 11), (11, 12), (12, 14), (15, 16), (17, 17), (18, 20)]

        def index(values):
            return [(a, b, v) for (a, b), v in zip(ticks, values, strict=True)], [a for a, _ in ticks]
        states = index([5, 1, None, 2, 3, 5])
        counts = index([0, 1, None, 3, 6, 7])
        row = M["progress_interval"]((counts, states, counts), 10, 20)
        self.assertEqual(row["state_boundary_queries"], [1, 6])
        self.assertEqual(row["state_counts"], dict(waiting=0, ready=1, running=1, standby=1, failed=1, other=0))
        self.assertEqual([s["sample"] for s in row["interior_state_samples"]], [2, 3, 4, 5])
        for field in ("dispatch", "cycles"):
            self.assertEqual(row[field]["failed_pairs"], 2)
            self.assertEqual(row[field]["interior_samples"], 4)
        self.assertEqual(row["dispatch"]["switch_increases"],
                         [dict(first_sample=4, start_offset_us=5, end_offset_us=7, added_switches=3)])
        self.assertEqual(row["cycles"]["cycle_increases"][0]["added_cycles"], 3)
        for low, high in ((12, 12), (12, 16), (14, 17)):
            empty = M["progress_interval"]((counts, states, ([], [])), low, high)
            self.assertEqual(empty["cycles"]["observation"], "unmeasured")
            self.assertEqual(empty["dispatch"]["interior_samples"], 0)
            self.assertEqual(empty["dispatch"]["observation"], "unmeasured")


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


class NativeReleaseChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if UNLOCK is None and RESUME is None:
            raise unittest.SkipTest("supply --unlock and --resume for native release recordings")
        if not UNLOCK or not RESUME:
            raise ValueError("both release modes required")
        cls.cases = []
        for group, mode in ((UNLOCK, M["UNLOCK"]), (RESUME, M["RESUME"])):
            raw = C["read_bytes"](Path(group[0]), C["MAX_BYTES"])
            if C["sha"](raw) != C["pin"](group[1]):
                raise ValueError("wrong release input digest")
            data = json.loads(raw.decode("utf-8-sig"))
            if data["mode"] != mode:
                raise ValueError("unexpected release mode")
            cls.cases.append(data)

    def test_cli_mixed_modes_and_release_partition(self):
        args = [sys.executable, "-I", "-B", str(TOOL), "--input", *UNLOCK, "--input", *RESUME]
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.pressure_wakes.v2")
        for data, row in zip(self.cases, result["wake_recordings"], strict=True):
            sampled = data["mode"] == M["RESUME"]
            self.assertEqual("consumer_probe" in row, sampled)
            trial = data["runs"][1]
            if sampled:
                self.assertEqual(row["consumer_probe"]["cycle_attempts"], len(trial["consumer_cycle_profile"]["samples"]))
            active = [c for w in trial["idle_windows"] for c in w["wait_requests"] if c["wake"] != "expired"]
            for item, observed in zip(active, row["gate_observations"], strict=True):
                hand = item.get("notice_handoff", {})
                seen = hand.get("observed_at_wake", False)
                gate = item["wait_gate"]
                eligible = item["reason"] == "end" or (seen and not gate["posted_at_entry"])
                self.assertEqual("resume_window" in observed, eligible)
                if eligible:
                    window = observed["resume_window"]
                    self.assertEqual("consumer_progress" in window, sampled)
                    excess = sum(p["end_offset_us"] - p["start_offset_us"] for p in window["writer_excess_intervals"])
                    self.assertEqual(excess, window["writer_excess_overlap_us"])
                if seen:
                    start = int(hand["first_post"]["notify_us"])
                    self.assertEqual(sum(p["duration_us"] for p in observed["notify_parts"].values()),
                                     int(hand["wake_us"]) - start)
                    if eligible:
                        self.assertEqual(window["duration_us"],
                                         observed["notify_parts"]["released_to_wake"]["duration_us"])

    def test_reject_misplaced_probes_and_mislabeled_modes(self):
        for bad in ("missing", "version", "downgrade", "unsampled", "missing_states", "misplaced", "clock", "disabled"):
            data = deepcopy(self.cases[1])
            trial = data["runs"][1]
            gate = next(c["wait_gate"] for w in trial["idle_windows"] for c in w["wait_requests"] if "wait_gate" in c)
            if bad == "missing":
                del gate["gate_released_us"]
            elif bad == "version":
                data["schema"] = "kn.pressure_wakes_test.v1"
            elif bad == "downgrade":
                data.update(schema="kn.pressure_wakes_test.v1", mode=M["PROFILE"])
            elif bad == "unsampled":
                data["mode"] = M["UNLOCK"]
            elif bad == "missing_states":
                del trial["consumer_state_profile"]
            elif bad == "misplaced":
                data["runs"][0]["consumer_cycle_profile"] = trial.pop("consumer_cycle_profile")
            elif bad == "clock":
                trial["consumer_cycle_profile"]["interval_ms"] = "6"
            else:
                trial["consumer_dispatch_profile"]["dispatch_readings"].append({})
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())

    def test_unavailable_observer_has_no_inferred_samples(self):
        data = deepcopy(self.cases[1])
        trial = data["runs"][1]
        trial["consumer_cycle_profile"].update(open_win32="5", close_win32=None, capacity_reached=False, samples=[])
        trial["consumer_state_profile"]["state_readings"] = []
        trial["consumer_dispatch_profile"]["dispatch_readings"] = []
        trial["last_record_dispatch"].update(enable_win32="5", disable_win32=None, samples=[])
        row = M["analyze"](C["encoded"](data), set())
        probe = row["consumer_probe"]
        self.assertEqual((probe["open_win32"], probe["enable_win32"], probe["cycle_attempts"]), (5, 5, 0))
        for gate in row["gate_observations"]:
            if "resume_window" in gate:
                progress = gate["resume_window"]["consumer_progress"]
                self.assertEqual(progress["cycles"]["observation"], "unmeasured")
                self.assertEqual(progress["dispatch"]["observation"], "unmeasured")
                self.assertFalse(progress["interior_state_samples"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--unlock", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--resume", nargs=2, metavar=("RECORDING", "SHA256"))
    args = parser.parse_args()
    SAVED, UNLOCK, RESUME = args.input, args.unlock, args.resume
    unittest.main(argv=[sys.argv[0]], verbosity=2)
