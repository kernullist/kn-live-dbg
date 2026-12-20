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
SAVED = UNLOCK = RESUME = COUNTERS = PRIORITY = None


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


class CounterChecks(unittest.TestCase):
    def test_gap_excludes_queries_failures_and_edges(self):
        rows = [(10, 11, 0), (12, 13, 1), (18, 19, 1), (21, 22, None), (26, 28, 3), (30, 31, 4), (32, 35, 4)]
        index = (rows, [x[0] for x in rows])
        data = M["counter_interval"](index, 10, 35, True)
        self.assertEqual((data["interior_samples"], data["unchanged_pairs"], data["failed_pairs"]), (5, 1, 2))
        self.assertEqual(data["paired_span_us"], 7)
        self.assertEqual(data["unchanged_span_us"], 5)
        self.assertEqual(data["longest_unpaired_us"], 10)
        self.assertEqual(data["cycle_increases"],
                         [dict(first_sample=5, start_offset_us=16, end_offset_us=21, added_cycles=1)])
        self.assertNotIn("paired_span_us", M["counter_interval"](index, 10, 35, False))

    def test_silence_is_unmeasured(self):
        for index in (([], []), ([(16, 17, 10)], [16]), ([(15, 16, None), (18, 19, 2)], [15, 18])):
            for high in (10, 20):
                data = M["counter_interval"](index, 10, high, True)
                self.assertEqual(data["observation"], "unmeasured")
                self.assertEqual((data["paired_span_us"], data["longest_unpaired_us"]), (0, high - 10))

    def test_timeout_basis_and_relock_do_not_extend_a_wait(self):
        for reason in ("notice", "due"):
            item = dict(call(False, None), deadline_us="15", reason=reason)
            self.assertIsNone(M["progress_window"](item, sample(), False))
            self.assertEqual(M["progress_window"](item, sample(), False, True), (reason + "_deadline", 15, 20))
            item.update(deadline_us="11")
            self.assertEqual(M["progress_window"](item, sample(), False, True), (reason + "_deadline", 12, 20))
            item.update(wake="writer")
            self.assertIsNone(M["progress_window"](item, sample(), False, True))

    def test_wait_after_dispatch_until_next_cycle_or_stop(self):
        rows = [(1, 2, 1), (5008, 5009, 1)]
        switches = [(3, 4, 2, 0), (5010, 5011, 2, 0)]
        waits = [dict(start_us="5", return_us="5005", stopped=False),
                 dict(start_us="5011", return_us="5500", stopped=True)]

        def check(values):
            return M["counter_timing"](dict(consumer_counter_waits=values), rows, switches, 5500, 5510)
        self.assertEqual(check(waits), waits)
        for i, fault in ((0, dict(start_us="3")), (0, dict(return_us="5004")), (0, dict(return_us="5010")),
                         (0, dict(stopped=True)), (1, dict(stopped=1)), (1, dict(return_us="5499")),
                         (1, dict(return_us="5511")), (1, dict(extra=False))):
            changed = deepcopy(waits)
            changed[i].update(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                check(changed)
        for bad in ([], [waits[0], None], waits + [None]):
            with self.assertRaises(ValueError):
                check(bad)

    def test_elapsed_sampler_phases_clip_at_each_boundary(self):
        cycles = [(1, 2, 1), (7010, 7011, 2)]
        states = [(3, 6, 1), (7013, 7014, 5)]
        tails = [(6, 7, 1), (7014, 7015, 1)]
        waits = [dict(start_us="10", return_us="7000", stopped=False),
                 dict(start_us="7016", return_us="8000", stopped=True)]
        schedule = M["sampler_schedule"](0, 8010, cycles, states, tails, waits)
        elapsed = M["sampler_elapsed"]
        self.assertEqual(elapsed(schedule, 3, 3), {})
        self.assertEqual(elapsed(schedule, 1, 7), dict(counter_batch=3, state_query=3))
        self.assertEqual(elapsed(schedule, 5000, 7011),
                         dict(sampler_period=10, past_sampler_period=1990, to_next_attempt=10, counter_batch=1))
        self.assertEqual(elapsed(schedule, 7016, 8001), dict(stop_wait=984, observer_close=1))
        with self.assertRaises(ValueError):
            elapsed(schedule, 0, 8011)

    def test_empty_and_capped_sampler_report_missing_time(self):
        empty = M["sampler_schedule"](0, 20, [], None, [], [])
        self.assertEqual(M["sampler_elapsed"](empty, 1, 19), dict(no_counter_samples=18))
        last = [(8, 10, 12)]
        tail = M["sampler_schedule"](0, 40, last, None, last, [None])
        self.assertEqual(M["sampler_elapsed"](tail, 0, 30), dict(before_first_sample=8, counter_batch=2,
                                                                 after_capacity=20))

    def test_capacity_has_no_stop_wait(self):
        rows = [(6000 * i, 6000 * i + 1, i) for i in range(8192)]
        waits = [dict(start_us=str(end), return_us=str(end + 5000), stopped=False) for _, end, _ in rows[:-1]]
        trial = dict(consumer_counter_waits=waits + [None])
        end = rows[-1][1]
        M["counter_timing"](trial, rows, [], end, end)
        trial["consumer_counter_waits"][-1] = dict(start_us=str(end), return_us=str(end), stopped=True)
        with self.assertRaises(ValueError):
            M["counter_timing"](trial, rows, [], end, end)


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


class NativeCounterChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if COUNTERS is None:
            raise unittest.SkipTest("supply --counters for the native counter recording")
        raw = C["read_bytes"](Path(COUNTERS[0]), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](COUNTERS[1]):
            raise ValueError("wrong counters digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))
        if cls.data["mode"] != M["COUNTERS"]:
            raise ValueError("expected a counter recording")

    def test_counter_coverage_cli(self):
        args = [sys.executable, "-I", "-B", str(TOOL), "--counter-coverage", "--input", *COUNTERS]
        if RESUME:
            args.extend(["--input", *RESUME])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.pressure_wakes.v3")
        for i, row in enumerate(result["wake_recordings"]):
            self.assertIs(row["counter_coverage"], True)
            probe = row["consumer_probe"]
            self.assertEqual("state_counts" in probe, i == 1)
            self.assertEqual(probe["counter_attempt_us"]["samples"], probe["cycle_attempts"])
            self.assertEqual(probe["sampler_overrun_us"]["samples"], max(0, probe["cycle_attempts"] - 1))
            for gate in row["gate_observations"]:
                if "resume_window" not in gate:
                    continue
                window = gate["resume_window"]
                for interval in [window, *window["writer_excess_intervals"]]:
                    progress = interval["consumer_progress"]
                    self.assertEqual("state_counts" in progress, i == 1)
                    self.assertEqual(sum(progress["sampler_elapsed_us"].values()), progress["cycles"]["duration_us"])
                    for name in ("cycles", "dispatch"):
                        counter = progress[name]
                        self.assertLessEqual(counter["unchanged_span_us"], counter["paired_span_us"])
                        self.assertLessEqual(counter["longest_unpaired_us"] + counter["paired_span_us"],
                                             counter["duration_us"])

    def test_reject_unsampled_coverage(self):
        if not UNLOCK:
            self.skipTest("supply --unlock for unsampled guard")
        args = [sys.executable, "-I", "-B", str(TOOL), "--counter-coverage", "--input", *UNLOCK]
        result = subprocess.run(args, capture_output=True, timeout=180)
        self.assertEqual((result.returncode, result.stdout), (1, b""))

    def test_no_counter_handle(self):
        data = deepcopy(self.data)
        trial = data["runs"][1]
        trial["consumer_cycle_profile"].update(open_win32="5", close_win32=None, samples=[], capacity_reached=False)
        trial["consumer_dispatch_profile"]["dispatch_readings"] = []
        trial["consumer_counter_waits"] = []
        row = M["analyze"](C["encoded"](data), set())
        self.assertTrue(row["counter_coverage"])
        self.assertEqual(row["consumer_probe"]["open_win32"], 5)
        self.assertEqual(row["consumer_probe"]["counter_attempt_us"]["samples"], 0)
        self.assertNotIn("state_counts", row["consumer_probe"])

    def test_disabled_dispatch_preserves_cycle_observation(self):
        data = deepcopy(self.data)
        trial = data["runs"][1]
        trial["last_record_dispatch"].update(enable_win32="5", disable_win32=None, samples=[])
        trial["consumer_dispatch_profile"]["dispatch_readings"] = []
        row = M["analyze"](C["encoded"](data), set())
        probe = row["consumer_probe"]
        self.assertEqual((probe["enable_win32"], probe["dispatch_attempts"]), (5, 0))
        self.assertEqual(probe["cycle_attempts"], len(trial["consumer_cycle_profile"]["samples"]))
        for gate in row["gate_observations"]:
            if "resume_window" in gate:
                info = gate["resume_window"]["consumer_progress"]["dispatch"]
                self.assertEqual((info["observation"], info["paired_span_us"]), ("unmeasured", 0))

    def test_reject_mixed_or_misplaced_sampler_data(self):
        for bad in ("state", "missing", "misplaced", "wait_count", "downgrade", "mode", "period", "switch"):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            if bad == "state":
                trial["consumer_state_profile"] = {}
            elif bad == "missing":
                del trial["consumer_counter_waits"]
            elif bad == "misplaced":
                data["runs"][0]["consumer_counter_waits"] = trial.pop("consumer_counter_waits")
            elif bad == "wait_count":
                trial["consumer_counter_waits"].append(None)
            elif bad == "downgrade":
                data["schema"] = "kn.pressure_wakes_test.v2"
            elif bad == "mode":
                data.update(schema="kn.pressure_wakes_test.v2", mode=M["RESUME"])
            elif bad == "period":
                trial["consumer_cycle_profile"]["interval_ms"] = "1"
            else:
                trial["consumer_dispatch_profile"]["dispatch_readings"].append({})
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


class PriorityChecks(unittest.TestCase):
    def setUp(self):
        def row(mode, value):
            limits = M["LIMITS"]
            maxima = {k: v + value for k, v in limits.items()}
            maxima["writer_wait_us"] = None
            times = dict(long=dict(lower=16 + value, upper=20 + value), short=dict(lower=9, upper=12))
            return dict(mode=mode, pressure_maxima=maxima, consumer_priority=dict(request_close_bounds_us=times),
                        exceeded=[k for k, v in maxima.items() if v and v > limits[k]])

        self.rows = [row(M["NORMAL"], 2), row(M["ABOVE"], 0), row(M["ABOVE"], 8), row(M["NORMAL"], 0)]
        self.order = [(1, 2), (3, 4), (5, 6), (7, 8)]

    def test_priority_pair_bounds_and_limits(self):
        report = M["priority_comparison"](self.rows, self.order)
        a, b = report["priority_pairs"]
        self.assertEqual([(x["above_recording"], x["normal_recording"]) for x in (a, b)], [(2, 1), (3, 4)])
        self.assertIsNone(b["priority_delta"]["writer_wait_us"])
        self.assertEqual(a["priority_delta"]["poll_gap_us"], -2)
        self.assertEqual(a["request_close_delta_us"]["long"], dict(lower=-6, upper=2))
        self.assertEqual(b["request_close_delta_us"]["long"], dict(lower=4, upper=12))
        self.assertEqual(b["request_close_delta_us"]["short"], dict(lower=-3, upper=3))
        self.assertEqual(report["priority_limits"]["writer_wait_us"]["neither"], 2)
        self.assertEqual(report["priority_limits"]["run_wait_us"], dict(normal_only=1, above_only=1, both=0, neither=0))
        self.rows[1] = self.rows[2]
        self.assertEqual(M["priority_comparison"](self.rows, self.order)["priority_limits"]["run_wait_us"]["both"], 1)

    def test_require_complete_ordered_priority_blocks(self):
        rows, order = self.rows, self.order
        for batch, spans in (([], []), (rows[:2], order[:2]), (rows, []), (rows[1:] + rows[:1], order),
                             (rows, order[::-1]), (rows, [(1, 3)] + order[1:]),
                             (rows * 9, [(i, i) for i in range(36)])):
            with self.assertRaises((ValueError, AssertionError)):
                M["priority_comparison"](batch, spans)

    def test_priority_clock_bounds_and_ties(self):
        trial = dict(consumer_activities=[
            dict(task=name, begin_us=str(i), end_us=str(i + 1), after_drains="0")
            for i, name in enumerate(["poll", "writer_start", "poll", "poll", "worker_join", "writer_join"])],
            analysis_turns=[dict(end_us="3")])
        stores = dict(capture_stop_begin_us="4")
        stamp = dict(process_class="normal", level_before="0", level_applied="1", level_at_return="1", level_restored="0",
                     priority_apply_begin_us="2", priority_apply_end_us="2",
                     priority_restore_begin_us="4", priority_restore_end_us="4")
        report = dict(request_fairness=dict(requests=[dict(from_admission_us=dict(last_close={}))] * 2))
        profile = M["priority_profile"](trial, M["ABOVE"], stores, stamp, report, [2, 3, 3, 4], None)
        self.assertEqual((profile["retained_before_turn_end"], profile["retained_through_turn_end"]), (1, 3))
        self.assertEqual(profile["first_to_last_poll_us"], 2)
        for field, bad in (("priority_apply_begin_us", "1"), ("priority_apply_end_us", "3"),
                           ("priority_restore_begin_us", "3"), ("priority_restore_end_us", "5"),
                           ("level_before", 0), ("level_restored", "1"), ("level_applied", "01"),
                           ("level_at_return", "0"), ("process_class", "high"), ("unexpected", "0")):
            with self.subTest(field=field), self.assertRaises((ValueError, AssertionError)):
                M["priority_profile"](trial, M["ABOVE"], stores, dict(stamp, **{field: bad}), report, [], None)


class NativePriorityChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if PRIORITY is None:
            raise unittest.SkipTest("supply four --priority recordings in ABBA order")
        if len(PRIORITY) != 4:
            raise ValueError("expected one priority block")
        raw = C["read_bytes"](Path(PRIORITY[0][0]), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](PRIORITY[0][1]):
            raise ValueError("wrong priority digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_native_priority_comparison(self):
        args = [sys.executable, "-I", "-B", str(TOOL), "--compare-priority"]
        for item in PRIORITY:
            args.extend(["--input", *item])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.pressure_wakes.v4")
        self.assertEqual(len(result["priority_comparison"]["priority_pairs"]), 2)
        for row, target in zip(result["wake_recordings"], (0, 1, 1, 0)):
            self.assertEqual(row["consumer_priority"]["level_applied"], target)
            self.assertNotIn("consumer_probe", row)
            self.assertNotIn("counter_coverage", row)

    def test_reject_unverified_or_misplaced_priority(self):
        for bad in ("missing", "misplaced", "nested", "relabel", "downgrade", "counters", "coverage"):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            if bad == "missing":
                del trial["consumer_priority"]
            elif bad == "misplaced":
                data["runs"][0]["consumer_priority"] = trial.pop("consumer_priority")
            elif bad == "nested":
                data["runs"][0]["extra"] = dict(level_before="0")
            elif bad == "relabel":
                data["mode"] = M["ABOVE"]
            elif bad == "downgrade":
                data.update(mode=M["UNLOCK"], schema="kn.pressure_wakes_test.v2")
            elif bad == "counters":
                trial["consumer_counter_waits"] = []
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set(), coverage=bad == "coverage")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--unlock", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--resume", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--counters", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--priority", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    args = parser.parse_args()
    PRIORITY = args.priority
    COUNTERS = args.counters
    SAVED, UNLOCK, RESUME = args.input, args.unlock, args.resume
    unittest.main(argv=[sys.argv[0]], verbosity=2)
