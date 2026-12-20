"""Offline controls for workload accounting and the Windows roster command."""
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "replay-hunt-workloads.py"
CLI = [sys.executable, "-I", "-B", SCRIPT]
API = runpy.run_path(str(SCRIPT))
encoded, sha = API["encoded"], API["sha"]
paired, clr = API["paired_coverage"], API["clr_coverage"]
A, B, C = "1" * 64, "2" * 64, "3" * 64


def hunt(exposure=20, investigations=1):
    return dict(rounds=2, exposure_100ns=exposure, investigations=investigations, complete=True)


def costs():
    arms = [dict(pair=n, arm=arm, qualified=n == 1 or arm == "observe",
                 hunt=hunt() if arm == "observe" else None) for n in (1, 2) for arm in ("idle", "observe")]
    return dict(registered_pairs=2, matched_pairs=1, arms=arms, complete=False, completed_scans=4,
                published_hunts=2, published_investigations=2,
                hunt_totals=dict(rounds=4, exposure_100ns=40, investigations=2),
                incidents_per_observed_client_hour=dict(numerator="72000000000", denominator="40", value=1800000000.0),
                pairs=[dict(pair=1, observed_minus_baseline=dict(cpu=5, reads=None)),
                       dict(pair=2, observed_minus_baseline=None)],
                delta_summary=dict(cpu=dict(pairs=1, median=5), reads=dict(pairs=0, median=None)))


class CoverageTests(unittest.TestCase):
    def test_observed_arm_survives_unmatched_baseline(self):
        data = costs()
        result = paired("defender", dict(pairs=2), data, [(n, a) for n in (1, 2) for a in ("idle", "observe")])
        self.assertEqual(result["observed_role"], "scan_client")
        self.assertEqual(result["unmatched_pair_numbers"], [2])
        self.assertEqual(result["paired_cost_changes"]["reads"], dict(pairs=0, median=None))
        self.assertEqual(result["eligible_observation"]["rounds"], 4)
        self.assertEqual(result["investigations_per_eligible_hour"]["denominator"], "40")

    def test_inconsistent_costs_or_population(self):
        for field in ("complete", "matched_pairs", "published_hunts", "published_investigations",
                      "hunt_totals", "incidents_per_observed_client_hour", "delta_summary", "arms"):
            data = costs()
            if field == "delta_summary":
                data[field]["reads"]["pairs"] = 1
            elif field == "arms":
                data[field].reverse()
            else:
                data[field] = True
            with self.subTest(field=field), self.assertRaises((ValueError, TypeError)):
                paired("defender", dict(pairs=2), data, [(n, a) for n in (1, 2) for a in ("idle", "observe")])

    def test_unmatched_rotation_retains_publication(self):
        data = dict(registered_pairs=1, matched_pairs=0, complete=False,
                    arms=[dict(pair=1, arm="idle", qualified=True, hunt=None),
                          dict(pair=1, arm="observe", qualified=False, hunt=hunt(), unassigned_rounds=1,
                               intervals=[dict(ordinal=1, rounds=1), dict(ordinal=2, rounds=0)])],
                    pairs=[dict(pair=1, game_cost_delta=None, intervals=[])],
                    hunt_totals=dict(rounds=0, exposure_100ns=0, investigations=0), game_cost_summary={},
                    median_elapsed_delta_ns=None, registered_frame_comparisons=2,
                    matched_submission_intervals=0, matched_display_sync_intervals=0)
        result = paired("rotation", dict(pairs=1, intervals=2, window_ms=500), data, [(1, "idle"), (1, "observe")])
        self.assertEqual(result["rotation_observations"][0]["no_scan_ordinals"], [2])
        self.assertEqual(result["published_observation"]["investigations"], 1)
        self.assertIsNone(result["eligible_observation"])
        self.assertIsNone(result["investigations_per_eligible_hour"])

    def test_registered_graphics_cannot_disappear(self):
        plan = dict(pairs=1, intervals=2, window_ms=500)
        data = dict(registered_pairs=1, matched_pairs=1, complete=True, arms=[
            dict(pair=1, arm="idle", qualified=True, hunt=None),
            dict(pair=1, arm="observe", qualified=True, hunt=hunt(), unassigned_rounds=0,
                 intervals=[dict(ordinal=1, rounds=1), dict(ordinal=2, rounds=1)])],
            pairs=[dict(pair=1, game_cost_delta=dict(cpu=2), intervals=[])],
            hunt_totals=dict(rounds=2, exposure_100ns=20, investigations=1), game_cost_summary={},
            median_elapsed_delta_ns=[2, 3], registered_frame_comparisons=0,
            matched_submission_intervals=0, matched_display_sync_intervals=0)
        with self.assertRaises(ValueError):
            paired("rotation", plan, data, [(1, "idle"), (1, "observe")])

    def test_display_is_independent(self):
        data = dict(registered_pairs=1, matched_submission_pairs=1, matched_display_sync_pairs=0, complete=False,
                    arms=[dict(pair=1, arm=a, submission=dict(samples=1), hunt=hunt() if a == "observe" else None)
                          for a in ("observe", "idle")],
                    pairs=[dict(pair=1, submission=dict(median_ms=0.2), display_sync=None)])
        result = paired("frames", dict(pairs=1), data, [(1, "observe"), (1, "idle")])
        self.assertEqual((result["compared_submission"], result["compared_display_sync"]), (1, 0))
        data["complete"] = True
        with self.assertRaises(ValueError):
            paired("frames", dict(pairs=1), data, [(1, "observe"), (1, "idle")])

    def test_clr_controls_and_position_counts(self):
        rows = [dict(serial=n, request_position=s, declaration_position=s, state="paired")
                for n, s in enumerate(("before", "inside", "after"), 1)]
        plan = dict(run="r", requests=rows, etl_sha256=A, hunt_sha256=B, provider_requested=True)
        data = dict(**plan, study_run="r", states=dict(paired=3), paired_before=1, paired_after=1, paired_inside=1,
                    registered_requests=3, native_qpc_available=True, trace_read_complete=True,
                    complete=True, observed_process_100ns="17", image_rounds=3, image_path_investigations=4)
        result = clr(plan, data)
        self.assertEqual(result["clr_observation"], dict(rounds=3, exposure_100ns=17, investigations=4))
        for name, wrong in (("native_qpc_available", False), ("trace_read_complete", False),
                            ("paired_inside", True), ("registered_requests", 4), ("study_run", "b"), ("etl_sha256", C)):
            with self.subTest(name=name), self.assertRaises(ValueError):
                clr(plan, {**data, name: wrong})
        rows[0]["request_position"] = "inside"
        with self.assertRaises(ValueError):
            clr(plan, data)
        self.assertFalse(clr(plan, dict(data, complete=False))["controls_bracket_hunt"])

    def test_order_coverage_and_reused_evidence(self):
        evaluate = API["evaluate"]
        entries = API["arguments"](["--defender", "d", A, "--game", "g", B, "--clr", "c", C, "reader"]).entries
        def verify(kind, pin, directory, programs, files, reader_costs):
            return "complete", {}, [kind, pin]
        with patch.dict(evaluate.__globals__, recheck=verify):
            full = evaluate(entries, None)
            self.assertTrue(full["complete"])
            self.assertFalse(evaluate(entries[1:], None)["complete"])
            self.assertNotEqual(full["workload_roster_sha256"], evaluate(entries[::-1], None)["workload_roster_sha256"])
        for collision in ([A, A], [A, B]):
            with patch.dict(evaluate.__globals__, recheck=lambda *args: ("complete", {}, collision)):
                with self.assertRaises(ValueError):
                    evaluate(entries, None)


class PairedClrTests(unittest.TestCase):
    pairs = API["clr_pairs"]
    summarize = staticmethod(API["paired_clr"])

    def sample(self, *, timed=True, late=False, outside=False, uncertain=False):
        version = self.pairs.TIMED if timed else self.pairs.LEGACY
        order = self.pairs.order(2)
        names = [f"{i:032x}" for i in range(1, 5)]
        plan = dict(schema=version.plan, pairs=2, rounds=2, per_gap=2, qpc_frequency="100", clr_pair_runs=names)
        arms = []
        for i, (pair, role) in enumerate(order):
            observed = role == "observe"
            missed = i == 0 and late
            gap = i == 2 and outside
            boundary = i == 3 and uncertain
            metrics = dict.fromkeys(self.pairs.METRICS, 7 if observed else 9)
            if timed:
                metrics.update(dict.fromkeys((name + "_ns" for name in self.pairs.WORKER_METRICS), 5 if observed else 4))
            trials = [dict(serial=s, gap=1, state="paired", between_scans=not (gap and s == 3) if observed else None,
                           clr_slot_outcome="late_response" if missed and s == 2 else "completed", **metrics) for s in (2, 3)]
            arm = dict(pair=pair, arm=role, run=names[i], registered_requests=4, controls=["paired"] * 2, states=dict(paired=4),
                       clr_timed_requests=trials, eligible=not (missed or gap or boundary), missed_clr_slots=[2] if missed else [],
                       outside_clr_gaps=([3] if gap else []) if observed else None)
            if timed:
                samples = [dict(serial=s, worker_state="request_boundary" if boundary and s == 4 else "confirmed")
                           for s in range(1, 5)]
                arm["clr_worker_timing"] = dict(qpc_frequency="100", samples=samples)
            if observed:
                arm.update(image_rounds=2, observed_process_100ns=str(100 * pair), image_path_investigations=pair,
                           clr_observation_complete=True)
            arms.append(arm)
        return plan, self.pairs.summarize(plan, arms, A, B), order

    def test_counts_baselines_without_multiplying_exposure(self):
        plan, report, order = self.sample(late=True)
        result = self.summarize(plan, report, order)
        self.assertEqual((result["registered_requests"], result["scheduled_clr_requests"], result["clr_control_requests"]),
                         (16, 8, 8))
        self.assertEqual(result["request_states"], {"paired": 16})
        self.assertEqual(result["clr_slot_outcomes"], dict(completed=7, late_response=1))
        self.assertEqual(result["clr_worker_states"], dict(confirmed=16))
        self.assertEqual(result["eligible_observation"], dict(hunts=2, rounds=4, investigations=3, exposure_100ns=300))
        self.assertEqual(result["matched_clr_observation"], dict(hunts=1, rounds=2, investigations=2, exposure_100ns=200))
        self.assertEqual(result["unmatched_pair_numbers"], [1])
        self.assertEqual((result["matched_clr_comparisons"], result["registered_clr_comparisons"]), (2, 4))
        self.assertIsNone(result["clr_pair_summaries"][0]["clr_pair_metrics"])
        metrics = result["clr_pair_summaries"][1]["clr_pair_metrics"]
        self.assertEqual(metrics["request_ns"]["delta"]["p50"], -2)
        self.assertEqual(metrics["to_controller_ns"]["delta"]["maximum"], 1)

    def test_no_match_preserves_observed_arm_and_worker_control_failure(self):
        none = self.summarize(*self.sample(late=True, outside=True))
        self.assertEqual(none["matched_pairs"], 0)
        self.assertIsNone(none["matched_clr_observation"])
        self.assertEqual(none["clr_outside_scan_gaps"], 1)
        self.assertEqual(none["published_observation"]["hunts"], 2)
        self.assertEqual(none["eligible_observation"]["hunts"], 1)
        uncertain = self.summarize(*self.sample(uncertain=True))
        self.assertEqual(uncertain["clr_worker_states"], dict(confirmed=15, request_boundary=1))
        self.assertEqual(uncertain["unmatched_pair_numbers"], [2])
        earlier = self.summarize(*self.sample(timed=False))
        self.assertIsNone(earlier["clr_worker_states"])
        self.assertTrue(all(r["clr_worker_states"] is None for r in earlier["clr_run_coverage"]))
        self.assertEqual(earlier["matched_clr_comparisons"], 4)

    def test_reject_inconsistent_summary_and_mixed_formats(self):
        for key, value in (("registered_pairs", 3), ("matched_clr_comparisons", 3),
                           ("registered_clr_comparisons", 8), ("matched_pairs", 1), ("complete", False)):
            plan, data, order = self.sample()
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.summarize(plan, dict(data, **{key: value}), order)
        for field, value in (("eligible", 1), ("run", "wrong"), ("controls", ["paired"]),
                             ("missed_clr_slots", [2]), ("outside_clr_gaps", [2]),
                             ("states", dict(paired=3)), ("clr_observation_complete", False)):
            plan, data, order = self.sample()
            data["arms"][1][field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.summarize(plan, data, order)
        plan, data, order = self.sample()
        data["pairs"][1]["clr_request_deltas"][1]["request_ns"] = 2
        with self.assertRaisesRegex(ValueError, "signed CLR differences"):
            self.summarize(plan, data, order)
        plan, data, order = self.sample()
        del data["arms"][1]["clr_worker_timing"]
        with self.assertRaisesRegex(ValueError, "mixed CLR"):
            self.summarize(plan, data, order)
        plan, data, order = self.sample(late=True)
        data["pairs"][0]["clr_pair_metrics"] = data["pairs"][1]["clr_pair_metrics"]
        with self.assertRaisesRegex(ValueError, "unqualified"):
            self.summarize(plan, data, order)


class ReaderCostTests(unittest.TestCase):
    costs = API["costs"]

    @staticmethod
    def samples(matched=(True, True, False, True), pause=1):
        rounds = []
        for i, target in enumerate(matched):
            start = 100 + i * 10025
            rounds.append(dict(before_fence_100ns=str(start + 20),
                               observation_window=dict(begin_100ns=str(start), begin_tick_100ns="1", end_tick_100ns="1"),
                               targets=[dict(source_generation_matches=target)]))
        return dict(begin_100ns="90", pause_ms=pause, planned_rounds=len(matched), rounds=rounds, scope="hunt_image_path",
                    birth_clock="recorded", targets=[dict(observed_rounds=sum(matched))])

    @staticmethod
    def process(pid=10):
        return dict(pid=pid, created_100ns="10", exited_100ns="300", user_100ns="7", kernel_100ns="9",
                    io=None, peak_working_set_bytes="128")

    def test_target_and_timing_denominators(self):
        source = self.samples()
        plan = dict(pairs=1, rounds=4, pause_ms=1)
        sample = self.costs.sampling(source, plan, 3)
        self.assertEqual((sample["timed_scans"], sample["recorded_scans"], sample["target_matches"]), (4, 4, 3))
        self.assertEqual(sample["scan_window_sum_100ns"], 80)
        report = self.costs.summarize(plan, [dict(pair=1, eligible=False, terminal_counters=None, native_sampling=sample)])
        self.assertEqual((report["registered_scan_gaps"], report["timed_scan_gaps"], report["matched_scan_gaps"]), (3, 3, 1))
        self.assertEqual(report["longest_matched_gap"], dict(pair=1, after_round=1, gap_100ns=10005,
                                                            beyond_pause_100ns=5, both_targets_matched=True))
        for wrong in (True, 4):
            with self.assertRaises(ValueError):
                self.costs.sampling(source, plan, wrong)

    def test_no_gap_across_unknown_clock_or_unpublished_slots(self):
        source = self.samples((True, True, True))
        source["rounds"][1]["observation_window"]["begin_100ns"] = "0"
        plan = dict(pairs=3, rounds=3, pause_ms=1)
        timed = self.costs.sampling(source, plan, 3)
        self.assertEqual(timed["timed_scans"], 2)
        self.assertEqual(timed["consecutive_scan_gaps"], [])
        slots = [dict(pair=n, terminal_counters=None, eligible=False, native_sampling=sample)
                 for n, sample in enumerate((timed, None, timed), 1)]
        report = self.costs.summarize(plan, slots)
        self.assertEqual((report["registered_scans"], report["recorded_scans"], report["timed_scans"]), (9, 6, 4))
        self.assertEqual(report["published_reader_slots"], 2)
        self.assertIsNone(report["longest_matched_gap"])
        self.assertIsNone(report["all_reader_costs"]["reader_metrics"]["cpu_100ns"]["total"])
        self.assertIsNone(self.costs.sampling({**source, "rounds": []}, plan, 0)["scan_window_sum_100ns"])

    def test_round_order_and_large_integer_clock(self):
        plan = dict(rounds=2, pause_ms=1)
        source = self.samples((True, True))
        for row in source["rounds"]:
            high = 1 << 60
            window = row["observation_window"]
            window["begin_100ns"] = str(int(window["begin_100ns"]) + high)
            row["before_fence_100ns"] = str(int(row["before_fence_100ns"]) + high)
        self.assertEqual(self.costs.sampling(source, plan, 2)["consecutive_scan_gaps"][0]["beyond_pause_100ns"], 5)
        source["rounds"][1]["observation_window"]["begin_100ns"] = str(high + 10119)
        with self.assertRaises(ValueError):
            self.costs.sampling(source, plan, 2)

    def test_partial_clr_keeps_recorded_and_matching_counts(self):
        plan = dict(rounds=3, pause_ms=1, reader_bounds=["23", "143"], hunt_sha256=A)
        with patch.object(self.costs, "read_original", return_value=encoded(self.samples((True, True, False)))):
            row = self.costs.clr_reader(plan, dict(image_rounds=3), None, HERE, set())
        self.assertEqual(row["clr_reader_bracket_100ns"], 120)
        self.assertIsNone(row["terminal_counters"])
        report = self.costs.summarize(plan, [row])
        self.assertEqual((report["target_matches"], report["recorded_scans"]), (2, 3))
        self.assertIsNone(report["eligible_reader_costs"])

    def test_clr_rechecks_reader_counters_and_generation(self):
        reader = dict(qpc=["150", "180"], exit_code=0, process=self.process())
        plan = dict(rounds=2, pause_ms=1, reader_bounds=["23", "10300"], hunt_sha256=A,
                    clr_reader=reader, qpc_frequency="3000000")
        counters = dict.fromkeys(("read_operations", "write_operations", "other_operations",
                                  "read_bytes", "written_bytes", "other_bytes"))
        counters.update(user_100ns=7, kernel_100ns=9, cpu_100ns=16, peak_working_set_bytes=128, reader_elapsed_ns=10000)
        data = dict(image_rounds=2, clr_reader_cost=counters)
        with patch.object(self.costs, "read_original", return_value=encoded(self.samples((True, True)))):
            seen = set()
            self.assertEqual(self.costs.clr_reader(plan, data, None, HERE, seen)["terminal_counters"], counters)
            with self.assertRaisesRegex(ValueError, "reused process generation"):
                self.costs.clr_reader(plan, data, None, HERE, seen)
            for key, value in (("cpu_100ns", 17), ("reader_elapsed_ns", 10001), ("read_bytes", 0)):
                wrong = dict(data, clr_reader_cost={**counters, key: value})
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "CLR reader counters"):
                    self.costs.clr_reader(plan, wrong, None, HERE, set())

    def test_paced_reader_timeout_and_counter_availability(self):
        plan = dict(pairs=2, rounds=2, pause_ms=1, qpc_hz="3000000")
        proc = self.process()
        arm = dict(state="exited", pair=1, arm="observe", reader=dict(state="timed_out", exit_code=9,
                   process=proc, qpc=["10", "110"]))
        result = dict(pair=1, submission=None, hunt=None)
        seen = set()
        row = self.costs.observed_reader("frames", plan, arm, result, None, HERE, seen)
        self.assertEqual(row["terminal_state"], "timed_out")
        self.assertIsNone(row["native_sampling"])
        self.assertEqual(row["terminal_counters"]["reader_elapsed_ns"], 33333)
        with self.assertRaises(ValueError):
            self.costs.observed_reader("frames", plan, arm, result, None, HERE, seen)
        with self.assertRaises(ValueError):
            self.costs.observed_reader("frames", plan, dict(arm, arm="idle"), result, None, HERE, set())
        second = dict(row["terminal_counters"], read_bytes=0, peak_working_set_bytes=124)
        report = self.costs.summarize(plan, [row, dict(row, terminal_counters=second, pair=2, eligible=True)])
        all_metrics = report["all_reader_costs"]["reader_metrics"]
        self.assertEqual(all_metrics["cpu_100ns"], dict(samples=2, total=32))
        self.assertEqual(all_metrics["peak_working_set_bytes"], dict(samples=2, maximum=128))
        self.assertEqual(all_metrics["read_bytes"], dict(samples=1, total=0))
        self.assertEqual(all_metrics["written_bytes"], dict(samples=0, total=None))
        self.assertEqual(report["eligible_reader_costs"]["reader_metrics"]["cpu_100ns"], dict(samples=1, total=16))

    def test_cost_mismatch_and_failure_before_terminal(self):
        plan = dict(qpc_hz="1000")
        arm = dict(state="exited", reader=dict(state="exited", exit_code=0, qpc=["1", "5"], process=self.process()))
        with self.assertRaises(ValueError):
            self.costs.terminal("game", plan, arm, dict(reader_cost={}), set())
        self.assertIsNone(self.costs.terminal("game", plan, dict(state="acquisition_error"),
                                              dict(hunt=None, reader_cost=None), set()))


@unittest.skipUnless(os.name == "nt", "Windows offline readers")
class CommandTests(unittest.TestCase):
    def run_cli(self, *args, code=1):
        result = subprocess.run([*CLI, *args], capture_output=True, timeout=45)
        self.assertEqual(result.returncode, code, result.stderr[:200])
        if code == 2:
            self.assertFalse(result.stdout)
            return
        self.assertFalse(result.stderr)
        return json.loads(result.stdout)

    def test_preserve_order_and_misses(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "study.json").write_bytes(b"{}")
            data = self.run_cli("--missing", "clr", A, "--defender", root / "gone", B, "--game", root, C)
            rows = data["workload_studies"]
            self.assertEqual([r["workload_status"] for r in rows], ["missing", "unavailable", "rejected"])
            self.assertFalse(data["complete"])
            self.assertTrue(all("workload_metrics" not in r for r in rows))
            self.assertNotIn(tmp, str(data))

    def test_reader_costs_missing_study(self):
        plain = self.run_cli("--missing", "clr", A)
        costs = self.run_cli("--reader-costs", "--missing", "clr", A)
        self.assertEqual(costs["schema"], "kn.hunt_workload_costs.v1")
        self.assertEqual(plain["schema"], "kn.hunt_workload_coverage.v1")
        self.assertEqual(plain, dict(costs, schema=plain["schema"]))
        self.assertNotIn("reader_costs", costs["workload_studies"][0])

    def test_paired_clr_registration_and_missing_inputs(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "study.json").write_bytes(b"{}")
            options = ("--missing", "clr-pairs", A, "--clr-pairs", root / "gone", B, "reader",
                       "--clr-pairs", root, C, "reader")
            plain = self.run_cli(*options)
            costs = self.run_cli("--reader-costs", *options)
            self.assertEqual(plain["schema"], "kn.hunt_workload_coverage.v2")
            self.assertEqual(costs["schema"], "kn.hunt_workload_costs.v2")
            self.assertEqual(plain, dict(costs, schema=plain["schema"]))
            self.assertEqual(plain["workload_counts"]["clr"], dict(requested=3, replayed=0, complete=0))
            rows = plain["workload_studies"]
            self.assertEqual([r["workload_status"] for r in rows], ["missing", "unavailable", "rejected"])
            self.assertTrue(all(r["workload_kind"] == "clr-pairs" and "workload_metrics" not in r for r in rows))
            self.run_cli("--missing", "clr", A, "--clr-pairs", root, A, "reader", code=2)
            self.run_cli("--clr-pairs", root, B, code=2)

    def test_paired_clr_output_collisions_before_parsing(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "08-baseline" / "arm.json"
            path.parent.mkdir()
            path.write_bytes(b"original")
            alias = root / "alias"
            os.link(path, alias)
            for sink, args in (("stdout", ["--clr-pairs", root, A, "reader", "--help"]),
                               ("stderr", ["--clr-pairs=" + tmp]), ("stdout", ["--clr", root, A, "reader", "--help"])):
                with self.subTest(sink=sink, flag=args[0]), alias.open("ab") as stream:
                    result = subprocess.run([*CLI, *args], timeout=30, **{sink: stream, "stdin": subprocess.DEVNULL})
                    self.assertEqual(result.returncode, 2)
                    self.assertEqual(path.read_bytes(), b"original")

    def test_bad_roster(self):
        for args in ([], ["--missing", "game", "F" * 64],
                     ["--missing", "other", C], ["--missing", "game", A, "--clr", "d", A, "e"],
                     ["--missing", "game", B, "--capture"], ["--game", "d", "bad"],
                     sum((["--missing", "game", f"{n:064x}"] for n in range(33)), [])):
            with self.subTest(count=len(args)):
                self.run_cli(*args, code=2)

    def test_registration_and_stale_result(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "study.json"
            (root / "replay.json").write_bytes(encoded(dict(schema="kn.hunt_game_cost_replay.v1", complete=True)))
            for study in (b'{"x":1,"x":2}', b'{"plan_sha256":"bad"}', b'[]', b"0" * (129 << 10)):
                path.write_bytes(study)
                result = self.run_cli("--game", root, sha(study))
                self.assertEqual(result["workload_studies"][0]["workload_status"], "rejected")

    def test_optional_capture_hash_and_required_replay_hash(self):
        read = API["read_original"]
        files = API["WindowsFiles"]()
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample"
            path.write_bytes(b"data")
            self.assertEqual(read(files, path, 4), b"data")
            self.assertEqual(read(files, path, 4, sha(b"data")), b"data")
            for invalid in (None, False, 0, "", A):
                with self.subTest(pin=invalid), self.assertRaises(ValueError):
                    read(files, path, 4, invalid)
            with self.assertRaises(ValueError):
                read(files, path, 3)

    def test_timedemo_log_layouts(self):
        read_logs = API["reader"]("game")["read_logs"]
        files = API["WindowsFiles"]()
        modern = ("game.stdout.log", "game.stderr.log", "reader.stderr.log")
        earlier = ("game.out", "game.err", "reader.err")
        payload = dict(zip(modern, (b"stdout", b"stderr", b"")))
        for names in (modern, earlier):
            with self.subTest(names=names), TemporaryDirectory() as tmp:
                root = Path(tmp)
                records = dict(zip(names, payload.values()))
                for name, data in records.items():
                    (root / name).write_bytes(data)
                pins = {k: sha(v) for k, v in records.items()}
                raw, layout = read_logs(files, root, pins, None)
                self.assertEqual(raw, payload)
                self.assertEqual(read_logs(files, root, pins, layout), (payload, layout))
                empty = root / "empty"
                empty.mkdir()
                self.assertEqual(read_logs(files, empty, {}, layout), ({}, layout))
                other = earlier if names == modern else modern
                (empty / other[0]).write_bytes(b"stdout")
                with self.assertRaisesRegex(ValueError, "mixed"):
                    read_logs(files, empty, {other[0]: sha(b"stdout")}, layout)
                with self.assertRaises(ValueError):
                    read_logs(files, root, {**pins, "../elsewhere": A}, None)
                for invalid in (None, A):
                    with self.subTest(pin=invalid), self.assertRaises(ValueError):
                        read_logs(files, root, {**pins, names[1]: invalid}, None)
                (root / other[0]).write_bytes(b"stdout")
                with self.assertRaisesRegex(ValueError, "membership"):
                    read_logs(files, root, pins, None)
                with self.assertRaisesRegex(ValueError, "mixed"):
                    read_logs(files, root, {**pins, other[0]: sha(b"stdout")}, None)

    def test_earlier_timedemo_output_aliases(self):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp) / "01-observe"
            folder.mkdir()
            for name in ("game.out", "game.err", "reader.err"):
                source = folder / name
                source.write_bytes(b"retained")
                alias = folder / ("copy-" + name)
                os.link(source, alias)
                for sink, args in (("stdout", [HERE / "measure-hunt-game-cost.py", "replay", "--directory", tmp, "--help"]),
                                   ("stderr", [SCRIPT, "--game=" + tmp])):
                    source.write_bytes(b"retained")
                    with self.subTest(name=name, sink=sink), alias.open("ab") as stream:
                        redirects = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        redirects[sink] = stream
                        child = subprocess.run([sys.executable, "-I", "-B", *args], **redirects, timeout=30)
                        self.assertEqual(child.returncode, 2)
                        self.assertFalse(child.stdout or child.stderr)
                        self.assertEqual(source.read_bytes(), b"retained")

    def test_implicit_alias_even_on_help(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "01-observe" / "hunt.json"
            path.parent.mkdir()
            path.write_bytes(b"original")
            alias = root / "link"
            os.link(path, alias)
            for sink, args in (("stdout", ["--game", root, A, "--help"]), ("stderr", ["--game=" + tmp])):
                with alias.open("ab") as stream:
                    result = subprocess.run([*CLI, *args], timeout=30, **{sink: stream, "stdin": subprocess.DEVNULL})
                self.assertEqual(result.returncode, 2)
                self.assertEqual(path.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
