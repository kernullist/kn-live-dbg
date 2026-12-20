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
