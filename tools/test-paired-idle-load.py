"""Exercise the alternating pressure controller and optionally replay an intact saved series."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).resolve().with_name("paired_idle_load.py")
M = runpy.run_path(str(TOOL))
C = M["C"]
LIMITS = dict(poll_gap_us=15, page_to_read_us=25, writer_wait_us=10, shutdown_pops=3,
              run_wait_us=12, read_to_close_us=40)
SAVED = None


def row(slot, waits=(6, 6), closes=(0, 40)):
    values = dict(poll_gap_us=[15], page_to_read_us=[1, 17, 25], writer_wait_us=waits,
                  shutdown_pops=[3], run_wait_us=[sum(waits)], read_to_close_us=closes)
    return dict(slot=slot, side=M["side_at"](slot), pair=(slot + 1) // 2, outcome="observed",
                idle_measurements=values, pressure_totals=dict(run_wait_us=sum(waits), waiting_pages=len(waits)))


class VolumeSpace(unittest.TestCase):
    def test_decimal_bytes_and_missing_samples(self):
        parse = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))["page_volume_space"]
        maximum = str(2**64 - 1)
        sample = dict(caller_available_bytes="0", volume_free_bytes=maximum)
        capture = dict(schema="kn.page_volume_space.v1", before=sample, after=None)
        self.assertEqual(parse(capture), dict(before=dict(caller_available_bytes=0, volume_free_bytes=int(maximum)),
                                              after=None))
        self.assertEqual(parse(dict(capture, before=None)), dict(before=None, after=None))
        bad = [None, {}, dict(capture, path="extra"), dict(capture, schema="later"),
               dict(capture, before=dict(sample, directory="extra")), dict(capture, after=False),
               dict(capture, after=dict(caller_available_bytes="3", volume_free_bytes="2"))]
        for key in sample:
            for value in (0, False, None, "01", " 0", "-1", str(2**64)):
                bad.append(dict(capture, after=dict(sample, **{key: value})))
        for value in bad:
            with self.subTest(value=value), self.assertRaises(ValueError):
                parse(value)

    def test_optional_samples_cannot_turn_one_recording_into_two(self):
        data = dict(runs=[dict(name="pages"), dict(name="mixed", jobs=[1])])
        expected = C["sha"](json.dumps(data, sort_keys=True, separators=(",", ":")).encode())
        self.assertEqual(C["recording_identity"](data), expected)
        data["runs"][1]["page_volume_space"] = dict(schema="kn.page_volume_space.v1", before=None, after=None)
        self.assertEqual(C["recording_identity"](data), expected)
        self.assertIn("page_volume_space", data["runs"][1])
        data["runs"][1]["jobs"].append(2)
        self.assertNotEqual(C["recording_identity"](data), expected)

    def test_space_ranges_keep_both_sides_and_zero_separate(self):
        rows = [row(i) for i in range(1, 9)]
        plain = M["aggregate"](rows, LIMITS)
        self.assertNotIn("page_volume_ranges", plain["pressure_arms"]["baseline"])
        first = dict(caller_available_bytes=0, volume_free_bytes=10)
        second = dict(caller_available_bytes=15, volume_free_bytes=20)
        rows[0]["page_volume_space"] = dict(before=first, after=second)
        rows[3]["page_volume_space"] = dict(before=second, after=None)
        rows[4]["page_volume_space"] = dict(before=None, after=None)
        rows[1]["page_volume_space"] = dict(before=None, after=first)
        result = M["aggregate"](rows, LIMITS)
        self.assertEqual(result["verdict"], plain["verdict"])
        self.assertEqual(result["pressure_pairs"], plain["pressure_pairs"])
        baseline = result["pressure_arms"]["baseline"]["page_volume_ranges"]
        self.assertEqual((baseline["recordings"], baseline["both_samples"]), (3, 1))
        self.assertEqual(baseline["before"], dict(samples=2, caller_available_bytes=dict(minimum=0, maximum=15),
                                                   volume_free_bytes=dict(minimum=10, maximum=20)))
        self.assertEqual(baseline["after"]["samples"], 1)
        candidate = result["pressure_arms"]["candidate"]["page_volume_ranges"]
        self.assertEqual(candidate["both_samples"], 0)
        self.assertEqual(candidate["before"], dict(samples=0, caller_available_bytes=None, volume_free_bytes=None))
        self.assertEqual(candidate["after"]["caller_available_bytes"], dict(minimum=0, maximum=0))


class Recheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.load = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))

    def trace(self, trial, side):
        return self.load["recheck_trace"](self.load["SCHED"]["Oracle"](), trial, "pressure-recheck-" +
                                          ("direct" if side == "baseline" else "routed"))

    @staticmethod
    def trial(direct=False):
        waves, polls = [{}], []
        for i in range(1, 4):
            t = i * 100
            polls.append(dict(task="poll", begin_us=str(t), end_us=str(t + 30)))
            opened = dict(open_begin_us=str(t + 13), open_end_us=str(t + 14),
                          compared_us=str(t + 15), closed_us=str(t + 16))
            lookup = dict(lookup_begin_us=str(t + 10), lookup_end_us=str(t + 20),
                          prequeued=i == 3, cached_open=opened if direct or i == 3 else None)
            waves.append(dict(reference_recheck=lookup, handoff_no_budget=False,
                              metadata_apply=dict(apply_end_us=str(t + 5), slot_open=True if i == 3 else None),
                              content=dict(queued_us=str(t + (4 if i == 3 else 22 if direct else 12)),
                                           ready_us=str(t + (7 if i == 3 else 27))),
                              slot_checks=[dict(begin_us=str(t + 29))], compare_start_us=str(t + 35),
                              compare_end_us=str(t + 50)))
        return dict(preparation_waves=waves, consumer_activities=polls)

    def test_recheck_rejects_other_observers_and_missing_diagnostics(self):
        common = ("jobs sweeps reopened status segments replayed stop_before_us stop_after_us pop_handoff_schema "
                  "classification_schema drain_summary drain_batches consumer_activities pipeline_status_events")
        runs = [dict(dict.fromkeys(common.split()), name=name)
                for name in ("pages", "mixed", "capacity", "stop_in_page")]
        mixed = runs[1]
        mixed.update(dict.fromkeys(("analysis_report analysis_turns peer_ingested peer_dropped preparation_waves "
                                    "metadata_preparation content_preparation wait_handoff_schema idle_windows "
                                    "last_record_dispatch diagnostic_admissions content_handoff shutdown_queue").split()))
        mixed.update(idle_report=dict(schema="kn.analysis_idle.v4"), drain_summary=dict(schema="kn.diagnostic_drain.v3"))

        def check():
            self.load["recheck_trials"](self.load["SCHED"]["Oracle"](), runs)

        check()
        mixed["page_volume_space"] = {}
        check()
        for trial in runs:
            for key in ("consumer_dispatch_profile", "consumer_counter_waits", "page_pacing", "stop_stores"):
                with self.subTest(trial=trial["name"], key=key), patch.dict(trial, {key: {}}):
                    with self.assertRaises(AssertionError):
                        check()
        for key in ("diagnostic_admissions", "last_record_dispatch", "wait_handoff_schema", "content_handoff"):
            with self.subTest(missing=key), patch.dict(mixed):
                del mixed[key]
                with self.assertRaises(AssertionError):
                    check()
        for key in ("drain_summary", "idle_report"):
            with patch.dict(mixed[key], schema="older"), self.assertRaises(AssertionError):
                check()

    def test_lookup_on_both_sides_of_delivery(self):
        for direct, side in ((False, "candidate"), (True, "baseline")):
            trial = self.trial(direct)
            samples = self.trace(trial, side)
            self.assertEqual([s["deferred"] for s in samples], [not direct, not direct, False])
            self.assertEqual([s["lookup_us"] for s in samples], [10] * 3)
            self.assertEqual([s["apply_to_compare_end_us"] for s in samples], [45] * 3)
            self.assertEqual(samples[2]["cached_open_us"], 1)
            record = dict(schema="kn.routed_pressure_test.v1", mode="pressure-recheck-routed", runs=[{}, trial, {}, {}])
            identity = C["recording_identity"](record)
            self.assertEqual(identity, C["recording_identity"](dict(record, mode="pressure-recheck-direct")))
            self.assertIn("reference_recheck", trial["preparation_waves"][1])
        trial = self.trial()
        trial["preparation_waves"][1]["content"]["ready_us"] = "114"
        self.assertTrue(self.trace(trial, "candidate")[0]["deferred"])

    def test_other_lookups_cannot_mask_a_slower_middle_request(self):
        rows = [row(1), row(2)]
        baseline = self.trace(self.trial(True), "baseline")
        candidate = self.trace(self.trial(), "candidate")
        for s, duration in zip(candidate, [2, 14, 2], strict=True):
            s["lookup_us"] = duration
        candidate[1].update(compare_us=12, apply_to_compare_end_us=55)
        for r, samples in zip(rows, (baseline, candidate), strict=True):
            r["pressure_totals"] = M["recheck_totals"](samples)
        delta = M["compare"](rows)["pressure_pairs"][0]["candidate_minus_baseline"]
        self.assertEqual(delta["recheck_lookup_us"], -12)
        self.assertEqual([delta[k] for k in M["RECHECK_METRICS"]], [4, -3, 10])
        candidate[1]["prequeued"] = True
        with self.assertRaises(ValueError):
            M["recheck_totals"](candidate)

    def test_reject_clock_and_branch_conflicts(self):
        for key, changes in (
            ("reference_recheck", dict(prequeued=0)), ("reference_recheck", dict(extra="1")),
            ("reference_recheck", dict(lookup_begin_us="104")), ("reference_recheck", dict(lookup_end_us="131")),
            ("reference_recheck", dict(prequeued=True)), ("content", dict(queued_us="125")),
            ("content", dict(ready_us="134")), ("content", dict(queued_us="108")),
        ):
            trial = self.trial()
            trial["preparation_waves"][1][key].update(changes)
            with self.subTest(changes=changes), self.assertRaises(AssertionError):
                self.trace(trial, "candidate")
        for side in ("baseline", "candidate"):
            for edit in ("bootstrap", "missing", "late", "closed", "before_open", "prior_poll", "middle_handoff",
                         "installed_in_previous_poll"):
                trial = self.trial(side == "baseline")
                waves = trial["preparation_waves"]
                prior = waves[3]["reference_recheck"]
                if edit == "bootstrap":
                    waves[0]["reference_recheck"] = prior
                elif edit == "missing":
                    waves.pop()
                elif edit == "late":
                    prior["cached_open"] = None
                elif edit == "closed":
                    prior["cached_open"]["closed_us"] = "321"
                elif edit == "before_open":
                    prior["cached_open"]["open_end_us"] = "312"
                elif edit == "middle_handoff":
                    waves[2]["metadata_apply"]["slot_open"] = True
                    waves[2]["reference_recheck"]["prequeued"] = True
                    waves[2]["content"]["queued_us"] = "202"
                else:
                    when = "100" if edit == "installed_in_previous_poll" else "106"
                    trial["consumer_activities"][0]["begin_us"] = "110"
                    trial["consumer_activities"].insert(0, dict(task="poll", begin_us=when, end_us="109"))
                with self.subTest(side=side, edit=edit), self.assertRaises(AssertionError):
                    self.trace(trial, side)


class Comparison(unittest.TestCase):
    def test_recheck_needs_a_middle_wave_in_an_intact_pair(self):
        rows = [row(i) for i in range(1, 5)]
        for r in rows:
            r["reference_recheck"] = [
                dict(wave=i, prequeued=False, deferred=r["side"] == "candidate" and i != 2)
                for i in range(1, 4)]

        def evaluate(verdict, exposed, complete=True):
            report = M["aggregate"](rows, LIMITS, recheck=True)
            self.assertEqual(report["verdict"], verdict)
            self.assertEqual(report["complete"], complete)
            self.assertEqual(report["recheck_deferred_pairs"], exposed)
            self.assertIs(report["recheck_exercised"], bool(exposed))

        evaluate("inconclusive", [])
        rows[2]["reference_recheck"][1]["deferred"] = True
        evaluate("within_limits", [2])
        rows[3] = dict(slot=4, pair=2, side="baseline", outcome="missing")
        evaluate("inconclusive", [], False)
        rows[2]["idle_measurements"]["poll_gap_us"] = [16]
        evaluate("exceeded", [], False)

    def test_signed_differences_and_boundaries(self):
        rows = [row(1), row(2, (10,)), row(3, (5, 5)), row(4, ()), row(5), row(6), row(7, ()), row(8, ())]
        result = M["aggregate"](rows, LIMITS)
        self.assertTrue(result["complete"])
        self.assertEqual(result["verdict"], "within_limits")
        self.assertEqual([p["first"] for p in result["pressure_pairs"]], ["baseline", "candidate"] * 2)
        self.assertEqual([p["candidate_minus_baseline"]["run_wait_us"] for p in result["pressure_pairs"]],
                         [-2, 10, 0, 0])
        changes = result["overall"]["pressure_deltas"]["run_wait_us"]
        self.assertEqual((changes["lower"], changes["equal"], changes["higher"], changes["p50"]), (1, 2, 1, 0))
        for side, expected in (("baseline", -2), ("candidate", 10)):
            self.assertEqual(result["by_first"][side]["pressure_deltas"]["run_wait_us"]["total"], expected)
        metrics = result["pressure_arms"]["baseline"]["idle_load_metrics"]
        self.assertEqual(metrics["writer_wait_us"]["empty_slots"], [4, 8])
        self.assertEqual(metrics["run_wait_us"]["samples"], 4)
        self.assertEqual(metrics["run_wait_us"]["empty_slots"], [])

    def test_exceeded_without_companion_and_no_rematching(self):
        rows = [row(1, (7, 6)), dict(slot=2, pair=1, side="candidate", outcome="missing"),
                row(3, (10,), (1, 2, 41)), row(4)]
        result = M["aggregate"](rows, LIMITS)
        self.assertFalse(result["complete"])
        self.assertEqual(result["verdict"], "exceeded")
        self.assertEqual(result["idle_load_results"][0]["exceeded"], ["run_wait_us"])
        self.assertEqual(result["idle_load_results"][2]["exceeded"], ["read_to_close_us"])
        self.assertEqual(result["pressure_arms"]["candidate"]["unobserved_slots"], [2])
        self.assertEqual(result["by_first"]["baseline"], dict(pairs=0, pressure_deltas={}))
        self.assertEqual([p["pair"] for p in result["pressure_pairs"]], [2])

    def test_no_wait_samples_is_inconclusive(self):
        result = M["aggregate"]([row(1, ()), row(2), row(3), row(4, ())], LIMITS)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertFalse(result["complete"])
        arm = result["pressure_arms"]["baseline"]
        self.assertIsNone(arm["idle_load_metrics"]["writer_wait_us"]["maximum"])
        self.assertEqual(arm["idle_load_metrics"]["run_wait_us"]["maximum"], 0)

    def test_first_pop_clipping_and_adjacent_pages(self):
        pages = [dict(reporting=dict(consumer_wait=dict(wait_pops=str(i)), first_wait_us=str(t)))
                 for i, t in enumerate((100, 200, 300, 400))]
        pops = [dict(removed_us=str(t)) for t in (110, 203, 320, 405)]

        def episode(page, spans):
            return dict(writer_page=page, to_first_relief_us=12, between_reliefs_us=2,
                        last_relief_to_resume_us=1, wait_to_resume_us=15,
                        condition_intersections=[dict(overlap_begin_us=a, overlap_end_us=b,
                                                      writer_start_minus_deadline_us=-d) for a, b, d in spans])
        episodes = [episode(1, [(1, 3, 5), (5, 12, 7)]), episode(2, [(0, 2, -1), (4, 9, 4)]),
                    episode(4, [(0, 5, 5)])]
        self.assertEqual(M["wait_parts"](pages, pops, episodes),
                         dict(waiting_pages=3, adjacent_waits=1, adjacent_wait_us=15, first_pop_us=18,
                              pre_pop_before_us=9, pre_pop_late_us=5, pre_pop_other_us=4, pop_to_space_us=18,
                              between_reliefs_us=6, last_relief_to_resume_us=3))
        with self.assertRaises(ValueError):
            M["wait_parts"](pages, pops, [episode(3, [])])


class Campaign(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn-paired-idle-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "private series"
        # Inert stand-ins for registration. Never pass either to an actual launcher.
        self.paths = {k: self.root.with_name(k + ".exe") for k in ("baseline", "candidate")}
        for side, path in self.paths.items():
            path.write_bytes(side.encode())
        self.build_args = ["--baseline", self.paths["baseline"], "--candidate", self.paths["candidate"]]

    def call(self, action, *args, code=0):
        command = [sys.executable, "-I", "-B", str(TOOL), action, "--directory", str(self.root), *map(str, args)]
        result = subprocess.run(command, capture_output=True, timeout=120)
        self.assertEqual(result.returncode, code, result.stderr.decode(errors="replace"))
        if code == 1:
            self.assertEqual(result.stdout, b"")
        if result.stdout:
            return json.loads(result.stdout)

    def register(self, limits=LIMITS, pairs=2, midpoint=False, cycles=False, states=False, early=False, sampled_early=False,
                 observer_timing=False, hold_early=False, observer_cost=False, page_depth=False, capture_requests=False,
                 short_arrival=False, during_write=False, during_write_depth=False, during_write_window=False,
                 during_write_runtime=False, during_write_notify=False, during_write_workers=False, recheck=False):
        variant = (midpoint or cycles or states or early or sampled_early or hold_early or observer_cost or
                   page_depth or capture_requests or short_arrival or during_write or during_write_depth or during_write_window or
                   during_write_runtime or during_write_notify or during_write_workers or recheck)
        paths = dict.fromkeys(self.paths, self.paths["baseline"]) if variant else self.paths
        self.digest = M["create"](self.root, paths, pairs, limits, midpoint, cycles, states, early, sampled_early,
                                  observer_timing, hold_early, observer_cost, page_depth, capture_requests, short_arrival,
                                  during_write, during_write_depth, during_write_window, during_write_runtime,
                                  during_write_notify, during_write_workers, recheck)
        self.plan = M["validate_plan"](C["document"](self.root / C["PLAN"], self.digest))
        self.args = ["--plan-sha256", self.digest]

    def freeze(self):
        return [*self.args, "--snapshot-sha256", self.call("snapshot", *self.args)["snapshot_sha256"]]

    def test_invalid_plan_and_changed_controller(self):
        for count in (0, 1, 3, 18, True):
            with self.assertRaises(ValueError):
                M["create"](self.root, self.paths, count, LIMITS)
        with self.assertRaises(ValueError):
            M["create"](self.root, dict.fromkeys(self.paths, self.paths["baseline"]), 2, LIMITS)
        self.register()
        for changes in [dict(pair_order="ABAB"), dict(command=["invalid"]), dict(attempts=True),
                        dict(idle_load_limits=dict(LIMITS, run_wait_us=False)),
                        dict(idle_load_limits=dict(LIMITS, read_to_close_us=-1)),
                        dict(receipt_schema="kn.idle_load_test.v10")]:
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, **changes))
        self.call("run", *self.args, "--baseline", self.paths["candidate"], "--candidate", self.paths["baseline"],
                  code=1)
        self.call("snapshot", *self.args, *self.args, code=2)
        self.call("snapshot", "--plan-sha256", "0" * 64, code=1)
        self.assertEqual(list(self.root.iterdir()), [self.root / C["PLAN"]])
        path = self.root / C["PLAN"]
        self.plan["controller"]["paired_sha256"] = "a" * 64
        path.write_bytes(C["encoded"](self.plan))
        self.call("snapshot", "--plan-sha256", C["sha"](path.read_bytes()), code=1)

    def test_states_keep_cycle_sampling_on_both_sides(self):
        path = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, path)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, states=True)
        for flags in (dict(cycles=True), dict(midpoint=True)):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, states=True, **flags)
            with self.assertRaises(ValueError):
                C["capture"](None, None, None, states=True, **flags)
        self.register(states=True)
        commands = self.plan["command"]
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v4")
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure-cycles"],
                                        candidate=["--self-test", "idle-load", "pressure-state"]))
        for change in (dict(command=dict(commands, baseline=C["COMMAND"])),
                       dict(command=dict(commands, candidate=commands["baseline"])),
                       dict(command=dict(baseline=commands["candidate"], candidate=commands["baseline"])),
                       dict(schema="kn.paired_idle_plan.v3"), dict(pressure_builds=M["builds"](self.paths))):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, **change))
        calls = []

        def capture(dest, exe, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertFalse(hold_early)
            self.assertFalse(sampled_early)
            self.assertFalse(early)
            self.assertFalse(midpoint)
            self.assertEqual((exe, digest), (path, C["binary"](path)))
            calls.append((cycles, states))
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [(True, False), (False, True), (False, True), (True, False)])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["consumer_sampling_ms"], dict(baseline=5, candidate=5))
        self.assertEqual(out["consumer_state_sampling_ms"], dict(baseline=None, candidate=5))
        self.assertEqual(out["verdict"], "inconclusive")

    def test_early_is_one_binary_and_one_changed_trigger(self):
        path = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, path)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, early=True)
        for flag in ("states", "cycles", "midpoint"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, early=True, **{flag: True})
            with self.assertRaises(ValueError):
                C["capture"](None, None, None, early=True, **{flag: True})
        self.register(early=True)
        commands = self.plan["command"]
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v5")
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure"],
                                        candidate=["--self-test", "idle-load", "pressure-early"]))
        for change in (dict(command=dict(commands, candidate=commands["baseline"])),
                       dict(command=dict(baseline=commands["candidate"], candidate=commands["baseline"])),
                       dict(schema="kn.paired_idle_plan.v4"), dict(pressure_builds=M["builds"](self.paths))):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, **change))
        calls = []

        def capture(dest, exe, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertFalse(hold_early)
            self.assertFalse(sampled_early)
            self.assertFalse(midpoint or cycles or states)
            self.assertEqual((exe, digest), (path, C["binary"](path)))
            calls.append(early)
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [False, True, True, False])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["diagnostic_fill_depth"], dict(baseline=256, candidate=128))
        self.assertEqual(out["verdict"], "inconclusive")

    def test_sampled_early_requires_two_state_recordings_on_one_build(self):
        exe = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, exe)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, sampled_early=True)
        for flag in ("early", "states", "cycles", "midpoint"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, sampled_early=True, **{flag: True})
            with self.assertRaises(ValueError):
                C["capture"](None, None, None, sampled_early=True, **{flag: True})
        self.register(sampled_early=True)
        commands = self.plan["command"]
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v6")
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure-state"],
                                        candidate=["--self-test", "idle-load", "pressure-early-state"]))
        for changed in (dict(commands, baseline=C["COMMAND"]), dict(commands, candidate=commands["baseline"]),
                        dict(baseline=commands["candidate"], candidate=commands["baseline"])):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, command=changed))
        calls = []

        def capture(dest, binary, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertFalse(hold_early)
            self.assertFalse(midpoint or cycles or early)
            self.assertEqual((binary, digest), (exe, C["binary"](exe)))
            calls.append((states, sampled_early))
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [(True, False), (False, True), (False, True), (True, False)])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["consumer_state_sampling_ms"], dict(baseline=5, candidate=5))
        self.assertEqual(out["diagnostic_fill_depth"], dict(baseline=256, candidate=128))
        self.assertEqual(out["verdict"], "inconclusive")

    def test_hold_keeps_the_early_trigger_on_both_legs(self):
        exe = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, exe)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, hold_early=True)
        for flag in ("early", "sampled_early", "cycles", "states", "midpoint", "observer_timing"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, hold_early=True, **{flag: True})
            if flag != "observer_timing":
                with self.assertRaises(ValueError):
                    C["capture"](None, None, None, hold_early=True, **{flag: True})
        self.register(hold_early=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v8")
        commands = self.plan["command"]
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure-early-state"],
                                        candidate=["--self-test", "idle-load", "pressure-held-state"]))
        for other in (dict(self.plan, schema="kn.paired_idle_plan.v7"),
                      dict(self.plan, command=M["commands"]("kn.paired_idle_plan.v7")),
                      dict(self.plan, command=dict(baseline=commands["candidate"], candidate=commands["baseline"]))):
            with self.assertRaises(ValueError):
                M["validate_plan"](other)
        calls = []

        def capture(dest, binary, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertEqual((binary, digest), (exe, C["binary"](exe)))
            self.assertFalse(midpoint or cycles or states or early)
            calls.append((sampled_early, hold_early))
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [(True, False), (False, True), (False, True), (True, False)])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertIs(out["observer_timing_required"], True)
        self.assertEqual(out["diagnostic_fill_depth"], dict(baseline=128, candidate=128))
        self.assertEqual(out["diagnostic_not_before_ms"], dict(baseline=0, candidate=100))
        self.assertEqual(out["consumer_state_sampling_ms"], dict(baseline=5, candidate=5))

    def test_short_arrival_binds_both_modes_and_refusals(self):
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, short_arrival=True)
        for flag in ("early", "sampled_early", "midpoint", "cycles", "states", "observer_cost",
                     "observer_timing", "hold_early", "page_depth", "capture_requests"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, short_arrival=True, **{flag: True})
        self.register(short_arrival=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v12")
        self.assertEqual(self.plan["command"], dict(
            baseline=["--self-test", "idle-load", "pressure-short-ready"],
            candidate=["--self-test", "idle-load", "pressure-short-late"]))
        # Only an exact failure marker with exit 1 identifies a refusal.
        marker = b"[publication.load] FAIL "
        calls = [subprocess.CompletedProcess([], code, stderr=message) for code, message in (
            (1, marker + b"long-request-refused\r\n"), (1, marker + b"short-request-refused\n"),
            (2, marker + b"short-request-refused\n"), (1, marker + b"short-request-refused\nother\n"))]
        with patch.object(subprocess, "run", side_effect=calls) as run:
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                         ["pressure-short-ready", "pressure-short-late", "pressure-short-late", "pressure-short-ready"])
        result = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]],
                         ["long_request_refused", "short_request_refused", "failed", "failed"])
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertFalse(result["pressure_pairs"])
        for arm in result["pressure_arms"].values():
            self.assertEqual(arm["request_coverage"], dict(planned=4, completed=0, unobserved=3, refused=1))
        refusal = C["document"](C["outcome_path"](self.root, 2))
        with self.assertRaises(ValueError):
            C["validate_outcome"](refusal, 2, self.digest, M["REQUEST_PLAN"])
        with self.assertRaises(ValueError):
            C["validate_outcome"](dict(refusal, receipt_sha256="1" * 64), 2, self.digest, self.plan["schema"])
        for value in (False, True, -1, 383, 385, "0"):
            with self.assertRaises(ValueError):
                C["capture"](None, None, None, short_after=value)
        with self.assertRaises(ValueError):
            C["capture"](None, None, None, multiple=True, short_after=0)

    def test_during_write_requires_correct_arms_and_refusals(self):
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, during_write=True)
        for flag in ("short_arrival", "capture_requests", "page_depth", "early", "sampled_early", "observer_cost"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, during_write=True, **{flag: True})
        self.register(during_write=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v13")
        self.assertEqual(self.plan["command"]["baseline"][-1], "pressure-short-late")
        self.assertEqual(self.plan["command"]["candidate"][-1], "pressure-short-writing")
        marker = b"[publication.load] FAIL "
        calls = [subprocess.CompletedProcess([], 1, stderr=marker + reason + b"\r\n") for reason in
                 (b"long-request-refused", b"short-request-refused", b"writing-request-boundary", b"capture-request-id")]
        with patch.object(subprocess, "run", side_effect=calls) as run:
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list],
                         ["pressure-short-late", "pressure-short-writing", "pressure-short-writing", "pressure-short-late"])
        result = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]],
                         ["long_request_refused", "short_request_refused", "failed", "failed"])
        for arm in result["pressure_arms"].values():
            self.assertEqual(arm["request_coverage"], dict(planned=4, completed=0, unobserved=3, refused=1))

    def test_runtime_toggles_only_writer_measurement_and_preserves_refusals(self):
        self.check_observer("runtime", "writer_runtime", 16)

    def test_notify_toggles_only_worker_measurement_and_preserves_refusals(self):
        self.check_observer("notify", "worker_delivery", 17)

    def test_recheck_plan_requires_one_build_and_fixed_order(self):
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        for options in (dict(midpoint=True), dict(during_write_workers=True), dict(early=True), dict(page_depth=True)):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, recheck=True, **options)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, recheck=True)
        self.register(recheck=True)
        direct, routed = "pressure-recheck-direct", "pressure-recheck-routed"
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v19")
        self.assertEqual(self.plan["receipt_schema"], "kn.routed_pressure_test.v1")
        self.assertEqual(self.plan["command"], dict(baseline=[*C["COMMAND"][:-1], direct],
                                                   candidate=[*C["COMMAND"][:-1], routed]))
        for change in (dict(receipt_schema="kn.idle_load_test.v11"), dict(schema=M["WORKERS_PLAN"]),
                       dict(command=dict.fromkeys(paths, [*C["COMMAND"][:-1], routed]))):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, **change))
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 1)) as run:
            for options in (dict(recheck="other"), dict(recheck="direct", cycles=True)):
                with self.assertRaises(ValueError):
                    C["capture"](self.root / "unused", paths["baseline"], self.plan["pressure_builds"]["baseline"],
                                 **options)
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], [direct, routed, routed, direct])
        snap = C["snapshot"](self.root, self.plan, self.digest)
        attempts = C["read_snapshot"](self.root, self.plan, self.digest, snap)
        report = M["evaluate"](self.root, self.plan, attempts)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertFalse(report["recheck_exercised"])
        for arm in report["pressure_arms"].values():
            self.assertEqual(arm["reference_recheck"]["observed"], 0)

    def test_workers_toggles_counters_over_the_same_trace(self):
        self.check_observer("workers", "worker_activity", 18)

    def check_observer(self, variant, metric, version):
        enabled = {"during_write_" + variant: True}
        others = ["during_write_" + v for v in ("notify", "runtime", "workers") if v != variant]
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, **enabled)
        for flag in (*others, "during_write_window", "during_write_depth", "during_write", "short_arrival",
                     "page_depth", "midpoint", "early"):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, **enabled, **{flag: True})
        digest = M["create"](self.root, paths, 2, LIMITS, **enabled)
        plan = C["document"](self.root / C["PLAN"], digest)
        self.assertEqual(plan["schema"], f"kn.paired_idle_plan.v{version}")
        normal = "pressure-short-writing-notify" if variant == "workers" else "pressure-short-writing"
        sampled = f"pressure-short-writing-{variant}"
        self.assertEqual(plan["command"], dict(baseline=["--self-test", "idle-load", normal],
                                               candidate=["--self-test", "idle-load", sampled]))
        for side, bad in (("baseline", sampled), ("candidate", normal), ("candidate", "pressure-short-writing-192")):
            with self.subTest(side=side, bad=bad), self.assertRaises(ValueError):
                M["validate_plan"](dict(plan, command=dict(plan["command"], **{side: ["--self-test", "idle-load", bad]})))
        failure = subprocess.CompletedProcess([], 1, stderr=b"[publication.load] FAIL short-request-refused\n")
        with patch.object(subprocess, "run", return_value=failure) as run:
            self.assertEqual(M["acquire"](self.root, plan, digest, paths), 0)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], [normal, sampled, sampled, normal])
        snap = C["snapshot"](self.root, plan, digest)
        report = M["evaluate"](self.root, plan, C["read_snapshot"](self.root, plan, digest, snap))
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertEqual(report[metric + "_enabled"], dict(baseline=False, candidate=True))
        if variant == "workers":
            self.assertEqual(report["worker_delivery_enabled"], dict(baseline=True, candidate=True))
        self.assertEqual(report["short_after_publications"], dict(baseline=128, candidate=128))
        self.assertNotIn("capture_queue_limit", report)
        self.assertNotIn("idle_window_ms", report)
        self.assertFalse(report["pressure_pairs"])
        for row in report["idle_load_results"]:
            self.assertNotIn(metric + "_observations", row)
        for arm in report["pressure_arms"].values():
            self.assertEqual(arm["request_coverage"], dict(planned=4, completed=0, refused=2, unobserved=2))

    def test_observers_exclude_other_variants(self):
        for bad in (dict(short_after="writing", shallow=True), dict(short_after="writing", short_window=True),
                    dict(short_after=384), {}, dict(short_after="writing", early=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                C["capture"](None, None, None, writer_runtime=True, **bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                C["capture"](None, None, None, worker_delivery=True, **bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                C["capture"](None, None, None, worker_delivery=True, worker_activity=True, **bad)
        with self.assertRaises(ValueError):
            C["capture"](None, None, None, short_after="writing", worker_activity=True)
        with self.assertRaises(ValueError):
            C["capture"](None, None, None, short_after="writing", writer_runtime=True, worker_delivery=True)

    def test_window_during_writing_has_one_build_and_two_fixed_deadlines(self):
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, during_write_window=True)
        for flag in ("during_write_depth", "during_write", "short_arrival", "page_depth", "midpoint", "early"):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, during_write_window=True, **{flag: True})
        digest = M["create"](self.root, paths, 2, LIMITS, during_write_window=True)
        plan = C["document"](self.root / C["PLAN"], digest)
        self.assertEqual(plan["schema"], "kn.paired_idle_plan.v15")
        normal, fast = "pressure-short-writing", "pressure-short-writing-100ms"
        self.assertEqual(plan["command"], dict(baseline=["--self-test", "idle-load", normal],
                                               candidate=["--self-test", "idle-load", fast]))
        for side, bad in (("baseline", fast), ("candidate", normal), ("candidate", "pressure-short-writing-192")):
            with self.subTest(side=side, bad=bad), self.assertRaises(ValueError):
                M["validate_plan"](dict(plan, command=dict(plan["command"], **{side: ["--self-test", "idle-load", bad]})))
        failure = subprocess.CompletedProcess([], 1, stderr=b"[publication.load] FAIL short-request-refused\n")
        with patch.object(subprocess, "run", return_value=failure) as run:
            self.assertEqual(M["acquire"](self.root, plan, digest, paths), 0)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], [normal, fast, fast, normal])
        snap = C["snapshot"](self.root, plan, digest)
        report = M["evaluate"](self.root, plan, C["read_snapshot"](self.root, plan, digest, snap))
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertEqual(report["idle_window_ms"], dict(baseline=200, candidate=100))
        self.assertEqual(report["short_after_publications"], dict(baseline=128, candidate=128))
        self.assertNotIn("capture_queue_limit", report)
        self.assertFalse(report["pressure_pairs"])
        for arm in report["pressure_arms"].values():
            self.assertEqual(arm["request_coverage"], dict(planned=4, completed=0, refused=2, unobserved=2))

    def test_short_window_requires_the_writing_trial_at_normal_depth(self):
        for bad in (dict(short_after="writing", shallow=True), dict(short_after=0),
                    dict(short_after=384), {}, dict(short_after="writing", early=True)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                C["capture"](None, None, None, short_window=True, **bad)

    def test_depth_during_writing_keeps_the_same_submission_and_counts_refusals(self):
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, during_write_depth=True)
        for flag in ("during_write", "short_arrival", "capture_requests", "page_depth", "sampled_early", "early"):
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, during_write_depth=True, **{flag: True})
        for invalid in (0, 384):
            with self.assertRaises(ValueError):
                C["capture"](None, None, None, shallow=True, short_after=invalid)
        self.register(during_write_depth=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v14")
        normal, half = "pressure-short-writing", "pressure-short-writing-192"
        self.assertEqual(self.plan["command"], dict(baseline=["--self-test", "idle-load", normal],
                                                   candidate=["--self-test", "idle-load", half]))
        for side, bad in (("baseline", "pressure-short-late"), ("candidate", normal),
                          ("candidate", "pressure-pages-192")):
            with self.subTest(side=side, bad=bad), self.assertRaises(ValueError):
                wrong = dict(self.plan["command"], **{side: ["--self-test", "idle-load", bad]})
                M["validate_plan"](dict(self.plan, command=wrong))
        calls = [subprocess.CompletedProcess([], 1, stderr=b"[publication.load] FAIL " + reason + b"\n")
                 for reason in (b"long-request-refused", b"short-request-refused", b"writing-request-boundary",
                                b"short-request-refused")]
        with patch.object(subprocess, "run", side_effect=calls) as run:
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual([call.args[0][-1] for call in run.call_args_list], [normal, half, half, normal])
        report = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertEqual(report["capture_queue_limit"], dict(baseline=384, candidate=192))
        self.assertEqual(report["short_after_publications"], dict(baseline=128, candidate=128))
        self.assertNotIn("short_after_pages", report)
        self.assertFalse(report["pressure_pairs"])
        self.assertEqual([r["outcome"] for r in report["idle_load_results"]],
                         ["long_request_refused", "short_request_refused", "failed", "short_request_refused"])
        for side, refused in (("baseline", 2), ("candidate", 1)):
            self.assertEqual(report["pressure_arms"][side]["request_coverage"],
                             dict(planned=4, completed=0, refused=refused, unobserved=4-refused))

    def test_progress_at_192_does_not_require_384_reads(self):
        load = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))
        pages = [dict(read_start_us=str(t), queued_us=str(t + 2), dispatched_us=str(t + 1920),
                      writer_return_us=str(t + 1922)) for t in range(10, 10241, 10)]
        sample = dict(begin_us="3206", end_us="3206", read_pages="320", queued_pages="192",
                      completed_pages="128", throttle_waits="1")
        self.assertEqual(load["writing_progress"](sample, pages, 1, 192)["read_pages"], 320)
        with self.assertRaises(ValueError):
            load["writing_progress"](sample, pages, 1, 384)
        with self.assertRaises(ValueError):
            load["writing_progress"](dict(sample, end_us="3215", queued_pages="193"), pages, 1, 192)

    def test_reads_can_overlap_the_short_call(self):
        load = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))
        pages = [dict(read_start_us=str(t), read_end_us=str(t + 1), queued_us=str(t + 2),
                      dispatched_us=str(t + 3840), writer_return_us=str(t + 3842)) for t in range(10, 10241, 10)]
        order = [1] * 513 + [2] + [1] * 447 + [2] * 63
        sample = dict(begin_us="5126", end_us="5126", read_pages="512", queued_pages="383",
                      completed_pages="128", throttle_waits="1")
        # The 129th dispatch has happened, but its return is still pending.
        pages[128]["dispatched_us"] = "5125"
        gate = dict(before=sample, after=dict(sample, begin_us="5143", end_us="5143", read_pages="514",
                                             queued_pages="384", completed_pages="130"))
        def read():
            return load["writing_service"](gate, pages, order, dict(begin_us="5125", end_us="5144"), 5130, 5140, 3)
        result = read()
        self.assertEqual([result[k] for k in ("long_reads_in_call", "short_reads_in_call")], [1, 1])
        self.assertEqual(result["long_next_read_us"], dict(lower=0, upper=20))
        self.assertEqual((result["short_first_page"], result["long_next_page"]), (514, 515))
        for key, invalid in (("queued_pages", "382"), ("queued_pages", "384"), ("read_pages", "510"),
                             ("read_pages", "513"), ("completed_pages", "129"), ("throttle_waits", "2")):
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                gate["before"] = dict(sample, **{key: invalid})
                read()
        gate["before"] = sample
        self.assertEqual(read(), result)

    def test_request_order_and_zero_length_gaps(self):
        load = runpy.run_path(str(TOOL.with_name("analyze-analysis-load.py")))
        activities = [dict(task="request", begin_us="1", end_us="5"), dict(task="worker_start", begin_us="6")]
        rows = [dict(id=str(i), begin_us=str(i), end_us=str(i + 1), pages="256", result_sequence=str([2, 1, 3, 4][i - 1]))
                for i in range(1, 5)]
        # Serve two adjacent pages, then one entire peer, then return.
        order = [1, 1] + [2] * 256 + [1] * 254 + [3, 4] * 256
        jobs = [dict(schema="kn.page_io.v1", id=f"{k}:{order[:i].count(k) * 4096}", read_start_us=str(6 + i),
                     read_end_us=str(7 + i), close_end_us=str(8 + i)) for i, k in enumerate(order)]
        trial = dict(consumer_activities=activities, jobs=jobs,
                     capture_request_profile=dict(schema="kn.capture_requests.v1", requests=rows))
        result = load["capture_request_fairness"](trial, 4)
        self.assertEqual(result["page_order"], order)
        a, b, c, d = result["requests"]
        self.assertEqual([r["longest_gap_us"] for r in (a, b, c, d)], [256, 0, 1, 1])
        self.assertEqual((a["gap_after_page"], a["gap_before_page"], a["max_intervening_pages"]), (2, 259, 256))
        self.assertEqual((b["revisit_gaps"], b["gap_after_page"], b["gap_before_page"]), (255, 3, 4))

    def test_requests_keep_failed_slots_and_bound_differences(self):
        paths = dict.fromkeys(self.paths, self.paths["baseline"])
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, capture_requests=True)
        for flag in ("early", "sampled_early", "midpoint", "cycles", "states", "observer_cost",
                     "observer_timing", "hold_early", "page_depth"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, capture_requests=True, **{flag: True})
        with self.assertRaises(ValueError):
            C["capture"](None, None, None, shallow=True, multiple=True)
        self.register(capture_requests=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v11")
        self.assertEqual(self.plan["command"], dict(
            baseline=["--self-test", "idle-load", "pressure-early"],
            candidate=["--self-test", "idle-load", "pressure-requests-4"]))
        calls = []

        def capture(dest, exe, digest, **flags):
            calls.append([k for k, v in flags.items() if v])
            return "failed", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [["early"], ["multiple"], ["multiple"], ["early"]])
        result = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(result["verdict"], "inconclusive")
        for side, n in (("baseline", 2), ("candidate", 8)):
            self.assertEqual(result["pressure_arms"][side]["request_coverage"],
                             dict(planned=n, completed=0, unobserved=n))

        def leg(side, low, high):
            totals = {f"worst_{k}_{bound}_us": v for k in ("first_read", "last_close")
                      for bound, v in (("lower", low), ("upper", high))}
            return dict(outcome="observed", pair=1, side=side, pressure_totals=totals, request_fairness={})

        comparison = M["compare"]([leg("candidate", 10, 16), leg("baseline", 12, 15)])
        delta = comparison["pressure_pairs"][0]["candidate_minus_baseline"]
        for name in ("first_read", "last_close"):
            self.assertEqual((delta[f"worst_{name}_lower_us"], delta[f"worst_{name}_upper_us"]), (-5, 4))

    def test_page_depth_keeps_one_binary_and_a_fixed_diagnostic_trigger(self):
        binary = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, binary)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, page_depth=True)
        for flag in ("early", "sampled_early", "cycles", "states", "midpoint", "observer_timing",
                     "hold_early", "observer_cost"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, page_depth=True, **{flag: True})
        with self.assertRaises(ValueError):
            C["capture"](None, None, None, early=True, shallow=True)
        self.register(page_depth=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v10")
        self.assertEqual(self.plan["command"], dict(
            baseline=["--self-test", "idle-load", "pressure-early"],
            candidate=["--self-test", "idle-load", "pressure-pages-192"]))
        for i in range(1, 10):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, command=M["commands"](f"kn.paired_idle_plan.v{i}")))
        calls = []

        def capture(dest, exe, digest, **flags):
            self.assertEqual((exe, digest), (binary, C["binary"](binary)))
            calls.append([key for key, value in flags.items() if value])
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [["early"], ["shallow"], ["shallow"], ["early"]])
        result = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["capture_queue_limit"], dict(baseline=384, candidate=192))
        self.assertEqual(result["diagnostic_fill_depth"], dict(baseline=128, candidate=128))
        self.assertEqual(result["diagnostic_not_before_ms"], dict(baseline=0, candidate=0))
        self.assertNotIn("consumer_sampling_ms", result)
        self.assertEqual(result["overall"]["pairs"], 0)

    def test_observer_cost_fixes_both_triggers_and_samples_only_the_candidate(self):
        exe = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, exe)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, observer_cost=True)
        for flag in ("early", "sampled_early", "cycles", "states", "midpoint", "observer_timing", "hold_early"):
            with self.assertRaises(ValueError):
                M["create"](self.root, paths, 2, LIMITS, observer_cost=True, **{flag: True})
        self.register(observer_cost=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v9")
        commands = self.plan["command"]
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure-early"],
                                        candidate=["--self-test", "idle-load", "pressure-early-state"]))
        for v in (5, 6, 7, 8):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, command=M["commands"](f"kn.paired_idle_plan.v{v}")))
        for changed in (dict(baseline=commands["candidate"], candidate=commands["baseline"]),
                        dict(commands, candidate=commands["baseline"])):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, command=changed))
        calls = []

        def capture(dest, binary, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertEqual((binary, digest), (exe, C["binary"](exe)))
            self.assertFalse(midpoint or cycles or states or hold_early)
            calls.append((early, sampled_early))
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [(True, False), (False, True), (False, True), (True, False)])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertEqual(out["diagnostic_fill_depth"], dict(baseline=128, candidate=128))
        self.assertEqual(out["diagnostic_not_before_ms"], dict(baseline=0, candidate=0))
        self.assertEqual(out["consumer_sampling_ms"], dict(baseline=None, candidate=5))
        self.assertEqual(out["consumer_state_sampling_ms"], dict(baseline=None, candidate=5))
        self.assertNotIn("observer_timing_required", out)
        self.assertEqual(out["observer_timing_required_by_side"], dict(baseline=False, candidate=True))
        self.assertTrue(all(r["outcome"] == "unavailable" and "consumer_cycle_observations" not in r
                            for r in out["idle_load_results"]))

    def test_observer_timing_requires_sampled_depths_and_one_build(self):
        with self.assertRaisesRegex(ValueError, "requires --sampled-early"):
            M["create"](self.root, self.paths, 2, LIMITS, observer_timing=True)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, sampled_early=True, observer_timing=True)
        self.register(sampled_early=True, observer_timing=True)
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v7")
        self.assertEqual(self.plan["command"], M["commands"]("kn.paired_idle_plan.v6"))
        with self.assertRaises(ValueError):
            M["validate_plan"](dict(self.plan, command=M["commands"]("kn.paired_idle_plan.v4")))
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertIs(out["observer_timing_required"], True)
        self.assertEqual(out["verdict"], "inconclusive")
        self.assertTrue(all(row["outcome"] == "missing" and "consumer_cycle_observations" not in row
                            for row in out["idle_load_results"]))

    def test_sampling_uses_only_the_second_command(self):
        path = self.paths["baseline"]
        paths = dict.fromkeys(self.paths, path)
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, cycles=True)
        with self.assertRaises(ValueError):
            M["create"](self.root, paths, 2, LIMITS, midpoint=True, cycles=True)
        self.register(cycles=True)
        commands = self.plan["command"]
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure"],
                                        candidate=["--self-test", "idle-load", "pressure-cycles"]))
        self.assertEqual(self.plan["schema"], "kn.paired_idle_plan.v3")
        for change in (dict(command=dict(commands, candidate=commands["baseline"])),
                       dict(command=dict(commands, baseline=commands["candidate"])),
                       dict(command=dict(commands, candidate=commands["candidate"] + ["extra"])),
                       dict(schema="kn.paired_idle_plan.v1"), dict(schema="kn.paired_idle_plan.v2"),
                       dict(pressure_builds=M["builds"](self.paths))):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, **change))
        calls = []

        def capture(dest, exe, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertFalse(hold_early)
            self.assertFalse(sampled_early)
            self.assertFalse(early)
            self.assertFalse(states)
            self.assertFalse(midpoint)
            calls.append((exe, digest, cycles))
            return "unavailable", None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, paths), 0)
        self.assertEqual(calls, [(path, C["binary"](path), flag) for flag in (False, True, True, False)])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["consumer_sampling_ms"], dict(baseline=None, candidate=5))
        self.assertFalse(any("consumer_cycle_observations" in row for row in out["idle_load_results"]))
        self.assertEqual(out["verdict"], "inconclusive")

    def test_midpoint_is_one_binary_with_fixed_commands(self):
        with self.assertRaises(ValueError):
            M["create"](self.root, self.paths, 2, LIMITS, midpoint=True)
        self.register(midpoint=True)
        commands = self.plan["command"]
        self.assertEqual(commands, dict(baseline=["--self-test", "idle-load", "pressure"],
                                        candidate=["--self-test", "idle-load", "pressure-midpoint"]))
        for change in (dict(command=dict(commands, candidate=commands["baseline"])),
                       dict(command=dict(commands, baseline=commands["candidate"])),
                       dict(command=dict(commands, candidate=commands["candidate"] + ["extra"])),
                       dict(schema="kn.paired_idle_plan.v1"), dict(command=commands["baseline"]),
                       dict(pressure_builds=M["builds"](self.paths))):
            with self.assertRaises(ValueError):
                M["validate_plan"](dict(self.plan, **change))
        self.call("run", *self.args, *self.build_args, code=1)
        calls = []

        def capture(dest, exe, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertFalse(hold_early)
            self.assertFalse(sampled_early)
            self.assertFalse(early)
            self.assertFalse(states)
            self.assertFalse(cycles)
            calls.append((exe, digest, midpoint))
            return "failed", None

        path = self.paths["baseline"]
        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, dict.fromkeys(self.paths, path)), 0)
        self.assertEqual(calls, [(path, C["binary"](path), flag) for flag in (False, True, True, False)])
        out = self.call("evaluate", *self.freeze(), code=2)
        self.assertEqual(out["fill_not_before_ms"], dict(baseline=0, candidate=100))
        self.assertEqual(out["verdict"], "inconclusive")

    def test_failures_do_not_shift_or_repeat_attempts(self):
        self.register()
        calls = []

        def capture(dest, exe, digest, *, midpoint, cycles, states, early, sampled_early, hold_early):
            self.assertFalse(hold_early)
            self.assertFalse(sampled_early)
            self.assertFalse(early)
            self.assertFalse(states)
            self.assertFalse(cycles)
            self.assertFalse(midpoint)
            calls.append((dest.name, exe.stem, digest))
            return ("timed_out" if len(calls) == 2 else "failed"), None

        with patch.dict(C, capture=capture):
            self.assertEqual(M["acquire"](self.root, self.plan, self.digest, self.paths), 0)
            with self.assertRaises(FileExistsError):
                M["acquire"](self.root, self.plan, self.digest, self.paths)
        self.assertEqual(calls, [(f"slot-{i:02}.raw.kncampaign", side, hashlib.sha256(side.encode()).hexdigest())
                                 for i, side in enumerate(("baseline", "candidate", "candidate", "baseline"), 1)])
        opts = self.freeze()
        result = self.call("evaluate", *opts, code=2)
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]],
                         ["failed", "timed_out", "failed", "failed"])
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["overall"]["pairs"], 0)
        self.call("snapshot", *self.args, code=1)
        self.call("evaluate", *opts[:-1], "1" * 64, code=1)
        path = self.root / C["SNAPSHOT"]
        wrong = json.loads(path.read_bytes())
        wrong["idle_load_attempts"].reverse()
        path.write_bytes(C["encoded"](wrong))
        self.call("evaluate", *opts[:-1], C["sha"](path.read_bytes()), code=1)

    def test_interrupt_freezes_missing_slots_and_no_overwrite(self):
        self.register()

        def interrupted(*args, **kwargs):
            raise KeyboardInterrupt

        with patch.dict(C, capture=interrupted):
            with self.assertRaises(KeyboardInterrupt):
                M["acquire"](self.root, self.plan, self.digest, self.paths)
        opts = self.freeze()
        self.call("run", *self.args, *self.build_args, code=1)
        self.attempt(2, b"{}")
        saved = self.call("evaluate", *opts, code=2)
        self.assertEqual([r["outcome"] for r in saved["idle_load_results"]], ["missing"] * 4)
        self.assertEqual(saved["pressure_arms"]["baseline"]["unobserved_slots"], [1, 4])
        self.assertEqual(saved["pressure_arms"]["candidate"]["unobserved_slots"], [2, 3])
        before = (self.root / C["PLAN"]).read_bytes()
        with (self.root / C["PLAN"]).open("ab") as sink:
            cmd = [sys.executable, "-I", "-B", str(TOOL), "snapshot", "--directory", str(self.root), "--help"]
            self.assertEqual(subprocess.run(cmd, stdout=sink, timeout=30).returncode, 1)
        self.assertEqual((self.root / C["PLAN"]).read_bytes(), before)

    def attempt(self, slot, raw):
        C["raw_path"](self.root, slot).write_bytes(raw)
        C["publish"](C["outcome_path"](self.root, slot), dict(schema="kn.idle_load_attempt.v1", slot=slot,
                     plan_sha256=self.digest, outcome="recorded", receipt_sha256=C["sha"](raw)))

    def test_rehashed_space_changes_do_not_count_as_new_runs(self):
        if SAVED is None:
            self.skipTest("supply a frozen series for the storage replay")
        source, digest, snapshot = SAVED
        plan = M["validate_plan"](C["document"](source / C["PLAN"], digest))
        original = C["read_snapshot"](source, plan, digest, snapshot)
        self.root.mkdir()
        plan = dict(plan, attempts=4)
        self.digest = C["publish"](self.root / C["PLAN"], plan)
        self.args = ["--plan-sha256", self.digest]
        # Slots 2 and 3 are always the same arm. Replay the exact same
        # workload with different space readings, including a real zero.
        for i, src in enumerate((1, 2, 2, 4), 1):
            raw = C["raw_path"](source, src).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), original[src - 1]["receipt_sha256"])
            data = json.loads(raw)
            trial = data["runs"][1]
            trial.pop("page_volume_space", None)
            if i != 1:
                sample = dict(caller_available_bytes="0", volume_free_bytes=str(i))
                trial["page_volume_space"] = dict(schema="kn.page_volume_space.v1", before=sample, after=None)
                if i == 4:
                    sample["caller_available_bytes"] = "5"
            self.attempt(i, C["encoded"](data))
        report = self.call("evaluate", *self.freeze(), code=2)
        results = report["idle_load_results"]
        self.assertEqual([r["outcome"] for r in results], ["observed", "observed", "duplicate", "invalid"])
        self.assertFalse(report["complete"])
        self.assertEqual(report["overall"]["pairs"], 1)
        self.assertEqual([r["slot"] for r in results if "page_volume_space" in r], [2])
        self.assertEqual(results[1]["page_volume_space"],
                         dict(before=dict(caller_available_bytes=0, volume_free_bytes=2), after=None))
        self.assertNotIn("page_volume_ranges", report["pressure_arms"]["baseline"])
        self.assertEqual(report["pressure_arms"]["candidate"]["page_volume_ranges"]["both_samples"], 0)

    def test_saved_recordings_and_rehashed_corruption(self):
        if SAVED is None:
            self.skipTest("provide a frozen paired series with at least one wait on each side")
        source, digest, snapshot = SAVED
        plan = M["validate_plan"](C["document"](source / C["PLAN"], digest))
        rows = C["read_snapshot"](source, plan, digest, snapshot)
        recheck = plan["schema"] == M["RECHECK_PLAN"]
        exposed = []
        # Retain a whole prefix of ABBA blocks, including both legs of every
        # pair. A side may have a wait only when it runs second.
        waiting = set()
        for count, row in enumerate(rows, 1):
            self.assertIsNotNone(row)
            self.assertEqual(row["outcome"], "recorded")
            raw = C["read_bytes"](C["raw_path"](source, count), C["MAX_BYTES"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), row["receipt_sha256"])
            mixed = json.loads(raw)["runs"][1]
            if recheck and count % 4 in (2, 3):
                lookup = mixed["preparation_waves"][2]["reference_recheck"]
                if lookup["cached_open"] is None:
                    exposed.append((count + 1) // 2)
            jobs = mixed["jobs"]
            if any(p["reporting"]["consumer_wait"] for p in jobs if p["schema"] == "kn.page_io.v1"):
                waiting.add("baseline" if count % 4 in (0, 1) else "candidate")
            if count % 4 == 0 and len(waiting) == 2:
                break
        else:
            self.fail("expected a waiting page on each side")
        midpoint = plan["schema"] == "kn.paired_idle_plan.v2"
        cycles = plan["schema"] == "kn.paired_idle_plan.v3"
        states = plan["schema"] == "kn.paired_idle_plan.v4"
        early = plan["schema"] == "kn.paired_idle_plan.v5"
        held = plan["schema"] == "kn.paired_idle_plan.v8"
        cost = plan["schema"] == "kn.paired_idle_plan.v9"
        writing_depth = plan["schema"] == "kn.paired_idle_plan.v14"
        writing_window = plan["schema"] == "kn.paired_idle_plan.v15"
        runtime = plan["schema"] == "kn.paired_idle_plan.v16"
        activity = plan["schema"] == "kn.paired_idle_plan.v18"
        delivery = activity or plan["schema"] == "kn.paired_idle_plan.v17"
        both_writing = writing_depth or writing_window or runtime or delivery
        page_depth = writing_depth or plan["schema"] == "kn.paired_idle_plan.v10"
        writing = both_writing or plan["schema"] == "kn.paired_idle_plan.v13"
        arrival = writing or plan["schema"] == "kn.paired_idle_plan.v12"
        multiple = arrival or plan["schema"] == "kn.paired_idle_plan.v11"
        timed = held or plan["schema"] == "kn.paired_idle_plan.v7"
        sampled_early = timed or plan["schema"] == "kn.paired_idle_plan.v6"
        self.register({k: 2069 if k == "shutdown_pops" else 300_000_000 for k in LIMITS},
                      pairs=count // 2, midpoint=midpoint, cycles=cycles, states=states, early=early,
                      sampled_early=sampled_early and not held, observer_timing=timed and not held, hold_early=held,
                      observer_cost=cost, page_depth=page_depth and not writing_depth, capture_requests=multiple and not arrival,
                      short_arrival=arrival and not writing, during_write=writing and not both_writing,
                      during_write_depth=writing_depth, during_write_window=writing_window,
                      during_write_runtime=runtime, during_write_notify=delivery and not activity,
                      during_write_workers=activity, recheck=plan["schema"] == M["RECHECK_PLAN"])
        for slot in range(1, count + 1):
            raw = C["read_bytes"](C["raw_path"](source, slot), C["MAX_BYTES"])
            self.assertEqual(hashlib.sha256(raw).hexdigest(), rows[slot - 1]["receipt_sha256"])
            self.attempt(slot, raw)
        opts = self.freeze()
        acceptable = not recheck or bool(exposed)
        passing = self.call("evaluate", *opts, code=0 if acceptable else 2)
        self.assertTrue(passing["complete"])
        if recheck:
            self.assertEqual(passing["recheck_deferred_pairs"], exposed)
            self.assertIs(passing["recheck_exercised"], bool(exposed))
        self.assertEqual("observer_timing_required" in passing, timed)
        self.assertEqual("observer_timing_required_by_side" in passing, cost)
        if cost:
            self.assertEqual(passing["observer_timing_required_by_side"], dict(baseline=False, candidate=True))
        fixed_early = held or cost or page_depth or multiple
        self.assertEqual("capture_request_count" in passing, multiple)
        self.assertEqual("short_after_pages" in passing, arrival and not writing)
        self.assertEqual("short_after_publications" in passing, writing)
        self.assertEqual("worker_delivery_enabled" in passing, delivery)
        if delivery:
            self.assertEqual(passing["worker_delivery_enabled"], dict(baseline=activity, candidate=True))
        self.assertEqual("worker_activity_enabled" in passing, activity)
        if activity:
            self.assertEqual(passing["worker_activity_enabled"], dict(baseline=False, candidate=True))
        self.assertEqual("writer_runtime_enabled" in passing, runtime)
        if runtime:
            self.assertEqual(passing["writer_runtime_enabled"], dict(baseline=False, candidate=True))
        self.assertEqual("idle_window_ms" in passing, writing_window)
        if writing_window:
            self.assertEqual(passing["idle_window_ms"], dict(baseline=200, candidate=100))
        if writing:
            self.assertEqual(passing["short_after_publications"], dict(baseline=128 if both_writing else 0, candidate=128))
        elif arrival:
            self.assertEqual(passing["short_after_pages"], dict(baseline=0, candidate=384))
        if arrival:
            for pair in passing["pressure_pairs"]:
                p = 2 * (pair["pair"] - 1)
                legs = {r["side"]: r for r in passing["idle_load_results"][p:p + 2]}
                d = pair["candidate_minus_baseline"]
                for name in ("long_next_read", "short_first_read", "short_last_close"):
                    low, high = (name + suffix for suffix in ("_lower_us", "_upper_us"))
                    a, b = (legs[s]["pressure_totals"] for s in ("baseline", "candidate"))
                    self.assertEqual((d[low], d[high]), (b[low] - a[high], b[high] - a[low]))
        if multiple:
            self.assertEqual(passing["capture_request_count"],
                             dict(baseline=2, candidate=2) if arrival else dict(baseline=1, candidate=4))
            copy = json.loads(C["raw_path"](source, 2).read_bytes())
            original = C["recording_identity"](copy)
            first = copy["runs"][1]["capture_request_profile"]["requests"][0]
            first["begin_us"] = first["end_us"]
            self.assertEqual(original, C["recording_identity"](copy))
        self.assertEqual("capture_queue_limit" in passing, page_depth)
        if page_depth:
            self.assertEqual(passing["capture_queue_limit"], dict(baseline=384, candidate=192))
        self.assertEqual("diagnostic_fill_depth" in passing, early or sampled_early or fixed_early)
        if early or sampled_early or fixed_early:
            self.assertEqual(passing["diagnostic_fill_depth"], dict(baseline=128 if fixed_early else 256, candidate=128))
        self.assertEqual("diagnostic_not_before_ms" in passing, fixed_early)
        if fixed_early:
            self.assertEqual(passing["diagnostic_not_before_ms"], dict(baseline=0, candidate=100 if held else 0))
        self.assertEqual("fill_not_before_ms" in passing, midpoint)
        self.assertEqual("consumer_sampling_ms" in passing, cycles or states or sampled_early or cost)
        self.assertEqual("consumer_state_sampling_ms" in passing, states or sampled_early or cost)
        for row in passing["idle_load_results"]:
            totals = row["pressure_totals"]
            traced = delivery and (activity or row["side"] == "candidate")
            self.assertEqual("worker_delivery_observations" in row, traced)
            self.assertEqual("worker_activity_observations" in row, activity and row["side"] == "candidate")
            if activity and row["side"] == "candidate":
                for phase, profile in row["worker_activity_observations"].items():
                    times = row["worker_delivery_observations"][phase]
                    self.assertEqual(profile["rounds"], sum(q["claimed_rounds"] for q in profile["requests"]))
                    for job, delivery_row in zip(profile["requests"], times, strict=True):
                        self.assertEqual(job["release_to_return_us"], delivery_row["parts_us"]["release_to_return"])
                        self.assertEqual(job["selected"]["worker"], delivery_row["worker"])
                        self.assertEqual(job["selected"]["registered"], delivery_row["registered"])
                        self.assertEqual(job["peer"]["worker"], 1 - delivery_row["worker"])
            for key in M["WORKER_METRICS"]:
                self.assertEqual(key in totals, delivery)
            if traced:
                for phase in ("metadata", "content"):
                    samples = row["worker_delivery_observations"][phase]
                    self.assertEqual(len(samples), 4)
                    self.assertEqual(totals[f"initial_{phase}_queue_us"], samples[0]["queue_us"])
                    self.assertEqual(totals[f"later_{phase}_queue_us"], sum(s["queue_us"] for s in samples[1:]))
            sampled = runtime and row["side"] == "candidate"
            self.assertEqual("writer_runtime_observations" in row, sampled)
            for phase in ("flush", "manifest", "image_reads", "evidence_bundle"):
                self.assertEqual(phase + "_us" in totals, runtime)
                if sampled:
                    stat = row["writer_runtime_observations"][phase]
                    self.assertEqual(stat["elapsed_us"], totals[phase + "_us"])
                    self.assertLessEqual(stat["reading_us"], stat["elapsed_us"])
            self.assertEqual("analysis_turns" in totals, writing_window)
            if writing_window:
                self.assertEqual(totals["analysis_turns"], totals["ordinary_turns"] + totals["extra_turns"])
                self.assertLessEqual(totals["extra_turns"], totals["ordinary_turns"])
                self.assertGreater(totals["analysis_turn_us"], 0)
                self.assertEqual(totals["pre_shutdown_removals"] + totals["shutdown_pops"], 2070)
            self.assertEqual("request_fairness" in row, multiple)
            if multiple:
                side = row["side"]
                requests = row["request_fairness"]["requests"]
                n = 2 if arrival else 1 if side == "baseline" else 4
                if arrival:
                    gate = row["request_fairness"]["short_arrival"]
                    if both_writing or (writing and side == "candidate"):
                        self.assertGreaterEqual(gate["progress_before"]["completed_pages"], 128)
                        for step in ("progress_before", "progress_after"):
                            self.assertLessEqual(gate[step]["queued_pages"], 192 if writing_depth and side == "candidate" else 384)
                        self.assertGreater(requests[1]["capture_id"], 2)
                    else:
                        self.assertEqual(gate["queued_pages"], 0 if not writing and side == "baseline" else 384)
                    self.assertEqual([r["pages"] for r in requests], [960, 64])
                    self.assertEqual(totals["short_first_read_lower_us"], requests[1]["from_admission_us"]["first_read"]["lower"])
                    self.assertEqual(totals["long_next_read_upper_us"], gate["long_next_read_us"]["upper"])
                self.assertEqual(len(requests), n)
                self.assertEqual(totals["max_revisit_gap_us"], max(r["longest_gap_us"] for r in requests))
                self.assertEqual(passing["pressure_arms"][side]["request_coverage"]["completed"], count * n // 2)
            self.assertEqual("capture_queue_limit" in totals, page_depth)
            if page_depth:
                run = json.loads(C["raw_path"](source, row["slot"]).read_bytes())["runs"][1]
                self.assertEqual(totals["capture_queue_limit"], 384 if row["side"] == "baseline" else 192)
                for suffix in ("waits", "relieved", "timeouts", "us"):
                    key = "capture_backpressure_" + suffix
                    self.assertEqual(totals[key], int(run["status"][key]))
                pages = [p for p in run["jobs"] if p["schema"] == "kn.page_io.v1"]
                queue = [int(p["dispatched_us"]) - int(p["queued_us"]) for p in pages]
                self.assertEqual(totals["capture_queue_p99_us"], sorted(queue, reverse=True)[10])
                self.assertEqual(totals["capture_queue_sum_us"], sum(queue))
                writer, = (a for a in run["consumer_activities"] if a["task"] == "writer_start")
                for label, origin in (("writer", writer["begin_us"]), ("first_read", pages[0]["read_start_us"])):
                    for phase in ("read", "close"):
                        self.assertEqual(totals[f"{label}_to_last_{phase}_us"],
                                         int(pages[-1][phase + "_end_us"]) - int(origin))
            sampled_candidate = cost and row["side"] == "candidate"
            if timed or sampled_candidate:
                obs = row["consumer_cycle_observations"]
                clocks = obs["state_queries"]["observer_timing_us"]
                self.assertEqual(clocks["sampler_period"]["samples"], max(0, obs["samples"] - 1))
                self.assertEqual(clocks["observer_close"]["samples"], int(obs["samples"] > 0))
            self.assertEqual("consumer_cycle_observations" in row,
                             sampled_early or states or sampled_candidate or cycles and row["side"] == "candidate")
            self.assertEqual("state_queries" in row.get("consumer_cycle_observations", {}),
                             sampled_early or sampled_candidate or states and row["side"] == "candidate")
        self.assertEqual(passing["verdict"], "within_limits" if acceptable else "inconclusive")
        self.assertEqual(passing["overall"]["pairs"], count // 2)
        for arm in passing["pressure_arms"].values():
            self.assertEqual(arm["idle_load_metrics"]["read_to_close_us"]["samples"], 1024 * (count // 2))
        chosen = [C["raw_path"](self.root, i).read_bytes() for i in (1, 2, 3)]
        path = self.root / C["SNAPSHOT"]
        bad = json.loads(path.read_bytes())
        invalid = json.loads(chosen[2])
        page = next(p for p in invalid["runs"][1]["jobs"] if p["schema"] == "kn.page_io.v1")
        page["close_end_us"] = "0"
        for slot, data in ((2, b" " + chosen[0]), (3, C["encoded"](invalid))):
            C["raw_path"](self.root, slot).write_bytes(data)
            bad["idle_load_attempts"][slot - 1]["receipt_sha256"] = hashlib.sha256(data).hexdigest()
        C["raw_path"](self.root, 4).write_bytes(chosen[1])
        path.write_bytes(C["encoded"](bad))
        self.call("evaluate", *opts, code=1)
        result = self.call("evaluate", *opts[:-1], C["sha"](path.read_bytes()), code=2)
        self.assertEqual([r["outcome"] for r in result["idle_load_results"]],
                         ["observed", "invalid" if midpoint or cycles or states or early or sampled_early or fixed_early
                          or plan["schema"] == M["RECHECK_PLAN"] else "duplicate", "invalid", "digest_mismatch"]
                         + ["observed"] * (count - 4))
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["overall"]["pairs"], count // 2 - 2)
        if multiple:
            for side, n, missed in (("baseline", 1, 1), ("candidate", 4, 2)):
                coverage = result["pressure_arms"][side]["request_coverage"]
                if arrival:
                    n = 2
                expected = dict(planned=count * n // 2, completed=(count // 2 - missed) * n, unobserved=missed * n)
                if arrival:
                    expected["refused"] = 0
                self.assertEqual(coverage, expected)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--snapshot-sha256")
    args = parser.parse_args()
    if any(vars(args).values()):
        if not all(vars(args).values()):
            parser.error("specify the directory and both digests together")
        SAVED = args.directory, args.plan_sha256, args.snapshot_sha256
    unittest.main(argv=[sys.argv[0]], verbosity=2)
