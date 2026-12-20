"""Test the shutdown projection, the pinned repeat reader boundary and CLI behavior."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch


TOOL = Path(__file__).resolve().with_name("analyze-pressure-shutdown.py")
M = runpy.run_path(str(TOOL))
C, R = M["C"], M["R"]
FIXTURES = runpy.run_path(str(TOOL.with_name("test-pressure-repeats.py")))


class Timeline(unittest.TestCase):
    def test_groups_keep_missing_and_other_limits_separate(self):
        slots = [dict(slot=i, outcome="observed", exceeded=keys, cumulative_excess_us=dict(poll=i))
                 for i, keys in enumerate((["writer_wait_us"], ["run_wait_us"], ["shutdown_pops"],
                                           ["shutdown_pops", "run_wait_us"], ["run_wait_us"]), 1)]
        slots.extend([dict(slot=6, outcome="missing"), dict(slot=7, outcome="failed")])
        result = M["groups"](slots)
        self.assertEqual({k: r["slots"] for k, r in result.items()},
                         dict(neither=[1], wait_only=[2, 5], shutdown_only=[3], both=[4]))
        self.assertEqual(result["wait_only"]["cumulative_excess_us"], dict(poll=7))

    def test_accumulation_beyond_limit_spans_steps_and_pages(self):
        def part(key, duration, excess):
            return dict(wait_step=key, duration_us=duration, run_excess_us=excess)
        first = dict(wait_slices=[part("poll", 8, 0)])
        second = dict(wait_slices=[part("poll", 4, 2), part("after_checkpoint", 5, 5)])
        third = dict(wait_slices=[part("poll", 3, 3)])
        self.assertEqual(M["wait_costs"]([first], 8, 8)["cumulative_excess_us"], dict(poll=0))
        self.assertEqual(M["wait_costs"]([first, second, third], 20, 10),
                         dict(writer_blocked_us=dict(poll=15, after_checkpoint=5),
                              cumulative_excess_us=dict(poll=5, after_checkpoint=5)))
        for elapsed, limit in ((21, 11), (20, 11)):
            with self.assertRaises(ValueError):
                M["wait_costs"]([first, second, third], elapsed, limit)

    def test_receipt_only_non_page_interleaving_and_equal_clocks(self):
        suffix = [("page_receipt", 1), ("image_result", None), ("image_receipt", None),
                  ("page_result", 2), ("traversal", None), ("page_receipt", 2),
                  ("page_result", 3), ("page_receipt", 3)]
        result = M["page_sources"](suffix, [9, 10, 11], 10, 4)
        self.assertEqual((result["page_pairs"], result["receipt_only"]), (2, 1))
        self.assertEqual([result[k] for k in ("closed_before_sample", "closed_on_sample", "closed_after_sample")],
                         [1, 1, 1])
        self.assertEqual(result["first_excess_source"], dict(kind="traversal", writer_page=None))
        self.assertEqual(sum(result["by_kind"].values()), 8)
        self.assertIsNone(M["page_sources"](suffix, [9, 10, 11], 10, 8)["first_excess_source"])
        with self.assertRaises(ValueError):
            M["page_sources"](suffix[:-1], [9, 10, 11], 10, 4)

    def test_last_resume_counts_survivors_even_on_sample_tick(self):
        waits = [(1, 4, {}), (3, 6, dict(resume_pops="8", resume_depth="5", resumed_us="10"))]
        self.assertEqual(M["last_resume"](waits, 11, 6, 10, 14),
                         dict(writer_page=3, normal_pops_after_resume=3, retained_at_resume=2,
                              retained_after_resume=4, sample_minus_resume_us=0, completion_minus_resume_us=4))
        self.assertEqual(M["last_resume"](waits, 15, 1, 8, 9)["sample_minus_resume_us"], -2)
        self.assertEqual(M["last_resume"](waits, 15, 1, 8, 9)["retained_after_resume"], 1)
        self.assertIsNone(M["last_resume"]([], 15, 1, 8, 9))
        with self.assertRaises(ValueError):
            M["last_resume"](waits, 11, 1, 10, 14)

    def test_untimed_final_callback_and_admissions_after_poll(self):
        def locked(at, pops, depth):
            return dict(at_us=str(at), pops=str(pops), depth=str(depth))
        q = dict(before_idle=locked(6, 0, 1), last_event_return=locked(8, 2, 1),
                 completion_poll=locked(11, 2, 3), capture_joined=locked(12, 2, 4), writer_joined=locked(14, 2, 6))
        trial = dict(shutdown_queue=q, idle_windows=[dict(deadline_ms="1")])
        result = M["terminal"](trial, [dict(close_end_us=str(i)) for i in (7, 8, 9)], [None] * 8, [], 6, 2)
        self.assertEqual(result["shutdown_origin_totals"], dict(carried_into_idle=0, through_extra_callback=1,
                         through_completion_poll=2, through_capture_join=1, through_writer_join=2))
        self.assertEqual((result["sample_to_completion_us"], result["pages_tied"], result["pages_not_closed"]),
                         (3, 1, 1))
        for key in ("shutdown_sources", "shutdown_boundaries", "first_excess_minus_sample_us", "last_writer_resume"):
            self.assertIsNone(result[key])


class Frozen(unittest.TestCase):
    def setUp(self):
        fixtures = FIXTURES["FrozenInputs"]()
        fixtures.setUp()
        self.addCleanup(fixtures.doCleanups)
        self.plans = [fixtures.pending(k) for k in "12"]
        self.pin = R["register"](self.plans)["pressure_roster_sha256"]
        self.series = [fixtures.freeze(p) for p in self.plans]
        self.args = [sys.executable, "-I", "-B", str(TOOL)]
        for root, plan, snap in self.series:
            self.args.extend(["--series", str(root), plan, snap])
        self.args.extend(["--roster-sha256", self.pin])

    def call(self, args, code):
        result = subprocess.run(args, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, code, result.stderr[:250])
        return result

    def test_empty_studies_preserve_pins_without_observations(self):
        result = self.call(self.args, 2)
        self.assertEqual(result.stderr, b"")
        data = json.loads(result.stdout)
        self.assertEqual(data["schema"], "kn.pressure_shutdown.v1")
        self.assertFalse(data["complete"])
        self.assertEqual(data["verdict"], "inconclusive")
        self.assertEqual(data["pressure_roster_sha256"], self.pin)
        self.assertEqual(data["reader_sha256"], C["sha"](TOOL.read_bytes()))
        self.assertEqual(data["repeat_reader_sha256"], R["READER_PIN"])
        self.assertEqual(data["backlog_reader_sha256"], R["BACKLOG_PIN"])
        for study, (_, plan, snap) in zip(data["shutdown_studies"], self.series, strict=True):
            self.assertEqual((study["plan_sha256"], study["snapshot_sha256"]), (plan, snap))
            self.assertEqual([s["outcome"] for s in study["shutdown_slots"]], ["missing"] * 4)
            self.assertTrue(all(r["slots"] == [] for r in study["shutdown_groups"].values()))

    def test_reject_changed_pins_and_ambiguous_roles(self):
        for i in (-1, -3, -4):
            args = self.args.copy()
            args[i] = "0" * 64
            self.assertEqual(self.call(args, 1).stdout, b"")
        self.assertEqual(self.call(self.args + self.args[-2:], 2).stdout, b"")
        self.assertEqual(self.call(self.args + ["--development-series", *self.args[-5:-2]], 1).stdout, b"")

    def test_reject_output_alias(self):
        path = self.plans[0][0] / C["PLAN"]
        original = path.read_bytes()
        with path.open("ab") as sink:
            result = subprocess.run(self.args, stdout=sink, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((result.returncode, result.stderr), (1, b""))
        self.assertEqual(path.read_bytes(), original)

    def test_reader_change_after_replay(self):
        with patch.dict(M["analyze"].__globals__, READER_PIN="0" * 64):
            with self.assertRaisesRegex(ValueError, "shutdown reader changed"):
                M["analyze"](self.series)

    def test_changed_receipt_rejected_before_projection(self):
        root = self.series[0][0]
        C["raw_path"](root, 1).write_bytes(b"modified")
        with self.assertRaisesRegex(ValueError, "receipt changed"):
            R["observed_recording"](root, dict(slot=1), C["sha"](b"recorded"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
