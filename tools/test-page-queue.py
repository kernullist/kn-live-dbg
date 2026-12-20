"""Test queue ordering, coverage and writer clocks with an optional original containing a wait."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).with_name("analyze-page-queue.py")
M = runpy.run_path(str(TOOL))
Queue, B, R, P, C, E = (M[k] for k in ("Queue", "B", "R", "P", "C", "E"))
NATIVE = None


def pop(number, depth, tick):
    return dict(pop_number=str(number), depth_before_pop=str(depth), removed_us=str(tick))


def refilled():
    # Start above the threshold. The second removal crosses it, then
    # a tied admission refills the queue before the next removal.
    rows = [pop(1, 385, 110), pop(2, 384, 120), pop(3, 384, 150)]
    rows.extend(pop(387 - i, i, 200) for i in range(383, 0, -1))
    q = Queue([90] * 385 + [120], [*range(385), 383], rows)
    cursor = dict(wait_depth="385", wait_pops="0", wait_crossings="0", relief_pop="3", relief_us="150",
                  resume_depth="383", resume_pops="3", resume_crossings="2", resumed_us="160")
    return q, dict(first_wait_us="100", push_start_us="180", stop_observed=False, pressure_sleep_us="50",
                   consumer_wait=cursor)


class QueueTests(unittest.TestCase):
    def test_equal_ticks_do_not_choose_the_order(self):
        full = Queue([7, 7], [0, 1], [pop(1, 2, 7), pop(2, 1, 7)])
        split = Queue([7, 7], [0, 0], [pop(1, 1, 7), pop(2, 1, 7)])
        self.assertEqual((full.peak, split.peak), (2, 1))
        full.observe(7, 0, 2, 0)
        with self.assertRaisesRegex(ValueError, "observation"):
            split.observe(7, 0, 2, 0)

    def test_unreachable_depth_or_order(self):
        for inserted, depths, rows in (
                ([1], [0], []), ([1], [1], [pop(1, 1, 2)]), ([1], [0], [pop(2, 1, 2)]),
                ([3], [0], [pop(1, 1, 2)]), ([1, 2], [0, 1], [pop(1, 1, 3), pop(2, 1, 4)]),
                ([1] * 513, list(range(513)), [pop(i, 514 - i, 2) for i in range(1, 514)])):
            with self.subTest(count=len(inserted)), self.assertRaises(ValueError):
                Queue(inserted, depths, rows)

    def test_locked_observation_between_pops(self):
        rows = [dict(pop(1, 2, 40), pop_lock=dict(lock_acquired_us="30")), pop(2, 1, 50)]
        q = Queue([10, 20], [0, 1], rows)
        q.observe(20, 0, 2, 0)
        # The depth alone fits between removals but the second push
        # has not happened at tick 19. At 31 the consumer holds the lock.
        for tick in (19, 31):
            with self.assertRaises(ValueError):
                q.observe(tick, 0, 2, 0)

    def test_refill_and_final_relief(self):
        q, r = refilled()
        event = q.wait(4, r)
        self.assertEqual((event["first_crossing_pop"], event["relief_pop"], event["downward_crossings"]), (2, 3, 2))
        self.assertEqual([event[k] for k in ("first_removal_us", "wait_to_first_crossing_us", "refill_span_us",
                                             "relief_to_resume_us", "wait_to_resume_us")], [110, 20, 30, 10, 60])
        self.assertEqual(event["pressure_sleep_us"], 50)

    def test_stale_cursor_or_stop(self):
        q, r = refilled()
        for k, v in (("wait_pops", "1"), ("resume_depth", "382"), ("wait_depth", "384"),
                     ("wait_crossings", "1"), ("resume_crossings", "1"), ("relief_pop", "2"),
                     ("relief_us", "120"), ("resumed_us", "149"), ("resumed_us", "181")):
            other = deepcopy(r)
            other["consumer_wait"][k] = v
            with self.subTest(k=k, v=v), self.assertRaises(ValueError):
                q.wait(1, other)
        for change in (dict(stop_observed=True), dict(pressure_sleep_us="61")):
            with self.assertRaises(ValueError):
                q.wait(1, dict(r, **change))

    def test_initial_and_paced_bounds(self):
        pages = [dict(read_start_us="10")] * 1024
        for initial, paced, bounds in ((128, True, (278, 214)), (16, True, (54, 214)),
                                       (192, True, (406, 214)), (192, False, (406, 512))):
            profile = dict(page_lead="96" if paced else "0", read_permits=[{}] * (1024 - initial))
            proof = M["bounds"](pages, profile, initial, paced, [10] * 24, list(range(24)))
            self.assertEqual((proof["startup_depth_bound"], proof["later_depth_bound"]), bounds)
            self.assertEqual(proof["bound_excludes_wait"], initial < 192)

    def test_first_grant_requires_completed_removals(self):
        pages = [dict(read_start_us="10")] * 1024
        depths = [*range(278), 212]
        grant = dict(finish_us="10", pops_after="66")
        profile = dict(page_lead="96", read_permits=[grant] * 896)
        M["bounds"](pages, profile, 128, True, [10] * 279, depths)
        for change in (dict(pops_after="65"), dict(pops_after="67"), dict(finish_us="11")):
            broken = dict(profile, read_permits=[dict(grant, **change)] * 896)
            with self.assertRaisesRegex(ValueError, "required removals"):
                M["bounds"](pages, broken, 128, True, [10] * 279, depths)

    def test_threshold_without_wait_and_missing_slots(self):
        def row(mode, peak, blocked):
            return dict(mode=mode, outcome="recorded",
                        queue_evidence=dict(bound_excludes_wait=blocked, observed_queue_peak=peak, writer_wait_episodes=[]))
        data = M["summarize"]([row("a", 384, False), row("a", 383, False),
                               dict(outcome="failed"), row("b", 278, True)])
        self.assertEqual((data["recorded_slots"], data["planned_slots"]), (3, 4))
        a, b = data["queue_by_mode"]
        self.assertEqual((a["threshold_reached_runs"], a["runs_with_writer_wait"], a["bound_excludes_runs"]), (1, 0, 0))
        self.assertIsNone(a["wait_to_resume_us"]["maximum"])
        self.assertEqual(b["bound_excludes_runs"], 1)

    def test_wait_limit_and_refill_counts(self):
        q, r = refilled()
        items = [dict(q.wait(1, r), wait_to_resume_us=n) for n in (0, 250000, 250001)]
        evidence = dict(bound_excludes_wait=False, observed_queue_peak=q.peak, writer_wait_episodes=items)
        summary = M["summarize"]([dict(mode="a", outcome="recorded", queue_evidence=evidence)])["queue_by_mode"][0]
        self.assertEqual((summary["runs_with_writer_wait"], summary["refilled_episodes"]), (1, 3))
        self.assertEqual(summary["wait_to_resume_us"]["over_limit"], 1)


class ReaderTests(unittest.TestCase):
    def setUp(self):
        sandbox = tempfile.TemporaryDirectory(prefix="kn-page-queue-")
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)
        self.index = self.root / "prior.kncampaign"
        self.item = dict(receipt_sha256="1" * 64, control_timeline_sha256="2" * 64, mixed_timeline_sha256="3" * 64)
        self.digest = self.publish(self.index, self.item)
        self.groups = [(self.index, self.digest)]

    @staticmethod
    def publish(path, item):
        return C["publish"](path, dict(schema=E["SCHEMA"], controller=E["readers"](), excluded_page_recordings=[item]))

    def command(self, *args, code=1, sink=None):
        p = subprocess.run([sys.executable, "-I", "-B", TOOL, *args], timeout=300,
                           stdout=subprocess.PIPE if sink is None else sink, stderr=subprocess.PIPE)
        self.assertEqual(p.returncode, code, p.stderr[:128])
        if code == 1:
            self.assertFalse(p.stdout)
            return
        self.assertFalse(p.stderr)
        return json.loads(p.stdout)

    def registration(self, reader):
        exe = self.root / "fake.exe"
        exe.write_bytes(b"no process")
        root = self.root / "registered"
        if reader is B:
            plan = B["register"](root, exe, 2, self.groups, 1)["plan_sha256"]
        else:
            plan = R["register"](root, exe, 2, 2, self.groups)["plan_sha256"]
        C["publish"](root / R["START"], R["start_record"](plan))
        C["publish"](C["outcome_path"](root, 2), dict(schema="kn.idle_load_attempt.v1", plan_sha256=plan,
                     slot=2, receipt_sha256=None, outcome="short_request_refused"))
        recover = B["recover"] if reader is B else R["freeze"]
        snapshot = recover(root, plan)["snapshot_sha256"]
        return root, plan, snapshot

    def test_fixed_holes_and_refusal(self):
        root, pin, seal = self.registration(R)
        result = M["registered"](root, pin, seal, self.groups)
        self.assertEqual(result["plan_schema"], R["SCHEMA"])
        self.assertEqual(result["verdict"], "inconclusive")
        first = result["repeat_series"][0]
        self.assertEqual([x["outcome"] for x in first["queue_recordings"]][:3],
                         ["missing", "short_request_refused", "missing"])
        self.assertEqual(first["pressure_arms"][1]["request_coverage"]["refused"], 1)
        self.assertEqual(first["queue_by_mode"], [])

    def test_balanced_cli_lock_and_recovery(self):
        root, pin, seal = self.registration(B)
        args = ["registered", "--directory", root, "--plan-sha256", pin,
                "--snapshot-sha256", seal, "--development", self.index, self.digest]
        with R["exclusive"](root):
            self.command(*args)
        report = self.command(*args, code=2)
        self.assertEqual(report["verdict"], "inconclusive")
        self.assertFalse(report["complete"] or report["sealed_by_recorder"])
        for group in report["repeat_series"]:
            self.assertEqual((group["planned_slots"], group["recorded_slots"]), (8, 0))
            self.assertTrue(all(r["queue_evidence"] is None for r in group["queue_recordings"]))
        self.command(*args[:-1], "a" * 64)
        self.command(*args[:6], pin, *args[7:])
        path = C["outcome_path"](root, 2)
        original = path.read_bytes()
        with path.open("ab") as sink:
            self.command(*args, sink=sink)
        self.assertEqual(path.read_bytes(), original)
        path.unlink()
        self.command(*args)

    def test_recheck_after_evaluator(self):
        root, pin, seal = self.registration(B)
        evaluate = B["evaluate"]

        def changed(*args):
            result = evaluate(*args)
            C["outcome_path"](root, 2).unlink()
            return result

        with patch.dict(B, evaluate=changed), self.assertRaisesRegex(ValueError, "changed queue snapshot"):
            M["registered"](root, pin, seal, self.groups)

    def test_changed_index_after_evaluation(self):
        root, pin, seal = self.registration(R)
        evaluate = R["evaluate"]

        def changed(*args):
            result = evaluate(*args)
            self.index.write_bytes(b"{}")
            return result

        with patch.dict(R, evaluate=changed), self.assertRaisesRegex(ValueError, "digest"):
            M["registered"](root, pin, seal, self.groups)

    def test_incomplete_or_wrong_development_inputs(self):
        wrong = self.root / "wrong.bin"
        wrong.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "entire index"):
            M["development"](self.index, self.digest, [wrong, wrong])
        args = ["development", "--index", self.index, "--index-sha256", self.digest, "--input", wrong]
        self.command(*args)
        with wrong.open("ab") as sink:
            self.command(*args, sink=sink)
        self.assertEqual(wrong.read_bytes(), b"{}")

    def test_pinned_positive_and_corruption(self):
        if not NATIVE:
            self.skipTest("supply a pinned original with a recorded writer wait")
        path, digest = NATIVE
        raw = M["read"](path, digest)
        item = E["identity"](raw)
        index = self.root / "control.kncampaign"
        pin = self.publish(index, item)
        data = json.loads(raw.decode("utf-8-sig"))
        t = data["runs"][1]
        pages = [p for p in t["jobs"] if p["schema"] == "kn.page_io.v1"]
        reports = [(n, p["reporting"]) for n, p in enumerate(pages, 1) if p["reporting"]["consumer_wait"]]
        self.assertTrue(reports)
        args = ["development", "--index", index, "--index-sha256", pin, "--input", path]
        result = self.command(*args, code=0)
        self.assertIsNone(result["verdict"])
        row = result["queue_recordings"][0]
        self.assertEqual(row["receipt_sha256"], digest)
        waits = row["queue_evidence"]["writer_wait_episodes"]
        self.assertEqual(len(waits), len(reports))
        removals = [r for batch in t["drain_batches"] for r in batch["removals"]]
        for event, (n, report) in zip(waits, reports):
            c = report["consumer_wait"]
            pops = removals[int(c["wait_pops"]):int(c["resume_pops"])]
            releases = [p for p in pops if int(p["depth_before_pop"]) == 384]
            self.assertEqual(event["writer_page"], n)
            self.assertEqual(event["first_crossing_us"], int(releases[0]["removed_us"]))
            self.assertEqual(event["relief_us"], int(releases[-1]["removed_us"]))
            self.assertEqual(event["wait_to_resume_us"], int(c["resumed_us"]) - int(report["first_wait_us"]))
        # The raw digest still matches a new index with the wrong control timeline.
        forged = self.root / "wrong.kncampaign"
        bad = self.publish(forged, dict(item, control_timeline_sha256="0" * 64))
        with self.assertRaisesRegex(ValueError, "timeline"):
            M["development"](forged, bad, [path])
        # Change the queue after indexing and recompute all outer digests.
        t["diagnostic_admissions"]["depth_before"][0] = "1"
        changed = self.root / "changed.kncampaign"
        changed.write_bytes(json.dumps(data).encode())
        other = self.root / "bad.kncampaign"
        digest = self.publish(other, E["identity"](changed.read_bytes()))
        self.command("development", "--index", other, "--index-sha256", digest, "--input", changed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", nargs=2, metavar=("RECORDING", "SHA256"))
    NATIVE = parser.parse_args().input
    unittest.main(argv=[sys.argv[0]], verbosity=2)
