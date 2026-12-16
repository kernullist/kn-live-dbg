"""Check backlog boundaries and the real reader on a private frozen series."""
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


TOOL = Path(__file__).resolve().with_name("analyze-page-backlog.py")
M = runpy.run_path(str(TOOL))
C = M["C"]
SAVED = None


def example():
    def page(read, queued, dispatch, wait=False):
        clocks = dict(zip(("dispatched_us", "write_start_us", "write_end_us", "flush_start_us",
                           "flush_end_us", "close_end_us", "writer_return_us"),
                          (str(dispatch + step) for step in (0, 2, 4, 5, 8, 9, 20))))
        reporting = dict(first_wait_us="22" if wait else None,
                         consumer_wait=dict(resumed_us="27") if wait else None)
        return dict(read_source="owned", read_start_us=str(read), read_end_us=str(read + 1),
                    queued_us=str(queued), reporting=reporting, **clocks)
    return dict(idle_windows=[], jobs=[page(1, 3, 10, True),
                      dict(family="image_reads", queued_us="9", dispatched_us="31", writer_return_us="34"),
                      dict(family="evidence_bundle", queued_us="8", dispatched_us="35", writer_return_us="38"),
                      page(4, 6, 50), page(10, 16, 72)],
                sweeps=[dict(manifest_start_us="38", manifest_end_us="44")])


class Boundaries(unittest.TestCase):
    def test_service_and_exposure_are_distinct(self):
        rows, work, pressure = M["account"](example())
        self.assertEqual(pressure["outside"], 5)
        self.assertEqual([r["page_queue_us"] for r in rows], [7, 44, 56])
        self.assertEqual([r["read_to_close_us"] for r in rows], [18, 55, 71])
        self.assertEqual(work, dict(prepare=6, write=6, to_flush=3, flush=9, close=3, report=28,
                                    pressure=5, image_reads=3, evidence_bundle=3, manifest=6))
        self.assertEqual(rows[0]["page_queue_parts_us"]["before_first_dispatch"], 7)
        self.assertEqual(rows[1]["page_queue_parts_us"],
                         dict(prepare=2, write=2, to_flush=1, flush=3, close=1, report=6, pressure=5,
                              image_reads=3, evidence_bundle=3, manifest=6, before_first_dispatch=4, between_jobs=8))
        self.assertEqual(rows[2]["page_queue_parts_us"],
                         dict(prepare=2, write=2, to_flush=1, flush=5, close=2, report=17, pressure=5,
                              image_reads=3, evidence_bundle=3, manifest=6, before_first_dispatch=0, between_jobs=10))
        summary = M["groups"](rows, 55)
        self.assertEqual(summary["all_pages"]["page_queue_parts_us"]["pressure"], 10)
        self.assertEqual(summary["late_pages"]["pages"], 1)
        self.assertEqual(summary["late_pages"]["queue_over_limit"], 1)
        self.assertEqual(M["groups"](rows, 56)["late_pages"]["queue_over_limit"], 0)
        self.assertIsNone(M["groups"](rows, 71)["late_pages"]["page_queue_us"]["p99"])

    def test_clipped_and_touching_waits(self):
        for queued, expected in ((22, 5), (24, 3), (27, 0), (72, 0)):
            trial = example()
            trial["jobs"][-1]["queued_us"] = str(queued)
            rows, _, _ = M["account"](trial)
            row = rows[-1]
            self.assertEqual(row["page_queue_parts_us"]["pressure"], expected)
            self.assertEqual(sum(row["page_queue_parts_us"].values()), 72 - queued)
            self.assertEqual(row["read_to_queue_us"] + row["page_queue_us"] + row["own_dispatch_to_close_us"], 71)

    def test_pressure_nested_in_queue_and_deadline(self):
        trial = example()
        trial["jobs"][-1]["queued_us"] = "24"
        calls = [dict(entry_us="20", deadline_us="21", return_us="23", reason="notice", wake="notice"),
                 dict(entry_us="23", deadline_us="23", return_us="24", reason="due", wake="expired"),
                 dict(entry_us="24", deadline_us="26", return_us="29", reason="end", wake="timeout")]
        trial["idle_windows"] = [dict(wait_requests=calls)]
        rows, work, pressure = M["account"](trial)
        self.assertEqual(pressure, dict(notice_before=0, notice_late=1, due_before=0, due_late=0,
                                        end_before=2, end_late=1, outside=1))
        self.assertEqual(sum(pressure.values()), work["pressure"])
        self.assertEqual(rows[-1]["queue_pressure_parts_us"], dict(pressure, notice_late=0, outside=0))
        counts = M["summarize"](rows, 10)
        self.assertEqual(sum(counts["queue_pressure_parts_us"].values()), counts["page_queue_parts_us"]["pressure"])
        self.assertEqual(counts["queue_pressure_parts_us"]["end_before"], 4)
        calls[2]["entry_us"] = "22"
        with self.assertRaises(ValueError):
            M["account"](trial)

    def test_extra_turn_and_refill(self):
        # Only the second turn belongs to this tail. A stage may be
        # selected twice in a turn or consume its budget before any pop.
        point = dict(at_us="10", depth="383", after_drains="1", pops="3")
        call = dict(reason="end", wake="timeout", entry_us="30", deadline_us="40",
                    end_wake_us="43", return_us="45")
        window = dict(wait_requests=[dict(call, wake="expired"), call],
                      deadline_ms="42", idle_entry_queue=point, after_turn="1")
        decision = dict(selected="pipeline_events", allowance_ms="25", events="385")
        extra = dict(begin_us="12", end_us="29", decisions=[decision, decision, dict(events="383", selected=None)])
        drain = dict(drain_start_us="13", drain_end_us="19", removals=[{}, {}], budget_ms="25", exit_reason="budget")
        trial = dict(idle_windows=[window], analysis_turns=[{}, extra],
                     drain_batches=[{}, drain, dict(drain, removals=[], drain_start_us="21", drain_end_us="27")])
        wait = dict(resumed_us="50", wait_pops="5", wait_depth="384")
        pressure = dict(end_before=10, end_late=5)
        match = M["end_wait_drains"]
        row, = match(trial, [(90, 28, wait)], pressure)
        self.assertEqual(row, dict(writer_page=90, after_turn=1, wait_request=2, idle_depth=383, writer_wait_depth=384,
                                   idle_to_writer_wait=dict(admitted=3, pops=2),
                                   extra_drains=[dict(budget_ms=25, elapsed_us=6, exit_reason="budget", pops=i)
                                                 for i in (2, 0)],
                                   last_decision_depth=383, last_selection=None,
                                   before_us=10, late_wake_us=3, relock_us=2))
        for start in (9, 10):
            first, = match(trial, [(2, start, wait)], pressure)
            self.assertIsNone(first["idle_to_writer_wait"])
        # Two consecutive waits after the same turn can intersect a
        # single writer episode. Preserve both identities and one turn ID.
        window["wait_requests"].append(dict(call, entry_us="46", deadline_us="48",
                                            end_wake_us="50", return_us="51"))
        both = match(trial, [(90, 28, wait)], dict(end_before=12, end_late=7))
        self.assertEqual([(x["after_turn"], x["wait_request"], x["before_us"]) for x in both],
                         [(1, 2, 10), (1, 3, 2)])
        window["wait_requests"].pop()
        with self.assertRaises(ValueError):
            match(trial, [(3, 28, wait)], dict(pressure, end_late=4))
        with self.assertRaises(ValueError):
            match(trial, [(3, 28, dict(wait, wait_pops="6"))], pressure)
        with self.assertRaises(ValueError):
            match(trial, [(3, 28, dict(wait, wait_depth="378"))], pressure)
        # A selected stage is not a terminal sample. Do not borrow a
        # neighbouring drain if the extra turn did not select events.
        extra["decisions"] = [dict(selected="live_events", events="380")]
        only, = match(trial, [(1, 28, dict(wait, wait_pops="3", resumed_us="41"))],
                      dict(end_before=10, end_late=1))
        self.assertEqual((only["extra_drains"], only["last_selection"], only["last_decision_depth"],
                          only["late_wake_us"], only["relock_us"]), ([], "live_events", 380, 1, 0))
        self.assertEqual(match(trial, [(1, 45, wait)], dict(end_before=0, end_late=0)), [])

    def test_crossings_are_not_wake_times(self):
        def pop(i, depth, sample):
            return dict(depth_before_pop=str(depth), removed_us="10", pop_number=str(i),
                        record_cost=dict(record_thread_cpu=dict(start_us=str(sample))))
        trial = dict(drain_batches=[dict(shutdown=False, removals=[
            pop(1, 384, 1010), pop(2, 384, 1011), pop(3, 383, 1200)]),
            dict(shutdown=True, removals=[pop(4, 384, 1300)])])
        waits = [(2, 7, dict(relief_pop="2"))]
        groups = M["crossing_samples"](trial, waits)
        self.assertEqual(groups, dict(at_resume=[1001], other=[1000]))
        summary = M["crossing_summary"](groups)
        self.assertEqual((summary["at_resume"]["over_1ms"], summary["other"]["over_1ms"]), (1, 0))
        self.assertIsNone(M["crossing_summary"](M["crossing_samples"](trial, []))["at_resume"]["maximum"])
        for broken in (waits * 2, [(2, 7, dict(relief_pop="3"))], [(2, 7, dict(relief_pop="4"))]):
            with self.assertRaises(ValueError):
                M["crossing_samples"](trial, broken)
        trial["drain_batches"][0]["removals"][1] = pop(2, 384, 9)
        with self.assertRaises(ValueError):
            M["crossing_samples"](trial, waits)

    def test_invalid_partition_is_rejected(self):
        for broken in ("pressure", "overlap", "order", "clock", "family"):
            trial = example()
            if broken == "pressure":
                trial["jobs"][0]["reporting"]["consumer_wait"]["resumed_us"] = "31"
            elif broken == "overlap":
                trial["sweeps"][0]["manifest_start_us"] = "37"
            elif broken == "order":
                trial["jobs"][-1]["flush_end_us"] = "76"
            elif broken == "clock":
                trial["jobs"][0]["queued_us"] = "0"
            else:
                trial["jobs"][1]["family"] = "unregistered"
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                M["account"](trial)


class Campaign(unittest.TestCase):
    def call(self, root, plan, snapshot, *args, code):
        proc = subprocess.run([sys.executable, "-I", "-B", str(TOOL), "--directory", str(root),
                               "--plan-sha256", plan, "--snapshot-sha256", snapshot, *args],
                              capture_output=True, timeout=120)
        self.assertEqual(proc.returncode, code, proc.stderr.decode(errors="replace"))
        if code == 1:
            self.assertFalse(proc.stdout)
        if proc.stdout:
            return json.loads(proc.stdout)

    def test_bad_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            for args in (("--page", "0"), ("--page", "1025"), ("--page", "2", "--page", "1")):
                self.assertIsNone(self.call(folder, "0" * 64, "0" * 64, *args, code=2))

    def test_saved_and_missing(self):
        if SAVED is None:
            self.skipTest("supply a complete frozen series to exercise native replay")
        source, digest, snapshot = SAVED
        plan = M["PAIRED"]["validate_plan"](C["document"](source / C["PLAN"], digest))
        attempts = C["read_snapshot"](source, plan, digest, snapshot)
        # Use a private copy of the first block for limit and tamper tests.
        plan["attempts"] = 4
        for key in plan["idle_load_limits"]:
            plan["idle_load_limits"][key] = 2069 if key == "shutdown_pops" else 300_000_000
        with tempfile.TemporaryDirectory(prefix="kn-backlog-") as folder:
            root = Path(folder)
            pin = C["publish"](root / C["PLAN"], plan)
            waiting = set()
            for i, attempt in enumerate(attempts[:4], 1):
                raw = C["raw_path"](source, i).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), attempt["receipt_sha256"])
                jobs = json.loads(raw)["runs"][1]["jobs"]
                if any(j["reporting"]["consumer_wait"] for j in jobs if "reporting" in j):
                    waiting.add("baseline" if i in (1, 4) else "candidate")
                C["raw_path"](root, i).write_bytes(raw)
                C["publish"](C["outcome_path"](root, i), dict(attempt, plan_sha256=pin))
            saved = C["snapshot"](root, plan, pin)
            expected = len(waiting) == 2
            result = self.call(root, pin, saved, "--page", "1024", code=0 if expected else 2)
            self.assertEqual(result["complete"], expected)
            self.assertEqual(result["verdict"], "within_limits" if expected else "inconclusive")
            for arm in result["page_backlog_arms"].values():
                self.assertEqual(arm["all_pages"]["pages"], 2048)
                self.assertEqual(arm["late_pages"]["pages"], 0)
            self.assertEqual(result["idle_load_limits"], plan["idle_load_limits"])
            for item in result["page_backlog_slots"]:
                self.assertEqual(item["exceeded"], [])
                self.assertEqual(item["selected_page"]["writer_page"], 1024)
                windows = item["end_wait_drains"]
                self.assertEqual(item["writer_pressure_parts_us"]["end_before"], sum(w["before_us"] for w in windows))
                self.assertEqual(item["writer_pressure_parts_us"]["end_late"],
                                 sum(w["late_wake_us"] + w["relock_us"] for w in windows))
                self.assertEqual(set(item["crossing_to_sample_us"]), {"at_resume", "other"})
                for row in (item["longest_read_to_close"], item["selected_page"]):
                    self.assertEqual(row["page_queue_us"], sum(row["page_queue_parts_us"].values()))
            self.call(root, "1" * 64, saved, code=1)
            self.call(root, pin, "2" * 64, code=1)

            real = C["read_bytes"]
            reads = 0

            def changed(path, cap):
                nonlocal reads
                raw = real(path, cap)
                if path == C["raw_path"](root, 1):
                    reads += 1
                    if reads == 2:
                        return raw + b" "
                return raw
            # Both decodes must correspond to the hash-bound snapshot bytes.
            with patch.dict(C, read_bytes=changed), self.assertRaisesRegex(ValueError, "changed during replay"):
                M["analyze"](root, pin, saved)
            C["raw_path"](root, 1).write_bytes(b"{}")
            C["raw_path"](root, 4).unlink()
            failed = self.call(root, pin, saved, "--page", "1", code=2)
            self.assertEqual(failed["verdict"], "inconclusive")
            self.assertEqual([r["outcome"] for r in failed["page_backlog_slots"]],
                             ["digest_mismatch", "observed", "observed", "unreadable"])
            self.assertNotIn("selected_page", failed["page_backlog_slots"][0])
            base = failed["page_backlog_arms"]["baseline"]
            self.assertEqual(base["unobserved_slots"], [1, 4])
            self.assertEqual(base["all_pages"]["pages"], 0)
            self.assertIsNone(base["all_pages"]["page_queue_us"]["maximum"])
            self.assertIsNone(base["writer_work_us"])
            self.assertIsNone(base["writer_pressure_parts_us"])
            self.assertIsNone(base["crossing_to_sample_us"])
            self.assertNotIn("end_wait_drains", failed["page_backlog_slots"][0])
            self.assertNotIn("crossing_to_sample_us", failed["page_backlog_slots"][0])
            self.assertNotIn("exceeded", failed["page_backlog_slots"][0])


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
