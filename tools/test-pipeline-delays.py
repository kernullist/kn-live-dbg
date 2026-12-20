"""Exercise page and wait peak boundaries, optionally with private recordings."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


TOOL = Path(__file__).resolve().with_name("analyze-pipeline-delays.py")
M = runpy.run_path(str(TOOL))
C, PAGE, WAIT = (M[k] for k in ("C", "PAGE", "WAIT"))
INPUT = PRIOR = PROGRESS = WINDOWS = WORK = PHASES = None


def page(queued, dispatched, duration=5, **changes):
    row = dict(queued_us=str(queued), dispatched_us=str(dispatched), writer_shutdown=False,
               capture_shutdown=False, read_source="fixture", outcome="published",
               read_start_us=str(queued), flush_start_us=str(dispatched), flush_end_us=str(dispatched + duration),
               close_end_us=str(dispatched + duration), writer_return_us=str(dispatched + duration))
    row.update(changes)
    return row


class ClosureTests(unittest.TestCase):
    @staticmethod
    def trial():
        jobs = [page(2, 4, 8), page(10, 14, 4, read_start_us="6"), page(10, 19, 3)]
        calls = [dict(entry_us="9", deadline_us="15", return_us="20"),
                 dict(entry_us="21", deadline_us="20", return_us="21")]
        return dict(jobs=[dict(schema="kn.page_io.v1", **p) for p in jobs],
                    consumer_activities=[dict(task="sleep", begin_us="1", end_us="8"),
                                         dict(task="writer_join", begin_us="22", end_us="23")],
                    idle_windows=[dict(wait_requests=calls)])

    def test_first_tie_includes_flush_before_queue(self):
        report = M["PEAKS"]["page_closure"](self.trial(), 12)
        top = report["slowest_close"]
        self.assertEqual((top["page_attempt"], top["tied_pages"], top["read_to_close_us"]), (2, 2, 12))
        self.assertEqual((top["earlier_read_flush_us"], top["own_flush_us"]), (6, 4))
        self.assertEqual(report["page_flush_total_us"], 15)
        self.assertEqual(sum(top["outside_page_flush"].values()), 2)
        self.assertEqual(report["late_closure"]["overdue_pages"], 0)
        self.assertEqual(report["late_closure"]["overdue_wall_us"], 0)

    def test_three_overlapping_suffixes(self):
        # [7,12), [11,18), [15,22). No instant belongs to all three.
        late = M["PEAKS"]["page_closure"](self.trial(), 5)["late_closure"]
        self.assertEqual((late["overdue_pages"], late["peak_overdue_pages"]), (3, 2))
        self.assertEqual((late["overdue_page_us"], late["overdue_wall_us"]), (19, 15))
        self.assertEqual(late["during_page_flush"], dict(consumer_sleep_us=1, before_wait_deadline_us=4,
                                                         past_wait_deadline_us=4, outside_consumer_wait_us=3))
        self.assertEqual(late["outside_page_flush"], dict(consumer_sleep_us=0, before_wait_deadline_us=2,
                                                          past_wait_deadline_us=1, outside_consumer_wait_us=0))

    def test_coincident_boundaries_and_empty_intervals(self):
        parts, wall, total, depth = M["PEAKS"]["closure_intervals"](
            [(1, 4), (4, 4), (4, 6), (7, 10)], [(2, 2), (4, 7)],
            dict(consumer_sleep_us=[(2, 4)], before_wait_deadline_us=[(4, 6)]))
        self.assertEqual((wall, total, depth), (8, 8, 1))
        self.assertEqual(parts["during_page_flush"]["before_wait_deadline_us"], 2)
        self.assertEqual(parts["outside_page_flush"]["consumer_sleep_us"], 2)

    def test_reject_nonserial_or_ineligible_trials(self):
        for kind in ("reversed", "overlap", "scope", "sleep", "clock", "shutdown", "unread", "failed"):
            trial = self.trial()
            job = trial["jobs"][1]
            if kind == "sleep":
                trial["idle_windows"][0]["wait_requests"][0]["entry_us"] = "7"
            else:
                job.update(dict(reversed=dict(flush_end_us="13"), overlap=dict(dispatched_us="11"),
                                scope=dict(read_start_us="0"), clock=dict(queued_us="010"),
                                shutdown=dict(capture_shutdown=True), unread=dict(read_source=None),
                                failed=dict(outcome="failed"))[kind])
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                M["PEAKS"]["page_closure"](trial, 5)


class PeakTests(unittest.TestCase):
    def test_clip_earlier_attempts_across_shutdown(self):
        rows = [page(1, 10, outcome="failed"), page(2, 20, read_source=None),
                page(12, 26, capture_shutdown=True), page(22, 36, writer_shutdown=True)]
        result = M["page_peaks"](rows, "9")
        self.assertIsNone(result["normal"]["slowest_read"])
        group = result["shutdown"]
        self.assertEqual((group["eligible_reads"], group["page_attempts"]), ("2", "2"))
        p = group["slowest_read"]
        self.assertEqual((p["page_attempt"], p["queue_wait_us"], p["own_flush_us"]), ("3", "14", "5"))
        self.assertEqual((p["earlier_flushes"], p["earlier_flush_us"]), ("2", "8"))

    def test_zero_duration_is_a_sample(self):
        p = M["page_peaks"]([page(7, 7, 0)], "9")["normal"]["slowest_read"]
        self.assertEqual((p["read_to_close_us"], p["earlier_flushes"]), ("0", "0"))

    def test_exact_history_boundary(self):
        rows = [page(i, i) for i in range(10, 5140, 10)]
        for start, expected in ((14, ("evicted", None, None)), (15, ("complete", "512", "2560"))):
            p = M["page_peaks"](rows + [page(start, 5140)], "9")["normal"]["slowest_read"]
            self.assertEqual((p["flush_history"], p["earlier_flushes"], p["earlier_flush_us"]), expected)

    def test_writer_must_be_serial(self):
        with self.assertRaises((AssertionError, ValueError)):
            M["page_peaks"]([page(1, 5), page(2, 9)], "9")

    def peak(self, **changes):
        row = dict(reason="due", wake="writer", deadline_us="10", entry_us="2", return_us="21",
                   notice_handoff=dict(wake_us="19", observed_at_wake=True,
                                       first_post=dict(kind="writer", notify_us="13")))
        row.update(changes)
        on_time = dict(reason="end", wake="timeout", entry_us="1", deadline_us="10",
                       end_wake_us="10", return_us="10")
        return M["wait_peak"]([dict(wait_requests=[on_time]), dict(wait_requests=[row, row])])

    def test_split_wait_and_first_maximum(self):
        result = self.peak()
        self.assertEqual((result["requests"], result["late_returns"]), ("3", "2"))
        w = result["worst_late_return"]
        self.assertEqual((w["wait_ordinal"], w["return_lag_us"], w["post_at_wake"]), ("2", "11", "writer"))
        self.assertEqual((w["before_notify_lag_us"], w["after_notify_lag_us"], w["relock_lag_us"]),
                         ("3", "6", "2"))
        self.assertIsNone(self.peak(reason="end", wake="timeout", end_wake_us="10", return_us="10")["worst_late_return"])

    def test_later_post_is_not_a_wake(self):
        w = self.peak(wake="timeout", notice_handoff=dict(wake_us="19", observed_at_wake=False,
                      first_post=dict(kind="writer", notify_us="20")))["worst_late_return"]
        self.assertEqual((w["post_at_wake"], w["notify_us"], w["no_post_lag_us"]), (None, None, "9"))
        with self.assertRaises((AssertionError, ValueError)):
            self.peak(notice_handoff=dict(wake_us="19", observed_at_wake=True,
                                          first_post=dict(kind="writer", notify_us="20")))

    def test_expiration_and_end(self):
        w = self.peak(wake="expired", entry_us="21")["worst_late_return"]
        self.assertEqual((w["entry_us"], w["wake_us"], w["skipped_lag_us"]), ("21", None, "11"))
        w = self.peak(reason="end", wake="stop", end_wake_us="9")["worst_late_return"]
        self.assertEqual((w["no_post_lag_us"], w["relock_lag_us"]), ("0", "11"))

    def test_first_strictly_tighter_update_after_grant(self):
        updates = [dict(ahead_limit=str(x), flush_post_us=str(i))
                   for i, x in enumerate([112] * 17 + [111, 109], 1)]
        trial = dict(page_pacing=dict(read_permits=[dict(closed_after="17", finish_us="17")],
                                      flush_updates=updates))

        def permit(n):
            return M["permit_at_peak"](trial, M["P"]["START_128"], dict(page_attempt=str(n)))

        self.assertIsNone(permit(128))
        grant = permit(129)
        self.assertEqual((grant["pages_ahead_at_grant"], grant["ahead_limit"]), (112, 112))
        self.assertEqual(grant["first_tighter_update"], dict(published_closes=19, ahead_limit=109, flush_post_us=19))
        updates.pop()
        self.assertIsNone(permit(129)["first_tighter_update"])


class ResumeTests(unittest.TestCase):
    def test_one_poll_after_multiple_waits_and_extra_turn(self):
        calls = [
            dict(reason="notice", wake="notice", return_us="5", deadline_us="8",
                 notice_handoff=dict(wake_us="4", observed_at_wake=True, first_post=dict(notify_us="3"))),
            dict(reason="due", wake="writer", return_us="12", deadline_us="10",
                 notice_handoff=dict(wake_us="11", observed_at_wake=False, first_post=dict(notify_us="12"))),
            dict(reason="end", wake="timeout", return_us="23", deadline_us="20", end_wake_us="22")]
        window = dict(after_turn="1", deadline_ms="1", wait_requests=calls)
        result = M["resume_summary"]([window], [1, 14, 25])
        self.assertEqual(result["requests"], "3")
        self.assertIsNone(result["pending_wait_ordinal"])
        post = result["posted_at_wake"]
        self.assertEqual((post["wait_again"], post["max_return_to_poll_us"]), ("1", None))
        both = result["no_post_at_wake"]
        self.assertEqual((both["idle_polls"], both["ordinary_polls"]), ("1", "1"))
        self.assertEqual(both["worst_late_poll"], dict(wait_ordinal="3", poll_kind="ordinary",
                         notify_us=None, wake_us="22", deadline_us="20", return_us="23",
                         poll_entry_us="25", return_to_poll_us="2", poll_lag_us="5"))
        tie = M["resume_summary"]([window], [1, 15, 25])["no_post_at_wake"]["worst_late_poll"]
        self.assertEqual((tie["wait_ordinal"], tie["notify_us"], tie["poll_kind"]), ("2", None, "idle"))

    def test_zero_delay_and_no_late_poll(self):
        call = dict(reason="notice", wake="fill", return_us="3", deadline_us="4",
                    notice_handoff=dict(wake_us="3", observed_at_wake=True, first_post=dict(notify_us="2")))
        window = dict(after_turn="1", deadline_ms=None, wait_requests=[call])
        group = M["resume_summary"]([window], [1, 3])["posted_at_wake"]
        self.assertEqual((group["ordinary_polls"], group["max_return_to_poll_us"]), ("1", "0"))
        self.assertIsNone(group["worst_late_poll"])
        self.assertIsNone(M["resume_summary"]([window], [1, 4])["posted_at_wake"]["worst_late_poll"])
        peak = M["resume_summary"]([window], [1, 7])["posted_at_wake"]["worst_late_poll"]
        self.assertEqual((peak["notify_us"], peak["return_to_poll_us"], peak["poll_lag_us"]), ("2", "4", "3"))

    def test_expired_return_and_missing_poll(self):
        call = dict(reason="due", wake="expired", return_us="5", deadline_us="2")
        window = dict(after_turn="1", deadline_ms=None, wait_requests=[call])
        group = M["resume_summary"]([window], [1, 6])["expired_at_entry"]
        peak = group["worst_late_poll"]
        self.assertEqual((peak["wake_us"], peak["notify_us"], peak["poll_lag_us"]), (None, None, "4"))
        for polls in ([1], [1, 4]):
            with self.assertRaises((ValueError, AssertionError)):
                M["resume_summary"]([window], polls)


class WorkTests(unittest.TestCase):
    @staticmethod
    def trace():
        def action(task, begin, end, n=0):
            return dict(task=task, begin_us=str(begin), end_us=str(end), after_drains=str(n))

        def turn(a, b, *decisions):
            return dict(begin_us=str(a), end_us=str(b),
                        decisions=[dict(at_us=str(t), selected=name) for t, name in decisions])

        def batch(a, b, record=None):
            return dict(shutdown=False, drain_tail=dict(consumer_entry_us=str(a),
                        post_drain_ends_us=dict(drain_accounting=str(b))),
                        removals=[] if record is None else [dict(record_begin_us=str(record))])

        return dict(consumer_activities=[
            action("poll", 0, 0), action("writer_start", 1, 2), action("image", 2, 5),
            action("bundle", 5, 5), action("poll", 5, 5), action("live", 5, 7),
            action("poll", 11, 11, 1), action("poll", 15, 15, 2), action("poll", 15, 15, 2),
            action("image", 17, 19, 2), action("bundle", 19, 19, 2), action("poll", 20, 20, 2),
            action("poll", 26, 27, 3)],
            analysis_turns=[turn(5, 11, (5, "live_events"), (7, "pipeline_events")),
                            turn(11, 15, (11, "pipeline_events")), turn(15, 15, (15, None)),
                            turn(15, 19, (16, "image_sweeps")), turn(20, 26, (20, "pipeline_events"))],
            idle_windows=[dict(after_turn="1", deadline_ms="9"), dict(after_turn="3", deadline_ms="10"),
                          dict(after_turn="5", deadline_ms=None)],
            drain_batches=[batch(7, 11, 10), batch(11, 15), batch(22, 26, 25), dict(shutdown=True, final=True)])

    def test_work_ordinals_ties_and_empty_drains(self):
        stats, rows = M["PEAKS"]["work_for"](self.trace(), {2: "3", 3: "4", 5: "5"})
        self.assertEqual(stats["resolved_polls"], "5")
        self.assertEqual([r["outcome"] for r in rows], ["polls_with_record", "drain_without_record", "no_dispatch",
                                                       "dispatch_without_drain", "polls_with_record", "completion"])
        self.assertEqual([r["wait_ordinal"] for r in rows], [None, None, "3", "4", None, "5"])
        self.assertEqual(stats["ordinary"]["slowest_record"], dict(
            poll_ordinal="1", poll_entry_us="5", first_stage="live_events", first_dispatch_us="5",
            first_drain_us="7", first_record_us="10", elapsed_us="5"))
        self.assertEqual(stats["ordinary"]["slowest_dispatch"]["poll_ordinal"], "5")
        self.assertEqual(stats["idle"]["slowest_drain"]["elapsed_us"], "0")
        self.assertIsNone(stats["idle"]["slowest_record"])
        self.assertEqual(rows[1]["first_stage"], "pipeline_events")
        self.assertEqual(rows[3]["first_stage"], "image_sweeps")

    def test_work_rejects_unmatched_stages_records_and_terminal_poll(self):
        for case in ("kind", "early", "late", "moved", "missing", "extra", "after", "shutdown"):
            data = self.trace()
            turns = data["analysis_turns"]
            if case == "kind":
                turns[0]["decisions"][0]["selected"] = "ti_events"
            elif case == "early":
                data["drain_batches"][0]["removals"][0]["record_begin_us"] = "6"
            elif case == "late":
                turns[0]["decisions"][0]["at_us"] = "6"
            elif case == "moved":
                data["consumer_activities"][6]["after_drains"] = "0"
            elif case == "missing":
                data["consumer_activities"].pop()
            elif case == "extra":
                turns[0]["decisions"].pop()
            elif case == "after":
                data["consumer_activities"].append(dict(task="ti", after_drains="3", begin_us="27", end_us="28"))
            else:
                data["drain_batches"][2]["shutdown"] = True
            with self.subTest(case=case), self.assertRaises((AssertionError, ValueError)):
                M["PEAKS"]["work_for"](data, {})


class PhaseTests(unittest.TestCase):
    def wait(self, *, due=10, post=None, seen=False, ready=False, checks=2, first=6, last=15,
             wake=18, back=20, returned=None):
        call = dict(entry_us="1", deadline_us=str(due), return_us=str(back), reason="end", wake="timeout")
        if post is None:
            call["end_wake_us"] = str(wake)
        else:
            call.update(reason="notice", wake="notice",
                        notice_handoff=dict(wake_us=str(wake), observed_at_wake=seen,
                                            first_post=dict(kind="file", notify_us=str(post))))
        sample = dict(gate_request_us="2", gate_acquired_us="5", posted_at_entry=ready,
                      notify_return_us=str(returned) if returned is not None else None,
                      predicate_checks=str(checks), predicate_first_us=str(first), predicate_last_us=str(last))
        return M["PEAKS"]["consumer_wait_slices"](call, sample)

    def test_predicate_deadline_clipping(self):
        costs = M["PEAKS"]["durations"]
        self.assertEqual(costs(self.wait(due=4)), dict(pre_deadline_us=3, late_to_predicate_us=2,
                         late_in_predicate_wait_us=9, late_predicate_exit_us=3, late_state_lock_us=2))
        self.assertEqual(costs(self.wait())["late_in_predicate_wait_us"], 5)
        # The post first observed during state relock cannot explain a wake.
        self.assertEqual(self.wait(post=19, returned=20), self.wait())
        self.assertEqual(costs(self.wait(post=7, returned=9, seen=True, due=19))["late_state_lock_us"], 1)
        tied = self.wait(post=5, returned=5, seen=True, ready=True, checks=1, first=5, last=5, wake=5, back=5)
        self.assertEqual(sum(costs(tied).values()), 4)
        self.assertEqual(self.wait(first=6, last=6, due=6, checks=3)[2][1:], (6, 6))
        expired = dict(entry_us="11", deadline_us="10", return_us="11", wake="expired")
        self.assertEqual(M["PEAKS"]["consumer_wait_slices"](expired, None), [])
        with self.assertRaises(ValueError):
            M["PEAKS"]["consumer_wait_slices"](expired, {})

    def test_invalid_predicate_observations(self):
        for bad in (dict(first=4), dict(last=9), dict(last=19), dict(checks=0), dict(checks=1),
                    dict(first=16), dict(ready=True), dict(post=5, returned=7, seen=True),
                    dict(post=9, returned=16, seen=True), dict(post=9, returned=9, seen=False),
                    dict(post=5, returned=5, ready=True, seen=True, checks=1, first=6, last=7)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.wait(**bad)

    def test_admission_ties_and_writer_intersections(self):
        phases = M["PEAKS"]
        split = phases["admission_slices"]
        sample = dict(admission_poll="8", peer_push_begin_us="22", peer_push_end_us="30",
                      metadata_submit_begin_us="30", metadata_submit_end_us="35")
        admit = split(21, 36, 8, 30, sample)
        self.assertEqual(phases["durations"](admit), dict(other_admission_us=2, peer_push_us=8, metadata_submit_us=5))
        self.assertEqual(split(21, 36, 8, 30, None), [("unsplit_admission_us", 21, 36)])
        for key, bad in (("admission_poll", "7"), ("peer_push_end_us", "31"), ("metadata_submit_begin_us", "31"),
                         ("metadata_submit_end_us", "37"), ("peer_push_begin_us", False)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                split(21, 36, 8, 30, dict(sample, **{key: bad}))

        def job(start, before, pop, released, resumed):
            cursor = dict(wait_pops=str(before), relief_pop=str(pop), resume_pops=str(pop),
                          relief_us=str(released), resumed_us=str(resumed),
                          wait_depth="384", wait_crossings=str(before), resume_crossings=str(before + 1))
            return dict(schema="kn.page_io.v1", reporting=dict(first_wait_us=str(start), consumer_wait=cursor))

        removals = [dict(removed_us=str(t), depth_before_pop="384", pop_number=str(i))
                    for i, t in enumerate((21, 32, 34), 1)]
        removals[1]["depth_before_pop"] = "385"
        trial = dict(jobs=[job(12, 0, 1, 21, 25), job(26, 1, 3, 34, 37)],
                     drain_batches=[dict(shutdown=False, removals=removals)])
        rows = phases["writer_slices"](trial, self.wait() + admit)
        self.assertEqual(rows[0]["phase_parts_us"], dict(late_in_predicate_wait_us=3, late_predicate_exit_us=3,
                         late_state_lock_us=2, other_until_first_pop_us=1, first_to_relief_us=0, relief_to_resume_us=4))
        self.assertEqual(rows[1]["phase_parts_us"], dict(peer_push_us=4, metadata_submit_us=2,
                         other_until_first_pop_us=0, first_to_relief_us=2, relief_to_resume_us=3))
        removals[1]["depth_before_pop"] = "384"
        with self.assertRaises(ValueError):
            phases["writer_slices"](trial, admit)
        removals[1]["depth_before_pop"] = "385"
        removals[2]["removed_us"] = "35"
        with self.assertRaises(ValueError):
            phases["writer_slices"](trial, admit)


class RecordingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not INPUT:
            raise unittest.SkipTest("supply --input to check recorded status")
        cls.raw = C["read_bytes"](Path(INPUT[0]), C["MAX_BYTES"])
        C["check"](C["sha"](cls.raw) == C["pin"](INPUT[1]), "bad test input digest")

    def cli(self, *pairs, reject=False):
        args = [arg for pair in pairs for arg in ("--input", *pair)]
        run = subprocess.run([sys.executable, "-I", "-B", str(TOOL), *args], capture_output=True, timeout=120)
        if reject:
            self.assertEqual((run.returncode, run.stdout), (1, b""))
        else:
            self.assertEqual(run.returncode, 0, run.stderr)
            return json.loads(run.stdout)["delay_recordings"][0]

    def test_control_and_mixed_closure(self):
        args = [sys.executable, "-I", "-B", str(TOOL), "--page-closure", "--input", *INPUT]
        proc = subprocess.run(args, capture_output=True, timeout=180, check=True)
        report = json.loads(proc.stdout)
        self.assertEqual(report["schema"], "kn.pipeline_delay_report.v5")
        row, = report["delay_recordings"]
        self.assertIn("consumer_phases", row)
        limit = report["reference_limits"]["read_to_close_us"]
        for run in json.loads(self.raw)["runs"][:2]:
            trial = row["page_closure"][run["name"]]
            pages = [j for j in run["jobs"] if j["schema"] == "kn.page_io.v1"]
            reads = [(int(p["read_start_us"]), int(p["close_end_us"])) for p in pages]
            costs = [b - a for a, b in reads]
            slow = trial["slowest_close"]
            self.assertEqual(slow["page_attempt"], costs.index(max(costs)) + 1)
            late = trial["late_closure"]
            self.assertEqual(late["overdue_page_us"], sum(max(0, cost - limit) for cost in costs))
            last = wall = 0
            for a, b in sorted(reads):
                wall += max(0, b - max(a + limit, last))
                last = max(last, b)
            self.assertEqual(late["overdue_wall_us"], wall)
            for period, elapsed in [(slow, max(costs)), (late, wall)]:
                self.assertEqual(sum(sum(period[k].values()) for k in
                                     ("during_page_flush", "outside_page_flush")), elapsed)

    def test_closure_rejects_reused_controls_and_derived_fields(self):
        run = json.loads(self.raw)["runs"][0]
        known = set()
        M["R"]["register_page_times"](run, known)
        with self.assertRaisesRegex(ValueError, "page times reused"):
            M["verify"](self.raw, known, page_closure=True)
        for field in ("page_closure", "overdue_wall_us", "past_wait_deadline_us"):
            data = json.loads(self.raw)
            data["runs"][3]["status"][field] = None
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "derived delay fields"):
                M["verify"](C["encoded"](data), set(), page_closure=True)

    def test_native_phase_report_and_legacy_gaps(self):
        if not PHASES or not WORK:
            self.skipTest("supply --phases and --work")
        row = self.cli(PHASES)
        self.assertTrue(row["work_verified"] and row["status_verified"] and row["resume_verified"])
        self.assertNotIn("consumer_phases", self.cli(WORK))
        for pair in (WORK, PHASES):
            args = [sys.executable, "-I", "-B", str(TOOL), "--phases", "--input", *pair]
            report = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
            self.assertEqual(report["schema"], "kn.pipeline_delay_report.v4")
            record, = report["delay_recordings"]
            if pair == PHASES:
                self.assertEqual(record, row)
            source = json.loads(Path(pair[0]).read_bytes())["runs"][1]
            phases = record["consumer_phases"]
            self.assertEqual(phases["phase_probes_recorded"], pair == PHASES)
            self.assertEqual(sum(phases["phase_totals_us"].values()), record["pressure_maxima"]["run_wait_us"])
            requests = [c for win in source["idle_windows"] for c in win["wait_requests"]]
            for original, result in zip(requests, phases["consumer_wait_slices"], strict=True):
                values = result["phase_parts_us"]
                self.assertEqual(sum(values.values()), int(original["return_us"]) - int(original["entry_us"]))
                if original["wake"] != "expired":
                    self.assertEqual("late_unsplit_wake_us" in values, pair == WORK)
                    self.assertEqual("late_in_predicate_wait_us" in values, pair == PHASES)
            admits = [x for x in source["consumer_activities"] if x["task"] == "admit"]
            self.assertEqual(len(phases["admission_slices"]), 3)
            for original, result in zip(admits, phases["admission_slices"], strict=True):
                values = result["phase_parts_us"]
                self.assertEqual(sum(values.values()), int(original["end_us"]) - int(original["begin_us"]))
                self.assertEqual("unsplit_admission_us" in values, pair == WORK)
                self.assertEqual("peer_push_us" in values, pair == PHASES)
        self.cli(PHASES, WORK, reject=True)

    def test_reject_misplaced_or_inconsistent_phase_probes(self):
        if not PHASES or not WORK:
            self.skipTest("supply --phases and --work")
        for case in ("gate", "check", "clock", "zero", "unknown", "copied", "order", "missing", "poll", "outside",
                     "bootstrap", "computed", "hidden", "work", "old", "type", "null_gate", "null_admit"):
            data = json.loads(Path(PHASES[0]).read_bytes())
            trial = data["runs"][1]
            waves = trial["preparation_waves"]
            admit = waves[1]["admission_phases"]
            call = next(c for w in trial["idle_windows"] for c in w["wait_requests"] if "wait_gate" in c)
            gate = call["wait_gate"]
            if case == "gate":
                del call["wait_gate"]
            elif case == "check":
                gate["predicate_first_us"] = "0"
            elif case == "clock":
                gate["predicate_last_us"] = str(int(call["return_us"]) + 1)
            elif case == "zero":
                gate["predicate_checks"] = "0"
            elif case == "unknown":
                gate["extra"] = None
            elif case == "copied":
                data["runs"][0]["status"]["wait_gate"] = gate
            elif case == "null_gate":
                trial["misplaced"], call["wait_gate"] = gate, None
            elif case == "null_admit":
                trial["misplaced"], waves[1]["admission_phases"] = admit, None
            elif case == "order":
                admit["peer_push_end_us"] = str(int(admit["metadata_submit_begin_us"]) + 1)
            elif case == "missing":
                del waves[2]["admission_phases"]
            elif case == "poll":
                admit["admission_poll"] = waves[2]["admission_phases"]["admission_poll"]
            elif case == "outside":
                admit["metadata_submit_end_us"] = str(int(waves[1]["metadata"]["queued_us"]) - 1)
            elif case == "bootstrap":
                waves[0]["admission_phases"] = admit
            elif case == "computed":
                trial["phase_probes_recorded"] = True
            elif case == "hidden":
                data["runs"][3]["jobs"][0]["peer_push_begin_us"] = "1"
            elif case == "work":
                data["mode"] = M["WORK_MODE"]
                data["schema"] = "kn.pipeline_delay_test.v3"
            elif case == "old":
                data = json.loads(Path(WORK[0]).read_bytes())
                data["runs"][1]["status"]["admission_phases"] = admit
            else:
                admit["admission_poll"] = True
            with self.subTest(case=case), self.assertRaises((ValueError, LookupError, AssertionError)):
                M["verify"](C["encoded"](data), set())

    def test_work_snapshot_and_legacy_reconstruction(self):
        if not WORK or not PROGRESS:
            self.skipTest("supply --work and --progress")
        row = self.cli(WORK)
        source = json.loads(Path(WORK[0]).read_bytes())
        trial = source["runs"][1]
        self.assertTrue(row["work_verified"] and row["resume_verified"] and row["status_verified"])
        self.assertEqual(row["mixed_work"], trial["status"]["analysis_work_json"])
        self.assertEqual(len(row["poll_work"]), len(trial["analysis_turns"]) + 1)
        self.assertEqual(row["poll_work"][-1]["outcome"], "completion")
        self.assertEqual(set(row["pressure_maxima"]), set(M["P"]["LIMITS"]))
        self.assertNotIn("mixed_work", self.cli(PROGRESS))
        for pair in (PROGRESS, WORK):
            args = [sys.executable, "-I", "-B", str(TOOL), "--work", "--input", *pair]
            report = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
            self.assertEqual(report["schema"], "kn.pipeline_delay_report.v3")
            record, = report["delay_recordings"]
            if pair == WORK:
                self.assertEqual(record, row)
            else:
                self.assertFalse(record["work_verified"])
                self.assertTrue(record["resume_verified"])
                self.assertEqual(record["mixed_work"]["resolved_polls"], str(len(record["poll_work"]) - 1))
            direct = [int(p["wait_ordinal"]) for p in record["poll_work"] if p["wait_ordinal"] is not None]
            self.assertEqual(direct, sorted(set(direct)))
            self.assertEqual(len(direct), sum(int(g["idle_polls"]) + int(g["ordinary_polls"])
                                             for g in record["mixed_resume"].values() if isinstance(g, dict)))
        self.cli(PROGRESS, WORK, reject=True)

    def test_work_tampering_and_legacy_boundaries(self):
        if not WORK or not PROGRESS:
            self.skipTest("supply --work and --progress")
        key = "analysis_work_json"
        for case in ("counter", "cohort", "missing", "phase", "ordinal", "time", "early", "status", "mode",
                     "stale", "shadow", "field", "hidden", "prior"):
            data = json.loads(Path(WORK[0]).read_bytes())
            trial = data["runs"][1]
            report = trial["status"][key]
            groups = [report["ordinary"], report["idle"]]
            peak = next(g["slowest_record"] for g in groups if g["slowest_record"])
            if case == "counter":
                report["resolved_polls"] = "0"
            elif case == "cohort":
                data["runs"][0]["status"][key]["ordinary"]["work_timing_errors"] = "1"
            elif case == "missing":
                data["runs"][2]["status"].pop(key)
            elif case == "phase":
                peak["first_stage"] = "unknown"
            elif case == "ordinal":
                peak["poll_ordinal"] = "0"
            elif case == "time":
                peak["elapsed_us"] = "000"
            elif case == "early":
                peak["first_record_us"] = "0"
            elif case == "status":
                report["idle"]["no_dispatch"] = False
            elif case == "mode":
                data["mode"] = M["PROGRESS"]
            elif case == "stale":
                data["schema"] = "kn.pipeline_delay_test.v2"
            elif case == "shadow":
                trial["jobs"][0][key] = report
            elif case == "field":
                trial["work_verified"] = True
            elif case == "hidden":
                data["runs"][3]["status"][key]["slowest_drain"] = {}
            else:
                data = json.loads(Path(PROGRESS[0]).read_bytes())
                data["runs"][1]["status"][key] = report
            with self.subTest(case=case), self.assertRaises((ValueError, AssertionError, LookupError)):
                M["verify"](C["encoded"](data), set(), work=True)

    def test_native_report(self):
        row = self.cli(INPUT)
        self.assertTrue(row["status_verified"])
        self.assertIsNone(row["peak_permit"])
        status = json.loads(self.raw)["runs"][1]["status"]
        self.assertEqual((row["mixed_page_peak"], row["mixed_wait_peak"]), (status[PAGE], status[WAIT]))

    def test_bad_pins_and_duplicates_leave_stdout_empty(self):
        self.cli(INPUT, (INPUT[0], "0" * 64), reject=True)
        self.cli(INPUT, INPUT, reject=True)
        self.cli(*([INPUT] * 33), reject=True)

    def test_control_and_mixed_status_integrity(self):
        for case in ("attempt", "cohort", "overlap", "split", "clock", "missing", "hidden", "raw", "version"):
            data = json.loads(self.raw)
            trial = data["runs"][1]
            status = trial["status"]
            peak = status[PAGE]["normal"]["slowest_read"]
            if case == "attempt":
                peak["page_attempt"] = "0"
            elif case == "cohort":
                data["runs"][3]["status"][PAGE]["shutdown"]["eligible_reads"] = False
            elif case == "overlap":
                peak["earlier_flush_us"] = "-1"
            elif case == "split":
                status[WAIT]["late_returns"] = "-1"
            elif case == "clock":
                data["runs"][0]["status"][WAIT]["clock_domain"] = "unknown"
            elif case == "missing":
                data["runs"][2]["status"].pop(WAIT)
            elif case == "hidden":
                trial["jobs"][0][PAGE] = status[PAGE]
            elif case == "raw":
                trial["jobs"].pop()
            else:
                data["schema"] = "kn.idle_load_test.v11"
            with self.subTest(case=case), self.assertRaises((ValueError, AssertionError)):
                M["verify"](C["encoded"](data), set())

    def test_verified_resume_and_reconstructed_older_input(self):
        if not PROGRESS or not WINDOWS:
            self.skipTest("supply --progress and --windows for the new and earlier recordings")
        row = self.cli(PROGRESS)
        self.assertTrue(row["status_verified"] and row["resume_verified"])
        raw = C["read_bytes"](Path(PROGRESS[0]), C["MAX_BYTES"])
        self.assertEqual(C["sha"](raw), C["pin"](PROGRESS[1]))
        status = json.loads(raw)["runs"][1]["status"]
        self.assertEqual(row["mixed_resume"], status["analysis_resume_json"])
        self.assertEqual(row["mixed_resume"]["requests"], row["mixed_wait_peak"]["requests"])
        self.cli(INPUT, PROGRESS, reject=True)
        self.cli(WINDOWS, reject=True)
        for record in (INPUT, WINDOWS):
            args = [sys.executable, "-I", "-B", str(TOOL), "--progress", "--input", *record]
            report = json.loads(subprocess.run(args, capture_output=True, check=True, timeout=120).stdout)
            self.assertEqual(report["schema"], "kn.pipeline_delay_report.v2")
            old = report["delay_recordings"][0]
            self.assertTrue(old["status_verified"])
            self.assertFalse(old["resume_verified"])
            self.assertEqual(old["mixed_resume"]["requests"], old["mixed_wait_peak"]["requests"])

    def test_forged_progress_is_rejected(self):
        if not PROGRESS:
            self.skipTest("supply --progress to challenge recorded progress")
        raw = C["read_bytes"](Path(PROGRESS[0]), C["MAX_BYTES"])
        self.assertEqual(C["sha"](raw), C["pin"](PROGRESS[1]))
        key = "analysis_resume_json"
        for case in ("ordinal", "hidden", "control", "poll", "again", "missing", "version", "pending", "drop"):
            data = json.loads(raw)
            trial = data["runs"][1]
            report = trial["status"][key]
            if case == "ordinal":
                report["requests"] = "-1"
            elif case == "hidden":
                trial["jobs"][0][key] = None
            elif case == "control":
                data["runs"][3]["status"][key]["expired_at_entry"]["wait_returns"] = True
            elif case == "poll":
                report["posted_at_wake"]["idle_polls"] = "-1"
            elif case == "again":
                report["no_post_at_wake"]["wait_again"] = "999"
            elif case == "missing":
                data["runs"][0]["status"].pop(key)
            elif case == "version":
                data["schema"] = "kn.pipeline_delay_test.v1"
            elif case == "pending":
                report["pending_wait_ordinal"] = "1"
            else:
                trial["consumer_activities"].pop(next(i for i, r in enumerate(trial["consumer_activities"])
                                                      if r["task"] == "poll"))
            with self.subTest(case=case), self.assertRaises((ValueError, AssertionError, IndexError)):
                M["verify"](C["encoded"](data), set())

    def test_prior_is_reconstructed_only(self):
        if not PRIOR:
            self.skipTest("supply --prior for initial-fill replay")
        row = self.cli(PRIOR)
        self.assertFalse(row["status_verified"])
        self.assertEqual(row["receipt_sha256"], PRIOR[1])
        self.cli(PRIOR, INPUT, reject=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--prior", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--progress", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--windows", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--work", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--phases", nargs=2, metavar=("RECORDING", "SHA256"))
    options = parser.parse_args()
    PHASES = options.phases
    WORK = options.work
    PROGRESS, WINDOWS = options.progress, options.windows
    INPUT, PRIOR = options.input, options.prior
    unittest.main(argv=[sys.argv[0]], verbosity=2)
