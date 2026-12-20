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
INPUT = PRIOR = PROGRESS = WINDOWS = None


def page(queued, dispatched, duration=5, **changes):
    row = dict(queued_us=str(queued), dispatched_us=str(dispatched), writer_shutdown=False,
               capture_shutdown=False, read_source="fixture", outcome="published",
               read_start_us=str(queued), flush_start_us=str(dispatched), flush_end_us=str(dispatched + duration),
               close_end_us=str(dispatched + duration), writer_return_us=str(dispatched + duration))
    row.update(changes)
    return row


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
    options = parser.parse_args()
    PROGRESS, WINDOWS = options.progress, options.windows
    INPUT, PRIOR = options.input, options.prior
    unittest.main(argv=[sys.argv[0]], verbosity=2)
