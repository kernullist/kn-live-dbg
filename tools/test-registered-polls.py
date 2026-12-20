"""Exercise poll, wait and drain accounting and the pinned private reader."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).with_name("analyze-registered-polls.py")
M = runpy.run_path(str(TOOL))
REG, C, replay = (M[k] for k in ("REG", "C", "replay_intervals"))
NATIVE = None


def action(task, begin, end, drains=0):
    return dict(task=task, begin_us=str(begin), end_us=str(end), after_drains=str(drains))


def wait(why, wake, decision, entry, due, gate, back):
    call = dict(reason=why, wake=wake, decided_us=str(decision), entry_us=str(entry),
                deadline_us=str(due), return_us=str(back))
    if gate is not None:
        if why == "end":
            call["end_wake_us"] = str(gate)
        else:
            call["notice_handoff"] = dict(wake_us=str(gate), observed_at_wake=False, first_post=None)
    return call


def fixture():
    # At an 85 us poll limit, the threshold bisects the idle drain.
    first = [wait("notice", "notice", 140, 141, 150, 148, 154),
             wait("due", "writer", 155, 156, 159, 170, 171),
             wait("end", "timeout", 201, 202, 215, 230, 240)]
    first[1]["notice_handoff"].update(observed_at_wake=True, first_post=dict(notify_us="163"))
    return dict(consumer_activities=[
        action("poll", 80, 81), action("writer_start", 85, 86), action("poll", 100, 101),
        action("live", 102, 107), action("poll", 180, 182, 1), action("poll", 250, 252, 2),
        action("admit", 252, 258, 2), action("poll", 280, 285, 2)],
        analysis_turns=[dict(end_us=x) for x in ("130", "200", "260")],
        drain_batches=[dict(drain_tail=dict(consumer_entry_us="108",
                                             post_drain_ends_us=dict(drain_accounting="122", status_record="124"))),
                       dict(drain_tail=dict(consumer_entry_us="183", post_drain_ends_us=dict(drain_accounting="195")))],
        idle_windows=[dict(after_turn="1", start_us="135", return_us="244", deadline_ms="1", wait_requests=first),
                      dict(after_turn="3", start_us="265", return_us="275", deadline_ms=None,
                           wait_requests=[wait("notice", "expired", 265, 270, 270, None, 270)])])


class Intervals(unittest.TestCase):
    def test_extra_turn_and_drains(self):
        first, second = replay(fixture(), 85)
        self.assertEqual([first["gap_us"], second["gap_us"]], [150, 30])
        self.assertEqual([first["poll_excess_us"], second["poll_excess_us"]], [65, 0])
        self.assertIsNone(second["extra_turn"])
        self.assertEqual(first["ordinary_turn"]["consumer_task_us"],
                         dict(poll=1, short_request=0, admit=0, live=5, ti=0, image=0, bundle=0, events=16, unassigned=8))
        self.assertEqual(first["extra_turn"]["consumer_task_us"]["events"], 12)
        over = first["extra_turn"]["late_consumer_task_us"]
        self.assertEqual((over["events"], over["unassigned"], sum(over.values())), (10, 5, 15))
        self.assertEqual(second["ordinary_turn"]["consumer_task_us"]["admit"], 6)
        self.assertEqual(sum(first["poll_phases_us"].values()), 150)
        self.assertEqual(sum(x["duration_us"] for x in first["past_poll_limit"]), 65)

    def test_repeated_and_cross_deadline_waits(self):
        first, second = replay(fixture(), 85)
        a, b, end = first["poll_wait_details"]
        self.assertEqual([(x["following_step"], x["return_to_step_us"]) for x in (a, b, end)],
                         [("wait_again", 1), ("idle_poll", 9), ("ordinary_poll", 10)])
        self.assertEqual([x["wait_ordinal"] for x in (a, b, end, *second["poll_wait_details"])], [1, 2, 3, 4])
        self.assertEqual((a["before_wake_deadline_us"], a["past_wake_deadline_us"],
                          a["early_relock_us"], a["late_relock_us"]), (7, 0, 2, 4))
        self.assertEqual((b["before_wake_deadline_us"], b["past_wake_deadline_us"]), (3, 11))
        self.assertEqual((end["deadline_from_poll_us"], end["observed_wake_from_poll_us"],
                          end["return_from_poll_us"], end["late_relock_us"]), (115, 130, 140, 10))
        parts = first["poll_phases_us"]
        self.assertEqual((parts["before_notify_lag"], parts["after_notify_lag"], parts["no_post_lag"]), (4, 7, 15))

    def test_expired_is_not_a_zero_duration_sample(self):
        rows = replay(fixture(), 150)
        expired, = rows[1]["poll_wait_details"]
        self.assertIsNone(expired["observed_wake_from_poll_us"])
        self.assertIsNone(expired["past_wake_deadline_us"])
        self.assertEqual(expired["decision_to_entry_us"], 5)
        item = dict(outcome="recorded", poll_limit_exceeded=False, slot=1, poll_gaps=rows)
        stats = M["summarize"]([item, dict(outcome="missing", slot=2)], 150)
        self.assertEqual((stats["planned_slots"], stats["recorded_slots"], stats["samples"]), (2, 1, 2))
        self.assertEqual((stats["wait_requests"], stats["expired_at_entry"]), (4, 1))
        self.assertEqual((stats["wake_lateness_us"]["samples"], stats["wake_lateness_us"]["total"]), (3, 26))
        self.assertEqual((stats["maximum"], stats["over_limit"], stats["exceeded_slots"]), (150, 0, []))

    def test_no_wait_or_measurement(self):
        trial = fixture()
        for window in trial["idle_windows"]:
            window["wait_requests"] = []
        rows = replay(trial, 0)
        self.assertTrue(all(not g["poll_wait_details"] and g["gap_us"] == g["poll_excess_us"] for g in rows))
        empty = M["summarize"]([dict(slot=1, outcome="failed")], 1)
        self.assertIsNone(empty["maximum"])
        self.assertIsNone(empty["poll_excess_by_phase_us"])
        self.assertIsNone(empty["wake_lateness_us"]["p99"])

    def test_tied_boundaries_follow_action_ordinals(self):
        trial = fixture()
        calls = trial["idle_windows"][0]["wait_requests"]
        calls[1]["return_us"] = "180"
        calls[2]["decided_us"] = "200"
        trial["idle_windows"][0]["return_us"] = "250"
        trial["consumer_activities"][4]["end_us"] = "180"
        first, _ = replay(trial, 80)
        self.assertEqual(first["poll_wait_details"][1]["return_to_step_us"], 0)
        self.assertEqual(sum(first["extra_turn"]["late_consumer_task_us"].values()), 20)
        self.assertEqual(first["poll_phases_us"]["to_next_poll"], 0)

    def test_malformed_and_overlapping_timelines(self):
        variants = []
        for section, index, change in (
            ("consumer_activities", 3, dict(begin_us="100")), ("consumer_activities", 2, dict(task="unassigned")),
            ("analysis_turns", 1, dict(end_us="190")), ("idle_windows", 1, dict(after_turn="2")),
            ("idle_windows", 0, dict(start_us="145")), ("idle_windows", 0, dict(return_us="251"))):
            trial = fixture()
            trial[section][index].update(change)
            variants.append(trial)
        for index, change in ((0, dict(notice_handoff=None)), (1, dict(decided_us="153")),
                              (2, dict(end_wake_us="250")), (1, dict(return_us="181"))):
            trial = fixture()
            trial["idle_windows"][0]["wait_requests"][index].update(change)
            variants.append(trial)
        trial = fixture()
        trial["consumer_activities"].pop()
        variants.append(trial)
        for index, trial in enumerate(variants):
            with self.subTest(index=index), self.assertRaises((ValueError, AttributeError)):
                replay(trial, 85)


class Evidence(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn-registered-polls-")
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.root = base / "trial"
        self.index = base / "index.kncampaign"
        controller = REG["E"]
        identity = dict(receipt_sha256="1"*64, control_timeline_sha256="2"*64, mixed_timeline_sha256="3"*64)
        payload = dict(schema=controller["SCHEMA"], controller=controller["readers"](),
                       excluded_page_recordings=[identity])
        self.groups = [(self.index, C["publish"](self.index, payload))]
        self.exe = base / "test.exe"
        self.exe.write_bytes(b"no child is started")
        self.plan = REG["register"](self.root, self.exe, 2, 1, self.groups)["plan_sha256"]
        self.seal = REG["freeze"](self.root, self.plan)["snapshot_sha256"]

    def command(self, status, *extra):
        flags = [v for pair in self.groups for v in ("--development", *pair)]
        args = [sys.executable, "-I", "-B", str(TOOL), "--directory", self.root, "--plan-sha256", self.plan,
                "--snapshot-sha256", self.seal, *flags, *extra]
        proc = subprocess.run(args, timeout=180, capture_output=True)
        self.assertEqual(proc.returncode, status, proc.stderr[:96])
        if status == 1 or extra:
            self.assertFalse(proc.stdout)
        else:
            self.assertFalse(proc.stderr)
            return json.loads(proc.stdout)

    def test_empty_recovery_keeps_missing_positions(self):
        result = self.command(2)
        self.assertEqual(result["schema"], "kn.registered_poll_intervals.v1")
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertFalse(result["sealed_by_recorder"] or result["complete"])
        self.assertEqual(result["poll_gap_summary"]["samples"], 0)
        rows = [r for s in result["repeat_series"] for r in s["registered_poll_runs"]]
        self.assertEqual([r["slot"] for r in rows], list(range(1, 9)))
        self.assertTrue(all(r["outcome"] == "missing" and r["poll_limit_exceeded"] is None
                            and r["poll_gaps"] is None for r in rows))

    def test_stale_digest_changed_index_and_lock(self):
        self.command(2, "--plan-sha256", self.plan)
        with REG["exclusive"](self.root):
            self.command(1)
        self.command(2)
        original = self.seal
        self.seal = "0"*64
        self.command(1)
        self.seal = original
        self.index.write_bytes(self.index.read_bytes() + b" ")
        self.command(1)

    def test_changed_namespace_between_passes(self):
        saved = REG["evaluate"]

        def change(*args):
            result = saved(*args)
            (self.root / "unexpected").write_bytes(b"changed")
            return result

        with patch.dict(REG, evaluate=change), self.assertRaisesRegex(ValueError, "unexpected acquisition"):
            M["analyze"](self.root, self.plan, self.seal, self.groups)

    def test_changed_development_index_between_passes(self):
        saved = REG["evaluate"]

        def change(*args):
            result = saved(*args)
            self.index.write_bytes(self.index.read_bytes() + b" ")
            return result

        with patch.dict(REG, evaluate=change), self.assertRaisesRegex(ValueError, "digest mismatch"):
            M["analyze"](self.root, self.plan, self.seal, self.groups)

    def test_wrong_digest_before_reading_json(self):
        C["raw_path"](self.root, 1).write_bytes(b"invalid")
        row = dict(outcome="recorded", slot=1, ceiling=112, receipt_sha256="f"*64)
        with self.assertRaisesRegex(ValueError, "changed poll recording"):
            M["recording"](self.root, row, 1)

    def test_record_and_registered_peak_must_agree(self):
        data = json.dumps(dict(runs=[{}, fixture()])).encode()
        C["raw_path"](self.root, 1).write_bytes(data)
        row = dict(outcome="recorded", slot=1, ceiling=112, receipt_sha256=C["sha"](data),
                   pressure_maxima=dict(poll_gap_us=150), exceeded=["poll_gap_us"])
        self.assertTrue(M["recording"](self.root, row, 85)["poll_limit_exceeded"])
        for edit in (dict(pressure_maxima=dict(poll_gap_us=149)), dict(exceeded=[])):
            with self.assertRaisesRegex(ValueError, "differs from registration"):
                M["recording"](self.root, dict(row, **edit), 85)

    def test_partial_block_from_real_originals(self):
        if not NATIVE:
            self.skipTest("supply four pinned fixed-ceiling recordings in ABBA order")
        native = []
        for path, digest in NATIVE:
            raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
            self.assertEqual(C["sha"](raw), C["pin"](digest))
            native.append(raw)
        self.assertEqual(len(native), 4)
        self.root = self.root.parent / "partial"
        self.plan = REG["register"](self.root, self.exe, 2, 1, self.groups)["plan_sha256"]
        # Exercise the real slot and CLI formats without counting the copied
        # controls as a new measurement. Emulate one refusal and a lost child.
        answers = iter([native[0], b"", native[2], native[3]])

        def child(cmd, **kwargs):
            data = next(answers, None)
            if data is None:
                raise KeyboardInterrupt
            kwargs["stdout"].write(data)
            err = b"" if data else b"[publication.load] FAIL short-request-refused\n"
            return subprocess.CompletedProcess(cmd, 0 if data else 1, stderr=err)

        with patch.object(subprocess, "run", side_effect=child), self.assertRaises(KeyboardInterrupt):
            REG["acquire"](self.root, self.plan, self.exe)
        self.seal = REG["freeze"](self.root, self.plan)["snapshot_sha256"]
        result = self.command(2)
        first, second = result["repeat_series"]
        self.assertFalse(result["sealed_by_recorder"] or result["complete"])
        self.assertEqual(first["poll_gap_summary"]["recorded_slots"], 3)
        self.assertEqual(first["registered_poll_runs"][1]["outcome"], "short_request_refused")
        self.assertEqual(first["pressure_arms"][1]["request_coverage"]["refused"], 1)
        expected = sum(len(json.loads(native[i])["runs"][1]["idle_windows"]) for i in (0, 2, 3))
        self.assertEqual(result["poll_gap_summary"]["samples"], expected)
        self.assertIsNone(second["poll_gap_summary"]["maximum"])
        C["raw_path"](self.root, 3).write_bytes(native[1])
        self.command(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    NATIVE = parser.parse_args().input
    unittest.main(argv=[sys.argv[0]], verbosity=2)
