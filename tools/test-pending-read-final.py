"""Replay pending READ teardown from the controller's actual result and native test-ring bytes."""

import argparse
from contextlib import nullcontext, redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pending_io_status as abi
import pending_read_final as final
import pending_page_audit as audit
import pipe_scheduler_clock as clock
from owned_module_benchmark import encoded, sha

CAPTURE = runpy.run_path(str(HERE / "run-pending-io-trace-e2e.py"))
MEASURE = runpy.run_path(str(HERE / "measure-scheduler-waits.py"))
ATTEMPT = runpy.run_path(str(HERE / "test-pipe-scheduler-clock.py"))["attempt"]


def counters(**changes):
    state = abi.Status(Magic=0x4b50494f, Version=7, Size=528, Stopping=1, Created=8, Freed=8, LogicalCompleted=8,
                       PreQueued=4, PreCompleted=4, PostCalled=7, PostDrained=2, PreCancelled=1, BufferLocks=4,
                       BatchArms=2, InstanceStarts=2, InstanceCompletes=2, ManualTeardowns=1, UnloadTeardowns=1,
                       QueryStarted=21, QueryCompleted=21)
    for key, value in changes.items():
        setattr(state, key, value)
    return bytes(state)


def ledger(count=33, done=None):
    return struct.pack("<4I4Q", 0x54494e4b, 1, 48, 16, 3, 3, count, count if done is None else done)


PEER = struct.pack("<4I", 0x99887766, 0x55667788, 0x99aabbcc, 0xddeeff00)


def native_ledger(exe, version=4, generation=None):
    raw = bytearray(subprocess.check_output([exe, "--page-audit", str(version)], timeout=30))
    if generation is not None:
        # Match the private generation used by the translated cost workload.
        for i in range(32, len(raw), 88):
            if struct.unpack_from("<I", raw, i+32)[0] == 0x11223344:
                struct.pack_into("<I", raw, i+32, generation)
    return bytes(raw)


class ReadFinal(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory(prefix="final READ ")
        self.addCleanup(self.folder.cleanup)
        self.base = Path(self.folder.name)
        self.case = VIEWS["PendingReads"]("test_read_clock_drives_all_scheduler_comparisons")
        self.inputs, self.note, self.page, self.source = self.case.clock_run(self.base)
        self.result = self.base / "result.json"
        self.record = self.base / "scheduler" / "session.knioschedule"
        self.record.parent.mkdir()
        self.record.write_bytes(encoded(self.note))
        self.pin = sha(self.record.read_bytes())
        self.calls = []

    def collect(self, *, stale=None, pending=None, pages=None, service=True, detailed=False, outcome=None):
        """Run the real CLI, unload decoder, checks, cleanup and publication. No service or ETW APIs."""
        calls = self.calls
        driver = CAPTURE["race"]["Suite"]
        suite = driver.__new__(driver)
        suite.output, suite.hash = self.base, "a" * 64
        suite.checks, suite.audits, suite.cleanup_errors = [], [], []
        suite.loaded, suite.owned, suite.cleanup_in_progress = False, False, False
        suite.children = [Mock(), Mock()]
        for child in suite.children:
            child.proc.poll.return_value = 0

        def setup():
            suite.owned = True
            calls.append("setup")

        def load():
            suite.loaded = True
            calls.append("load")

        def unload(name):
            calls.append("unload")
            suite.loaded = False
            return suite.audit(name)

        def run(*args, **kwargs):
            self.assertIn(args[:2], [("fltmc.exe", "filters"), ("sc.exe", "delete"), ("sc.exe", "query")])
            calls.append(args[1])
            return SimpleNamespace(stdout=b"", returncode=1060 if service else 0)

        def query(key, name):
            calls.append(name)
            if "unload" not in calls:
                if stale != name:
                    raise FileNotFoundError
                return ledger(), 3
            if name == "PendingIoFinalAudit":
                return (pending if pending is not None else counters()), 3
            if name == "PendingIoPageFinalAudit":
                self.assertTrue(detailed)
                if outcome is None:
                    raise FileNotFoundError
                return outcome, 3
            self.assertEqual(name, "PendingIoTraceFinalAudit")
            return (pages if pages is not None else ledger()), 3

        def acquire(directory, **kwargs):
            self.assertEqual(directory, self.record.parent)
            calls.append("session")
            if detailed:
                # Exercise the collector's real publication and header retention.
                # The independently pinned replay inputs already occupy the six standard paths.
                for i, raw in enumerate(self.case.pages):
                    CAPTURE["retain"](suite, raw, f"published-{i}")
                self.assertEqual(suite.page_headers, self.inputs["page_headers"])
                suite.page_peer_epoch = PEER
            return dict(session_sha256=self.pin, status="captured", etl_sha256=self.note["etl_sha256"],
                        trace_launch_sha256=self.inputs["launch_sha256"]), 0

        suite.setup, suite.load, suite.unload, suite.run = setup, load, unload, run
        registry = SimpleNamespace(HKEY_LOCAL_MACHINE=0, OpenKey=lambda *_: nullcontext(None),
                                   QueryValueEx=query, REG_BINARY=3)
        capture = CAPTURE["main"]
        env = dict(c=SimpleNamespace(windll=SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: True))),
                   race={"Suite": lambda _: suite}, winreg=registry,
                   runpy=SimpleNamespace(run_path=lambda _: dict(acquire=acquire)))
        options = ["--page-audit"] if detailed else []
        with patch.dict(capture.__globals__, **env), patch.dict(driver.audit.__globals__, winreg=registry), \
                patch.object(sys, "argv", ["collect", "--output", str(self.base), "--scheduler-trace", *options]), \
                redirect_stdout(io.StringIO()):
            capture()
        for child in suite.children:
            child.close.assert_called_once_with(force=True)
        return json.loads(self.result.read_bytes())

    def measure(self, code, *, extra=(), check_report=None):
        main = MEASURE["main"]
        args = ["measure", "--exe", str(EXE), "--exe-sha256", sha(EXE.read_bytes()),
                "--etl", str(self.base / "controlled.etl"), "--etl-sha256", self.note["etl_sha256"],
                "--read-run", str(self.result), sha(self.result.read_bytes()).upper(),
                "--read-resumption", "--read-queue", *extra]
        out = self.base / "report.json"
        if check_report is None:
            args += ["--output", str(out)]
        else:
            args += ["--check-report", check_report]
        receipts = []

        def observe(program, image, etl, pin, size, root, *rest, **kwargs):
            kwargs["disk_source"].update(self.source)
            return dict(self.case.views[root[1] - 71], gaps=[], qpc_hz="10000000", spans=[])

        with patch.dict(main.__globals__, measure_thread=observe, write_result=lambda raw: receipts.append(json.loads(raw))), \
                patch.object(clock, "run_reader", return_value=ATTEMPT(self.page)), patch.object(sys, "argv", args):
            self.assertEqual(main(), code)
        report = json.loads(out.read_bytes())
        self.assertEqual(receipts[0]["report_sha256"], sha(out.read_bytes()))
        return receipts[0], report

    def test_full_run_and_replay(self):
        result = self.collect()
        self.assertTrue(result["passed"])
        self.assertEqual(result["trace_run_status_hex"], counters().hex())
        self.assertEqual(result["trace_run_pages_hex"], ledger().hex())
        self.assertEqual(self.calls, ["setup", "PendingIoFinalAudit", "PendingIoTraceFinalAudit", "load", "session",
                                      "unload", "PendingIoFinalAudit", "PendingIoTraceFinalAudit", "filters", "delete", "query"])
        journal = [json.loads(line) for line in (self.base / "journal.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(journal[-2]["name"], "no-service-residue")
        self.assertEqual(journal[-1]["kind"], "scheduler-run")
        self.assertEqual(journal[-1]["sha256"], sha(self.result.read_bytes()))
        receipt, report = self.measure(0)
        self.assertEqual(receipt["schema"], "kn.scheduler_wait_receipt.v28")
        self.assertTrue(receipt["trace_run_ledger_verified"] and receipt["trace_read_clock_matched"])
        self.assertEqual(receipt["matched_read_episodes"], 4)
        self.assertEqual(report["schema"], "kn.scheduler_wait_overlap.v28")
        closure = report["pending_read_final"]
        self.assertEqual(closure["status"], "evaluated")
        self.assertEqual(closure["trace_run_sha256"], sha(self.result.read_bytes()))
        self.assertEqual(closure["trace_run_saved_pages"], 24)
        self.assertEqual(closure["trace_run_messages"], 33)
        self.assertEqual(closure["trace_run_pending"]["QueryActive"], 0)
        for pin, rc in ((receipt["report_sha256"], 0), ("c"*64, 1)):
            repeated, _ = self.measure(rc, check_report=pin)
            self.assertEqual(repeated, dict(receipt, matched=rc == 0))

    def test_signal_queue_keeps_peer_epoch_through_idle_check(self):
        # Exercise both batches and the last idle query in the real controller.
        # Only the fixture, sample acquisition, child and OS calls are simulated.
        run = CAPTURE["run_reads"]
        pages, batches = self.case.pages, self.inputs["batches"]
        owner = pages[0][16:32]

        def empty(epoch):
            return audit.HEADER.pack(0x54494e4b, 4, 648, 0, epoch, 10000000, 0, 0, 0, 0) + bytes(576)

        def exercise(idle_epoch):
            destination = self.base / idle_epoch.hex()
            destination.mkdir()
            suite = SimpleNamespace(output=destination, children=[], page_audit=True, page_headers=[],
                                    check=lambda name, ok, **kw: self.assertTrue(ok, name), record=Mock())
            target, port, peer, legacy, api = (Mock() for _ in range(5))
            good = dict(kind="io", slot=1, ok=True, bytes=4096, data_matches=True)
            target.receive.side_effect = [dict(kind="cancel", slot=0, ok=True),
                                          dict(kind="io", slot=0, ok=False, error=995, bytes=0),
                                          good, dict(good, slot=0), good]
            before = SimpleNamespace(PostDrained=0, PreCompleted=0)
            legacy.send.return_value = SimpleNamespace(PostDrained=2, LiveContexts=2, PreCompleted=0)
            api.Port.side_effect = [nullcontext(p) for p in (port, peer, legacy)]
            api.Child.return_value = Mock(proc=SimpleNamespace(_handle=1), ready={"handle": 2})
            api.managed.driver_load_privilege.return_value = nullcontext()
            api.flt.FilterDetach.return_value = 0
            replies = [OSError(0x80070005, "denied") for _ in range(2)] + [empty(owner), empty(PEER)]
            replies += [OSError(0x80070057, "invalid") for _ in range(4)] + [empty(idle_epoch)]
            held = [(before, None, pages[i:i+2], []) for i in (0, 3)]
            with patch.dict(run.__globals__, p=api, message=Mock(side_effect=replies), ReadWorkers=Mock(),
                            start_issuer=lambda _: (target, None), finish_issuer=Mock(), start_timing=Mock(),
                            resume=Mock(), hold_reads=Mock(side_effect=held), retain_callers=Mock(side_effect=batches),
                            snapshot=Mock(side_effect=[pages[2], pages[5]])):
                run(suite, read_timing=False, read_waits=False, scheduler_witness=True, lower_waits=False,
                    queue_timing=False, signal_timing=True, read_events=True)
            return suite

        suite = exercise(PEER)
        self.assertEqual(suite.page_peer_epoch, PEER)
        self.assertEqual(suite.page_headers, self.inputs["page_headers"])
        with self.assertRaisesRegex(AssertionError, "idle-capture-isolated"):
            exercise(owner)

    def test_kernel_page_receipts_replay_each_response(self):
        raw = native_ledger(EXE)
        self.assertEqual(len(raw), 11296)
        note = self.collect(detailed=True, outcome=raw)
        self.assertEqual(note["schema"], "kn.pending_read_run.v2")
        self.assertEqual(note["trace_page_audit_hex"], raw.hex())
        self.assertEqual(self.calls.count("PendingIoPageFinalAudit"), 2)
        receipt, report = self.measure(0)
        self.assertEqual(report["schema"], "kn.scheduler_wait_overlap.v33")
        self.assertEqual(receipt["schema"], "kn.scheduler_wait_receipt.v33")
        self.assertTrue(receipt["trace_page_audit_verified"] and receipt["trace_run_ledger_verified"])
        self.assertEqual(receipt["trace_page_rejections_matched"], 6)
        self.assertEqual(receipt["trace_page_replies_matched"], 27)
        result = report["pending_read_final"]["trace_page_audit"]
        self.assertEqual((result["trace_page_recorded"], result["trace_page_dropped"]), (33, 0))
        rows = result["trace_page_entries"]
        self.assertEqual([r["ordinal"] for r in rows], list(range(1, 34)))
        self.assertTrue(all(r["matched"] for r in rows))
        self.assertEqual([r["reason"] for r in rows[:8]], ["foreign_caller", "trace_disabled", "returned", "returned",
                                                           "wrong_version", "wrong_version", "wrong_version", "wrong_epoch"])
        for i in (0, 1, 4, 5, 6, 7):
            pos = 32 + 88*i
            self.assertEqual(raw[pos+16:pos+88], bytes(72))
            self.assertEqual(rows[i]["returned_bytes"], 0)
        self.assertEqual([r["rejected_version"] for r in rows[4:7]], [1, 2, 3])
        original = [(i, j//648, data[j:j+72]) for i, data in enumerate(self.case.pages) for j in range(0, len(data), 648)]
        for row, (stream, index, header) in zip(rows[8:-1], original, strict=True):
            self.assertEqual(row["source"], [stream, index])
            self.assertEqual(row["offset"], 32 + (row["ordinal"]-1)*88)
            self.assertEqual((row["trace_page_header_sha256"], row["returned_bytes"]), (sha(header), 648))
        repeated, _ = self.measure(0, check_report=receipt["report_sha256"])
        self.assertEqual(repeated, dict(receipt, matched=True))

    def test_outcome_swap_fails_despite_balanced_counters(self):
        raw = native_ledger(EXE)
        swapped = raw[:32]+raw[120:208]+raw[32:120]+raw[208:]
        with self.assertRaises(AssertionError):
            self.collect(detailed=True, outcome=swapped)
        note = json.loads(self.result.read_bytes())
        self.assertFalse(note["passed"])
        self.assertEqual(note["trace_page_audit_hex"], swapped.hex())
        # Rehash a false success with the same total and the same NTSTATUS values.
        self.result.write_bytes(encoded(dict(note, passed=True)))
        receipt, report = self.measure(1)
        self.assertFalse(receipt["trace_run_ledger_verified"] or receipt["trace_page_audit_verified"])
        self.assertEqual(receipt["trace_page_rejections_matched"], 4)
        self.assertEqual(receipt["matched_read_episodes"], 4)
        audit_result = report["pending_read_final"]
        self.assertEqual(audit_result["gaps"], ["page_receipt_mismatch"])
        rows = audit_result["trace_page_audit"]["trace_page_entries"]
        self.assertEqual([r["ordinal"] for r in rows if not r["matched"]], [1, 2])
        repeated, _ = self.measure(1, check_report=receipt["report_sha256"])
        self.assertEqual(repeated, dict(receipt, matched=True))

    def test_all_versions_and_header_or_rejection_drift(self):
        for version, identity in enumerate(("caller_samples", "wait_samples", "queue_samples", "signal_samples"), 1):
            streams = [audit.headers(raw) for raw in FIXTURE[identity]()]
            data = native_ledger(EXE, version)
            count = [23, 26, 29, 33][version-1]
            totals = dict(started=count, completed=count)
            verified = audit.assess(data, PEER, streams, totals)
            self.assertEqual(verified["status"], "evaluated")
            self.assertEqual(verified["trace_page_rejections_matched"], 2+version)
            for slot in range(count):
                for field in (0, 4, 8, 12, 16, 32, 56, 80):
                    changed = bytearray(data)
                    changed[32+88*slot+field] ^= 1
                    report = audit.assess(changed, PEER, streams, totals)
                    self.assertEqual(report["gaps"], ["page_receipt_mismatch"])
                    self.assertEqual([r["ordinal"] for r in report["trace_page_entries"] if not r["matched"]], [slot+1])

    def test_page_audit_overflow_missing_and_stale_data(self):
        data = native_ledger(EXE)
        streams = [audit.headers(raw) for raw in self.case.pages]
        totals = dict(started=33, completed=33)
        for begin, done in ((33, 32), (32, 32), (34, 34), (129, 129), (2**64-1, 2**64-1)):
            changed = bytearray(data)
            struct.pack_into("<QQ", changed, 16, begin, done)
            report = audit.assess(changed, PEER, streams, totals)
            self.assertIn("page_receipt_count_mismatch", report["gaps"])
            self.assertEqual(report["trace_page_dropped"], max(0, begin-128))
            self.assertLessEqual(len(report["trace_page_entries"]), 128)
            self.assertEqual("page_receipts_overflow" in report["gaps"], begin > 128)
        self.assertEqual(audit.assess(data[:-1]+b"1", PEER, streams, totals)["gaps"], ["page_receipt_unused_data"])
        for malformed in (data[8:], data+b"1", bytes(11296)):
            with self.assertRaises(ValueError):
                audit.assess(malformed, PEER, streams, totals)
        for peer in (bytes(16), streams[0][0][16:32]):
            with self.assertRaises(ValueError):
                audit.assess(data, peer, streams, totals)
        with self.assertRaises(FileNotFoundError):
            self.collect(detailed=True)
        receipt, report = self.measure(1)
        self.assertFalse(receipt["trace_page_audit_verified"])
        self.assertIsNone(receipt["trace_page_rejections_matched"])
        self.assertIn("page_receipts_missing", report["pending_read_final"]["gaps"])

    def test_reject_page_ledger_present_before_load(self):
        with self.assertRaisesRegex(ValueError, "previous fixture ledger"):
            self.collect(stale="PendingIoPageFinalAudit", detailed=True)
        self.assertNotIn("load", self.calls)
        self.assertIn("delete", self.calls)
        self.assertFalse(json.loads(self.result.read_bytes())["passed"])

    def test_later_service_failure_does_not_discard_episodes(self):
        with self.assertRaisesRegex(RuntimeError, "service-cleanup"):
            self.collect(service=False)
        receipt, report = self.measure(1)
        self.assertEqual(report["status"], "partial")
        self.assertTrue(receipt["trace_read_clock_matched"])
        self.assertFalse(receipt["trace_run_ledger_verified"])
        self.assertEqual(receipt["matched_read_episodes"], 4)
        self.assertIn("fixture_cleanup_errors", report["pending_read_final"]["gaps"])
        self.assertNotIn("service-cleanup:", str(report))
        repeated, _ = self.measure(1, check_report=receipt["report_sha256"])
        self.assertTrue(repeated["matched"])

    def test_final_query_still_active(self):
        with self.assertRaises(AssertionError):
            self.collect(pending=counters(QueryActive=1))
        receipt, report = self.measure(1)
        self.assertFalse(receipt["trace_run_ledger_verified"])
        audit = report["pending_read_final"]
        self.assertEqual(audit["trace_run_pending"]["QueryActive"], 1)
        self.assertIn("pending_ledger_not_balanced", audit["gaps"])
        self.assertIn("trace_ledger_missing", audit["gaps"])

    def test_reject_stale_trace_before_load(self):
        with self.assertRaisesRegex(ValueError, "previous fixture ledger"):
            self.collect(stale="PendingIoTraceFinalAudit")
        self.assertNotIn("load", self.calls)
        self.assertIn("delete", self.calls)
        self.assertFalse(json.loads(self.result.read_bytes())["passed"])

    def test_reject_stale_status_before_load(self):
        with self.assertRaisesRegex(ValueError, "previous fixture ledger"):
            self.collect(stale="PendingIoFinalAudit")
        self.assertNotIn("load", self.calls)
        self.assertIn("delete", self.calls)

    def test_balanced_but_inconsistent_page_count(self):
        self.collect(pages=ledger(32))
        receipt, report = self.measure(1)
        self.assertFalse(receipt["trace_run_ledger_verified"])
        self.assertEqual(report["pending_read_final"]["gaps"], ["trace_message_count_mismatch"])

    def test_incomplete_page_callbacks_remain_visible(self):
        with self.assertRaises(AssertionError):
            self.collect(pages=ledger(33, 32))
        _, report = self.measure(1)
        audit = report["pending_read_final"]
        self.assertEqual(audit["trace_run_pages"]["completed"], 32)
        self.assertIn("trace_ledger_not_balanced", audit["gaps"])

    def test_cross_run_pins_and_wrong_selectors(self):
        note = self.collect()
        for change in (dict(schema="kn.pending_io_launch.v1"), dict(trace_launch_sha256="d"*64),
                       dict(trace_read_clock_sha256="d"*64), dict(etl_sha256="d"*64), dict(passed=1),
                       dict(trace_run_pages_hex="00"), dict(trace_run_status_hex="ab"*527),
                       dict(trace_run_empty_ledgers="true"), dict(cleanup_errors=[{}])):
            self.result.write_bytes(encoded(dict(note, **change)))
            with self.subTest(key=list(change)), self.assertRaises(ValueError):
                self.measure(0)
        self.result.write_bytes(encoded(note))
        for key in ("--read-run", "--pending-reads", "--read-clock", "--pipe-reads"):
            with self.subTest(option=key), self.assertRaises(ValueError):
                self.measure(0, extra=(key, str(self.record), self.pin))
        self.assertFalse((self.base / "report.json").exists())

    def test_wire_counts_and_balanced_but_wrong_workload(self):
        note = self.collect()
        for version, (pages, messages, name) in enumerate(((17, 23, "caller_samples"), (19, 26, "wait_samples"),
                                                          (21, 29, "queue_samples"), (24, 33, "signal_samples")), 1):
            self.case.pages = FIXTURE[name]()
            self.case.setUp()
            inputs = self.case.load()
            self.assertEqual((inputs["wire_version"], inputs["page_count"]), (version, pages))
            record = dict(note, trace_launch_sha256=inputs["launch_sha256"], trace_run_pages_hex=ledger(messages).hex())
            for changes in ({}, dict(Created=7, Freed=7, LogicalCompleted=7), dict(BufferLocks=3), dict(PostCalled=6),
                            dict(PostDrained=1), dict(QueryStarted=0, QueryCompleted=0), dict(ManualTeardowns=0)):
                record["trace_run_status_hex"] = counters(**changes).hex()
                audit = final.assess(record, sha(encoded(record)), inputs, (None, self.pin), note["etl_sha256"])
                self.assertEqual(audit["trace_run_messages"], messages)
                self.assertEqual(audit["gaps"], ["pending_activity_mismatch"] if changes else [])

    def test_prior_result_and_exclusive_publication(self):
        suite = SimpleNamespace(output=self.base, hash="a"*64, checks=[], children=[])
        CAPTURE["publish_result"](suite, True, [], False)
        raw = self.result.read_bytes()
        expected = dict(passed=True, fixture_sha256=suite.hash, cleanup_errors=[])
        self.assertEqual(raw, json.dumps(expected, indent=2).replace("\n", os.linesep).encode("utf-8"))
        with self.assertRaises(FileExistsError):
            CAPTURE["publish_result"](suite, True, [], True)
        self.assertEqual(self.result.read_bytes(), raw)
        self.assertFalse(list(self.base.glob("result.json.pending-*")))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    args, rest = parser.parse_known_args()
    EXE = args.exe.resolve(strict=True)
    FIXTURE = runpy.run_path(str(HERE / "test-pending-io-trace.py"), init_globals={"EXE": EXE})
    VIEWS = runpy.run_path(str(HERE / "test-scheduler-pending-reads.py"), init_globals={"FIXTURE": FIXTURE})
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
