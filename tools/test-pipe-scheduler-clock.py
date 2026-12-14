"""Exercise the real pipe workload with controlled logger calls and replay the marker pages."""
from io import BytesIO
import json
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pipe_read_control as pipe
import pipe_scheduler_clock as clock
from owned_module_benchmark import encoded, sha
from saved_etl_comparison import record_bytes

CAPTURE = runpy.run_path(str(HERE / "capture-pipe-read-scheduler.py"))
FIXTURE = runpy.run_path(str(HERE / "test-pipe-read-control.py"))
MEASURE = runpy.run_path(str(HERE / "measure-scheduler-waits.py"))
ETL = b"controlled scheduler"


def logger(folder):
    instance = Mock(identity=uuid4(), handle=SimpleNamespace(value=1))
    instance.path = folder / ("scheduler-" + instance.identity.hex + ".etl")
    instance.start.return_value = 0
    instance.stop.return_value = dict(stop_win32=0, retry_stop_win32=None, final_query_win32=4201,
                                      events_lost=0, file_buffers_lost=0, buffers_written=6)
    writer = CAPTURE["Markers"]()
    for name in ("register", "unregister", "enable", "write"):
        setattr(writer, name, Mock(return_value=0))
    return instance, writer


def collect(folder, session, writer):
    session.start.side_effect = lambda: (session.path.write_bytes(ETL), session.start.return_value)[1]
    acquire = CAPTURE["acquire"]
    with patch.dict(acquire.__globals__, Session=lambda *_: session, Markers=lambda: writer):
        return acquire(folder)


def attempt(page):
    return dict(state="exited", exit_code=0, os_error=None, image_binding=dict(status="matched", win32_status=0),
                stdout=record_bytes(BytesIO(encoded(page)), 2 << 20), stderr=record_bytes(BytesIO(), 1024))


def model(launch):
    views = FIXTURE["actors"](launch)
    for view in views:
        for row in view["lifetimes"]["boundaries"]:
            row["record_ordinal"] += 16
            row["raw_timestamp"] = str(int(row["raw_timestamp"]) + (500 if row["opcode"] == 2 else -500))
        for ep in view["episodes"]:
            for name in ("switch_out", "ready_event", "switch_in"):
                ep[name]["record_ordinal"] += 16
        thread = [r["record_ordinal"] for r in view["lifetimes"]["boundaries"] if r["payload_tid"]]
        for ep in view["episodes"]:
            ep["thread_records"] = thread
    return dict(actors=views, scope_gaps=[], scheduler_phases=dict(scope_gaps=[]), qpc_hz=views[0]["qpc_hz"])


class PipeClock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "capture"
            session, writer = logger(folder)
            receipt, rc = collect(folder, session, writer)
            if rc or writer.write.call_count != 16 or writer.unregister.call_count != 1 or session.stop.call_count != 1:
                raise AssertionError("capture incomplete")
            cls.raw = (folder / "reads.knpipecontrol").read_bytes()
            cls.session = (folder / "session.knioschedule").read_bytes()
            if receipt["session_sha256"] != sha(cls.session) or receipt["trace_pipe_sha256"] != sha(cls.raw):
                raise AssertionError("capture identities")
            if receipt["etl_sha256"] != sha(ETL) or receipt["owner_sha256"] != sha((folder / "owner.json").read_bytes()):
                raise AssertionError("session identities")
            clock.load(cls.session, sha(cls.session), pipe.load(cls.raw, sha(cls.raw)), sha(ETL))

    def setUp(self):
        self.note = json.loads(self.session)
        self.launch = json.loads(self.raw)
        for batch in self.launch["trace_pipe_rounds"]:
            for sample in FIXTURE["samples"](batch):
                FIXTURE["state"](sample["thread_row"], 5)
        self.data = encoded(self.launch)
        self.note["trace_pipe_sha256"] = sha(self.data)
        self.control = pipe.load(self.data, sha(self.data))
        self.source = dict(source_sha256=sha(ETL), source_bytes=len(ETL), clock={}, log_header={}, records_seen=130,
                           buffers_processed=6, buffer_comparison="matched", loss_marker_records=0)
        self.page = dict(self.source, schema="kn.etl_activity_markers.v1", status="read", after=0, next_after=None,
                         thread_filter=self.note["trace_pipe_writer_tid"], matched_markers=16, markers=[])
        for i, mark in enumerate(self.note["trace_pipe_marks"]):
            mark["after_qpc"] = mark["before_qpc"]
            event = dict(activity_id=mark["activity_id"], provider_guid=self.note["trace_pipe_provider"],
                         record_ordinal=i + (1 if i < 8 else 113), raw_timestamp=mark["before_qpc"],
                         header_thread_id=self.note["trace_pipe_writer_tid"], header_process_id=self.note["trace_pipe_writer_pid"],
                         event_id=mark["opcode"], opcode=mark["opcode"], task=mark["task"], channel=0, version=1, logger_id=2)
            self.page["markers"].append(dict(marker_ordinal=i+1, event=event))
        self.report = model(self.launch)

    def witness(self):
        raw = encoded(self.note)
        return clock.load(raw, sha(raw), self.control, sha(ETL))

    def compare(self):
        with patch.object(clock, "run_reader", return_value=attempt(self.page)):
            return pipe.compare(self.report, self.control, clock=(self.witness(), self.source, (None,)*5))

    def test_original_launch_bounds_and_measurement(self):
        plain = pipe.compare(self.report, self.control)
        self.assertEqual(plain["status"], "partial")
        self.assertEqual(plain["gaps"], ["episode_outside_call_brackets"])
        self.assertNotIn("trace_pipe_clock", plain)
        result = self.compare()
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(result["trace_pipe_clock"]["trace_pipe_launch_bounds"], plain["offset_ticks"])
        self.assertEqual(result["offset_ticks"], ["-1", "1"])
        self.assertEqual(pipe.counts(result), dict(trace_pipe_matched_samples=6, trace_pipe_compared_waits=2,
                                                  trace_pipe_continuous_waits=2))

    def test_clock_never_replaces_launch_identity(self):
        self.report["actors"][0]["lifetimes"]["boundaries"][0]["command_utf16le_sha256"] = "a"*64
        with patch.object(clock, "run_reader") as reader:
            result = pipe.compare(self.report, self.control, clock=(self.witness(), self.source, (None,)*5))
            reader.assert_not_called()
        self.assertIsNone(result["trace_pipe_clock"])
        self.assertIsNone(result["trace_pipe_intervals"])
        self.assertEqual(result["trace_pipe_clock_sha256"], sha(encoded(self.note)))
        last = self.note["trace_pipe_marks"][-1]
        last["after_qpc"] = str(int(last["after_qpc"]) + 50)
        self.assertNotEqual(sha(encoded(result)), sha(encoded(self.compare())))

    def test_every_marker_and_no_partial_prefix(self):
        for row in self.page["markers"]:
            event = row["event"]
            for key, bad in (("activity_id", str(uuid4())), ("logger_id", 3), ("task", 0), ("header_thread_id", 0),
                             ("header_process_id", 0), ("version", 0), ("record_ordinal", 22),
                             ("provider_guid", str(uuid4())), ("raw_timestamp", str(int(event["raw_timestamp"])+5))):
                with self.subTest(field=key), patch.dict(event, {key: bad}):
                    report = self.compare()
                    self.assertEqual(report["status"], "partial")
                    self.assertIsNone(report["offset_ticks"])
                    self.assertIsNone(report["trace_pipe_intervals"])
        with patch.dict(self.page, next_after=16):
            self.assertEqual(self.compare()["gaps"], ["pipe_marker_coverage_unconfirmed"])
        with patch.dict(self.page, markers=self.page["markers"]*2, matched_markers=32):
            self.assertEqual(self.compare()["gaps"], ["pipe_marker_count_mismatch"])

    def test_session_aliases_and_clock_order(self):
        marks = self.note["trace_pipe_marks"]
        for row, key, value in (
            (self.note, "etl_sha256", "a"*64), (self.note, "owner_sha256", "a"*64),
            (self.note, "trace_pipe_sha256", "a"*64), (self.note, "trace_pipe_unregister", False),
            (self.note["cleanup"], "events_lost", 1), (self.note["cleanup"], "final_query_win32", 0),
            (self.note, "trace_pipe_marks", marks[:-1]), (marks[0], "activity_id", marks[1]["activity_id"]),
            (marks[15], "win32", 5), (marks[7], "after_qpc", self.launch["trace_launch_close_qpc"]),
            (self.page, "records_seen", 131), (self.page, "thread_filter", 0),
        ):
            with self.subTest(field=key), patch.dict(row, {key: value}), self.assertRaises(ValueError):
                self.compare()

    def test_disjoint_launch_clock_does_not_claim_zero_matches(self):
        for row in self.page["markers"]:
            event = row["event"]
            event["raw_timestamp"] = str(int(event["raw_timestamp"]) + 10000)
        result = self.compare()
        self.assertEqual(result["gaps"], ["pipe_marker_clock_conflict"])
        self.assertTrue(all(n is None for n in pipe.counts(result).values()))

    def test_failure_ownership_and_cleanup(self):
        for failure in ("start", "register", "enable", "write", "unregister", "loss", "exception"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp) / "new"
                session, writer = logger(folder)
                if failure == "start":
                    session.start.return_value = 5
                elif failure == "loss":
                    session.stop.return_value["events_lost"] = 1
                elif failure == "exception":
                    writer.write.side_effect = OSError("write rejected")
                else:
                    getattr(writer, failure).return_value = 5
                if failure == "exception":
                    with self.assertRaisesRegex(OSError, "write rejected"):
                        collect(folder, session, writer)
                else:
                    receipt, rc = collect(folder, session, writer)
                    self.assertEqual((receipt["status"], rc), ("partial", 1))
                self.assertEqual(writer.unregister.call_count, int(failure not in ("start", "register")))
                self.assertEqual(session.stop.call_count, int(failure != "start"))
                self.assertEqual(json.loads((folder / "session.knioschedule").read_bytes())["status"], "partial")
                with self.assertRaises(FileExistsError):
                    collect(folder, session, writer)
                self.assertEqual(session.start.call_count, 1)

    def test_recover_only_the_requested_read_session(self):
        import mutex_scheduler_session as sessions

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key = uuid4()
            owner = dict(schema="kn.pending_read_scheduler_owner.v1", session_id=key.hex)
            pin = sessions.save(folder / "owner.json", owner)
            sessions.save(folder / "started.json", dict(schema="kn.pending_read_scheduler_started.v1",
                                                        owner_sha256=pin, session_handle="17"))
            instance = Mock()
            instance.owned_handle.side_effect = [(4201, 0), (0, 17), (4201, 0), (4201, 0)]
            instance.stop.return_value = dict(final_query_win32=4201)
            replies = []
            args = ["capture", "--directory", str(folder)]
            main = CAPTURE["main"]
            with patch.object(sessions, "Session", return_value=instance) as new, \
                    patch.dict(main.__globals__, safe=lambda: True, write_result=lambda data: replies.append(json.loads(data))):
                for flags in (["--stop", pin], ["--stop-read", "a"*64], ["--stop-read", pin, "--stop-read", pin]):
                    with patch.object(sys, "argv", args + flags), self.assertRaises(ValueError):
                        main()
                new.assert_not_called()
                with patch.object(sys, "argv", [*args, "--stop-read", pin]):
                    self.assertEqual(main(), 0)
                    self.assertEqual(main(), 0)
                self.assertEqual(new.call_args.args[:2], (folder, key))
                self.assertEqual(replies[0]["schema"], "kn.pending_read_scheduler_cleanup.v1")
                self.assertEqual(replies[0]["cleanup"], dict(final_query_win32=4201))
                self.assertIsNone(replies[1]["cleanup"])
                instance.stop.assert_called_once_with(17)
                instance.start.assert_not_called()

    def test_cli_reports_hashes_and_rejects_other_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            note, etl, record, output = [root / name for name in ("session.knioschedule", "test.etl",
                                                                   "reads.knpipecontrol", "report.json")]
            etl.write_bytes(ETL)
            note.write_bytes(encoded(self.note))
            record.write_bytes(self.data)
            exe = HERE / "measure-scheduler-waits.py"
            base = [str(exe), "--exe", str(exe), "--exe-sha256", sha(exe.read_bytes()),
                    "--etl", str(etl), "--etl-sha256", sha(ETL)]
            reads = ["--pipe-reads", str(record), sha(self.data)]
            option = ["--pipe-clock", str(note), sha(note.read_bytes())]
            main = MEASURE["main"]
            receipts = []

            def measure(*args, **kwargs):
                kwargs["disk_source"].update(self.source)
                return next(v for v in self.report["actors"] if v["tid"] == args[5][1])

            with patch.dict(main.__globals__, measure_thread=measure, write_result=lambda data: receipts.append(json.loads(data))), \
                    patch.object(clock, "run_reader", return_value=attempt(self.page)) as reader:
                for command in (option, reads+option+option, reads+option[:-1]+["b"*64]):
                    with patch.object(sys, "argv", base + command), self.assertRaises(ValueError):
                        main()
                reader.assert_not_called()
                args = base+reads+option
                with patch.object(sys, "argv", args+["--output", str(output)]):
                    self.assertEqual(main(), 0)
                self.assertEqual(reader.call_args.args[1],
                                 ["--etl-hard-faults", str(etl), "--sha256", sha(ETL), "--activity-markers",
                                  "--thread-id", str(self.note["trace_pipe_writer_tid"]), "--limit", "128"])
                self.assertEqual(receipts[0]["schema"], "kn.scheduler_wait_receipt.v26")
                self.assertTrue(receipts[0]["trace_pipe_clock_matched"])
                with patch.object(sys, "argv", args+["--check-report", sha(output.read_bytes())]):
                    self.assertEqual(main(), 0)
                self.assertEqual(receipts[1], dict(receipts[0], matched=True))
                reader.return_value["state"] = "timed_out"
                with patch.object(sys, "argv", args+["--check-report", sha(output.read_bytes())]):
                    self.assertEqual(main(), 1)
                self.assertFalse(receipts[2]["matched"] or receipts[2]["trace_pipe_clock_matched"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
