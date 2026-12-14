"""Real Windows pipe controls and independently constructed scheduler episodes."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import encoded, sha
import pipe_read_control as control

CLI = HERE / "run-pipe-read-control.py"
SCHEDULER = HERE / "measure-scheduler-waits.py"


def load(data):
    raw = encoded(data)
    return control.load(raw, sha(raw))


def samples(batch):
    return [v["trace_native_sample"] for v in batch["trace_wait_capture"]["trace_worker_samples"]]


def state(row, value):
    row.update(thread_state=value, raw_wait_reason=6)
    row["native_fields"]["state_reason_le"] = struct.pack("<II", value, 6).hex()


def actors(launch, split=False):
    """Synthetic scheduler only. Move the surviving thread off CPU once or twice."""
    views = []
    child = launch["trace_launch_child"]
    # The thread records touch the inner launch bounds. The process
    # records bracket them by one tick, so both offsets -1 and +1 survive.
    start, stop = int(launch["trace_launch_ready_qpc"])-1, int(launch["trace_launch_close_qpc"])+1
    for slot, tid in enumerate(child["tids"]):
        thread = [2 + slot, 98 - slot]

        def boundary(n, time, opcode, worker):
            return dict(payload_tid=tid if worker else None, payload_pid=child["pid"], opcode=opcode,
                        record_ordinal=n, raw_timestamp=str(time), logger_id=2, key_record=None if worker else 1,
                        command_utf16le_sha256=None if worker or opcode == 2 else launch["command_utf16le_sha256"])

        bounds = [boundary(1, start, 1, False), boundary(thread[0], start+1, 1, True),
                  boundary(thread[1], stop-1, 2, True), boundary(100, stop, 2, False)]
        life = dict(boundaries=bounds, omitted_boundaries=0, unsupported_process_boundaries=0)
        episodes = []

        def add(n, begin, end):
            def row(ordinal, t):
                return dict(record_ordinal=ordinal, raw_timestamp=str(t), logger_id=2, cpu=slot)
            episodes.append(dict(thread_records=thread, switch_out=dict(row(n, begin), old_wait_reason=6),
                                 ready_event=row(n+2, end-1), switch_in=row(n+4, end)))

        for i, batch in enumerate(launch["trace_pipe_rounds"]):
            reply = next(r for r in batch["trace_caller_replies"] if r["slot"] == slot)
            a, b = reply["trace_read_api"]["trace_result_qpc"]
            n = 10 + 30*i + slot
            if split and i != slot:
                first, last = batch["trace_pipe_cancel_qpc"]
                add(n, a+2, first-2)
                add(n+10, last+2, b-2)
            else:
                add(n, a+2, b-2)
        views.append(dict(pid=child["pid"], tid=tid, log_mode=0x2000001, lifetimes=life, episodes=episodes,
                          gaps=[], spans=[], qpc_hz=str(launch["trace_control_hz"])))
    return views


class PipeReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "space in name.knpipecontrol"
            result = cls.run_cli("--capture", path)
            cls.raw = path.read_bytes()
            cls.receipt = result.stdout
            cls.original = json.loads(cls.raw)
            if list(path.parent.iterdir()) != [path]:
                raise AssertionError("pipe control residue")

    @staticmethod
    def run_cli(*args, expected=0):
        result = subprocess.run([sys.executable, "-I", "-B", str(CLI), *map(str, args)],
                                capture_output=True, timeout=45)
        if result.returncode != expected:
            raise AssertionError((result.returncode, result.stdout, result.stderr))
        return result

    def setUp(self):
        self.data = deepcopy(self.original)
        self.first, self.second = self.data["trace_pipe_rounds"]

    def test_real_control_and_replay_after_exit(self):
        receipt = json.loads(self.receipt)
        self.assertEqual(receipt["trace_pipe_verified"], 2)
        self.assertEqual(receipt["trace_pipe_sha256"], sha(self.raw))
        for cancelled, batch in enumerate((self.first, self.second)):
            replies = batch["trace_caller_replies"]
            self.assertEqual([(r["slot"], r["error"], r["bytes"]) for r in replies],
                             [(cancelled, 995, 0), (1-cancelled, 0, 4096)])
            self.assertIs(replies[1]["data_matches"], True)
            self.assertEqual([s["trace_event_basic"] for s in batch["trace_pipe_separated"]["trace_event_samples"]],
                             ["00000000" + ("01000000" if i == cancelled else "00000000") for i in (0, 1)])
            for i, row in enumerate(samples(batch)):
                expected = i in (0, 2, 3, 5-cancelled)
                for flag in ("pending_before", "pending_after"):
                    bits = bytes.fromhex(row[flag]["pending_flag_le"])
                    self.assertEqual(struct.unpack("<I", bits)[0] != 0, expected)
                self.assertEqual(struct.unpack("<QQ", bytes.fromhex(row["thread_row"]["native_fields"]["client_id_le"])),
                                 (self.data["trace_pipe_client"], self.data["trace_launch_child"]["tids"][i % 2]))
        with tempfile.TemporaryDirectory() as folder:
            copy = Path(folder) / "renamed.bin"
            copy.write_bytes(self.raw)
            args = "--replay", copy, sha(self.raw).upper()
            self.assertEqual(self.run_cli(*args).stdout, self.receipt)
            details = self.run_cli(*args, "--details").stdout
            self.assertEqual(sha(details), receipt["trace_pipe_report_sha256"])
            self.assertFalse(json.loads(details)["wait_cause_established"])

    def test_capture_collision_replay_errors_and_partial_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "control.knpipecontrol"
            path.write_bytes(self.raw)
            for args in (("--capture", path), ("--capture", path.with_suffix(".txt")),
                         ("--replay", path, "0"*64), ("--replay", path, sha(self.raw), "--capture", path)):
                self.assertFalse(self.run_cli(*args, expected=2).stdout)
                self.assertEqual(path.read_bytes(), self.raw)
            samples(self.first)[5]["pending_after"]["pending_flag_le"] = "00000000"
            path.write_bytes(encoded(self.data))
            partial = self.run_cli("--replay", path, sha(path.read_bytes()), expected=1)
            self.assertEqual(json.loads(partial.stdout)["trace_pipe_verified"], 1)
            for raw in (b'{"schema":0,' + self.raw[1:], self.raw[:-5], self.raw + b" " * control.LIMIT):
                path.write_bytes(raw)
                self.assertFalse(self.run_cli("--replay", path, sha(raw), expected=2).stdout)
            self.assertEqual(list(Path(folder).iterdir()), [path])

    def test_interrupted_between_cancel_and_write_reaps_issuer(self):
        runner = runpy.run_path(str(CLI))
        children = []
        original = runner["Pipe"].client_id

        def observe(pipe, child):
            children.append(child)
            return original(pipe, child)
        with patch.object(runner["Pipe"], "client_id", observe), patch.object(
                runner["Pipe"], "write", side_effect=OSError("write interrupted")):
            with self.assertRaisesRegex(OSError, "write interrupted"):
                runner["capture"]()
        child, = children
        self.assertIsNotNone(child.proc.poll())
        self.assertFalse(child.reader.is_alive())
        self.assertTrue(all(s.closed for s in (child.proc.stdin, child.proc.stdout, child.proc.stderr)))

    def test_unconfirmed_transition_or_pending_flag(self):
        cut = self.first["trace_pipe_separated"]["trace_event_samples"]
        for index in (0, 1):
            with patch.dict(cut[index], trace_event_basic="0000000001000000" if index else "0000000000000000"):
                self.assertEqual(load(self.data)["report"]["trace_pipe_results"][0]["gaps"],
                                 ["event_separation_unconfirmed"])
        for row in samples(self.second):
            for key in ("pending_before", "pending_after"):
                with patch.dict(row[key], status="query_failed", win32_error=5, pending_flag_le=None):
                    self.assertEqual(load(self.data)["report"]["trace_pipe_results"][1]["gaps"],
                                     ["pending_flags_unconfirmed"])

    def test_foreign_generation_reordered_clocks_and_reversed_outcomes(self):
        a, b = self.first, self.second
        ack = a["trace_pipe_pending"][0]
        for record, key, value in (
                (self.data, "trace_pipe_client", 0), (ack, "tid", a["trace_pipe_pending"][1]["tid"]),
                (ack, "trace_pipe_ack_qpc", ack["trace_pipe_ack_qpc"] + 1),
                (a["trace_caller_cancel"], "slot", 1), (a["trace_caller_cancel"], "started", 1),
                (a, "trace_pipe_written", True), (a, "trace_pipe_write_qpc", a["trace_pipe_cancel_qpc"]),
                (a["trace_caller_replies"][1], "data_matches", False),
                (b["trace_caller_replies"][0], "bytes", 4096), (b, "trace_caller_replies", b["trace_caller_replies"][::-1]),
                (b["trace_pipe_separated"]["trace_event_samples"][0], "trace_event_round", 1),
                (b["trace_wait_capture"]["trace_worker_bindings"][0]["trace_worker_handle"], "thread_created", "1"),
                (samples(b)[0]["thread_row"], "thread_state", 0xffffffff),
                (self.data, "trace_pipe_rounds", [a, a]), (self.data, "trace_launch_close_qpc", self.data["before_qpc"])):
            with self.subTest(field=key), patch.dict(record, {key: value}), self.assertRaises(ValueError):
                load(self.data)

    def model(self, split=False):
        # Existing Waiting and Ready observations remain unchanged in the
        # original capture. The following cases use controlled native rows.
        for batch in (self.first, self.second):
            for row in samples(batch):
                state(row["thread_row"], 5)
        views = actors(self.data, split)
        return dict(actors=views, scope_gaps=[], scheduler_phases=dict(scope_gaps=[]), qpc_hz=views[0]["qpc_hz"])

    def test_one_wait_vs_two_different_waits(self):
        for split in (False, True):
            report = self.model(split)
            result = control.compare(report, load(self.data))
            self.assertEqual(result["status"], "evaluated")
            self.assertEqual(result["offset_ticks"], ["-1", "1"])
            self.assertEqual(control.counts(result), dict(trace_pipe_matched_samples=6, trace_pipe_compared_waits=2,
                                                         trace_pipe_continuous_waits=0 if split else 2))
            for n, row in enumerate(result["trace_pipe_intervals"]):
                self.assertIs(row["trace_pipe_across_cancel"], not split)
                self.assertEqual(sorted(m["trace_sample_index"] for m in row["trace_pipe_matches"]), [2, 3, 5-n])

    def test_ready_is_not_an_io_flag_and_missing_is_not_zero(self):
        report = self.model()
        state(samples(self.first)[5]["thread_row"], 1)
        observed = load(self.data)
        self.assertEqual(observed["report"]["status"], "evaluated")
        result = control.compare(report, observed)
        self.assertEqual(result["gaps"], ["sample_not_waiting"])
        self.assertIsNone(result["trace_pipe_intervals"][0]["trace_pipe_across_cancel"])
        self.assertEqual(control.counts(result)["trace_pipe_compared_waits"], 1)
        report["actors"][0]["lifetimes"]["boundaries"][0]["command_utf16le_sha256"] = "0" * 64
        unrelated = control.compare(report, observed)
        self.assertIsNone(unrelated["trace_pipe_intervals"])
        self.assertTrue(all(n is None for n in control.counts(unrelated).values()))

    def test_gap_boundary_and_wrong_wait_reason(self):
        report = self.model()
        observed = load(self.data)
        episode = report["actors"][1]["episodes"][0]
        span = self.first["trace_wait_capture"]["trace_worker_samples"][5]["trace_sample_qpc"]
        for row, key, value, gap in (
            (episode["switch_out"], "old_wait_reason", 12, "sample_reason_mismatch"),
            (episode["ready_event"], "raw_timestamp", str(span[1]+1), "sample_waiting_interval_unconfirmed"),
            (episode, "sdk_status", "unknown", "episode_sdk_unconfirmed"),
            (episode, "thread_records", [3, 94], "episode_generation_mismatch"),
        ):
            with patch.dict(row, {key: value}):
                result = control.compare(report, observed)
                self.assertIn(gap, result["gaps"])
                self.assertIsNone(result["trace_pipe_intervals"][0]["trace_pipe_across_cancel"])
        samples(self.first)[3]["pending_before"]["pending_flag_le"] = "00000000"
        result = control.compare(report, load(self.data))
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["trace_pipe_intervals"][0]["trace_pipe_matches"], [])

    def test_scheduler_cli_selection_receipts_and_replay(self):
        main = runpy.run_path(str(SCHEDULER))["main"]
        views = self.model()["actors"]

        def measure(*args, **kwargs):
            self.assertTrue(kwargs["phases"])
            return next(v for v in views if (v["pid"], v["tid"]) == args[5])

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path, etl, output = root / "reads.knpipecontrol", root / "local.etl", root / "comparison.json"
            path.write_bytes(encoded(self.data))
            etl.write_bytes(b"controlled scheduler")
            cmd = [str(SCHEDULER), "--exe", str(CLI), "--exe-sha256", sha(CLI.read_bytes()),
                   "--etl", str(etl), "--etl-sha256", sha(etl.read_bytes()), "--pipe-reads", str(path), sha(path.read_bytes())]
            with patch.dict(main.__globals__, measure_thread=measure, write_result=lambda raw: receipts.append(json.loads(raw))):
                receipts = []
                with patch.object(sys, "argv", cmd + ["--output", str(output)]):
                    self.assertEqual(main(), 0)
                self.assertEqual(json.loads(output.read_bytes())["schema"], "kn.scheduler_wait_overlap.v25")
                self.assertEqual(receipts[0]["trace_pipe_matched_samples"], 6)
                self.assertEqual(receipts[0]["trace_pipe_continuous_waits"], 2)
                with patch.object(sys, "argv", cmd + ["--check-report", sha(output.read_bytes())]):
                    self.assertEqual(main(), 0)
                self.assertTrue(receipts[-1]["matched"])
                for extra in (["--read-queue"], ["--read-ready-stack"], ["--read-resumption"],
                              ["--left", "1", "2", "--right", "1", "3"], ["--pending-reads", *cmd[-2:]], cmd[-3:]):
                    with patch.object(sys, "argv", cmd + extra), self.assertRaises(ValueError):
                        main()
                with patch.object(sys, "argv", cmd[:-1] + ["a"*64]), self.assertRaises(ValueError):
                    main()


if __name__ == "__main__":
    unittest.main(verbosity=2)
