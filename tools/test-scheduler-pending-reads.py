"""Original ring pages with controlled process lifetimes and independently counted Waiting ticks."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import sha
import scheduler_pending_reads as reads
import scheduler_phases


def encode(data):
    return json.dumps(data).encode()


def make_view(slot):
    tid = 71 + slot

    def boundary(n, time, opcode, thread):
        return dict(payload_tid=tid if thread else None, payload_pid=70, opcode=opcode,
                    record_ordinal=n, raw_timestamp=str(time), logger_id=2, key_record=None if thread else 1,
                    command_utf16le_sha256="a" * 64 if not thread and opcode == 1 else None)

    thread = [2 + slot, 98 - slot]
    bounds = [boundary(1, 1000, 1, False), boundary(thread[0], 1001, 1, True),
              boundary(thread[1], 1399, 2, True), boundary(100, 1400, 2, False)]
    life = dict(boundaries=bounds, omitted_boundaries=0, unsupported_process_boundaries=0)
    episodes = []
    for i in range(2):
        def mark(time, ordinal):
            return dict(cpu=slot, logger_id=2, record_ordinal=ordinal + 20 * i,
                        raw_timestamp=str(1000 + 180 * i + time))

        a, b, c = ((70, 105, 113), (89, 115, 148))[slot]
        episodes.append(dict(thread_records=thread, switch_out=dict(mark(a, 10 + slot), old_wait_reason=6),
                             ready_event=mark(b, 12 + slot), switch_in=mark(c, 14 + slot)))
    return dict(pid=70, tid=tid, log_mode=0x2000001, lifetimes=life, episodes=episodes)


class PendingReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pages = FIXTURE["caller_samples"]()

    def setUp(self):
        self.records = [FIXTURE["sampled_callers"](self.pages[:3]), FIXTURE["sampled_callers"](self.pages[3:], True)]
        # The next send follows all six queries in the first batch.
        first, second = self.records
        first["trace_control_clock"]["trace_page_qpc"][-1][1] = 181
        first["trace_wait_capture"]["trace_worker_samples"][3]["trace_sample_qpc"] = [92, 92]
        first["trace_caller_cancel"]["started"] = 9200
        second["trace_wait_capture"]["trace_worker_samples"][3]["trace_sample_qpc"] = [272, 272]
        for sample in first["trace_wait_capture"]["trace_worker_samples"][-2:]:
            sample["trace_sample_qpc"] = [181, 181]
        for sample in second["trace_wait_capture"]["trace_worker_samples"]:
            raw = sample["trace_native_sample"]
            for row in (raw, raw["pending_before"], raw["pending_after"]):
                row["start_tick_ms"] = row["end_tick_ms"] = "106"
        self.launch = dict(schema="kn.pending_io_launch.v1", trace_launch_child=copy.deepcopy(first["trace_caller_child"]),
                           command_utf16le_sha256="a" * 64, trace_launch_created="9001",
                           before_qpc="1", trace_launch_ready_qpc="1", trace_launch_close_qpc="399", retired_by_qpc="401")
        self.views = [make_view(0), make_view(1)]
        self.report = dict(actors=self.views, qpc_hz="10000000", scope_gaps=[], scheduler_phases=dict(scope_gaps=[]))

    def load(self, change=None):
        names = ("first", "pending", "retired", "drain-first", "drain-pending", "drained")
        files = {name + ".kniotrace": raw for name, raw in zip(names, self.pages)}
        records = list(map(encode, self.records))
        files.update(zip(("retired.kniocaller", "drained.kniocaller"), records))
        self.launch["trace_launch_callers"] = list(map(sha, records))
        files["launch.knioschedule"] = encode(self.launch)
        if change:
            change(files)

        def acquire(path, pin, limit):
            self.assertEqual(Path(path).parent, Path("private"))
            raw = files[Path(path).name]
            if not 0 < len(raw) <= limit or sha(raw) != pin:
                raise ValueError("size or pin")
            return Path(path), raw

        return reads.load("private/launch.knioschedule", sha(files["launch.knioschedule"]), acquire)

    def evaluate(self):
        for view in self.views:
            scheduler_phases.validate(view)
        return reads.measure(self.report, self.load())

    def test_reversed_reply_order_and_two_shared_intervals(self):
        self.records[1]["trace_caller_replies"].reverse()
        result = self.evaluate()
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(result["offset_ticks"], ["-1000", "-999"])
        self.assertFalse(result["wait_cause_established"])
        self.assertEqual(reads.counts(result), dict(matched_read_episodes=4, measured_read_pairs=2))
        for i, batch in enumerate(result["batches"]):
            self.assertEqual([r["sample"]["request"] for r in batch["reads"]], [2 * i + 1, 2 * i + 2])
            self.assertEqual([r["sample"]["trace_sample_index"] for r in batch["reads"]], [2, 3])
            self.assertEqual([r["episode"]["episode_index"] for r in batch["reads"]], [i, i])
        first = result["batches"][0]
        self.assertEqual(first["shared_held_waiting_ticks"], ["10", "11"])
        a, b = [r["episode"] for r in first["reads"]]
        self.assertEqual(a["scheduler_records"], [10, 12, 14])
        self.assertEqual(a["held_waiting_ticks"], ["29", "30"])
        self.assertEqual(a["held_ready_ticks"], ["0", "0"])
        self.assertEqual(b["held_waiting_ticks"], ["26", "26"])
        self.assertEqual(b["held_ready_ticks"], ["24", "25"])

    def test_clock_extrema_against_tick_sets(self):
        for a in range(-4, 5):
            for b in range(a, 8):
                for x in range(-5, 6):
                    for y in range(x, 8):
                        values = [len(set(range(a, b)) & set(range(x + d, y + d))) for d in range(-3, 5)]
                        self.assertEqual(reads.overlap_bounds((a, b), (x, y), (-3, 4)),
                                         list(map(str, (min(values), max(values)))))
        self.assertEqual(reads.overlap_bounds((5, 9), (3, 12), (-2**62, 2**62)), ["0", "4"])

    def test_confirmed_separate_waits_are_measured_zero(self):
        self.views[0]["episodes"][0]["ready_event"]["raw_timestamp"] = "1088"
        # Remove the one-tick offset freedom so the next switch-out can precede sample 3 strictly.
        self.views[0]["lifetimes"]["boundaries"][1]["raw_timestamp"] = "1002"
        self.views[1]["episodes"][0]["switch_out"]["raw_timestamp"] = "1088"
        result = self.evaluate()
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(result["batches"][0]["shared_held_waiting_ticks"], ["0", "0"])

    def test_tie_at_one_extreme_is_not_a_match(self):
        self.views[0]["episodes"][0]["switch_out"]["raw_timestamp"] = "1084"
        result = self.evaluate()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["gaps"], ["sample_waiting_interval_unconfirmed"])
        self.assertIsNone(result["batches"][0]["shared_held_waiting_ticks"])
        self.assertEqual(reads.counts(result), dict(matched_read_episodes=3, measured_read_pairs=1))

    def test_unreachable_dispatch_and_conflicting_clock_offsets(self):
        self.views[0]["episodes"][0]["switch_in"]["raw_timestamp"] = "1117"
        self.assertEqual(self.evaluate()["gaps"], ["episode_outside_call_brackets"])
        record = self.records[1]
        record["trace_caller_clock"] = [n + 1000 for n in record["trace_caller_clock"]]
        for reply in record["trace_caller_replies"]:
            reply["started"] += 1000
            reply["finished"] += 1000
        self.assertIsNone(FIXTURE["compare_callers"](self.pages[3:], record)["trace_wait_evidence"]["trace_wait_clock_issue"])
        with self.assertRaisesRegex(ValueError, "incompatible issuer clock"):
            self.load()

    def test_api_boundary_and_nonwaiting_sample(self):
        sample = self.records[0]["trace_wait_capture"]["trace_worker_samples"][3]
        sample["trace_sample_qpc"] = [88, 89]
        self.assertEqual(self.evaluate()["gaps"], ["sample_outside_single_read_api"])
        sample["trace_sample_qpc"] = [92, 92]
        row = sample["trace_native_sample"]["thread_row"]
        row["thread_state"] = 1
        row["native_fields"]["state_reason_le"] = "0100000006000000"
        self.assertEqual(self.evaluate()["gaps"], ["sample_not_waiting"])

    def test_disagreeing_lifetime_sources(self):
        self.views[1]["lifetimes"]["boundaries"][0]["raw_timestamp"] = "1001"
        self.assertEqual(self.evaluate()["gaps"], ["inconsistent_issuer_lifetime"])
        sample = self.records[0]["trace_wait_capture"]["trace_worker_samples"][-1]["trace_native_sample"]
        for item in (sample, sample["pending_before"], sample["pending_after"]):
            item["start_tick_ms"] = item["end_tick_ms"] = "107"
        self.assertIsNone(FIXTURE["compare_callers"](self.pages[:3], self.records[0])["trace_wait_evidence"]["trace_wait_clock_issue"])
        with self.assertRaisesRegex(ValueError, "observations reordered"):
            self.load()

    def test_conflicting_observations(self):
        for change, gap in ((dict(sdk_status="missing"), "episode_sdk_unconfirmed"),
                            (dict(thread_records=[3, 98]), "episode_generation_mismatch"),
                            (dict(switch_out=dict(make_view(0)["episodes"][0]["switch_out"], old_wait_reason=7)),
                             "sample_reason_mismatch")):
            self.views[0] = make_view(0)
            self.views[0]["episodes"][0].update(change)
            result = self.evaluate()
            self.assertEqual(result["gaps"], [gap])
            self.assertIsNone(result["batches"][0]["reads"][0]["episode"])

    def test_sources_and_generation_gaps(self):
        self.report["qpc_hz"] = "123"
        self.assertEqual(self.evaluate()["gaps"], ["issuer_frequency_mismatch"])
        self.report["qpc_hz"] = "10000000"
        self.report["scope_gaps"] = ["scheduler_page_budget"]
        self.assertIsNone(self.evaluate()["batches"])
        self.report["scope_gaps"] = []
        for change in ("logger", "missing", "wrong_command", "wrong_key", "other_pid", "ambiguous", "thread_reused"):
            with self.subTest(change=change):
                view = self.views[0] = make_view(0)
                rows = view["lifetimes"]["boundaries"]
                if change == "logger":
                    view["log_mode"] = 1
                elif change == "missing":
                    view["lifetimes"]["omitted_boundaries"] = 1
                elif change == "wrong_command":
                    rows[0]["command_utf16le_sha256"] = "b" * 64
                elif change == "wrong_key":
                    rows[-1]["key_record"] += 1
                elif change == "other_pid":
                    rows[1]["payload_pid"] += 1
                elif change == "ambiguous":
                    rows.append(dict(rows[0], record_ordinal=101))
                else:
                    rows.insert(2, dict(rows[1], record_ordinal=4, raw_timestamp="1100"))
                result = self.evaluate()
                self.assertIsNone(result["batches"])
                self.assertIsNone(reads.counts(result)["matched_read_episodes"])

    def test_pins_and_shape(self):
        for name in ("retired.kniocaller", "drain-pending.kniotrace"):
            with self.assertRaises(ValueError):
                self.load(lambda files: files.update({name: files[name] + b" "}))
        with self.assertRaises(ValueError):
            self.load(lambda files: files.update({"launch.knioschedule": b'{"schema":"x",' + files["launch.knioschedule"][1:]}))
        self.launch["trace_launch_child"]["pid"] = 42
        with self.assertRaises(ValueError):
            self.load()

    def test_reused_worker_identity_and_batch_order(self):
        binding = self.records[1]["trace_wait_capture"]["trace_worker_bindings"][1]
        for row in binding.values():
            row["thread_created"] = "9009"
        with self.assertRaisesRegex(ValueError, "generation changed"):
            self.load()
        for row in binding.values():
            row["thread_created"] = "9004"
        self.records[0]["trace_wait_capture"]["trace_worker_samples"][-1]["trace_sample_qpc"][1] = 182
        with self.assertRaisesRegex(ValueError, "reordered"):
            self.load()

    def test_cross_batch_epoch_and_identical_prefix(self):
        for offset in (16, 72 + 32):
            with self.subTest(offset=offset):
                pages = list(self.pages)
                for i in range(3, 6):
                    data = bytearray(pages[i])
                    for base in range(0, len(data), 648 if offset == 16 else len(data)):
                        data[base + offset] ^= 1
                    pages[i] = bytes(data)
                self.pages = pages
                self.records[1]["trace_caller_pages"] = list(map(sha, pages[3:]))
                FIXTURE["compare_callers"](pages[3:], self.records[1])
                with self.assertRaises(ValueError):
                    self.load()
                self.pages = type(self).pages

    @unittest.skipUnless(sys.platform == "win32", "Windows file leases")
    def test_cli_with_controlled_scheduler_views(self):
        main = runpy.run_path(str(HERE / "measure-scheduler-waits.py"))["main"]
        files = {}
        self.load(files.update)
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            for name, raw in files.items():
                (base / name).write_bytes(raw)
            output = base / "result.json"
            # Only the ETL reader is replaced. Exercise selector parsing, leases, replay and output.
            source, reader = base / "controlled.etl", FIXTURE["EXE"]
            source.write_bytes(b"controlled")
            args = ["measure", "--exe", str(reader), "--exe-sha256", sha(reader.read_bytes()),
                    "--etl", str(source), "--etl-sha256", sha(source.read_bytes()),
                    "--pending-reads", str(base / "launch.knioschedule"), sha(files["launch.knioschedule"])]

            def controlled(program, image, etl, pin, size, root, *rest, **kwargs):
                self.assertTrue(kwargs["phases"])
                self.assertEqual(root[0], 70)
                return dict(make_view(root[1] - 71), gaps=[], qpc_hz="10000000", spans=[])

            receipts = []
            with patch.dict(main.__globals__, measure_thread=controlled,
                            write_result=lambda raw: receipts.append(json.loads(raw))):
                with patch.object(sys, "argv", args + ["--output", str(output)]):
                    self.assertEqual(main(), 0)
                self.assertEqual(json.loads(output.read_bytes())["schema"], "kn.scheduler_wait_overlap.v19")
                with patch.object(sys, "argv", args + ["--check-report", sha(output.read_bytes())]):
                    self.assertEqual(main(), 0)
                self.assertTrue(receipts[1].pop("matched"))
                self.assertEqual(receipts[0], receipts[1])
                self.assertEqual(receipts[0]["matched_read_episodes"], 4)
                self.assertEqual(receipts[0]["measured_read_pairs"], 2)
                with patch.object(sys, "argv", args + ["--left", "70", "71"]):
                    with self.assertRaises(ValueError):
                        main()

    @unittest.skipUnless(sys.platform == "win32", "Windows issuer")
    def test_owned_launch_and_failure_cleanup(self):
        runner = runpy.run_path(str(HERE / "run-pending-io-trace-e2e.py"))
        with tempfile.TemporaryDirectory(prefix="read launch ") as folder:
            suite = runner["race"]["Suite"].__new__(runner["race"]["Suite"])
            suite.path = Path(folder) / "test file.bin"
            suite.path.write_bytes(b"P" * 4096)
            suite.children = []
            try:
                for _ in range(2):
                    target, launch = runner["start_issuer"](suite)
                    self.assertEqual(set(target.ready), {"pid", "tids"})
                    self.assertEqual(launch["trace_launch_child"]["pid"], target.proc.pid)
                    self.assertNotIn(folder, str(launch))
                    if len(suite.children) == 1:
                        original = launch["command_utf16le_sha256"]
                    else:
                        self.assertNotEqual(original, launch["command_utf16le_sha256"])
                    target.close()
                with patch.dict(runner["start_issuer"].__globals__, subprocess=Mock(list2cmdline=lambda args: "bad")):
                    with self.assertRaisesRegex(ValueError, "command line mismatch"):
                        runner["start_issuer"](suite)
                self.assertEqual(len(suite.children), 3)
            finally:
                for target in suite.children:
                    target.close(force=True)
                    self.assertIsNotNone(target.proc.poll())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True, help="built pending-io-trace-selftest executable")
    args, rest = parser.parse_known_args()
    FIXTURE = runpy.run_path(str(HERE / "test-pending-io-trace.py"), init_globals={"EXE": args.exe.resolve()})
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
