"""Cross-check real pipe event waits, actor lifetimes and controlled scheduler joins on Windows."""
from copy import deepcopy
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import encoded, sha
import pipe_read_control as control
import pipe_scheduler_clock as clock

BASE = runpy.run_path(str(HERE/"test-pipe-scheduler-clock.py"))
FIXTURE = BASE["FIXTURE"]
CLI = FIXTURE["CLI"]
invoke = FIXTURE["PipeReads"].run_cli
load = FIXTURE["load"]


def observer(record):
    return record["trace_pipe_observer"][-1]["trace_watch_value"]


class Observations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"two rounds.knpipecontrol"
            cls.receipt = invoke("--capture", path, "--event-waits").stdout
            cls.raw = path.read_bytes()
            cls.source = json.loads(cls.raw)
            if list(path.parent.iterdir()) != [path]:
                raise AssertionError("unexpected capture residue")

    def setUp(self):
        self.launch = deepcopy(self.source)
        self.first, self.second = self.launch["trace_pipe_rounds"]
        self.record = observer(self.first)
        self.any, self.all = self.record["trace_watch_steps"]

    def test_after_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"saved.knpipecontrol"
            path.write_bytes(self.raw)
            replay = ["--replay", path, sha(self.raw)]
            self.assertEqual(invoke(*replay).stdout, self.receipt)
            receipt = json.loads(self.receipt)
            self.assertEqual(receipt["schema"], "kn.pipe_read_receipt.v2")
            self.assertEqual(receipt["trace_pipe_waits_verified"], 4)
            waiting = 0
            for record in self.launch["trace_pipe_rounds"]:
                for message, step in zip(record["trace_pipe_observer"][:2], observer(record)["trace_watch_steps"], strict=True):
                    lo, hi = step["trace_watch_call"]["trace_watch_qpc"]
                    state = message["trace_native_sample"]["thread_row"]["native_fields"]["state_reason_le"]
                    a, b = message["trace_sample_qpc"]
                    waiting += int.from_bytes(bytes.fromhex(state[:8]), "little") == 5 and lo < a <= b < hi
            self.assertEqual(receipt["trace_pipe_waiting_samples"], waiting)
            details = invoke(*replay, "--details").stdout
            self.assertEqual(receipt["trace_pipe_report_sha256"], sha(details))
            report = json.loads(details)
            self.assertEqual(report["schema"], "kn.pipe_read_report.v2")
            self.assertFalse(report["wait_cause_established"])
            for args in (["--capture", path, "--event-waits"], [*replay, "--event-waits"], [*replay[:-1], "0"*64]):
                self.assertFalse(invoke(*args, expected=2).stdout)
                self.assertEqual(path.read_bytes(), self.raw)
        threads = set()
        for i, (src, result) in enumerate(zip((self.first, self.second), report["trace_pipe_results"], strict=True)):
            actor = observer(src)["trace_watch_worker"]
            self.assertNotIn(actor["tid"], self.launch["trace_launch_child"]["tids"])
            self.assertNotEqual(actor["tid"], observer(src)["trace_watch_command"]["tid"])
            threads.add((actor["tid"], actor["thread_created"]))
            steps = observer(src)["trace_watch_steps"]
            self.assertEqual([row["trace_watch_probe"]["result"] for row in steps], [258, 258])
            self.assertEqual([row["trace_watch_call"]["result"] for row in steps], [i, 0])
            for j, row in enumerate(result["trace_pipe_waits"]):
                slot = i ^ j
                action = src["trace_pipe_write_qpc"] if j else src["trace_caller_cancel"]["trace_pipe_action_qpc"]
                self.assertEqual(row["trace_pipe_action_qpc"], action)
                self.assertEqual((row["trace_caller_slot"], row["trace_event_round"]), (slot, i+1))
                self.assertTrue(row["trace_watch_verified"])
                self.assertEqual(row["trace_watch_qpc"], steps[j]["trace_watch_call"]["trace_watch_qpc"])
                self.assertEqual(int(row["trace_watch_return_delta_ticks"]), row["trace_watch_qpc"][1]-action[1])
                # Reconstruct the tight intersection of all raw sampled
                # clear/set brackets, irrespective of the order of the replies.
                reply = src["trace_caller_replies"][j]
                events = [reply["trace_event_reset"], reply["trace_event_return"]]
                for cut in [src["trace_event_cut"], src["trace_pipe_separated"], observer(src)["trace_watch_final"],
                            *(s["trace_watch_cut"] for s in steps)]:
                    events.append(cut["trace_event_samples"][slot])
                left = [steps[j]["trace_watch_probe"]["trace_watch_qpc"][0]]
                right = [steps[j]["trace_watch_call"]["trace_watch_qpc"][1]]
                for event in events:
                    self.assertEqual(event["trace_event_key"], row["trace_event_key"])
                    self.assertEqual([p[0] for p in event["trace_event_matches"]], [slot == 0, slot == 1])
                    info = bytes.fromhex(event["trace_event_basic"])
                    self.assertEqual(info[:4], bytes(4))
                    bit = int.from_bytes(info[4:], "little")
                    (right if bit else left).append(event["trace_event_qpc"][bit])
                self.assertEqual(row["trace_watch_change_qpc"], [max(left), min(right)])
                self.assertLessEqual(max(left), min(right))
        self.assertEqual(len(threads), 2)

    def test_reject_cross_generation_clock_and_dispatcher_conflicts(self):
        exchange = self.first["trace_pipe_observer"]
        worker = self.record["trace_watch_worker"]
        sample = self.any["trace_watch_cut"]["trace_event_samples"][0]
        other = self.any["trace_watch_cut"]["trace_event_samples"][1]
        for obj, key, value in (
                (self.launch, "schema", "kn.pipe_read_control.v1"),
                (worker, "tid", self.launch["trace_launch_child"]["tids"][0]),
                (worker, "process_created", "1"),
                (worker, "tid", self.record["trace_watch_command"]["tid"]),
                (observer(self.second), "trace_watch_worker", worker),
                (observer(self.second)["trace_watch_command"], "thread_created", "1"),
                (self.first, "trace_pipe_observer", self.second["trace_pipe_observer"]),
                (exchange[0], "trace_watch_value", self.all["trace_watch_armed"]),
                (exchange[1], "trace_watch_stage", "done"),
                (exchange[2], "trace_watch_exchange", exchange[1]["trace_watch_exchange"]),
                (self.any["trace_watch_call"], "wait_all", True),
                (self.all["trace_watch_call"], "result", 1),
                (self.any["trace_watch_probe"], "timeout_ms", 10),
                (self.all["trace_watch_probe"], "result", True),
                (self.all["trace_watch_call"], "win32", 5),
                (self.all["trace_watch_call"], "trace_watch_qpc", self.any["trace_watch_call"]["trace_watch_qpc"]),
                (self.first["trace_caller_cancel"], "trace_pipe_action_qpc", self.first["trace_pipe_write_qpc"]),
                (sample, "trace_event_key", other["trace_event_key"]),
                (sample, "trace_event_round", 2),
                (sample, "trace_event_matches", other["trace_event_matches"])):
            with self.subTest(key=key), patch.dict(obj, {key: value}), self.assertRaises((ValueError, AssertionError)):
                load(self.launch)

    def test_independent_thread_reference_and_sample_clocks(self):
        first, second, end = self.first["trace_pipe_observer"]
        native = first["trace_native_sample"]
        row = native["thread_row"]
        for record, patching in ((native, dict(start_tick_ms="0", end_tick_ms="1")),
                                 (native["after"], dict(result=0)),
                                 (first["trace_worker_handle"], dict(thread_created="1")),
                                 (row, dict(client_thread_id=0)),
                                 (second, dict(trace_sample_qpc=self.first["trace_pipe_write_qpc"])),
                                 (end, dict(trace_sample_qpc=first["trace_sample_qpc"]))):
            with self.subTest(fields=list(patching)), patch.dict(record, patching), self.assertRaises(ValueError):
                load(self.launch)
        # Moving both self-reports to a different actor cannot change the
        # controller's retained handle or the native client ID bytes.
        with patch.dict(first["trace_watch_worker"], tid=0xfffffffe), \
                patch.dict(self.record["trace_watch_worker"], tid=0xfffffffe), self.assertRaisesRegex(ValueError, "handle"):
            load(self.launch)
        with patch.dict(first, trace_sample_qpc=[self.first["trace_caller_cancel"]["trace_pipe_action_qpc"][0]]*2):
            if self.first["trace_pipe_cancel_qpc"][0] < first["trace_sample_qpc"][0]:
                with self.assertRaises(ValueError):
                    load(self.launch)
        with patch.dict(end["trace_watch_exit"], result=258):
            local = load(self.launch)["report"]["trace_pipe_results"][0]
            self.assertIn("observer_exit_unconfirmed", local["gaps"])
            self.assertFalse(any(w["trace_watch_verified"] for w in local["trace_pipe_waits"]))

    def test_acknowledgement_does_not_establish_entry(self):
        # Simulate the observer losing the CPU after the acknowledgement.
        call = self.any["trace_watch_call"]
        release = self.first["trace_caller_cancel"]["trace_pipe_action_qpc"][0]
        for begin, relation in ((release, None), (call["trace_watch_qpc"][1], False)):
            with patch.dict(call, trace_watch_qpc=[begin, call["trace_watch_qpc"][1]]):
                item = load(self.launch)["report"]["trace_pipe_results"][0]["trace_pipe_waits"][0]
                self.assertTrue(item["trace_watch_verified"])
                self.assertIs(item["trace_watch_before_action"], relation if begin > release else None)
                self.assertFalse(item["trace_watch_sample_inside"])

    def test_unconfirmed_waits_are_not_successes(self):
        for item in (self.any, self.all):
            for k, change in (("trace_watch_call", dict(result=258)), ("trace_watch_probe", dict(result=0)),
                              ("trace_watch_call", dict(result=0xffffffff, win32=6))):
                with self.subTest(k=k, change=change), patch.dict(item[k], change):
                    loaded = load(self.launch)["report"]
                    self.assertEqual(loaded["status"], "partial")
                    first, second = loaded["trace_pipe_results"]
                    self.assertEqual(second["status"], "observed")
                    row = first["trace_pipe_waits"][int(item is self.all)]
                    self.assertFalse(row["trace_watch_verified"])
                    self.assertIsNone(row["trace_watch_change_qpc"])
                    self.assertIsNone(row["trace_watch_return_delta_ticks"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"sample.knpipecontrol"
            self.any["trace_watch_call"]["result"] = 1
            path.write_bytes(encoded(self.launch))
            receipt = json.loads(invoke("--replay", path, sha(path.read_bytes()), expected=1).stdout)
            self.assertEqual((receipt["trace_pipe_verified"], receipt["trace_pipe_waits_verified"]), (1, 3))
            del self.all["trace_watch_probe"]
            path.write_bytes(encoded(self.launch))
            self.assertFalse(invoke("--replay", path, sha(path.read_bytes()), expected=2).stdout)

    def test_interrupt_while_waiting(self):
        runner = runpy.run_path(str(CLI))
        original = runner["watch"]
        for target in ("any", "all", "done"):
            seen = []

            def interrupt(child, tick, stage):
                result = original(child, tick, stage)
                if stage == target:
                    seen.append(child)
                    raise OSError("interrupted wait")
                return result

            with patch.dict(runner["exercise"].__globals__, watch=interrupt), self.assertRaisesRegex(OSError, "interrupted wait"):
                runner["capture"](event_waits=True)
            child, = seen
            self.assertIsNotNone(child.proc.poll())
            self.assertFalse(child.reader.is_alive())
            self.assertTrue(all(s.closed for s in (child.proc.stdin, child.proc.stdout, child.proc.stderr)))

    def test_cost_source_excludes_observer(self):
        cost = runpy.run_path(str(HERE/"measure-pipe-scheduler-cost.py"))
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/"1"
            folder.mkdir()
            (folder/cost["RECORD"]).write_bytes(self.raw)
            with self.assertRaisesRegex(ValueError, "unexpected observer"):
                cost["source"](cost["WindowsFiles"](), folder.parent, None, None, 1,
                               dict(trace_pipe_sha256=sha(self.raw), traced=False))

    def model(self, split):
        for record in self.launch["trace_pipe_rounds"]:
            for sample in FIXTURE["samples"](record):
                FIXTURE["state"](sample["thread_row"], 5)
        actors = FIXTURE["actors"](self.launch, split)
        return dict(actors=actors, scope_gaps=[], scheduler_phases=dict(scope_gaps=[]), qpc_hz=actors[0]["qpc_hz"])

    def test_signed_ranges_and_partial_matches(self):
        for split in (False, True):
            report = self.model(split)
            result = control.compare(report, load(self.launch))
            self.assertEqual(control.counts(result)["trace_pipe_aligned_waits"], 4)
            self.assertEqual(result["offset_ticks"], ["-1", "1"])
            for i, r in enumerate(result["trace_pipe_intervals"]):
                self.assertIs(r["trace_pipe_across_cancel"], not split)
                rows = result["trace_pipe_report"]["trace_pipe_results"][i]["trace_pipe_waits"]
                for j, link in enumerate(r["trace_pipe_wait_alignment"]):
                    slot = i ^ j
                    self.assertEqual(link["trace_sample_index"], 2+2*j+slot)
                    # Derive the relevant episode directly from the slot and round.
                    n = 10+30*i+slot+(10 if split and j else 0)
                    self.assertEqual(link["scheduler_records"], [n, n+2, n+4])
                    batch = self.launch["trace_pipe_rounds"][i]
                    ready = batch["trace_caller_replies"][j]["trace_read_api"]["trace_result_qpc"][1]-3
                    for field, origin in (("trace_ready_minus_action_ticks", "trace_pipe_action_qpc"),
                                          ("trace_ready_minus_watch_ticks", "trace_watch_change_qpc")):
                        lows = [ready+shift-end for shift in (-1, 0, 1) for end in rows[j][origin]]
                        self.assertEqual([min(lows), max(lows)], list(map(int, link[field])))
        with patch.dict(self.any["trace_watch_call"], result=258):
            result = control.compare(report, load(self.launch))
            self.assertEqual(result["status"], "partial")
            self.assertEqual(control.counts(result)["trace_pipe_aligned_waits"], 3)
            self.assertIsNone(result["trace_pipe_intervals"][0]["trace_pipe_wait_alignment"][0]["trace_ready_minus_watch_ticks"])
        with patch.dict(report["actors"][0]["episodes"][0], sdk_status="unconfirmed"):
            result = control.compare(report, load(self.launch))
            self.assertEqual(control.counts(result)["trace_pipe_aligned_waits"], 3)
        with patch.dict(report["actors"][0]["lifetimes"], omitted_boundaries=1):
            result = control.compare(report, load(self.launch))
            self.assertIsNone(control.counts(result)["trace_pipe_aligned_waits"])

    def test_independent_clock_reader(self):
        live = runpy.run_path(str(HERE/"test-live-pipe-scheduler.py"))
        report = self.model(True)
        result = control.compare(report, load(self.launch))
        times = {r["ready_event"]["record_ordinal"]: int(r["ready_event"]["raw_timestamp"])
                 for v in report["actors"] for r in v["episodes"]}
        for src, interval in zip(self.launch["trace_pipe_rounds"], result["trace_pipe_intervals"], strict=True):
            references = live["event_references"]
            keys = {r["trace_sample_index"]: r["episode"]["scheduler_records"] for r in interval["trace_pipe_matches"]}
            args = src, interval, keys, times, -1, 1
            self.assertEqual(references(*args), 2)
            link = interval["trace_pipe_wait_alignment"][0]
            with patch.dict(link, trace_ready_minus_watch_ticks=["1", "1"]), self.assertRaises(live["LIVE"]["GateFailure"]):
                references(*args)
            with patch.dict(link, scheduler_records=None), self.assertRaises(live["LIVE"]["GateFailure"]):
                references(*args)

            # Controlled switch records for a known pair of observer waits.
            messages = src["trace_pipe_observer"]
            worker = messages[0]["trace_watch_worker"]
            tid, pid = worker["tid"], worker["pid"]
            switches, waits = {}, []
            for i, step in enumerate(observer(src)["trace_watch_steps"]):
                call = step["trace_watch_call"]
                begin, end = call["trace_watch_qpc"] = [1000*i+1, 1000*i+99]
                messages[i]["trace_sample_qpc"] = [begin+5, end-7]
                FIXTURE["state"](messages[i]["trace_native_sample"]["thread_row"], 5)
                waits.append((begin+2, end-5, [begin, end-1, end]))
                switches[begin] = dict(old_wait_reason=6)
                switches[end] = dict(raw_timestamp=str(end-1))
            params = src, {tid: []}, {tid: []}, {tid: []}, switches, lambda *args: waits, -1, 1
            self.assertEqual(live["observer_samples"](*params), 2)
            with patch.dict(switches[1], old_wait_reason=1):
                self.assertEqual(live["observer_samples"](*params), 1)
            with patch.dict(messages[0]["trace_native_sample"]["thread_row"], process_id=pid+1), \
                    self.assertRaises(live["LIVE"]["GateFailure"]):
                live["observer_samples"](*params)

    def test_scheduler_capture_and_replay(self):
        # Real pipe and issuer, controlled session, markers and switch pages.
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/"owned"
            session, writer = BASE["logger"](folder)
            session.start.side_effect = lambda: (session.path.write_bytes(BASE["ETL"]), 0)[1]
            acquire = BASE["CAPTURE"]["acquire"]
            with patch.dict(acquire.__globals__, Session=lambda *_: session, Markers=lambda: writer):
                receipt, code = acquire(folder, event_waits=True)
            self.assertEqual((code, session.stop.call_count, writer.unregister.call_count), (0, 1, 1))
            self.raw = (folder/"reads.knpipecontrol").read_bytes()
            self.session = (folder/"session.knioschedule").read_bytes()
            self.assertEqual(receipt["trace_pipe_sha256"], sha(self.raw))
            self.assertEqual(receipt["session_sha256"], sha(self.session))
            self.assertEqual(json.loads(self.raw)["schema"], "kn.pipe_read_control.v2")
            # Reuse the controlled markers and native rows from the clock suite.
            BASE["PipeClock"].setUp(self)
            record, note, etl = folder/"test.knpipecontrol", folder/"clock.knioschedule", session.path
            record.write_bytes(self.data)
            note.write_bytes(encoded(self.note))
            program = HERE/"measure-scheduler-waits.py"
            cmd = [str(program), "--exe", str(program), "--exe-sha256", sha(program.read_bytes()),
                   "--etl", str(etl), "--etl-sha256", sha(etl.read_bytes()), "--pipe-reads", str(record), sha(self.data)]
            main = BASE["MEASURE"]["main"]
            receipts = []

            def measure(*args, **kwargs):
                if kwargs["disk_source"] is not None:
                    kwargs["disk_source"].update(self.source)
                return next(v for v in self.report["actors"] if v["tid"] == args[5][1])

            with patch.dict(main.__globals__, measure_thread=measure, write_result=lambda data: receipts.append(json.loads(data))), \
                    patch.object(clock, "run_reader", return_value=BASE["attempt"](self.page)) as reader:
                for version in (29, 30):
                    out = folder/f"report{version}.json"
                    args = list(cmd)
                    self.report = self.model(False) if version == 29 else BASE["model"](self.launch)
                    if version == 30:
                        args += ["--pipe-clock", str(note), sha(note.read_bytes())]
                    with patch.object(sys, "argv", args+["--output", str(out)]):
                        self.assertEqual(main(), 0)
                    report = json.loads(out.read_bytes())
                    self.assertEqual(report["schema"], f"kn.scheduler_wait_overlap.v{version}")
                    self.assertEqual(receipts[-1]["schema"], f"kn.scheduler_wait_receipt.v{version}")
                    self.assertEqual(receipts[-1]["trace_pipe_aligned_waits"], 4)
                    with patch.object(sys, "argv", args+["--check-report", sha(out.read_bytes())]):
                        self.assertEqual(main(), 0)
                    self.assertTrue(receipts[-1]["matched"])
                reader.return_value["state"] = "timed_out"
                with patch.object(sys, "argv", args+["--check-report", sha(out.read_bytes())]):
                    self.assertEqual(main(), 1)
                self.assertIsNone(receipts[-1]["trace_pipe_aligned_waits"])
                self.assertFalse(receipts[-1]["matched"])



if __name__ == "__main__":
    unittest.main(verbosity=2)
