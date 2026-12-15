"""Replay concurrent issuer and event-observer waits against controlled scheduler records."""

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
import scheduler_pipe_observer as watch

BASE = runpy.run_path(str(HERE / "test-pipe-scheduler-clock.py"))
FIXTURE = BASE["FIXTURE"]
LIVE = runpy.run_path(str(HERE / "test-live-pipe-scheduler.py"))


def add_observer(views, batch, round_index, process):
    messages = batch["trace_pipe_observer"]
    first, _, last = messages
    worker = first["trace_watch_worker"]
    pair = worker["pid"], worker["tid"]
    trace = last["trace_watch_value"]
    steps = trace["trace_watch_steps"]
    start = (first["trace_watch_exchange"][0] + steps[0]["trace_watch_cut"]["trace_event_cut_qpc"][0]) // 2
    end = (trace["trace_watch_final"]["trace_event_cut_qpc"][1] + last["trace_watch_exchange"][1]) // 2
    n = process[0]["record_ordinal"] + 15 + 30 * round_index
    view = views.setdefault(pair, dict(pid=pair[0], tid=pair[1], log_mode=0x02000001, gaps=[], spans=[], episodes=[],
                                       lifetimes=dict(omitted_boundaries=0, unsupported_process_boundaries=0,
                                                      unsupported_thread_boundaries=0, boundaries=deepcopy(process))))
    bounds = view["lifetimes"]["boundaries"]
    for serial, stamp, event in ((n, start, 1), (n + 12, end, 2)):
        bounds.insert(-1, dict(payload_pid=pair[0], payload_tid=pair[1], record_ordinal=serial, opcode=event,
                               raw_timestamp=str(stamp), logger_id=2))
    for i, (msg, step) in enumerate(zip(messages[:2], steps, strict=True)):
        # Keep the real event results but make the sample and call order deterministic.
        FIXTURE["state"](msg["trace_native_sample"]["thread_row"], 5)
        call = step["trace_watch_call"]["trace_watch_qpc"]
        call[0] = step["trace_watch_armed"]
        a, b = call[0] + 2, call[1] - 2
        assert a + 1 < msg["trace_sample_qpc"][0] <= msg["trace_sample_qpc"][1] < b - 2
        def event(k, t):
            return dict(record_ordinal=n+1+6*i+k, raw_timestamp=str(t), logger_id=2, cpu=0)

        view["episodes"].append(dict(thread_records=[n, n+12], switch_out=dict(event(0, a), old_wait_reason=6),
                                     ready_event=event(1, b-1), switch_in=event(2, b)))


class ObserverSchedule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp) / "record"
            session, writer = BASE["logger"](directory)
            session.start.side_effect = lambda: (session.path.write_bytes(BASE["ETL"]), 0)[1]
            acquire = BASE["CAPTURE"]["acquire"]
            with patch.dict(acquire.__globals__, Session=lambda *_: session, Markers=lambda: writer):
                _, code = acquire(directory, event_waits=True)
            if code:
                raise AssertionError("capture failed")
            cls.raw = (directory / "reads.knpipecontrol").read_bytes()
            cls.session = (directory / "session.knioschedule").read_bytes()

    def setUp(self):
        BASE["PipeClock"].setUp(self)
        self.views = {}
        p = self.report["actors"][0]["lifetimes"]["boundaries"]
        self.batches = self.launch["trace_pipe_rounds"]
        for i, batch in enumerate(self.batches):
            add_observer(self.views, batch, i, [p[0], p[-1]])
        for view in self.views.values():
            view["qpc_hz"] = self.report["qpc_hz"]
        self.view = next(iter(self.views.values()))
        self.first, self.second, self.last = self.batches[0]["trace_pipe_observer"]

    def evaluate(self, corroborate=None):
        inputs = FIXTURE["load"](self.launch)
        join = BASE["model"](self.launch)
        self.note["trace_pipe_sha256"] = sha(encoded(self.launch))
        raw = encoded(self.note)
        witness = clock.load(raw, sha(raw), inputs, sha(BASE["ETL"]))
        with patch.object(clock, "run_reader", return_value=BASE["attempt"](self.page)):
            join["pipe_read_comparison"] = control.compare(join, inputs, clock=(witness, self.source, (None,)*5))
        self.join = join["pipe_read_comparison"]
        return watch.measure(join, inputs, self.views.__getitem__, corroborate)

    def test_original_records_and_totals(self):
        result = self.evaluate()
        self.assertEqual(result["status"], "evaluated")
        self.assertFalse(result["wait_cause_established"])
        total = 0
        for i, item in enumerate(result["trace_watch_rounds"]):
            matches = self.join["trace_pipe_intervals"][i]["trace_pipe_matches"]
            issuers = {m["trace_sample_index"]: m["episode"] for m in matches}
            for j, sample in enumerate(item["trace_watch_matches"]):
                ep = sample["episode"]
                view = result["trace_watch_views"][item["trace_watch_view"]]
                native = view["episodes"][ep["episode_index"]]
                self.assertEqual(item["trace_watch_binding"]["thread_records"], native["thread_records"])
                self.assertEqual(ep["scheduler_records"], [native[k]["record_ordinal"]
                                                           for k in ("switch_out", "ready_event", "switch_in")])
                keys = [5-i] if j else [2, 3]
                self.assertEqual(sample["trace_watch_issuer_samples"], keys)
                all_spans = [list(map(int, e["waiting_qpc"])) for e in (ep, *(issuers[k] for k in keys))]
                begin = max(a for a, b in all_spans)+1
                end = min(b for a, b in all_spans)-1
                self.assertGreater(end, begin)
                self.assertEqual(sample["trace_watch_shared_qpc"], [str(begin), str(end)])
                self.assertEqual(sample["trace_watch_shared_ticks"], str(end-begin))
                total += end-begin
                target = issuers[5-i if j else 2+i]
                self.assertEqual([int(sample[f]) for f in ("trace_watch_ready_delta_ticks", "trace_watch_dispatch_delta_ticks")],
                                 [int(a)-int(b) for a, b in zip(ep["ready_qpc"], target["ready_qpc"], strict=True)])
        self.assertEqual(watch.counts(result), dict(trace_watch_matched_waits=4, trace_watch_compared_waits=4,
                                                    trace_watch_shared_waits=4, trace_watch_shared_total_ticks=str(total)))

    def test_process_generation_and_different_source(self):
        life = self.view["lifetimes"]
        start, launched, exited = life["boundaries"][:3]
        for source, change, gap in (
                (self.view, dict(gaps=["scheduler_page_budget"]), "observer_schedule_unavailable"),
                (self.view, dict(qpc_hz="1"), "observer_source_mismatch"),
                (self.view, dict(log_mode=0), "observer_source_mismatch"),
                (life, dict(omitted_boundaries=1), "observer_lifetime_incomplete"),
                (life, dict(unsupported_thread_boundaries=1), "observer_lifetime_incomplete"),
                (start, dict(command_utf16le_sha256="1"*64), "observer_process_mismatch"),
                (launched, dict(opcode=3), "observer_generation_unconfirmed"),
                (launched, dict(payload_pid=1), "observer_generation_unconfirmed"),
                (launched, dict(logger_id=1), "observer_generation_unconfirmed"),
                (exited, dict(raw_timestamp=str(self.first["trace_sample_qpc"][1])), "observer_generation_unconfirmed"),
                (exited, dict(raw_timestamp=str(self.last["trace_sample_qpc"][1])), "observer_generation_unconfirmed")):
            with self.subTest(change=change), patch.dict(source, change):
                result = self.evaluate()
                self.assertEqual(result["status"], "partial")
                self.assertIn(gap, result["gaps"])
                self.assertNotEqual(watch.counts(result)["trace_watch_matched_waits"], 4)
                self.assertEqual(control.counts(self.join)["trace_pipe_matched_samples"], 6)
        with patch.dict(self.view, tid=1), self.assertRaises(ValueError):
            self.evaluate()

    def test_same_tid_reused_between_rounds(self):
        # Exercise the ETL resolver with two short generations, then remove a boundary.
        a, b = self.batches
        first = self.first["trace_watch_worker"]
        latter = b["trace_pipe_observer"][0]
        latter["trace_watch_worker"]["tid"] = first["tid"]
        latter["trace_worker_handle"]["thread_id"] = first["tid"]
        process = [r for r in self.view["lifetimes"]["boundaries"] if r["payload_tid"] is None]
        views = {}
        for i, record in enumerate((a, b)):
            add_observer(views, record, i, process)
        self.assertEqual(len(views), 1)
        view = next(iter(views.values()))
        view["qpc_hz"] = self.report["qpc_hz"]
        rows = view["lifetimes"]["boundaries"]
        issuer = self.report["actors"][0]
        root = dict(process_records=[process[0]["record_ordinal"], process[-1]["record_ordinal"]], logger=2)
        for record, index in ((a, 1), (b, 3)):
            bounds = watch.lifetime(record["trace_pipe_observer"])
            match, gap = watch.bind(view, issuer, root, bounds, (-1, 1))
            self.assertIsNone(gap)
            self.assertEqual(match["thread_records"], [r["record_ordinal"] for r in rows[index:index+2]])
            with patch.dict(view["lifetimes"], boundaries=rows[:index]+rows[index+1:]):
                self.assertIsNone(watch.bind(view, issuer, root, bounds, (-1, 1))[0])
            with patch.dict(view["lifetimes"], boundaries=rows[:1]+rows[-2:]):
                self.assertIsNone(watch.bind(view, issuer, root, bounds, (-1, 1))[0])

    def test_partial_retains_other_waits(self):
        ep = self.view["episodes"][0]
        row = self.first["trace_native_sample"]["thread_row"]
        step = self.last["trace_watch_value"]["trace_watch_steps"][0]
        call = step["trace_watch_call"]
        for source, change, gap in (
                (ep, dict(thread_records=[1, 2]), "episode_generation_mismatch"),
                (ep["switch_out"], dict(old_wait_reason=12), "sample_reason_mismatch"),
                (ep["switch_out"], dict(raw_timestamp=str(call["trace_watch_qpc"][0])), "episode_outside_call_brackets"),
                (ep["ready_event"], dict(raw_timestamp=str(self.first["trace_sample_qpc"][1]+1)),
                 "sample_waiting_interval_unconfirmed"),
                (call, dict(trace_watch_qpc=[self.first["trace_sample_qpc"][1], call["trace_watch_qpc"][1]]),
                 "observer_sample_outside_call")):
            with self.subTest(change=change), patch.dict(source, change):
                result = self.evaluate()
                self.assertEqual(result["status"], "partial")
                self.assertIn(gap, result["gaps"])
                self.assertEqual(watch.counts(result)["trace_watch_matched_waits"], 3)
                self.assertIsNone(result["trace_watch_rounds"][0]["trace_watch_matches"][0]["trace_watch_shared_ticks"])
        FIXTURE["state"](row, 1)
        self.assertEqual(self.evaluate()["gaps"], ["observer_not_waiting"])

    def test_timeout_rejected_by_clock_and_preserved_without_markers(self):
        call = self.last["trace_watch_value"]["trace_watch_steps"][0]["trace_watch_call"]
        call["result"] = 258
        with self.assertRaisesRegex(ValueError, "incomplete pipe recording"):
            self.evaluate()
        inputs = FIXTURE["load"](self.launch)
        actors = FIXTURE["actors"](self.launch)
        report = dict(actors=actors, scope_gaps=[], scheduler_phases=dict(scope_gaps=[]), qpc_hz=actors[0]["qpc_hz"])
        report["pipe_read_comparison"] = control.compare(report, inputs)
        start, _, _, stop = actors[0]["lifetimes"]["boundaries"]
        for view in self.views.values():
            bounds = view["lifetimes"]["boundaries"]
            bounds[0], bounds[-1] = start, stop
        result = watch.measure(report, inputs, self.views.__getitem__)
        self.assertEqual(result["gaps"], ["observer_event_unconfirmed"])
        self.assertEqual(watch.counts(result)["trace_watch_matched_waits"], 3)

    def test_unverified_sdk_and_absent_clock(self):
        def missing(views, queries, gaps):
            views[0]["episodes"][0]["sdk_status"] = "not_queried"
            gaps.add("sdk_query_budget")
        result = self.evaluate(missing)
        self.assertEqual(result["gaps"], ["episode_sdk_unconfirmed", "sdk_query_budget"])
        self.assertEqual(watch.counts(result)["trace_watch_shared_waits"], 3)
        self.views.clear()
        self.page["markers"].pop()
        self.page["matched_markers"] -= 1
        result = self.evaluate()
        self.assertEqual(result["gaps"], ["observer_clock_unconfirmed"])
        self.assertEqual(set(watch.counts(result).values()), {None})

    def test_wait_all_uses_the_later_survivor_sample(self):
        result = self.evaluate()
        local = self.join["trace_pipe_report"]["trace_pipe_results"][0]["trace_pipe_waits"]
        item = result["trace_watch_rounds"][0]
        views = result["trace_watch_views"][item["trace_watch_view"]]
        matches = self.join["trace_pipe_intervals"][0]["trace_pipe_matches"]
        issuers = {m["trace_sample_index"]: m["episode"] for m in matches}

        def compare(i):
            return watch.compare_wait(local[i], (self.first, self.second)[i], views,
                                      item["trace_watch_binding"], (-1, 1), None, issuers)

        # The two issuer samples can be in different scheduler episodes.
        previous = issuers[3] = deepcopy(issuers[3])
        previous["waiting_qpc"][1] = item["trace_watch_matches"][0]["episode"]["waiting_qpc"][0]
        self.assertEqual(compare(0)["trace_watch_shared_ticks"], "0")
        self.assertIsNone(compare(0)["trace_watch_shared_qpc"])
        self.assertGreater(int(compare(1)["trace_watch_shared_ticks"]), 0)
        issuers[3] = None
        self.assertIsNotNone(compare(0)["trace_watch_ready_delta_ticks"])
        self.assertIsNone(compare(0)["trace_watch_shared_ticks"])
        self.assertIsNone(compare(1)["gap"])
        issuers[5] = None
        self.assertEqual(compare(1)["gap"], "issuer_wait_unconfirmed")
        self.assertIsNone(compare(1)["trace_watch_ready_delta_ticks"])

    def test_independent_switch_reference_rejects_wrong_records(self):
        result = self.evaluate()
        view = self.view
        entries = view["lifetimes"]["boundaries"]
        spans, switches = [], {}
        for ep in view["episodes"][:2]:
            a, b, c = [ep[k] for k in ("switch_out", "ready_event", "switch_in")]
            records = [row["record_ordinal"] for row in (a, b, c)]
            spans.append((int(a["raw_timestamp"])+1, int(b["raw_timestamp"])-1, records))
            switches[records[0]], switches[records[2]] = a, c
        tid = view["tid"]
        _, right = self.join["trace_pipe_intervals"]
        self.assertEqual(right["trace_pipe_cancelled"], 1)
        readers = {}
        for slot, actor in enumerate(self.report["actors"]):
            ep = actor["episodes"][0]
            values = [int(ep[k]["raw_timestamp"]) for k in ("switch_out", "ready_event", "switch_in")]
            readers[2+slot] = values
            if slot == 1:
                readers[5] = values
        selected = []
        self.assertEqual(LIVE["observer_samples"](self.batches[0], {tid: entries}, {tid: []}, {tid: []}, switches,
                                                 lambda *_: spans, -1, 1, selected=selected), 2)
        item = result["trace_watch_rounds"][0]
        inputs = self.batches[0], item, selected, readers, entries[1:-1], switches, (entries[0], entries[-1]), -1, 1
        verify = LIVE["verify_joint_waits"]
        self.assertEqual(verify(*inputs), (2, [int(row["trace_watch_shared_ticks"]) for row in item["trace_watch_matches"]]))
        row = item["trace_watch_matches"][0]
        for source, change in (
                (row, dict(trace_watch_ready_delta_ticks=None)),
                (row, dict(trace_watch_dispatch_delta_ticks=None)),
                (row, dict(trace_watch_shared_ticks="0")),
                (row, dict(trace_watch_issuer_samples=[2])),
                (row["episode"], dict(scheduler_records=[2, 3, 6])),
                (item["trace_watch_binding"], dict(thread_records=[1, 2])),
                (item, dict(trace_watch_binding=None))):
            with self.subTest(change=change), patch.dict(source, change), self.assertRaises(LIVE["LIVE"]["GateFailure"]):
                verify(*inputs)
        del readers[3]
        with patch.dict(row, gap="issuer_wait_unconfirmed", trace_watch_shared_ticks=None, trace_watch_shared_qpc=None):
            self.assertEqual(verify(*inputs), (2, [int(item["trace_watch_matches"][1]["trace_watch_shared_ticks"])]))

    def test_page_budget_and_no_confirmed_overlap_are_distinct(self):
        result = self.evaluate()
        rows = [m for r in result["trace_watch_rounds"] for m in r["trace_watch_matches"]]
        for r in rows:
            r.update(trace_watch_shared_ticks="0", trace_watch_shared_qpc=None)
        self.assertEqual(watch.counts(result), dict(trace_watch_matched_waits=4, trace_watch_compared_waits=4,
                                                    trace_watch_shared_waits=0, trace_watch_shared_total_ticks="0"))
        for view in self.views.values():
            view["gaps"].append("scheduler_page_budget")
        result = self.evaluate()
        self.assertEqual(watch.counts(result), dict(trace_watch_matched_waits=0, trace_watch_compared_waits=0,
                                                    trace_watch_shared_waits=None, trace_watch_shared_total_ticks=None))

    def test_command_and_replay(self):
        main = BASE["MEASURE"]["main"]
        program = HERE / "measure-scheduler-waits.py"
        data = encoded(self.launch)
        self.note["trace_pipe_sha256"] = sha(data)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            etl, record, note = [root / name for name in ("saved.etl", "record.knpipecontrol", "session.knioschedule")]
            etl.write_bytes(BASE["ETL"])
            record.write_bytes(data)
            note.write_bytes(encoded(self.note))
            cmd = [str(program), "--exe", str(program), "--exe-sha256", sha(program.read_bytes()),
                   "--etl", str(etl), "--etl-sha256", sha(etl.read_bytes()), "--pipe-observer"]
            original = cmd + ["--pipe-reads", str(record), sha(data)]
            receipts = []
            def reader(*args, **kwargs):
                kwargs["disk_source"].update(self.source)
                return next((v for v in self.report["actors"] if v["tid"] == args[5][1]), None) or self.views[args[5]]

            with patch.dict(main.__globals__, measure_thread=reader, write_result=lambda raw: receipts.append(json.loads(raw))), \
                    patch.object(clock, "run_reader", return_value=BASE["attempt"](self.page)):
                for args in (cmd, original+["--pipe-observer"]):
                    with patch.object(sys, "argv", args), self.assertRaises(ValueError):
                        main()
                for v in (31, 32):
                    report = root / f"r{v}.json"
                    args = list(original)
                    if v == 32:
                        args.extend(["--pipe-clock", str(note), sha(note.read_bytes())])
                    with patch.object(sys, "argv", args+["--output", str(report)]):
                        self.assertEqual(main(), int(v == 31))
                    replay = json.loads(report.read_bytes())
                    self.assertEqual(replay["schema"], f"kn.scheduler_wait_overlap.v{v}")
                    self.assertEqual(receipts[-1]["schema"], f"kn.scheduler_wait_receipt.v{v}")
                    self.assertEqual(receipts[-1]["trace_watch_matched_waits"], 4 if v == 32 else 0)
                    with patch.object(sys, "argv", args+["--check-report", sha(report.read_bytes())]):
                        self.assertEqual(main(), int(v == 31))
                    self.assertTrue(receipts[-1]["matched"])
                self.view["gaps"].append("scheduler_page_budget")
                with patch.object(sys, "argv", args+["--check-report", sha(report.read_bytes())]):
                    self.assertEqual(main(), 1)
                self.assertFalse(receipts[-1]["matched"])
                self.assertEqual(receipts[-1]["trace_pipe_matched_samples"], 6)
                legacy = root / "legacy.knpipecontrol"
                FIXTURE["PipeReads"].run_cli("--capture", legacy)
                with patch.object(sys, "argv", cmd+["--pipe-reads", str(legacy), sha(legacy.read_bytes())]), \
                        self.assertRaisesRegex(ValueError, "event-waits"):
                    main()


if __name__ == "__main__":
    unittest.main(verbosity=2)
