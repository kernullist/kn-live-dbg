"""Original ring pages with controlled process lifetimes and independently counted Waiting ticks."""
import argparse
import copy
import json
from pathlib import Path
import random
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
import scheduler_read_resumption as resumption
import scheduler_read_stacks as stacks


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


def stack_view(slot):
    view = make_view(slot)
    for ep in view["episodes"]:
        ep["switch_out"].update(switch_ordinal=ep["switch_out"]["record_ordinal"])
        ep["ready_event"].update(payload_tid=view["tid"], ready_flags=slot)
        ep["switch_in"].update(new_thread_id=view["tid"])
        for key in ("ready_event", "switch_in"):
            ep[key].update(cpu_field="processor_index")
    return view


def stack_page(actor, ep, source):
    out, point, incoming = (ep[k] for k in ("switch_out", "ready_event", "switch_in"))
    a, b, c = scheduler_phases.times(ep)
    n = point["record_ordinal"]
    bounds = actor["lifetimes"]["boundaries"]
    dispatch = dict(relation="waiting_ready_switch_in", off_cpu_relation="off_cpu", preceding_thread_event=out,
                    switch_out=out, first_ready=point, last_ready=None, ready_records=1, dispatchable_records=1,
                    switch_out_to_ready_ticks=str(b-a), ready_to_switch_in_ticks=str(c-b),
                    switch_in=dict(incoming, switch_ordinal=incoming["record_ordinal"], kind="switch_in", opcode=36,
                                   version=4, payload_tid=actor["tid"]),
                    thread_evidence=dict(paired_record_pid=actor["pid"], before=bounds[1], after=bounds[2]))
    row = dict(record_ordinal=n+4, raw_timestamp=str(b+1), original_event_qpc=str(b), stack_issue=None,
               stack_pid=88, stack_tid=89, pointer_bytes=8, stack_payload_bytes=32, stack_payload_sha256="c" * 64,
               cpu=point["cpu"], cpu_field=point["cpu_field"], logger_id=point["logger_id"], frame_count=2,
               frames=[dict(frame_index=0, payload_offset=16), dict(frame_index=1, payload_offset=24)])
    stack = dict(trigger_record=n, symbol_lookup=None, kernel_wait_object=None, causing_irp=None,
                 stack_relation="matched_inline_stack", same_tick_trigger_records=1, first_other_trigger=None,
                 unplaced_inline_records=0, inline_records=4, matching_stack_records=1, stack_records=[row])
    return dict(source, schema="kn.etl_ready_stack.v1", status="read", provider_guid="3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c",
                event_id=0, ready_opcode=50, ready_version=2, switch_opcode=36, switch_versions=[2, 3, 4],
                next_after=None, unsupported_switch_records=0, unsupported_ready_records=0, unassigned_ready_records=0,
                unsupported_thread_boundaries=0, requested_ready_record=n, selected_ready=point, direct_switch_attempt=False,
                executing_dpc=bool(point["ready_flags"]), header_process_id=88, header_thread_id=89,
                relationship=dict(relation="dpc_context", readying_tid=None, readying_pid=None) if point["ready_flags"] else None,
                qualification=dict(evidence="reported_readying_cpu_context", producer_authenticity="unverified",
                                   wait_object=None, wait_cause=None, critical_path=None),
                source_cpu_context=dict(relation="unknown", switch_in=None, switch_out=None),
                target_dispatch=dispatch, ready_stack=stack)


def stack_reader(actors, source, change=None):
    pages = {ep["ready_event"]["record_ordinal"]: stack_page(actor, ep, source)
             for actor in actors for ep in actor["episodes"]}

    def read(exe, image, args, directory, files, item, *, failure):
        key = args[-1]
        if args != ["--etl-switches", args[1], "--sha256", source["source_sha256"], "--ready-stack", key]:
            raise AssertionError(args)
        # The native parser returns separate JSON values, including repeated records.
        item.update(reader=dict(exit_code=0), page=json.loads(encode(pages[key])))
        if change and key == 13:
            change(item["page"])

    return read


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

    def stacks(self, change=None, skip=False, launch=True):
        self.views[:] = [stack_view(0), stack_view(1)]
        if skip:
            self.views[0]["episodes"][1]["switch_out"]["old_wait_reason"] = 7
        if not launch:
            self.views[1]["lifetimes"]["omitted_boundaries"] = 1
        source = dict(source_sha256="d" * 64, source_bytes=300, records_seen=100, decoded_switches=55)
        comparison = self.evaluate()
        with patch.object(stacks.wake.reader, "read", stack_reader(self.views, source, change)):
            return stacks.measure(self.report, comparison, (None,) * 5, source, dict(switch_rows=55))

    def add_events(self):
        # Hold both observations before the first upper draining record at 270.
        sample = self.records[1]["trace_wait_capture"]["trace_worker_samples"][3]
        sample["trace_sample_qpc"] = [269, 269]
        reply = next(r for r in self.records[1]["trace_caller_replies"] if r["slot"] == 1)
        api = reply["trace_read_api"]
        api["trace_submit_qpc"][1] = 262
        api["trace_event_probe"]["trace_probe_qpc"] = [263, 264]
        api["trace_result_qpc"][0] = 265
        self.views[1]["episodes"][1]["switch_out"]["raw_timestamp"] = "1266"
        self.records = list(map(FIXTURE["with_events"], self.records))

    def test_same_events_across_two_issuer_rounds(self):
        self.add_events()
        self.records[1]["trace_caller_replies"].reverse()
        comparison = self.evaluate()
        result = reads.completion_events(self.load(), comparison)
        self.assertEqual(result["status"], "evaluated")
        self.assertFalse(result["wait_cause_established"])
        self.assertEqual(reads.event_counts(result), dict(trace_event_changes=4, trace_event_comparisons=4))
        lo, hi = map(int, result["offset_ticks"])
        for i, batch in enumerate(result["batches"]):
            for j, item in enumerate(batch["reads"]):
                episode = self.views[j]["episodes"][i]
                ready = int(episode["ready_event"]["raw_timestamp"])
                left = [92, 269][i]
                right = [[118, 171], [327, 358]][i][j]
                values = [ready + offset - t for offset in range(lo, hi + 1) for t in range(left, right + 1)]
                self.assertEqual(list(map(int, item["trace_ready_minus_event_ticks"])), [min(values), max(values)])
                self.assertEqual(item["scheduler_records"][1], episode["ready_event"]["record_ordinal"])
                self.assertEqual(item["trace_event_round"], i + 1)
                self.assertEqual(item["trace_event_key"], str(j + 1) * 32)
        self.views[0]["episodes"][0]["switch_out"]["old_wait_reason"] = 7
        partial = reads.completion_events(self.load(), self.evaluate())
        self.assertEqual(reads.event_counts(partial), dict(trace_event_changes=4, trace_event_comparisons=3))
        self.assertIsNone(partial["batches"][0]["reads"][0]["trace_ready_minus_event_ticks"])
        self.views[0]["lifetimes"]["omitted_boundaries"] = 1
        missing = reads.completion_events(self.load(), self.evaluate())
        self.assertEqual(reads.event_counts(missing), dict(trace_event_changes=4, trace_event_comparisons=None))

    def test_wrong_completion_event_generation_across_batches(self):
        self.records[0] = FIXTURE["with_events"](self.records[0])
        with self.assertRaisesRegex(ValueError, "inconsistent READ event capture"):
            self.load()
        self.add_events()
        second = self.records[1]
        reply = next(r for r in second["trace_caller_replies"] if r["slot"] == 1)
        for row in (reply["trace_event_reset"], reply["trace_event_return"],
                    second["trace_event_cut"]["trace_event_samples"][1]):
            row["trace_event_key"] = "a" * 32
        with self.assertRaisesRegex(ValueError, "issuer completion events changed"):
            self.load()

    def test_unknown_event_state_preserves_other_scheduler_matches(self):
        self.add_events()
        self.records[0]["trace_event_cut"]["trace_event_samples"][1].update(
            trace_event_bytes=0, trace_event_status=0xc0000022, trace_event_basic=None)
        result = reads.completion_events(self.load(), self.evaluate())
        self.assertEqual(result["gaps"], ["manual_event_state_unconfirmed"])
        self.assertEqual(reads.event_counts(result), dict(trace_event_changes=3, trace_event_comparisons=3))
        self.assertIsNone(result["batches"][0]["reads"][1]["trace_ready_minus_event_ticks"])

    def test_stacks_for_same_issuer_return_and_drain(self):
        self.records[1]["trace_caller_replies"].reverse()
        result = self.stacks()
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(stacks.counts(result), dict(trace_read_stack_queries=4, trace_read_stacks=4))
        self.assertFalse(result["wait_cause_established"] or result["waking_thread_established"])
        self.assertIsNone(result["critical_path"])
        comparison = self.evaluate()
        for j, row in enumerate(result["episodes"]):
            batch, slot = divmod(j, 2)
            read = comparison["batches"][batch]["reads"][slot]
            self.assertEqual((row["trace_stack_batch"], row["actor"], row["actor_episode"]), (batch, slot, batch))
            for name in ("trace_caller_pending_sequence", "trace_disposition_sequence"):
                self.assertEqual(row[name], read[name])
            n = [12, 13, 32, 33][j]
            self.assertEqual((row["ready_record"], row["stack_record"], row["trace_stack_frames"]), (n, n+4, 2))
            page = result["wake_queries"][row["wake_query"]]["page"]
            self.assertEqual(page["selected_ready"]["record_ordinal"], n)
            self.assertEqual(page["target_dispatch"]["thread_evidence"]["before"]["payload_tid"], 71 + slot)

    def test_stack_gap_keeps_other_requests_and_original_page(self):
        for reason in ("multiple_inline_stacks", "trigger_time_ambiguous", "no_matching_inline_stack"):
            result = self.stacks(lambda p: p["ready_stack"].update(stack_relation=reason), skip=True)
            self.assertEqual(result["status"], "partial")
            self.assertEqual(result["gaps"], ["sample_reason_mismatch", "wake_stack_unconfirmed"])
            self.assertEqual(stacks.counts(result), dict(trace_read_stack_queries=3, trace_read_stacks=2))
            self.assertEqual([q["wake_selector"] for q in result["wake_queries"]], [12, 13, 33])
            self.assertEqual(result["wake_queries"][1]["page"]["ready_stack"]["stack_relation"], reason)
            self.assertEqual([r["stack_record"] for r in result["episodes"]], [16, None, 37])
            self.assertEqual([r["trace_stack_frames"] for r in result["episodes"]], [2, None, 2])
        result = self.stacks(launch=False)
        self.assertIsNone(result["episodes"])
        self.assertFalse(result["wake_queries"])
        self.assertEqual(stacks.counts(result), dict(trace_read_stack_queries=None, trace_read_stacks=None))

    def test_stack_missing_reader_and_zero_selection(self):
        def unavailable(page):
            raise stacks.wake.Unavailable("wake_reader_unavailable")

        result = self.stacks(unavailable)
        self.assertEqual(result["gaps"], ["wake_reader_unavailable"])
        self.assertEqual(stacks.counts(result), dict(trace_read_stack_queries=4, trace_read_stacks=3))
        self.assertIsNone(result["episodes"][1]["stack_record"])
        self.assertEqual(result["wake_queries"][1]["gap"], "wake_reader_unavailable")
        result = self.stacks(lambda page: page.update(unassigned_ready_records=1))
        self.assertEqual(result["gaps"], ["wake_records_incomplete"])
        for view in self.views:
            for episode in view["episodes"]:
                episode["switch_out"]["old_wait_reason"] = 7
        with patch.object(stacks.wake.reader, "read", side_effect=AssertionError("unexpected query")):
            result = stacks.measure(self.report, self.evaluate(), (None,) * 5, {}, dict(switch_rows=55))
        self.assertEqual(result["episodes"], [])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(stacks.counts(result), dict(trace_read_stack_queries=0, trace_read_stacks=0))

    def test_stack_rejects_wrong_ordinal_generation_source_and_payload(self):
        for change in (
            lambda p: p.update(source_sha256="b" * 64),
            lambda p: p.update(decoded_switches=54),
            lambda p: p.update(requested_ready_record=12),
            lambda p: p["selected_ready"].update(cpu=False),
            lambda p: p["target_dispatch"]["thread_evidence"]["before"].update(record_ordinal=2),
            lambda p: p["target_dispatch"]["switch_in"].update(record_ordinal=14),
            lambda p: p["ready_stack"]["stack_records"][0].update(original_event_qpc="1114"),
            lambda p: p["ready_stack"]["stack_records"][0]["frames"][1].update(payload_offset=16),
        ):
            with self.assertRaises(ValueError):
                self.stacks(change)
        # An additional switch on a different CPU can appear in either a
        # preceding or a later query, outside the issuer's switch triples.
        for n in (16, 36):
            with self.assertRaisesRegex(ValueError, "reused wake stack"):
                self.stacks(lambda p: p["source_cpu_context"].update(switch_out=dict(record_ordinal=n)))
        for n in (14, 16, 32, 98):
            with self.assertRaisesRegex(ValueError, "reused wake stack"):
                self.stacks(lambda p: p["ready_stack"]["stack_records"][0].update(record_ordinal=n))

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

    def queues(self):
        data = self.load()
        return reads.queue_graphs(data, reads.measure(self.report, data))

    def test_signal_timing_attributed_to_issuer_episode(self):
        self.pages = FIXTURE["signal_samples"]()
        self.setUp()
        result = self.queues()
        self.assertEqual(result["status"], "evaluated")
        self.assertEqual(reads.queue_counts(result), dict(trace_fifo_pairs=2, trace_queue_comparisons=2,
                                                         trace_signal_calls=4, trace_signal_comparisons=4))
        first, second = result["batches"]
        for i, b in enumerate((first, second)):
            self.assertEqual(b["graph"]["schema"], "kn.pending_io_graph.v3")
            local = FIXTURE["compare_callers"](self.pages[3 * i:3 * i + 3], self.records[i])
            body, code = FIXTURE["GRAPH"]["render"](local, None, None)
            self.assertEqual((code, sha(body.encode())), (0, b["graph_sha256"]))
        rows = first["trace_signal_timing"] + second["trace_signal_timing"]
        self.assertEqual([r["request"] for r in rows], [1, 2, 3, 4])
        self.assertEqual([r["trace_signal_vs_episode"] for r in rows],
                         ["inside_waiting", "inside_waiting", "after_switch_in", "inside_ready"])
        self.assertEqual([r["trace_ready_minus_signal_ticks"] for r in rows],
                         [["10", "12"], ["18", "20"], ["-17", "-15"], ["-9", "-7"]])
        self.assertEqual([r["trace_dispatch_minus_signal_ticks"] for r in rows],
                         [["18", "20"], ["51", "53"], ["-9", "-7"], ["24", "26"]])
        self.assertFalse(result["wait_cause_established"])
        self.views[0]["lifetimes"]["boundaries"][0]["command_utf16le_sha256"] = "b" * 64
        different = self.queues()
        counts = reads.queue_counts(different)
        self.assertEqual(counts["trace_signal_calls"], 4)
        self.assertIsNone(counts["trace_signal_comparisons"])
        for batch in different["batches"]:
            for item in batch["trace_signal_timing"]:
                self.assertIsNone(item["trace_ready_minus_signal_ticks"])
                self.assertIsNone(item["trace_signal_vs_episode"])

    def test_signal_uncertainty_against_enumerated_translations(self):
        rng = random.Random(1474)
        for i in range(600):
            a, b, c = sorted(rng.sample(range(10, 30), 3))
            start, end = sorted(rng.choices(range(7, 33), k=2))
            lo, hi = sorted(rng.choices(range(-5, 6), k=2))
            base = 1 << 60 if i % 2 else 0
            signal = dict(trace_signal_span=[base + start, base + end], trace_signal_sequences=[3, 4])
            read = dict(request=19, trace_first_signal=signal)
            episode = dict(waiting_qpc=[str(a), str(b)], ready_qpc=[str(b), str(c)])
            item = reads.signal_timing(read, episode, (base + lo, base + hi))
            states, waiting, dispatch = set(), set(), set()
            for shift in range(lo, hi + 1):
                for instant in range(start, end + 1):
                    t = instant - shift
                    waiting.add(b - t)
                    dispatch.add(c - t)
                    if t in (a, b, c):
                        states.add("overlaps_or_ties")
                    else:
                        states.add("before_switch_out" if t < a else "inside_waiting" if t < b else
                                   "inside_ready" if t < c else "after_switch_in")
            self.assertEqual(item["trace_signal_vs_episode"], states.pop() if len(states) == 1 else "overlaps_or_ties")
            for key, samples in (("trace_ready_minus_signal_ticks", waiting), ("trace_dispatch_minus_signal_ticks", dispatch)):
                self.assertEqual(list(map(int, item[key])), [min(samples), max(samples)])
        self.assertIsNone(reads.signal_timing(dict(trace_first_signal=None), episode, (0, 0)))

    def test_queue_graphs_reproduce_local_evidence(self):
        self.pages = FIXTURE["wait_samples"]()
        self.setUp()
        graphs = self.queues()
        self.assertEqual(graphs["status"], "evaluated")
        self.assertEqual(reads.queue_counts(graphs), dict(trace_fifo_pairs=2, trace_queue_comparisons=2))
        first, drained = graphs["batches"]
        self.assertEqual(first["scheduler_records"], [[10, 12, 14], [11, 13, 15]])
        self.assertEqual(first["trace_queue_waiting_ticks"], ["10", "26"])
        self.assertEqual(first["trace_queue_ready_ticks"], ["0", "16"])
        self.assertEqual(first["trace_queue_joint_ticks"], ["10", "16"])
        self.assertEqual(first["trace_queue_off_cpu_ticks"], ["10", "42"])
        self.assertEqual(first["trace_chain_waiting_ticks"], ["0", "0"])
        self.assertEqual(drained["trace_queue_waiting_ticks"], ["26", "26"])
        self.assertEqual(drained["trace_queue_ready_ticks"], ["14", "33"])
        self.assertEqual(drained["trace_queue_joint_ticks"], ["16", "16"])
        self.assertEqual(drained["trace_chain_waiting_ticks"], ["16", "16"])
        for i, batch in enumerate(graphs["batches"]):
            page_set = self.pages[3 * i:3 * i + 3]
            local = FIXTURE["compare_callers"](page_set, self.records[i])
            body, code = FIXTURE["GRAPH"]["render"](local, None, None)
            self.assertEqual((code, sha(body.encode())), (0, batch["graph_sha256"]))
            self.assertEqual(json.loads(body), batch["graph"])

    def test_queue_graphs_use_observed_removal_and_common_offset(self):
        self.pages = FIXTURE["queue_samples"]()
        self.setUp()
        graphs = self.queues()
        self.assertEqual(graphs["status"], "evaluated")
        self.assertEqual(graphs["offset_ticks"], ["-1000", "-999"])
        first, drained = graphs["batches"]
        for b in (first, drained):
            self.assertEqual(b["graph"]["schema"], "kn.pending_io_graph.v2")
            self.assertEqual(b["trace_queue_waiting_ticks"], ["26", "26"])
            self.assertEqual(b["trace_queue_joint_ticks"], ["16", "16"])
        self.assertEqual(first["trace_queue_ready_ticks"], ["15", "16"])
        self.assertEqual(first["trace_queue_off_cpu_ticks"], ["41", "42"])
        self.assertEqual(first["trace_chain_waiting_ticks"], ["0", "0"])
        self.assertEqual(drained["trace_queue_ready_ticks"], ["33", "33"])
        self.assertEqual(drained["trace_queue_off_cpu_ticks"], ["59", "59"])
        self.assertEqual(drained["trace_chain_waiting_ticks"], ["16", "16"])
        self.views[0]["lifetimes"]["boundaries"][0]["command_utf16le_sha256"] = "b" * 64
        unresolved = self.queues()
        self.assertIsNone(unresolved["offset_ticks"])
        for original, local in zip(graphs["batches"], unresolved["batches"]):
            self.assertEqual(local["graph"], original["graph"])
            self.assertIsNone(local["trace_queue_waiting_ticks"])

    def test_observed_queue_end_changes_only_affected_intervals(self):
        self.pages = FIXTURE["queue_samples"]()
        self.setUp()
        for n, end in enumerate((130, 131, 132, 133)):
            self.pages[2:] = [FIXTURE["change_event"](page, 17, qpc=end) for page in self.pages[2:]]
            for i, record in enumerate(self.records):
                record["trace_caller_pages"] = list(map(sha, self.pages[3 * i:3 * i + 3]))
            first, drained = self.queues()["batches"]
            self.assertEqual(first["trace_queue_ready_ticks"], [str(14 + n), str(15 + n)])
            self.assertEqual(first["trace_queue_off_cpu_ticks"], [str(40 + n), str(41 + n)])
            self.assertEqual(first["trace_queue_waiting_ticks"], ["26", "26"])
            self.assertEqual(drained["trace_queue_off_cpu_ticks"], ["59", "59"])

    def test_queue_unavailable_and_partial_are_distinct_from_zero(self):
        legacy = self.queues()
        self.assertEqual(legacy["gaps"], ["lower_wait_not_recorded"])
        self.assertEqual(legacy["batches"][0]["trace_queue_joint_ticks"], ["10", "16"])
        self.assertIsNone(legacy["batches"][0]["trace_chain_waiting_ticks"])
        self.pages = FIXTURE["wait_samples"]()
        self.setUp()
        self.views[0]["episodes"][0]["switch_out"]["old_wait_reason"] = 4
        one = self.queues()
        self.assertEqual(one["gaps"], ["sample_reason_mismatch"])
        self.assertEqual(reads.queue_counts(one)["trace_queue_comparisons"], 1)
        first = one["batches"][0]
        self.assertEqual(first["scheduler_records"], [None, [11, 13, 15]])
        self.assertEqual(first["trace_queue_waiting_ticks"], ["10", "26"])
        self.assertIsNone(first["trace_queue_joint_ticks"])
        self.assertIsNone(first["trace_chain_waiting_ticks"])
        self.views[0]["lifetimes"]["boundaries"][0]["command_utf16le_sha256"] = "b" * 64
        lost = self.queues()
        self.assertEqual(lost["status"], "partial")
        self.assertIsNone(reads.queue_counts(lost)["trace_queue_comparisons"])
        self.assertEqual(lost["batches"][0]["graph_sha256"], first["graph_sha256"])
        for batch in lost["batches"]:
            self.assertIsNone(batch["trace_queue_waiting_ticks"])
            self.assertIsNone(batch["trace_queue_joint_ticks"])
            self.assertIsNone(batch["trace_queue_off_cpu_ticks"])
            self.assertEqual(batch["scheduler_records"], [None, None])

    def test_queue_off_cpu_does_not_add_incompatible_maxima(self):
        path = dict(trace_fifo_qpc=[2, 6], trace_chain_qpc=None)
        graph = dict(trace_queue_path=path, reads=[{}, dict(trace_queue_end_bounds=[6, 6])])
        second = dict(waiting_qpc=["0", "4"], ready_qpc=["4", "8"], scheduler_records=[1, 2, 3])
        pair = dict(reads=[dict(episode=None), dict(episode=second)])
        result = reads.queue_intervals(graph, pair, (-2, 2))
        self.assertEqual(result["trace_queue_waiting_ticks"], ["0", "4"])
        self.assertEqual(result["trace_queue_ready_ticks"], ["0", "4"])
        self.assertEqual(result["trace_queue_off_cpu_ticks"], ["4", "4"])

    def test_queue_intersections_with_unknown_dequeue_and_common_origin(self):
        # Count explicit integer tick sets for every possible removal and
        # translation. The production calculation only evaluates extrema.
        rng = random.Random(301)
        for _ in range(450):
            a, b, c = sorted(rng.choices(range(0, 25), k=3))
            x, y = sorted(rng.choices(range(a, b + 1), k=2))
            lo, hi = sorted(rng.choices(range(-6, 7), k=2))
            path = dict(trace_fifo_qpc=[a, b], trace_chain_qpc=[x, y])
            graph = dict(trace_queue_path=path, reads=[{}, dict(trace_queue_end_bounds=[b, c])])
            episodes, spans = [], []
            for slot in (0, 1):
                i, j, k = sorted(rng.sample(range(-5, 30), 3))
                spans.append((i, j, k))
                episodes.append(dict(episode=dict(waiting_qpc=[str(i), str(j)], ready_qpc=[str(j), str(k)],
                                                  scheduler_records=[slot])))
            actual = reads.queue_intervals(graph, dict(reads=episodes), (lo, hi))
            values = []
            for delta in range(lo, hi + 1):
                (p, q, _), (s, t, u) = spans
                first = set(range(p + delta, q + delta))
                second = set(range(s + delta, t + delta))
                ready = set(range(t + delta, u + delta))
                for removed in range(b, c + 1):
                    queued = set(range(a, removed))
                    values.append((len(queued & second), len(queued & ready), len(queued & first & second),
                                   len(set(range(x, y)) & first & second), len(queued & (second | ready))))
            for field, sample in zip(("trace_queue_waiting_ticks", "trace_queue_ready_ticks",
                                      "trace_queue_joint_ticks", "trace_chain_waiting_ticks",
                                      "trace_queue_off_cpu_ticks"), zip(*values)):
                self.assertEqual(actual[field], [str(min(sample)), str(max(sample))])

    def resumption(self):
        data = self.load()
        return resumption.measure(data, reads.measure(self.report, data))

    def test_read_returns_and_original_coordinates(self):
        result = self.resumption()
        self.assertEqual(resumption.counts(result), dict(trace_return_paths=4, trace_return_splits=2))
        self.assertFalse(result["wait_cause_established"] or result["complete_thread_history_established"])
        first, drained = result["batches"]
        self.assertEqual([r["reply"]["slot"] for r in first["reads"]], [0, 1])
        self.assertEqual([r["binding"]["trace_caller_reply_index"] for r in first["reads"]], [1, 0])
        self.assertEqual([b["trace_later_slot"] for b in (first, drained)], [1, 1])
        self.assertEqual([b["trace_return_gap_ticks"] for b in (first, drained)], ["53", "31"])
        self.assertEqual([row["qpc"] for row in first["trace_remaining_intervals"]],
                         [[117, 140], [140, 150], [150, 160], [160, 170]])
        self.assertEqual([row["ticks"] for row in drained["trace_remaining_intervals"]], ["14", "10", "7"])
        amounts = first["trace_return_contributions"]["trace_components"]
        self.assertEqual(amounts["observed_status"]["ticks"], ["50", "50"])
        self.assertEqual(amounts["sampled_ready"]["ticks"], ["-4", "-3"])
        self.assertEqual(amounts["outside_episode"]["ticks"], ["6", "7"])
        self.assertEqual(amounts["observed_status"]["trace_lead_ticks"], ["43", "44"])
        for i, batch in enumerate(result["batches"]):
            for slot, path in enumerate(batch["reads"]):
                self.assertEqual(path["trace_last_status_layer"], "lower" if i else "upper")
                marks = path["trace_layer_marks"]
                self.assertIs(marks["upper"] is None, bool(i))
                self.assertIs(marks["draining"] is not None, bool(i))
                for mark in filter(None, marks.values()):
                    event = mark["event"]
                    for origin in event["trace_origins"]:
                        source = 3 * i + origin["trace_file_index"]
                        raw = self.pages[source]
                        self.assertEqual(sha(raw), batch["trace_caller_pages"][source % 3])
                        row = FIXTURE["ROW"].unpack_from(raw, origin["source_offset"])
                        self.assertEqual((row[0], row[1], row[4]), (event["sequence"], 2 * i + slot + 1, event["qpc"]))
                for alternative in path["trace_alternatives"]:
                    for group in ("trace_support", "trace_counterevidence", "trace_unobserved"):
                        for reason in alternative[group]:
                            ref = dict(read_resumption=result)
                            for key in reason["trace_source"].split("/")[1:]:
                                ref = ref[int(key)] if isinstance(ref, list) else ref[key]
                            if ref is None:
                                self.assertEqual(group, "trace_unobserved")
                                self.assertTrue(i == 1 and reason["trace_source"].endswith("/trace_layer_marks/upper"))

    def test_uncertain_ready_and_drain_keep_missing_evidence(self):
        cancelled = self.views[0]["episodes"][0]
        cancelled["ready_event"]["raw_timestamp"] = "1109"
        drained = self.views[0]["episodes"][1]
        drained["ready_event"]["raw_timestamp"] = "1322"
        drained["switch_in"]["raw_timestamp"] = "1324"
        first, last = self.resumption()["batches"]
        path = first["reads"][0]
        self.assertEqual(path["trace_layer_marks"]["upper"]["trace_ready_minus_event_ticks"], ["-1", "0"])
        self.assertEqual(path["trace_alternatives"][-1]["trace_assessment"], "unresolved")
        self.assertEqual(last["reads"][0]["trace_alternatives"][-1]["trace_assessment"], "unresolved")
        self.assertEqual(first["reads"][1]["trace_alternatives"][1]["trace_assessment"], "consistent")
        self.assertEqual(first["reads"][1]["trace_alternatives"][-1]["trace_assessment"], "contradicted")
        cancelled["ready_event"]["raw_timestamp"] = "1111"
        changed = self.resumption()["batches"][0]["reads"][0]
        self.assertEqual(changed["trace_alternatives"][-1]["trace_assessment"], "consistent")

    def test_tied_and_reversed_returns(self):
        reply = self.records[0]["trace_caller_replies"][1]
        for tick in (170, 175):
            reply["trace_read_api"]["trace_result_qpc"][1] = tick
            reply["finished"] = (tick + 1) * 100
            first = self.resumption()["batches"][0]
            self.assertEqual(first["trace_return_gap_ticks"], str(tick - 170))
            if tick == 170:
                self.assertIsNone(first["trace_later_slot"])
                self.assertIsNone(first["trace_observed_status_shift_ticks"])
                self.assertIsNone(first["trace_post_status_shift_ticks"])
                self.assertIsNone(first["trace_return_contributions"])
                self.assertIsNone(first["trace_remaining_intervals"])
            else:
                self.assertEqual(first["trace_later_slot"], 0)
                signed = first["trace_return_contributions"]["trace_components"]
                self.assertEqual(signed["observed_status"]["ticks"], ["-50", "-50"])
                self.assertEqual(signed["outside_episode"]["trace_strictly_largest"], "consistent")
                self.assertEqual([s["ticks"] for s in first["trace_remaining_intervals"]], ["0", "0", "0", "5"])

    def test_missing_episode_preserves_other_read_and_provider(self):
        self.views[0]["episodes"][0]["switch_out"]["raw_timestamp"] = "1084"
        result = self.resumption()
        self.assertEqual(result["status"], "partial")
        self.assertEqual(resumption.counts(result), dict(trace_return_paths=3, trace_return_splits=1))
        first = result["batches"][0]
        self.assertIsNone(first["trace_return_contributions"])
        self.assertIsNone(first["reads"][0]["trace_post_status"])
        self.assertEqual(first["reads"][0]["trace_status_to_return_ticks"], "7")
        self.assertIsNotNone(first["trace_remaining_intervals"][0]["trace_state_partition"])
        self.report["scope_gaps"] = ["scheduler_page_budget"]
        missing = self.resumption()
        self.assertIsNone(resumption.counts(missing)["trace_return_paths"])
        self.assertEqual(missing["batches"][0]["trace_return_gap_ticks"], "53")
        self.assertEqual(missing["batches"][0]["trace_observed_status_shift_ticks"], "50")
        self.assertEqual(missing["batches"][0]["trace_post_status_shift_ticks"], "3")
        self.assertEqual(missing["batches"][1]["trace_observed_status_shift_ticks"], "30")
        self.assertEqual(missing["batches"][1]["trace_post_status_shift_ticks"], "1")
        for batch in missing["batches"]:
            for row in batch["trace_remaining_intervals"]:
                self.assertIsNone(row["trace_state_partition"])
            for read in batch["reads"]:
                self.assertIsNone(read["trace_layer_marks"]["lower"]["trace_ready_minus_event_ticks"])
                self.assertIsNone(read["scheduler_records"])

    def test_immediate_read_result_and_zero_interval(self):
        reply = self.records[0]["trace_caller_replies"][1]
        api = reply["trace_read_api"]
        api.update(trace_submit_error=995, trace_submit_qpc=[5, 110], trace_event_probe=None, trace_result_qpc=None)
        self.views[0]["episodes"][0]["switch_in"]["raw_timestamp"] = "1109"
        path = self.resumption()["batches"][0]["reads"][0]
        self.assertEqual(path["trace_api_end_qpc"], 110)
        self.assertEqual(path["trace_sample_api"], "read_file")
        self.assertEqual(path["trace_post_status"]["trace_accounted_ticks"], "0")
        for item in path["trace_post_status"]["trace_components"].values():
            self.assertEqual(item["ticks"], ["0", "0"])
            self.assertEqual(item["trace_strictly_largest"], "unresolved")

    def test_shared_offset_against_independent_tick_sets(self):
        rng = random.Random(137)
        for _ in range(600):
            terms = []
            for sign in [1, -1]:
                span = tuple(sorted(rng.choices(range(22), k=2)))
                triple = tuple(sorted(rng.sample(range(-5, 30), 3)))
                terms.append((span, triple, sign))
            lo, hi = sorted(rng.choices(range(-14, 16), k=2))
            for count in (1, 2):
                difference = None if count == 1 else terms[0][0][0] - terms[1][0][0]
                result = resumption.summarize(terms[:count], (lo, hi), status_difference=difference)
                rows = []
                for d in range(lo, hi + 1):
                    row = [0, 0, 0]
                    for span, (a, b, c), sign in terms[:count]:
                        ticks = set(range(*span))
                        waiting = ticks & set(range(a + d, b + d))
                        ready = ticks & set(range(b + d, c + d))
                        for j, bucket in enumerate((waiting, ready, ticks - waiting - ready)):
                            row[j] += sign * len(bucket)
                    if count == 2:
                        row.append(difference)
                    rows.append(row)
                for j, key in enumerate(("sampled_waiting", "sampled_ready", "outside_episode", "observed_status")[:count + 2]):
                    values = [r[j] for r in rows]
                    margins = [r[j] - max(r[:j] + r[j + 1:]) for r in rows]
                    actual = result["trace_components"][key]
                    self.assertEqual(actual["ticks"], [str(min(values)), str(max(values))])
                    self.assertEqual(actual["trace_lead_ticks"], [str(min(margins)), str(max(margins))])
        result = resumption.summarize([((1, 11), (1, 11, 12), 1)], (-2**62, 2**62))
        self.assertEqual(result["trace_components"]["sampled_waiting"]["ticks"], ["0", "10"])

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
    def clock_run(self, base):
        """Window from lifetimes alone is too wide. All 16 writes allow [-1000, -998]."""
        from uuid import uuid4
        from owned_module_benchmark import encoded

        self.pages = FIXTURE["signal_samples"]()
        self.setUp()
        self.views[:] = [stack_view(0), stack_view(1)]
        self.add_events()
        self.launch.update(before_qpc="2", trace_launch_ready_qpc="3", retired_by_qpc="420")
        self.records[0]["trace_control_clock"]["trace_send_qpc"][0] = 3
        self.records[0]["trace_caller_clock"][0] = 300
        for view in self.views:
            for row, stamp in zip(view["lifetimes"]["boundaries"], (1000, 1001, 1408, 1409), strict=True):
                row["record_ordinal"] += 8
                row["raw_timestamp"] = str(stamp)
            for ep in view["episodes"]:
                ep["thread_records"] = [v + 8 for v in ep["thread_records"]]
                for key in ("switch_out", "ready_event", "switch_in"):
                    ep[key]["record_ordinal"] += 8
        files = {}
        inputs = self.load(files.update)
        for name, raw in files.items():
            (base / name).write_bytes(raw)
        etl = base / "controlled.etl"
        etl.write_bytes(b"controlled clock")
        source = dict(source_bytes=etl.stat().st_size, source_sha256=sha(etl.read_bytes()), records_seen=116,
                      buffers_processed=6, buffer_comparison="matched", loss_marker_records=0, clock={}, log_header={})
        owner = dict(schema="kn.pending_read_scheduler_owner.v1", session_id=uuid4().hex)
        note = dict(schema="kn.pending_read_scheduler.v1", status="captured", owner_sha256=sha(encoded(owner)),
                    etl_file="scheduler-" + owner["session_id"] + ".etl", etl_sha256=source["source_sha256"],
                    trace_launch_sha256=inputs["launch_sha256"], trace_read_writer_pid=11, trace_read_writer_tid=12,
                    trace_read_provider=str(uuid4()), trace_read_marks=[], start_win32=0, trace_read_register=0,
                    trace_read_enable=0, trace_read_unregister=0,
                    cleanup=dict(stop_win32=0, retry_stop_win32=None, final_query_win32=4201,
                                 events_lost=0, file_buffers_lost=0, buffers_written=6))
        page = dict(source, schema="kn.etl_activity_markers.v1", status="read", after=0, next_after=None,
                    thread_filter=12, matched_markers=16, markers=[])
        activities = [str(uuid4()) for _ in range(8)]
        for index, activity in enumerate(activities * 2):
            opcode, task = index // 8 + 1, index % 8 + 1
            stamp = 1 if opcode == 1 else 424
            note["trace_read_marks"].append(dict(activity_id=activity, opcode=opcode, task=task, win32=0,
                                                 before_qpc=str(stamp), after_qpc=str(stamp)))
            event = dict(activity_id=activity, provider_guid=note["trace_read_provider"], task=task, opcode=opcode,
                         event_id=opcode, version=1, channel=0, header_process_id=11, header_thread_id=12, logger_id=2,
                         raw_timestamp=str(stamp + 999), record_ordinal=index + (1 if opcode == 1 else 101))
            page["markers"].append(dict(event=event, marker_ordinal=index+1))
        return inputs, note, page, source

    def test_read_clock_drives_all_scheduler_comparisons(self):
        import pipe_scheduler_clock as clock
        attempt = runpy.run_path(str(HERE / "test-pipe-scheduler-clock.py"))["attempt"]
        main = runpy.run_path(str(HERE / "measure-scheduler-waits.py"))["main"]
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            inputs, note, page, source = self.clock_run(base)
            plain = reads.measure(self.report, inputs)
            self.assertEqual(plain["status"], "partial")
            self.assertEqual(plain["offset_ticks"], ["-999", "-997"])
            session, out = base / "session.knioschedule", base / "result.json"
            session.write_bytes(encode(note))
            exe = FIXTURE["EXE"]
            args = ["measure", "--exe", str(exe), "--exe-sha256", sha(exe.read_bytes()),
                    "--etl", str(base / "controlled.etl"), "--etl-sha256", note["etl_sha256"],
                    "--read-clock", str(session), sha(session.read_bytes()).upper()]
            selected = [*args, "--pending-reads", str(base / "launch.knioschedule"), inputs["launch_sha256"],
                        "--read-queue", "--read-resumption", "--read-ready-stack"]

            def observed(program, image, etl, pin, size, root, *rest, **kwargs):
                kwargs["disk_source"].update(source)
                kwargs["delay_rows"].update(switch_rows=55)
                return dict(self.views[root[1] - 71], gaps=[], qpc_hz="10000000", spans=[])

            receipts = []
            mock = stack_reader(self.views, dict(source, decoded_switches=55))
            with patch.dict(main.__globals__, measure_thread=observed, write_result=lambda raw: receipts.append(json.loads(raw))), \
                    patch.object(stacks.wake.reader, "read", mock), patch.object(clock, "run_reader") as reader:
                reader.return_value = attempt(page)
                with patch.object(sys, "argv", selected + ["--output", str(out)]):
                    self.assertEqual(main(), 0)
                self.assertEqual(reader.call_args.args[1], ["--etl-hard-faults", str(base / "controlled.etl"),
                                 "--sha256", note["etl_sha256"], "--activity-markers", "--thread-id", "12", "--limit", "128"])
                result = json.loads(out.read_bytes())
                self.assertEqual(result["schema"], "kn.scheduler_wait_overlap.v27")
                bound = result["pending_read_comparison"]
                self.assertEqual(bound["trace_read_clock_sha256"], sha(session.read_bytes()))
                audit = bound["trace_read_clock"]
                self.assertEqual(audit["trace_read_launch_bounds"], plain["offset_ticks"])
                self.assertEqual(audit["trace_read_mark_records"], [*range(1, 9), *range(109, 117)])
                for key in ("pending_read_comparison", "pending_read_graphs", "pending_read_events", "read_resumption"):
                    self.assertEqual(result[key]["offset_ticks"], ["-999", "-998"])
                self.assertEqual(receipts[-1]["schema"], "kn.scheduler_wait_receipt.v27")
                self.assertTrue(receipts[-1]["trace_read_clock_matched"])
                for key in ("matched_read_episodes", "trace_event_comparisons", "trace_read_stacks",
                            "trace_signal_comparisons", "trace_return_paths"):
                    self.assertEqual(receipts[-1][key], 4)
                for expected, code in ((sha(out.read_bytes()), 0), ("a" * 64, 1)):
                    with patch.object(sys, "argv", [*selected, "--check-report", expected]):
                        self.assertEqual(main(), code)
                    self.assertEqual(receipts[-1]["matched"], code == 0)
                page["markers"][-1]["event"]["raw_timestamp"] = "1460"
                reader.return_value = attempt(page)
                failed = base / "conflict.json"
                with patch.object(sys, "argv", [*selected, "--output", str(failed)]):
                    self.assertEqual(main(), 1)
                result = json.loads(failed.read_bytes())
                self.assertEqual(result["pending_read_comparison"]["gaps"], ["read_marker_clock_conflict"])
                self.assertFalse(receipts[-1]["trace_read_clock_matched"])
                for key in ("matched_read_episodes", "trace_event_comparisons", "trace_signal_comparisons",
                            "trace_queue_comparisons", "trace_return_splits"):
                    self.assertIsNone(receipts[-1][key])
                for bad in (args, selected + args[-3:], selected + ["--pipe-clock", *args[-2:]]):
                    with patch.object(sys, "argv", bad), self.assertRaises(ValueError):
                        main()

    def test_read_clock_rejects_wrong_recording_or_missing_coverage(self):
        import pipe_scheduler_clock as clock
        attempt = runpy.run_path(str(HERE / "test-pipe-scheduler-clock.py"))["attempt"]
        with tempfile.TemporaryDirectory() as folder:
            inputs, note, page, source = self.clock_run(Path(folder))
            raw = encode(note)
            witness = clock.load_reads(raw, sha(raw), inputs, source["source_sha256"])
            for wrong in (dict(schema="kn.pipe_scheduler.v1"), dict(trace_launch_sha256="a"*64),
                          dict(trace_pipe_provider=note["trace_read_provider"]), dict(owner_sha256="a"*64),
                          dict(trace_read_unregister=1), dict(etl_sha256="a"*64), dict(trace_read_writer_pid=70),
                          dict(cleanup=dict(note["cleanup"], file_buffers_lost=1))):
                altered = encode(dict(note, **wrong))
                with self.subTest(change=list(wrong)), self.assertRaises(ValueError):
                    clock.load_reads(altered, sha(altered), inputs, note["etl_sha256"])
            with patch.object(clock, "run_reader") as reader:
                for failure in ("partial", "missing", "writer", "ordinal", "lifetime"):
                    changed = copy.deepcopy(page)
                    event = changed["markers"][-1]["event"]
                    if failure == "partial":
                        changed["next_after"] = 16
                    elif failure == "missing":
                        changed["markers"].pop()
                        changed["matched_markers"] -= 1
                    elif failure == "writer":
                        event["header_thread_id"] += 1
                    elif failure == "ordinal":
                        event["record_ordinal"] = 108
                    else:
                        self.views[1]["lifetimes"]["omitted_boundaries"] = 1
                    reader.reset_mock()
                    reader.return_value = attempt(changed)
                    result = reads.measure(self.report, inputs, clock=(witness, source, (None,)*5))
                    self.assertEqual(reader.call_count, int(failure != "lifetime"))
                    self.assertEqual(result["status"], "partial")
                    self.assertEqual(result["trace_read_clock_sha256"], sha(raw))
                    self.assertIsNone(result["offset_ticks"])
                    self.assertIsNone(result["batches"])
                    self.assertIsNone(reads.counts(result)["matched_read_episodes"])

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
                details = base / "return.json"
                extra = [*args, "--read-resumption"]
                with patch.object(sys, "argv", extra + ["--output", str(details)]):
                    self.assertEqual(main(), 0)
                doc = json.loads(details.read_bytes())
                self.assertEqual(doc.pop("schema"), "kn.scheduler_wait_overlap.v20")
                self.assertEqual(doc.pop("read_resumption"), self.resumption())
                doc["schema"] = "kn.scheduler_wait_overlap.v19"
                self.assertEqual(doc, json.loads(output.read_bytes()))
                self.assertEqual(receipts[-1]["schema"], "kn.scheduler_wait_receipt.v20")
                self.assertEqual(receipts[-1]["trace_return_paths"], 4)
                self.assertEqual(receipts[-1]["trace_return_splits"], 2)
                for expected, code in ((sha(details.read_bytes()), 0), (sha(output.read_bytes()), 1)):
                    with patch.object(sys, "argv", extra + ["--check-report", expected]):
                        self.assertEqual(main(), code)
                    self.assertEqual(receipts[-1]["matched"], code == 0)
                graph_file = base / "queue.json"
                with patch.object(sys, "argv", args + ["--read-queue", "--output", str(graph_file)]):
                    self.assertEqual(main(), 1)  # Legacy wire v1 does not sample the lower wait.
                entry = json.loads(graph_file.read_bytes())
                self.assertEqual(entry["schema"], "kn.scheduler_wait_overlap.v21")
                self.assertEqual(entry["pending_read_graphs"]["gaps"], ["lower_wait_not_recorded"])
                self.assertEqual(receipts[-1]["schema"], "kn.scheduler_wait_receipt.v21")
                self.assertEqual(receipts[-1]["trace_fifo_pairs"], 2)
                self.assertEqual(receipts[-1]["trace_queue_comparisons"], 2)
                with patch.object(sys, "argv", args + ["--read-queue", "--check-report", sha(graph_file.read_bytes())]):
                    self.assertEqual(main(), 1)
                self.assertTrue(receipts[-1]["matched"])
                with patch.object(sys, "argv", args + ["--read-queue", "--read-queue"]):
                    with self.assertRaisesRegex(ValueError, "use --read-queue once"):
                        main()
                self.pages = FIXTURE["wait_samples"]()
                self.setUp()
                self.load(files.update)
                for name, raw in files.items():
                    (base / name).write_bytes(raw)
                args[-1] = sha(files["launch.knioschedule"])
                combined = base / "combined.json"
                switches = [*args, "--read-resumption", "--read-queue"]
                with patch.object(sys, "argv", [*switches, "--output", str(combined)]):
                    self.assertEqual(main(), 0)
                doc = json.loads(combined.read_bytes())
                self.assertEqual(doc["pending_read_graphs"], self.queues())
                self.assertEqual(doc["read_resumption"], self.resumption())
                for expected, code in ((sha(combined.read_bytes()), 0), (sha(graph_file.read_bytes()), 1)):
                    with patch.object(sys, "argv", [*switches, "--check-report", expected]):
                        self.assertEqual(main(), code)
                    self.assertEqual(receipts[-1]["matched"], code == 0)
                self.pages = FIXTURE["signal_samples"]()
                self.setUp()
                self.load(files.update)
                for name, raw in files.items():
                    (base / name).write_bytes(raw)
                args[-1] = sha(files["launch.knioschedule"])
                signals = base / "signals.json"
                with patch.object(sys, "argv", [*args, "--read-queue", "--output", str(signals)]):
                    self.assertEqual(main(), 0)
                updated = json.loads(signals.read_bytes())
                self.assertEqual(updated["schema"], "kn.scheduler_wait_overlap.v22")
                self.assertEqual(updated["pending_read_graphs"], self.queues())
                self.assertEqual(receipts[-1]["schema"], "kn.scheduler_wait_receipt.v22")
                self.assertEqual(receipts[-1]["trace_signal_comparisons"], 4)
                for expected, code in ((sha(signals.read_bytes()), 0), (sha(combined.read_bytes()), 1)):
                    with patch.object(sys, "argv", [*args, "--read-queue", "--check-report", expected]):
                        self.assertEqual(main(), code)
                    self.assertEqual(receipts[-1]["matched"], code == 0)
                ready = base / "stacks.json"
                program_views = [stack_view(0), stack_view(1)]
                source_keys = dict(source_bytes=source.stat().st_size, source_sha256=sha(source.read_bytes()),
                                   records_seen=100)

                def observed(program, image, etl, pin, size, root, *rest, **kwargs):
                    kwargs["disk_source"].update(source_keys)
                    kwargs["delay_rows"].update(switch_rows=55)
                    return dict(program_views[root[1] - 71], gaps=[], qpc_hz="10000000", spans=[])

                selected = [*args, "--read-ready-stack", "--read-queue", "--read-resumption"]
                mock = stack_reader(program_views, dict(source_keys, decoded_switches=55))
                with patch.dict(main.__globals__, measure_thread=observed), patch.object(stacks.wake.reader, "read", mock):
                    with patch.object(sys, "argv", [*selected, "--output", str(ready)]):
                        self.assertEqual(main(), 0)
                    result = json.loads(ready.read_bytes())
                    self.assertEqual(result["schema"], "kn.scheduler_wait_overlap.v23")
                    self.assertEqual(result["pending_read_graphs"], updated["pending_read_graphs"])
                    self.assertEqual(result["read_resumption"], self.resumption())
                    self.assertEqual(receipts[-1]["schema"], "kn.scheduler_wait_receipt.v23")
                    self.assertEqual(receipts[-1]["trace_read_stack_queries"], 4)
                    self.assertEqual(receipts[-1]["trace_read_stacks"], 4)
                    self.assertEqual(receipts[-1]["trace_signal_comparisons"], 4)
                    for expected, code in ((sha(ready.read_bytes()), 0), (sha(signals.read_bytes()), 1)):
                        with patch.object(sys, "argv", [*selected, "--check-report", expected]):
                            self.assertEqual(main(), code)
                        self.assertEqual(receipts[-1]["matched"], code == 0)
                self.add_events()
                self.load(files.update)
                for name, raw in files.items():
                    (base / name).write_bytes(raw)
                args[-1] = sha(files["launch.knioschedule"])
                program_views[1]["episodes"][1]["switch_out"]["raw_timestamp"] = "1266"
                selected = [*args, "--read-queue", "--read-ready-stack", "--read-resumption"]
                events = base / "events.json"
                mock = stack_reader(program_views, dict(source_keys, decoded_switches=55))
                with patch.dict(main.__globals__, measure_thread=observed), patch.object(stacks.wake.reader, "read", mock):
                    with patch.object(sys, "argv", [*selected, "--output", str(events)]):
                        self.assertEqual(main(), 0)
                    doc = json.loads(events.read_bytes())
                    self.assertEqual(doc["schema"], "kn.scheduler_wait_overlap.v24")
                    self.assertEqual(doc["pending_read_events"], reads.completion_events(self.load(), self.evaluate()))
                    self.assertEqual(receipts[-1]["schema"], "kn.scheduler_wait_receipt.v24")
                    self.assertEqual(receipts[-1]["trace_event_changes"], 4)
                    self.assertEqual(receipts[-1]["trace_event_comparisons"], 4)
                    self.assertEqual(receipts[-1]["trace_read_stacks"], 4)
                    for expected, code in ((sha(events.read_bytes()), 0), (sha(ready.read_bytes()), 1)):
                        with patch.object(sys, "argv", [*selected, "--check-report", expected]):
                            self.assertEqual(main(), code)
                        self.assertEqual(receipts[-1]["matched"], code == 0)
                for invalid in ([*selected, "--read-ready-stack"], [*args[:-3], "--read-ready-stack"]):
                    with patch.object(sys, "argv", invalid), self.assertRaisesRegex(ValueError, "use --read-ready-stack once"):
                        main()
                with patch.object(sys, "argv", args[:-3] + ["--left", "70", "71", "--right", "70", "72",
                                                           "--read-resumption"]):
                    with self.assertRaisesRegex(ValueError, "requires --pending-reads"):
                        main()
                with patch.object(sys, "argv", args + ["--left", "70", "71"]):
                    with self.assertRaises(ValueError):
                        main()

    @unittest.skipUnless(sys.platform == "win32", "Windows issuer and logger")
    def test_scheduler_trace_brackets_only_the_owned_workload(self):
        import pipe_scheduler_clock as clock
        from types import SimpleNamespace

        runner = runpy.run_path(str(HERE / "run-pending-io-trace-e2e.py"))
        fixture = runpy.run_path(str(HERE / "test-pipe-scheduler-clock.py"))
        capture = fixture["CAPTURE"]
        with tempfile.TemporaryDirectory(prefix="read clock ") as folder:
            base = Path(folder)
            suite = SimpleNamespace(output=base, path=base / "input.bin", children=[], setup=Mock(), load=Mock(),
                                    record=Mock(), check=Mock(), unload=Mock(side_effect=RuntimeError("end of trial")))
            suite.path.write_bytes(b"P" * 4096)
            session, writer = fixture["logger"](base / "scheduler")
            session.start.side_effect = lambda: (session.path.write_bytes(fixture["ETL"]), 0)[1]

            def work(actual, timing, waits, witness, lower, queue, signal, events):
                self.assertIs(actual, suite)
                self.assertEqual((timing, waits, witness, lower, queue, signal, events),
                                 (False, False, True, False, False, True, True))
                self.assertEqual(writer.write.call_count, 8)
                self.assertTrue((base / "scheduler" / "started.json").is_file())
                session.stop.assert_not_called()
                target, launch = runner["start_issuer"](actual)
                batches = []
                for slot in range(2):
                    target.send(read=True, slot=slot, trace_read=True)
                    response = target.receive()
                    self.assertTrue(response["ok"] and response["data_matches"] and response["slot"] == slot)
                    batches.append(dict(trace_caller_record_sha256=sha(encode(response))))
                return runner["finish_issuer"](actual, target, launch, batches)

            def execute(*args, **kwargs):
                with patch.dict(runner["exercise"].__globals__, run_reads=work, check_empty_ledgers=Mock(),
                                runpy=Mock(run_path=Mock(return_value=capture))), \
                        patch.dict(capture["acquire"].__globals__, Session=lambda *_: session, Markers=lambda: writer):
                    runner["exercise"](suite, *args, **kwargs)

            try:
                with self.assertRaisesRegex(RuntimeError, "end of trial"):
                    execute(scheduler_trace=True, signal_timing=True, read_events=True)
                suite.unload.assert_called_once_with("pending-trace")
                suite.check.assert_called_once()
                self.assertEqual(suite.check.call_args.args, ("scheduler-capture", True))
                receipt = suite.check.call_args.kwargs["receipt"]
                self.assertEqual(receipt["status"], "captured")
                self.assertEqual(writer.write.call_count, 16)
                writer.unregister.assert_called_once()
                session.stop.assert_called_once_with(1)
                self.assertEqual(suite.children[0].proc.poll(), 0)
                raw = (base / "launch.knioschedule").read_bytes()
                note = (base / "scheduler" / "session.knioschedule").read_bytes()
                self.assertEqual(receipt["trace_launch_sha256"], sha(raw))
                self.assertEqual(receipt["session_sha256"], sha(note))
                self.assertEqual(receipt["etl_sha256"], sha(fixture["ETL"]))
                self.assertEqual(receipt["owner_sha256"], sha((base / "scheduler" / "owner.json").read_bytes()))
                inputs = dict(launch=json.loads(raw), launch_sha256=sha(raw))
                clock.load_reads(note, sha(note), inputs, sha(fixture["ETL"]))
                with self.assertRaises(FileExistsError):
                    execute(scheduler_trace=True)
                session.start.assert_called_once()
                self.assertEqual((base / "scheduler" / "session.knioschedule").read_bytes(), note)
            finally:
                for child in suite.children:
                    child.close(force=True)
                    self.assertIsNotNone(child.proc.poll())

    def test_pending_clock_failure_cleanup(self):
        fixture = runpy.run_path(str(HERE / "test-pipe-scheduler-clock.py"))
        capture = fixture["CAPTURE"]
        acquire = capture["acquire"]
        for case in ("start", "enable", "workload", "changed", "loss", "stop"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                directory, path = base / "scheduler", base / "launch.knioschedule"
                session, writer = fixture["logger"](directory)
                session.start.side_effect = lambda: (session.path.write_bytes(fixture["ETL"]), 5 if case == "start" else 0)[1]
                path.write_bytes(encode(self.launch))
                work = Mock(return_value=(path, sha(path.read_bytes())))
                if case == "enable":
                    writer.enable.return_value = 5
                elif case == "workload":
                    work.side_effect = RuntimeError("issuer failed")
                elif case == "changed":
                    path.write_bytes(b"other")
                elif case == "loss":
                    session.stop.return_value["events_lost"] = 1
                elif case == "stop":
                    session.stop.side_effect = ValueError("ownership changed")
                with patch.dict(acquire.__globals__, Session=lambda *_: session, Markers=lambda: writer):
                    if case in ("changed", "workload", "stop"):
                        with self.assertRaisesRegex((ValueError, RuntimeError), "launch changed|issuer failed|ownership changed"):
                            acquire(directory, pending=work)
                    else:
                        receipt, code = acquire(directory, pending=work)
                        self.assertEqual((receipt["status"], code), ("partial", 1))
                self.assertEqual(work.call_count, int(case not in ("start", "enable")))
                self.assertEqual(session.stop.call_count, int(case != "start"))
                self.assertEqual(writer.unregister.call_count, int(case != "start"))
                note = json.loads((directory / "session.knioschedule").read_bytes())
                self.assertEqual((note["schema"], note["status"]), ("kn.pending_read_scheduler.v1", "partial"))
                self.assertFalse(any(k.startswith("trace_pipe_") for k in note))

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
