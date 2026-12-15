"""Compare marked waits, DPC peers and ReadyThread stacks against saved TDH and TraceEvent data."""
import argparse
from collections import defaultdict
from copy import deepcopy
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

import etl_wake_completions as wake
import scheduler_interrupt_reader as reader

HERE = Path(__file__).resolve().parent
BASE = runpy.run_path(str(HERE/"test-etl-request-waits.py"))
IRQ = runpy.run_path(str(HERE/"test-scheduler-interrupts.py"))
STACK = runpy.run_path(str(HERE/"test-etl-ready-stack.py"))
CLI = runpy.run_path(str(HERE/"measure-etl-activity-waits.py"))
DISK, WAITS, TDH, PIN, call, pin = (BASE[k] for k in ("DISK", "WAITS", "TDH", "PIN", "call", "pin"))


def witnesses(tdh, etl):
    raw, exclusive, schedule = IRQ["witnesses"](tdh, etl)
    rows, pairs = DISK["disk_records"](tdh, etl)
    _, _, groups, _ = WAITS["SCHED"]["ACTIVITY"]["read_oracle"](tdh, etl)
    markers = {r["record_ordinal"]: r for group in groups.values() for r in group}
    return raw, exclusive, markers, schedule[3:], rows, pairs


def verify(report, a, b, tdh, etl, reference, frames):
    raw, exclusive, markers, schedule, rows, pairs = reference
    BASE["verify"](report, a, b, tdh, etl, markers, schedule, rows, pairs)
    result = report["result"]
    section = result["wake_completions"]
    assert section["status"] == "compared" and not section["gaps"]
    assert section["wait_object"] is section["causing_request"] is None and section["cause_established"] is False
    spans = IRQ["verify_tables"](unittest.TestCase(), section["interrupts"], raw, exclusive)

    # Search the entire TDH table independently, including other issuing threads.
    def parent(event):
        at = int(event["raw_timestamp"])
        found = [ref for x, y, ref in spans[event["cpu"]] if x < at < y and ref["kind"] == IRQ["DPC"]]
        assert len(found) <= 1
        return found[0] if found else None

    completions = defaultdict(list)
    for e in rows:
        if e["opcode"] in (10, 11, 14):
            ref = parent(e)
            completions[ref["interrupt_record"] if ref else None].append((e, ref))
    assert sum(map(len, completions.values())) == 120 and len(completions[None]) == 8
    assert section["disk_coverage"] == dict(completions=120, other_logger=0, outside_dpc=8, dpc_interior=112, dpc_boundary=0)
    tid = markers[a]["header_thread_id"]
    ready = [r for r in schedule[1][tid] if a < r["record_ordinal"] < b]
    dpc = [r for r in ready if r["ready_flags"] & 1]
    assert section["selection"] == dict(waiting_dispatches=len(ready), ordinary_ready=len(ready)-len(dpc),
                                        dpc_ready=len(dpc), ready_outside_window=0, uncertain_marker_order=0)
    assert section["summary"] == dict(matched_stacks=len(dpc), completion_counts=dict(
        one_observed=len(dpc), several_observed=0, none_observed=0, unresolved=0))
    comparisons = result["file_disk_lifetimes"]["summary"]["comparisons"]
    for i, (event, row, q) in enumerate(zip(dpc, section["episodes"], section["stack_queries"], strict=True)):
        n = event["record_ordinal"]
        ref = parent(event)
        assert row["ready_record"] == n and row["ready_cpu"] == event["cpu"] and row["ready_dpc"] == ref
        assert row["stack_gap"] is row["dpc_gap"] is None and row["stack_query"] == i
        [(disk, fragment)] = completions[ref["interrupt_record"]]
        done = disk["record_ordinal"]
        assert row["waiting_completions"] == [done] and row["completion_count_status"] == "one_observed"
        [link] = row["dpc_completions"]
        page = result["disk_requests"]["native_pages"][link["disk_native_page"]]["page"]
        assert page["disk_events"][link["disk_event_index"]]["record_ordinal"] == done == link["completion_record"]
        assert link["interrupt"] == fragment and link["at_boundary"] is False and link["reported_tid_matches"] is True
        delta = int(event["raw_timestamp"])-int(disk["raw_timestamp"])
        assert link["completion_phase"] == "during_wait" and int(link["completion_to_ready_ticks"]) == delta > 0
        [index] = link["ordered_pair_indices"]
        assert row["ordered_file_pairs"] == [dict(comparison_index=index, completion_record=done, dpc_relation="same_dpc")]
        comparison = comparisons[index]
        assert comparison["interval_ordinal"] == row["interval_ordinal"] and comparison["request_wait_records"]["ready"] == n
        assert comparison["request_wait_records"]["disk_end"] == done
        TDH["source_fields"](q["page"]["selected_ready"], event, ("raw_timestamp", "payload_tid", "cpu", "logger_id", "ready_flags"))
        [stack] = q["page"]["ready_stack"]["stack_records"]
        assert stack["record_ordinal"] == row["stack_record"] == next(p[5] for p in STACK["READS"] if p[4] == n)
        assert event["raw_timestamp"] not in frames
        frames[event["raw_timestamp"]] = stack
        print("disk, ready, stack, PerfInfo record, gap", done, n, row["stack_record"],
              raw[ref["interrupt_record"]-1]["record_ordinal"], delta, flush=True)


def reconstruct(section):
    table = section["interrupts"]
    pages = [q["projection"] for q in table["queries"]]
    index, mapping = reader.reconcile(pages, table["source"], 0)
    assert mapping == table["activity_to_record"]
    return index


def two_completions(exe, etl, result, reference):
    # This dispatch has no enclosing activity markers. Use the actual native
    # ReadyThread and disk pages directly to challenge the DPC grouping step.
    ready, switches = reference[3][1:]
    [trigger] = [e for e in ready[15792] if e["record_ordinal"] == 87752]
    page = json.loads(STACK["run"]([exe, "--etl-switches", etl, "--sha256", PIN, "--ready-stack", "87752"]))
    TDH["source_fields"](page["selected_ready"], trigger, ("record_ordinal", "cpu", "raw_timestamp", "payload_tid"))
    target = page["target_dispatch"]
    assert target["relation"] == "waiting_ready_switch_in"
    assert [r["record_ordinal"] for _, r in switches[15792] if 87743 <= r["record_ordinal"] <= 87755] == [87743, 87755]
    assert [target[k]["record_ordinal"] for k in ("switch_out", "switch_in")] == [87743, 87755]
    spans = reconstruct(result["wake_completions"])
    index = wake.CompletionIndex(spans, trigger["logger_id"], result["disk_requests"])
    row = dict(dpc_completions=[], ordered_file_pairs=[])
    index.group(page, row, {}, 2)
    assert row["completion_count_status"] == "several_observed" and row["waiting_completions"] == [87750, 87751]
    assert [int(p["completion_to_ready_ticks"]) for p in row["dpc_completions"]] == [189, 13]
    r = reference[0][row["ready_dpc"]["interrupt_record"]-1]
    assert r["record_ordinal"] == 87754 and r["cpu"] == trigger["cpu"] and r["opcode"] == 68
    events = [e for e in reference[4] if e["opcode"] == 11 and e["cpu"] == r["cpu"]
              and int(r["initial_qpc"]) < int(e["raw_timestamp"]) < int(trigger["raw_timestamp"]) < int(r["stop_qpc"])]
    assert [e["record_ordinal"] for e in events] == row["waiting_completions"]
    print("Two original completions retained for ReadyThread 87752", flush=True)


def controls(report):
    result = report["result"]
    first, = report["pages"]
    original = result["wake_completions"]
    common = {k: first["schedule"]["page"][k] for k in CLI["TRACE_FIELDS"]}
    window = first["schedule"]["page"]["activity_schedule"]
    origins = {o["selected_ready"]["record_ordinal"]: o for o in first["origins"]["page"]["ready_origins"]}
    index = reconstruct(original)

    def replay(change=None):
        stacks = deepcopy(original["stack_queries"])
        selected = wake.Selection()
        selected.account(window, first["waits"], origins)
        if change:
            change(stacks)

        def native(args):
            assert args[0] == "--ready-stack"
            return next(q for q in stacks if q["page"]["requested_ready_record"] == int(args[1]))

        return wake.measure(selected, common, window, result, native, lambda out: index)

    assert replay()["episodes"] == original["episodes"]
    for key, value in (("source_sha256", "0"*64), ("header_flags", 0), ("ready_records", 0)):
        assert replay(lambda s: s[0]["page"].update({key: value}))["status"] == "inconsistent_wake_evidence"
    for key, value in (("inline_records", 1), ("trigger_record", True)):
        assert replay(lambda s: s[1]["page"]["ready_stack"].update({key: value}))["status"] == "inconsistent_wake_evidence"
    with patch.dict(origins, {373207: {k: v for k, v in origins[373207].items() if k != "header_flags"}}):
        assert replay()["status"] == "inconsistent_wake_evidence"

    def reuse(stacks):
        stacks[0]["page"]["ready_stack"]["stack_records"][0]["record_ordinal"] = 373269
    assert replay(reuse)["status"] == "inconsistent_wake_evidence"
    lost = replay(lambda s: s[0]["page"]["ready_stack"].update(stack_relation="unconfirmed"))
    assert lost["status"] == "partial" and lost["gaps"] == ["wake_stack_unconfirmed"]
    assert lost["summary"]["matched_stacks"] == 1 and lost["episodes"][0]["waiting_completions"] == [373206]
    with patch.dict(result, traceprocessor_status="unconfirmed"):
        assert replay()["status"] == "cpu_correspondence_unconfirmed"
    with patch.dict(result["disk_requests"], status="partial"):
        assert replay()["status"] == "disk_records_unavailable"
    with patch.dict(result["file_disk_lifetimes"]["summary"]["comparisons"][0]["request_wait_records"], ready=373271):
        assert replay()["status"] == "inconsistent_wake_evidence"
    for key, status in (("MAX_WAKES", "dpc_ready_limit"), ("MAX_STACK_BYTES", "wake_stack_page_budget"),
                        ("MAX_LINKS", "dpc_completion_limit")):
        with patch.object(wake, key, 1):
            failed = replay()
            assert failed["status"] == status and failed["summary"] is None
    for marker, key in (("stop", "raw_timestamp"), ("start", "record_ordinal")):
        with patch.dict(window[marker], {key: origins[373207]["selected_ready"][key]}):
            row = replay()
            assert row["status"] == "partial" and row["selection"]["uncertain_marker_order"] > 0
            assert "ready_marker_order_unconfirmed" in row["gaps"]


def nested():
    # An outer DPC resumes after an ISR. Include another issuer, exclude
    # another logger and retain events on both sides of the wait.
    def event(n, t):
        return dict(record_ordinal=n, raw_timestamp=str(t), cpu=3, cpu_field="processor_index", logger_id=0)
    def done(n, t, tid=4):
        return dict(event(n, t), phase="completion", reported_issuing_tid=tid)
    ready = dict(event(80, 80), ready_flags=1, payload_tid=4)
    origin = dict(selected_ready=ready, target_dispatch=dict(switch_out=event(20, 20)))
    spans = {3: [(1, 40, 1, 1, 3, IRQ["DPC"]), (40, 60, 2, 1, 1, IRQ["ISR"]),
                 (60, 90, 1, 2, 3, IRQ["DPC"]), (90, 99, 3, 1, 4, IRQ["DPC"])]}
    def compare(events):
        disk = dict(native_pages=[dict(page=dict(disk_events=events))])
        row = dict(dpc_completions=[], ordered_file_pairs=[dict(completion_record=30, dpc_relation="unresolved")])
        wake.CompletionIndex(spans, 0, disk).group(origin, row, {30: [1]}, 10)
        return row

    row = compare([done(10, 10), done(30, 30), done(50, 50), done(65, 65, 7), dict(done(70, 70), logger_id=2),
                   done(81, 81), done(95, 95)])
    assert row["waiting_completions"] == [30, 65] and row["completion_count_status"] == "several_observed"
    assert [r["completion_phase"] for r in row["dpc_completions"]] == ["before_wait", "during_wait", "during_wait", "after_ready"]
    assert [r["interrupt"]["fragment"] for r in row["dpc_completions"]] == [1, 1, 2, 2]
    assert not row["dpc_completions"][2]["reported_tid_matches"]
    assert row["ordered_file_pairs"][0]["dpc_relation"] == "same_dpc"
    gap = compare([done(30, 50)])
    assert gap["completion_count_status"] == "none_observed" and gap["ordered_file_pairs"][0]["dpc_relation"] == "outside_dpc"
    case = unittest.TestCase()
    for disk in (done(40, 40), done(60, 60), done(90, 90), done(81, 79), done(75, 80), done(19, 20)):
        with case.assertRaisesRegex(wake.Unavailable, "completion_order_unconfirmed"):
            compare([disk])
    for change in (dict(raw_timestamp="40"), dict(raw_timestamp="50"), dict(raw_timestamp="90"), dict(cpu=1)):
        with patch.dict(ready, **change), case.assertRaisesRegex(wake.Unavailable, "ready_dpc_unconfirmed"):
            compare([])
    with case.assertRaisesRegex(wake.Unavailable, "disk_cpu_unqualified"):
        compare([dict(done(30, 30), cpu_field="processor_number")])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for k in ("exe", "etl", "tdh", "traceevent", "cpu", "disk"):
        parser.add_argument("--"+k, type=Path, required=True)
    parser.add_argument("--legacy-cpu", type=Path, help="CPU adapter with ReadyThread support but no --interrupt-rows")
    args = parser.parse_args()
    if not __debug__ or pin(args.etl) != PIN:
        parser.error("requires assertions and the pinned TaskbarLatency ETL")
    exe, etl, tdh, traceevent, cpu, disk = (v.resolve(strict=True) for v in
        (args.exe, args.etl, args.tdh, args.traceevent, args.cpu, args.disk))
    nested()
    reference = witnesses(tdh, etl)
    frames = {}
    first = next(iter(BASE["FILES"]["WINDOWS"]))
    primary = ["--traceprocessor", cpu, pin(cpu)]
    storage = ["--disk-requests", disk, pin(disk)]
    option = "--wake-completions"

    def select(a, b):
        return [sys.executable, "-B", WAITS["CLI"], "--exe", exe, "--exe-sha256", pin(exe),
                "--etl", etl, "--sha256", PIN, "--start", str(a), "--stop", str(b), option]

    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for a, b in BASE["FILES"]["WINDOWS"]:
            query = [*select(a, b), *primary, *storage]
            if (a, b) == first:
                query += ["--file-names", "--fault-io", "--interrupt-overlap"]
            path = root / f"wake {a}.json"
            receipt = call([*query, "--output", path], 0)
            doc = json.loads(path.read_bytes())
            assert doc["schema"] == "kn.etl_activity_waits.v8" and receipt["schema"] == "kn.etl_activity_waits_receipt.v8"
            assert receipt["report_sha256"] == pin(path) and receipt["wake_completions_status"] == "compared"
            verify(doc, a, b, tdh, etl, reference, frames)
            if (a, b) != first:
                continue
            assert receipt["interrupt_overlap_status"] == "measured"
            assert receipt["file_names_status"] == receipt["fault_io_status"] == "compared"
            controls(doc)
            two_completions(exe, etl, doc["result"], reference)
            main_report = path
            expected = doc["result"]["wake_completions"]
            TDH["require_private"](receipt)
            for item in (expected["summary"], expected["selection"], expected["disk_coverage"], expected["episodes"][0],
                         expected["episodes"][0]["ordered_file_pairs"][0], expected["episodes"][0]["dpc_completions"][0]):
                TDH["require_private"](item)
            replay = query
        assert len(frames) == 6
        for line in STACK["run"]([traceevent, etl, "--ready-stack", ",".join(frames)]).splitlines():
            typed = json.loads(line)
            assert typed["schema"] == "kn.traceevent_ready_stack.v1"
            STACK["verify_frames"](frames.pop(typed["qpc"]), typed, False)
        assert not frames
        print("All six stacks matched TraceEvent. Checking replay and incomplete sources.", flush=True)
        digest = pin(main_report)
        assert call([*replay, "--check-report", digest], 0)["status"] == "matched"
        assert call([*replay, "--check-report", "0"*64], 1)["status"] == "mismatch"
        assert call([*replay, "--output", main_report], 2) is None and pin(main_report) == digest
        path = root / "paged.json"
        for partial in (primary, storage):
            assert call([*select(*first), *partial, "--output", path], 2) is None and not path.exists()
        call([*replay, "--page-size", "2", "--output", path], 0)
        assert json.loads(path.read_bytes())["result"]["wake_completions"] == expected
        for a, b, code, status in ((87258, 87264, 0, "no_dpc_ready"), (726753, 731848, 1, "native_window_unavailable")):
            path = root / f"probe-{a}.json"
            receipt = call([*select(a, b), *primary, *storage, "--output", path], code)
            data = json.loads(path.read_bytes())["result"]["wake_completions"]
            assert receipt["wake_completions_status"] == data["status"] == status
            assert not data["stack_queries"] and not data["interrupts"]["queries"] and not data["episodes"]
            assert (data["summary"] is None) == bool(code)
        if args.legacy_cpu:
            path = root / "legacy.json"
            query = [*select(*first), *storage, "--traceprocessor", args.legacy_cpu.resolve(), pin(args.legacy_cpu)]
            receipt = call([*query, "--output", path], 1)
            data = json.loads(path.read_bytes())["result"]["wake_completions"]
            assert receipt["wake_completions_status"] == data["status"] == "partial"
            assert data["gaps"] == ["interrupt_query_unavailable"] and data["disk_coverage"] is None
            assert data["summary"]["matched_stacks"] == data["summary"]["completion_counts"]["unresolved"] == 2
            for episode in data["episodes"]:
                assert episode["waiting_completions"] is None and episode["dpc_gap"] == "interrupt_query_unavailable"
                assert episode["ordered_file_pairs"][0]["dpc_relation"] == "unresolved"
            assert call([*query, "--check-report", pin(path)], 1)["status"] == "matched"
    print("Activity DPC comparison, bounded evidence, incomplete sources and deterministic replay passed.")


if __name__ == "__main__":
    main()
