"""Compare the pipe control with TDH and TraceEvent in an isolated Windows scheduler run."""
import argparse
from pathlib import Path
import json
import runpy
import sys
import tempfile
from uuid import UUID

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles
from saved_etl_comparison import outputs_safe

LIVE = runpy.run_path(str(HERE / "test-live-mutex-scheduler.py"))
require, invoke, pin, tdh_rows = (LIVE[k] for k in ("require", "invoke", "pin", "tdh_rows"))
COLLECTOR = "capture-pipe-read-scheduler.py"
MEASURE = "measure-scheduler-waits.py"


def original_clock(oracle, etl, note, join):
    rows = [r for r in tdh_rows(oracle, etl, "--activities") if r.get("record_kind") == "activity_boundary"
            and str(UUID(r["provider_guid"])) == note["trace_pipe_provider"]]
    clock = join["trace_pipe_clock"]
    page = clock["page"]
    expected = [r["event"] for r in page["markers"] if r["event"]["provider_guid"] == note["trace_pipe_provider"]]
    require(len(rows) == len(expected) == len(note["trace_pipe_marks"]) == 16, "marker count")
    low, high = [], []
    for row, marker, actual in zip(rows, note["trace_pipe_marks"], expected, strict=True):
        for key in ("provider_guid", "activity_id"):
            row[key] = str(UUID(row[key]))
        del row["record_kind"]
        require(row == actual and row["activity_id"] == marker["activity_id"] and row["task"] == marker["task"]
                and row["opcode"] == marker["opcode"], "TDH marker disagreement")
        low.append(int(marker["before_qpc"]) - int(row["raw_timestamp"]) - 1)
        high.append(int(marker["after_qpc"]) - int(row["raw_timestamp"]) + 1)
    require(clock["trace_pipe_mark_records"] == [r["record_ordinal"] for r in rows]
            and list(map(int, clock["trace_pipe_mark_bounds"])) == [max(low), min(high)], "marker bounds")
    return low, high


def event_references(batch, interval, keys, ready_ticks, low, high):
    """Reconstruct the signal bounds from the raw probes, independent of the replay."""
    observed = batch["trace_pipe_observer"]
    steps = observed[2]["trace_watch_value"]["trace_watch_steps"]
    cuts = [s["trace_watch_cut"] for s in steps] + [observed[2]["trace_watch_value"]["trace_watch_final"]]
    cancelled = batch["trace_caller_cancel"]["slot"]
    compared = 0
    for j, (step, row) in enumerate(zip(steps, interval["trace_pipe_wait_alignment"], strict=True)):
        read = batch["trace_caller_replies"][j]
        slot = cancelled ^ j
        require(read["slot"] == slot and step["trace_watch_call"]["result"] == (0 if j else slot)
                and step["trace_watch_probe"]["result"] == 258, "unexpected event wait or probe")
        left = [step["trace_watch_probe"]["trace_watch_qpc"][0]]
        right = [step["trace_watch_call"]["trace_watch_qpc"][1]]
        samples = [read["trace_event_reset"], read["trace_event_return"]]
        samples.extend(c["trace_event_samples"][slot] for c in (*cuts, batch["trace_event_cut"], batch["trace_pipe_separated"]))
        for sample in samples:
            state = bytes.fromhex(sample["trace_event_basic"])
            require(state[:4] == bytes(4) and sample["trace_event_key"] == read["trace_event_reset"]["trace_event_key"],
                    "different event or reset type")
            bit = int.from_bytes(state[4:], "little")
            (right if bit else left).append(sample["trace_event_qpc"][bit])
        index = (4 if j else 2) + slot
        records = keys.get(index)
        require(row["trace_sample_index"] == index and row["scheduler_records"] == records, "different event sample")
        if records is None:
            require(row["trace_ready_minus_watch_ticks"] is None and row["trace_ready_minus_action_ticks"] is None,
                    "times on an unmatched wait")
            continue
        stamp = ready_ticks[records[1]]
        action = batch["trace_pipe_write_qpc"] if j else batch["trace_caller_cancel"]["trace_pipe_action_qpc"]
        require(list(map(int, row["trace_ready_minus_action_ticks"])) == [stamp+low-action[1], stamp+high-action[0]]
                and list(map(int, row["trace_ready_minus_watch_ticks"])) == [stamp+low-min(right), stamp+high-max(left)],
                "event or action interval disagreement")
        compared += 1
    return compared


def observer_samples(batch, lives, transitions, ready, switches, independent, low, high):
    messages = batch["trace_pipe_observer"]
    thread = messages[0]["trace_worker_handle"]
    tid, pid = thread["thread_id"], thread["owner_pid"]
    waits = independent(tid, pid, lives[tid], transitions[tid], ready[tid])
    observed = 0
    for msg, step in zip(messages[:2], messages[-1]["trace_watch_value"]["trace_watch_steps"], strict=True):
        row = msg["trace_native_sample"]["thread_row"]
        begin, end = msg["trace_sample_qpc"]
        first, last = step["trace_watch_call"]["trace_watch_qpc"]
        require(row["client_thread_id"] == tid and row["process_id"] == pid, "wrong observer")
        candidates = [records for a, b, records in waits if row["thread_state"] == 5
                      and row["raw_wait_reason"] == switches[records[0]]["old_wait_reason"]
                      and a-1+high < begin <= end < b+1+low
                      and first <= a-1+low and int(switches[records[2]]["raw_timestamp"])+high <= last]
        require(len(candidates) <= 1, "ambiguous observer wait")
        observed += bool(candidates)
    return observed


def originals(exe, oracle, typed, etl, report, note, raw):
    join = report["pipe_read_comparison"]
    low, high = original_clock(oracle, etl, note, join)
    scheduler = runpy.run_path(str(HERE / "test-etl-fault-schedule.py"))["tdh"]
    footer, _, switches, lives, ready, transitions = scheduler(oracle, etl, typed_switches=typed)
    require(footer["clock_type"] == 1 and footer["frequency"] == raw["trace_control_hz"] == int(report["qpc_hz"]),
            "scheduler frequency")
    LIVE["check_switch_page"](exe, etl, note["etl_sha256"], switches)
    child = raw["trace_launch_child"]
    pid = child["pid"]
    commands = [r for r in tdh_rows(oracle, etl, "--process-commands") if r["payload_pid"] == pid
                and r["command_utf16le_sha256"] == raw["command_utf16le_sha256"]]
    require(len(commands) == 1, "TDH command match")
    procs = [r for r in tdh_rows(oracle, etl, "--process-lifetimes") if r["payload_pid"] == pid]
    p = next(i for i, r in enumerate(procs) if r["record_ordinal"] == commands[0]["record_ordinal"])
    start, stop = procs[p:p+2]
    independent = runpy.run_path(str(HERE / "test-scheduler-waits.py"))["independent"]
    eligible = []
    for slot, tid in enumerate(child["tids"]):
        binding = join["process_bindings"][slot]
        begin, end = binding["thread_records"]
        opening, closing = [(x, y) for x, y in zip(lives[tid], lives[tid][1:])
                            if (x["record_ordinal"], y["record_ordinal"]) == (begin, end)][0]
        require(binding["process_records"] == [start["record_ordinal"], stop["record_ordinal"]], "process bounds")
        for a, b in ((start, stop), (opening, closing)):
            require((a["opcode"], b["opcode"]) == (1, 2) and a["payload_pid"] == b["payload_pid"] == pid
                    and a["logger_id"] == b["logger_id"] == binding["logger"], "lifetime disagreement")
            low.extend(int(raw[k])-int(r["raw_timestamp"])-1 for k, r in
                       (("before_qpc", a), ("trace_launch_close_qpc", b)))
            high.extend(int(raw[k])-int(r["raw_timestamp"])+1 for k, r in
                        (("trace_launch_ready_qpc", a), ("retired_by_qpc", b)))
        eligible.append(independent(tid, pid, lives[tid], transitions[tid], ready[tid]))
    lo, hi = max(low), min(high)
    require(lo <= hi and list(map(int, join["offset_ticks"])) == [lo, hi], "clock intersection disagreement")
    by_record = {r["record_ordinal"]: r for r in switches}
    matched, continuous = 0, []
    observed = aligned = 0
    event_waits = raw["schema"] == "kn.pipe_read_control.v2"
    ready_ticks = {r["record_ordinal"]: int(r["raw_timestamp"]) for tid in child["tids"] for r in ready[tid]}
    for slot, (batch, interval) in enumerate(zip(raw["trace_pipe_rounds"], join["trace_pipe_intervals"], strict=True)):
        rows = {r["trace_sample_index"]: r for r in interval["trace_pipe_matches"]}
        require(len(rows) == 3 and sorted(rows) == [2, 3, 5-slot], "wrong selection")
        keys = {}
        for index, row in rows.items():
            side = index % 2
            sample = batch["trace_wait_capture"]["trace_worker_samples"][index]
            native = sample["trace_native_sample"]["thread_row"]
            begin, end = sample["trace_sample_qpc"]
            read = next(r for r in batch["trace_caller_replies"] if r["slot"] == side)
            first, last = read["trace_read_api"]["trace_result_qpc"]
            candidates = []
            for start, stop, records in eligible[side]:
                a, b = start-1, stop+1
                c = int(by_record[records[2]]["raw_timestamp"])
                if (native["thread_state"] == 5 and native["raw_wait_reason"] == by_record[records[0]]["old_wait_reason"]
                        and a+hi < begin <= end < b+lo and first <= a+lo and c+hi <= last):
                    candidates.append((records, [a, b, c]))
            event = row["episode"]
            if not candidates:
                require(event is None and row["gap"], "false wait attribution")
                continue
            require(len(candidates) == 1 and event and event["scheduler_records"] == candidates[0][0]
                    and list(map(int, [*event["waiting_qpc"], event["ready_qpc"][1]])) == candidates[0][1],
                    "independent schedule mismatch")
            matched += 1
            keys[index] = candidates[0][0]
        x, y = 3-slot, 5-slot
        same = keys[x] == keys[y] if x in keys and y in keys else None
        require(interval["trace_pipe_across_cancel"] is same, "different waiting intervals joined")
        continuous.append(same)
        if event_waits:
            aligned += event_references(batch, interval, keys, ready_ticks, lo, hi)
            observed += observer_samples(batch, lives, transitions, ready, by_record, independent, lo, hi)
    if event_waits:
        print("TDH verified issuer event comparisons", aligned, "of 4, observer Waiting episodes", observed, "of 4", flush=True)
    return matched, continuous, hi-lo


def trial(base, exe, oracle, typed, *, event_waits=False):
    folder = base / "owned"
    try:
        options = ["--event-waits"] if event_waits else []
        receipt = invoke(COLLECTOR, ["--directory", folder, *options], (0, 1))
        note_path = folder / "session.knioschedule"
        require(pin(note_path) == receipt["session_sha256"] and pin(folder / "owner.json") == receipt["owner_sha256"],
                "session receipt mismatch")
        note = json.loads(note_path.read_bytes())
        print("Logger and marker Win32 results", *(note[k] for k in ("start_win32", "trace_pipe_register",
              "trace_pipe_enable", "trace_pipe_unregister")), "writes", len(note["trace_pipe_marks"]), flush=True)
        require(note["status"] == receipt["status"] == "captured", "capture incomplete")
        etl, record = folder / note["etl_file"], folder / "reads.knpipecontrol"
        require(pin(record) == receipt["trace_pipe_sha256"] and pin(etl) == receipt["etl_sha256"], "source pins")
        cleanup = note["cleanup"]
        require(cleanup["stop_win32"] == cleanup["events_lost"] == cleanup["file_buffers_lost"] == 0
                and cleanup["final_query_win32"] == 4201 and cleanup["buffers_written"] > 0, "logger cleanup")
        raw = json.loads(record.read_bytes())
        current = WindowsFiles().process_identity(raw["trace_pipe_client"])
        require(current is None or current["process_created"] != raw["trace_launch_created"], "issuer still active")
        local = invoke("run-pipe-read-control.py", ["--replay", record, pin(record), "--details"])
        common = ["--exe", exe, "--exe-sha256", pin(exe), "--etl", etl, "--etl-sha256", pin(etl),
                  "--pipe-reads", record, pin(record)]
        baseline = invoke(MEASURE, common, (0, 1))
        args = [*common, "--pipe-clock", note_path, pin(note_path)]
        output = base / "report.json"
        summary = invoke(MEASURE, [*args, "--output", output], (0, 1))
        report = json.loads(output.read_bytes())
        join = report["pipe_read_comparison"]
        gaps = ("pipe_marker_count_mismatch", "pipe_marker_coverage_unconfirmed", "pipe_marker_clock_conflict",
                "pipe_marker_identity_or_order", "issuer_launch_or_thread_unconfirmed", "sample_reason_mismatch",
                "sample_not_waiting", "sample_waiting_interval_unconfirmed", "episode_outside_call_brackets",
                "scheduler_history_unqualified", "thread_or_ready_coverage_unqualified", "etl_coverage_unqualified")
        print("Clock matched", summary["trace_pipe_clock_matched"], "scheduler samples",
              summary["trace_pipe_matched_samples"], "gaps", sorted(set(gaps).intersection(join["gaps"])), flush=True)
        require(pin(output) == summary["report_sha256"] and summary["trace_pipe_clock_matched"]
                and join["trace_pipe_clock_sha256"] == pin(note_path)
                and join["trace_pipe_report"] == local, "clock or local replay unconfirmed")
        repeated = invoke(MEASURE, [*args, "--check-report", pin(output)], (0, 1))
        require(repeated == dict(summary, matched=True), "original report not reproducible")
        before = baseline["pipe_read_comparison"]
        if event_waits:
            require(local["schema"] == "kn.pipe_read_report.v2" and baseline["schema"] == "kn.scheduler_wait_overlap.v29"
                    and report["schema"] == "kn.scheduler_wait_overlap.v30"
                    and summary["schema"] == "kn.scheduler_wait_receipt.v30", "missing observer comparison")
            require(summary["trace_pipe_aligned_waits"] == sum(
                row["scheduler_records"] is not None for r in join["trace_pipe_intervals"]
                for row in r["trace_pipe_wait_alignment"]), "event comparison count")
        require(before["offset_ticks"] == join["trace_pipe_clock"]["trace_pipe_launch_bounds"]
                and before["process_bindings"] == join["process_bindings"], "launch evidence changed")
        matched, continuous, width = originals(exe, oracle, typed, etl, report, note, raw)
        require(matched == summary["trace_pipe_matched_samples"]
                and (2-continuous.count(None)) == summary["trace_pipe_compared_waits"]
                and (continuous.count(True) if any(x is not None for x in continuous) else None)
                == summary["trace_pipe_continuous_waits"], "comparison counts")
        old = sum(m["episode"] is not None for r in before["trace_pipe_intervals"] for m in r["trace_pipe_matches"])
        print("TDH confirmed 16 writes, clock width in ticks", width, "samples before and after", old, matched,
              "surviving continuous waits", continuous.count(True), "loss 0, report verified", flush=True)
        return matched == 6 and continuous == [True, True] and report["status"] == "evaluated"
    finally:
        owner = folder / "owner.json"
        if owner.is_file():
            result = invoke(COLLECTOR, ["--directory", folder, "--stop", pin(owner)])
            require(result["query_win32"] == 4201 and result["cleanup"] is None, "owned logger still present")
            print("Final owned logger query 4201", flush=True)


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("exe", "oracle", "typed"):
        parser.add_argument("--"+name, required=True, type=Path)
    args = parser.parse_args()
    try:
        programs = [p.resolve(strict=True) for p in (args.exe, args.oracle, args.typed)]
        for event_waits in (False, True):
            print("Completion event observer", "on" if event_waits else "off", flush=True)
            full = 0
            for _ in range(2):
                with tempfile.TemporaryDirectory(prefix="kn-pipe-scheduler-") as folder:
                    full += int(trial(Path(folder), *programs, event_waits=event_waits))
                require(not Path(folder).exists(), "private directory remained")
            print("Fully matched launches", full, "of 2", flush=True)
            require(full, "neither launch matched all six observations and both continuous waits")
    except LIVE["GateFailure"] as error:
        print("Live pipe comparison failed -", error, file=sys.stderr)
        return 1
    except Exception as error:
        print("Live pipe comparison failed -", type(error).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
