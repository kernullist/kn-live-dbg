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
    return matched, continuous, hi-lo


def trial(base, exe, oracle, typed):
    folder = base / "owned"
    try:
        receipt = invoke(COLLECTOR, ["--directory", folder], (0, 1))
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
        full = 0
        for _ in range(2):
            with tempfile.TemporaryDirectory(prefix="kn-pipe-scheduler-") as folder:
                full += int(trial(Path(folder), *programs))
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
