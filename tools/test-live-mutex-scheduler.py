"""Require a same-run kernel ETL and named-mutex comparison on a Windows test host."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles
from saved_etl_comparison import outputs_safe


class GateFailure(Exception):
    """Only fixed descriptions and numeric status codes may reach the test log."""


def require(condition, reason):
    if not condition:
        raise GateFailure(reason)


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(name, args, codes=(0,)):
    p = subprocess.run([sys.executable, "-I", "-B", HERE / name, *map(str, args)], capture_output=True, timeout=300)
    if p.returncode not in codes:
        reason = "ownership check" if b"session ownership could not be verified" in p.stderr else "command"
        raise GateFailure(f"{name} {reason} returned {p.returncode}")
    return json.loads(p.stdout)


def tdh_rows(oracle, etl, selector):
    p = subprocess.run([oracle, etl, selector], capture_output=True, timeout=120)
    require(p.returncode == 0, f"TDH {selector} returned {p.returncode}")
    rows = [json.loads(line) for line in p.stdout.splitlines()]
    require(rows and "records_seen" in rows[-1], "missing TDH footer")
    return rows[:-1]


def sources(path):
    pkg = json.loads(path.read_bytes())

    def source(name):
        blob = pkg[name]
        raw = base64.b64decode(blob["base64"], validate=True)
        require(hashlib.sha256(raw).hexdigest() == blob["original_sha256"], "original stream digest mismatch")
        return json.loads(raw)

    return source("wct"), source("journal")


def named_queries(wct, journal, actors, slot, attempt, lo, hi):
    """Read the actual native nodes, the two actor transcripts and the original name bytes."""
    rows, peer = actors[slot], actors[1 - slot]
    waiter, owner = rows[0]["root"], peer[0]["root"]
    begin = next(int(r["qpc"]) for r in rows if r["event"] == "wait_begin" and r["attempt"] == attempt)
    end = next(int(r["qpc"]) for r in rows if r["event"] == "wait_end" and r["attempt"] == attempt)
    acquired = int(peer[1]["end"])
    release = next(int(r["begin"]) for r in peer if r["event"] == "release" and r["object"] == 1 - slot)
    expected_name = journal["objects"][1 - slot]["native_name"]["utf16le"]
    names = []
    for i, observation in enumerate(wct["rounds"]):
        v = observation["views"][slot]
        query = v["receipt"]["query"]
        if not query or not query["ok"] or len(query["nodes"]) != 3 or len(v["mutex_names"]) != 1:
            continue
        first, mutex, last = query["nodes"]
        name = v["mutex_names"][0]
        if (
            [(n["type"], n["status"]) for n in (first, mutex)] != [(8, 3), (3, 6)]
            or last["type"] != 8
            or (first["pid"], first["tid"]) != (waiter["pid"], waiter["tid"])
            or (last["pid"], last["tid"]) != (owner["pid"], owner["tid"])
            or (name["slot"], name["node"], name["name_utf16le"]) != (1 - slot, 1, expected_name)
        ):
            continue
        x, y = int(v["timing"]["begin"]), int(v["timing"]["end"])
        if max(begin, acquired) + 1 < x and y + 1 < min(end, release) and lo <= x <= y <= hi:
            names.append(f"/rounds/{i}/views/{slot}/mutex_names/0")
    return names


def check_switch_page(exe, etl, digest, switches):
    result = subprocess.run([exe, "--etl-switches", etl, "--sha256", digest, "--limit", "64"],
                            check=True, capture_output=True, timeout=120)
    page = json.loads(result.stdout)
    require(page["status"] == "read" and len(switches) == page["decoded_switches"] and switches,
            "switch enumeration disagrees")
    rows = page["switches"]
    require(len(rows) == min(64, len(switches)), "incomplete native switch page")
    fields = ("record_ordinal", "raw_timestamp", "cpu", "version", "logger_id", "old_thread_id", "new_thread_id",
              "old_state", "old_wait_reason", "old_priority", "new_priority", "old_wait_ideal_processor", "new_wait_time")
    for actual, original in zip(rows, switches):
        for key in fields:
            require(actual[key] == original[key], f"native and typed switch field disagrees - {key}")
        if actual["version"] == 5:
            require(actual["raw_payload_hex"] == original["raw_payload_hex"] and
                    all(actual[k] is None for k in ("old_wait_mode", "thread_flags", "previous_c_state", "spare_byte", "reserved_field")),
                    "v5 opaque switch bytes disagree")
    print(f"TraceEvent switches {len(switches)}, native field comparisons {len(rows)}", flush=True)


def check_originals(oracle, etl, report, wct, journal, scheduler):
    from_test = runpy.run_path(str(HERE / "test-mutex-waits.py"))
    actors = [from_test["transcript"](a) for a in journal["actors"]]
    calls = from_test["oracle"](wct, journal)
    require(calls, "original WCT contains no overlapping named calls")
    footer, _, _, lives, readies, transitions = scheduler
    require(
        footer["clock_type"] == 1 and footer["frequency"] == int(journal["qpc_hz"]) == int(report["qpc_hz"]),
        "clock or frequency mismatch",
    )
    boundaries = tdh_rows(oracle, etl, "--process-lifetimes")
    commands = tdh_rows(oracle, etl, "--process-commands")
    independent = runpy.run_path(str(HERE / "test-scheduler-waits.py"))["independent"]
    join = report["mutex_comparison"]
    require(len(join["process_bindings"]) == len(report["actors"]) == len(actors) == 2, "two bindings required")
    offsets, spans = [], []
    for slot, rows in enumerate(actors):
        root, launch = rows[0]["root"], journal["actor_launches"][slot]
        pid, tid = root["pid"], root["tid"]
        match = [
            r
            for r in commands
            if r["payload_pid"] == pid
            and r["command_utf16le_sha256"] == launch["command_utf16le_sha256"] == rows[0]["command_utf16le_sha256"]
        ]
        require(len(match) == 1, "TDH must identify one original participant launch")
        process = [r for r in boundaries if r["payload_pid"] == pid]
        ix = next(i for i, r in enumerate(process) if r["record_ordinal"] == match[0]["record_ordinal"])
        start, end = process[ix : ix + 2]
        binding = join["process_bindings"][slot]
        require(
            [start["opcode"], end["opcode"]] == [1, 2]
            and [start["record_ordinal"], end["record_ordinal"]] == binding["process_records"],
            "TDH process lifetime mismatch",
        )
        threads = lives[tid]
        thread_pairs = [
            (a, b)
            for a, b in zip(threads, threads[1:])
            if a["opcode"] == 1
            and b["opcode"] == 2
            and a["payload_pid"] == b["payload_pid"] == pid
            and [a["record_ordinal"], b["record_ordinal"]] == binding["thread_records"]
        ]
        require(len(thread_pairs) == 1, "TDH thread lifetime mismatch")
        opening, closing = thread_pairs[0]
        require(all(r["logger_id"] == binding["logger"] for r in (start, end, opening, closing)), "logger mismatch")
        low, high = [], []
        for first, last in ((start, end), (opening, closing)):
            a, b = int(first["raw_timestamp"]), int(last["raw_timestamp"])
            low.extend([int(launch["before_qpc"]) - a - 1, int(rows[-1]["qpc"]) - b - 1])
            high.extend([int(rows[1]["end"]) - a + 1, int(launch["retired_by_qpc"]) - b + 1])
        bounds = max(low), min(high)
        require(bounds == tuple(map(int, binding["offset_ticks"])), "independent clock brackets disagree")
        offsets.append(bounds)
        expected = independent(tid, pid, threads, transitions[tid], readies[tid])
        actual = [
            (int(s["qpc"][0]), int(s["qpc"][1]), [s[k] for k in ("switch_out", "ready", "switch_in")])
            for s in report["actors"][slot]["spans"]
        ]
        require(expected == actual, "TDH Waiting-to-Ready intervals or source ordinals disagree")
        spans.append(expected)
    lo, hi = max(x for x, _ in offsets), min(y for _, y in offsets)
    require(lo <= hi and (lo, hi) == tuple(map(int, join["offset_ticks"])), "common clock bounds disagree")
    expected, simultaneous = [], []
    for i, (a, b, _) in enumerate(spans[0]):
        for j, (c, d, _) in enumerate(spans[1]):
            x, y = max(a, c), min(b, d)
            if x >= y:
                continue
            simultaneous.append(([i, j], [str(x), str(y)], str(y - x)))
            for attempts, app in calls:
                q, r = max(int(app[0]), x + hi), min(int(app[1]), y + lo)
                if q >= r:
                    continue
                names = [
                    named_queries(wct, journal, actors, k, attempt, first + hi, last + lo)
                    for k, (attempt, (first, last)) in enumerate(zip(attempts, ((a, b), (c, d))))
                ]
                expected.append(([i, j], attempts, [str(q), str(r)], str(r - q), names, all(names)))
    require(
        simultaneous == [(r["span_indices"], r["qpc"], r["lower_bound_ticks"]) for r in report["waiting_overlaps"]],
        "independent scheduler intersections disagree",
    )
    actual = [
        (
            r["span_indices"],
            r["attempts"],
            r["qpc"],
            r["lower_bound_ticks"],
            r["wct_names"],
            r["both_mutex_waits_witnessed_in_scheduler_spans"],
        )
        for r in join["overlaps"]
    ]
    require(actual == expected and any(row[-1] for row in expected), "no verified simultaneous named mutex wait")
    return len(simultaneous), sum(row[-1] for row in expected), len({tuple(row[1]) for row in expected if row[-1]})


def report_gaps(report, exe, etl):
    known = {
        "etl_coverage_unqualified",
        "etl_qpc_unqualified",
        "scheduler_history_unqualified",
        "thread_or_ready_coverage_unqualified",
        "selected_thread_lifetime_unavailable",
        "scheduler_page_budget",
        "scheduler_reader_unavailable",
        "scheduler_page_unavailable",
        "original_system_logger_unconfirmed",
        "etl_process_launch_unconfirmed",
        "incompatible_process_clocks_or_loggers",
        "application_clock_or_sources_unqualified",
    }
    gaps = set(report["scope_gaps"]) | set(report["mutex_comparison"]["gaps"])
    print("Unmet evidence checks", ", ".join(sorted(known & gaps)) or "unclassified", flush=True)
    for slot, view in enumerate(report["actors"]):
        args = [
            exe,
            "--etl-switches",
            etl,
            "--sha256",
            report["etl_sha256"],
            "--wait-process",
            str(view["pid"]),
            "--thread-id",
            str(view["tid"]),
            "--limit",
            "1",
        ]
        result = subprocess.run(args, capture_output=True, timeout=60)
        if result.returncode not in (0, 1) or not result.stdout:
            continue
        page = json.loads(result.stdout)
        fields = (
            (page, ("buffers_processed", "loss_marker_records", "unsupported_switch_records")),
            (page.get("log_header", {}), ("buffers_written", "buffers_lost", "events_lost", "log_mode")),
            (
                page.get("interval_source", {}),
                (
                    "matched_switches",
                    "unknown_switch_tid",
                    "scheduler_clock_reversed",
                    "cpus_with_clock_conflict",
                    "cpus_with_tid_conflict",
                    "unsupported_ready_records",
                ),
            ),
            (
                page.get("wait_lifetimes", {}),
                (
                    "unsupported_thread_boundaries",
                    "unsupported_process_boundaries",
                    "omitted_boundaries",
                    "unassigned_ready_records",
                ),
            ),
        )
        counts = [f"{k}={int(data[k])}" for data, keys in fields for k in keys if type(data.get(k)) in (int, bool)]
        print(f"Participant {slot} counters", ", ".join(counts), flush=True)


def run(exe, oracle, directory, typed_switches=None):
    folder = directory / "owned"
    program = ["--exe", exe, "--exe-sha256", pin(exe)]
    collector = "measure-mutex-waits.py"
    try:
        receipt = invoke(
            collector, ["capture-scheduler", *program, "--scenario", "retry", "--directory", folder], (0, 1)
        )
        require(
            all(
                pin(folder / name) == receipt[key]
                for name, key in (
                    ("session.json", "session_sha256"),
                    ("owner.json", "owner_sha256"),
                    ("waits.json", "capture_sha256"),
                )
            ),
            "acquisition receipt mismatch",
        )
        session = json.loads((folder / "session.json").read_bytes())
        start = int(session["start_win32"])
        print(f"System logger start {start}, WCT evaluated {session['wait_status'] == 'evaluated'}", flush=True)
        require(start == 0 and session["status"] == "captured", "an intact live kernel recording is required")
        cleanup = session["cleanup"]
        require(
            (cleanup["stop_win32"], cleanup["final_query_win32"], cleanup["events_lost"], cleanup["file_buffers_lost"])
            == (0, 4201, 0, 0)
            and cleanup["buffers_written"] > 0,
            "unclean or lossy kernel recording",
        )
        print(f"Captured buffers {int(cleanup['buffers_written'])}, lost events and buffers 0", flush=True)
        etl = folder / session["etl_file"]
        require(pin(etl) == receipt["etl_sha256"], "original ETL digest mismatch")
        for row in tdh_rows(oracle, etl, "--switch-formats"):
            keys = ("id", "version", "bytes", "flags", "count", "sampled", "readable_mask", "prefix_mask")
            require(all(type(row.get(key)) is int and 0 <= row[key] < 2**32 for key in keys), "invalid TDH format summary")
            print("CSwitch format", ", ".join(f"{key}={row[key]}" for key in keys), flush=True)
            require(row["version"] != 5 or typed_switches is not None, "v5 comparison requires the TraceEvent reader")
        try:
            scheduler = runpy.run_path(str(HERE / "test-etl-fault-schedule.py"))["tdh"](oracle, etl, typed_switches=typed_switches)
        except ValueError:
            raise GateFailure("independent switch association failed") from None
        except subprocess.CalledProcessError as exc:
            raise GateFailure(f"independent scheduler reader returned {exc.returncode}") from None
        if typed_switches is not None:
            check_switch_page(exe, etl, receipt["etl_sha256"], scheduler[2])
        trace = [*program, "--etl", etl, "--etl-sha256", receipt["etl_sha256"]]
        comparisons = "measure-scheduler-waits.py"
        waits = folder / "waits.json"
        report = invoke(
            comparisons, [*trace, "--capture", waits, "--capture-sha256", receipt["capture_sha256"]], (0, 1)
        )
        if report["status"] != "evaluated":
            report_gaps(report, exe, etl)
            raise GateFailure("scheduler and mutex evidence was partial")
        wct, journal = sources(waits)
        counts = check_originals(oracle, etl, report, wct, journal, scheduler)
        foreign = directory / "other.json"
        other = invoke(
            collector, ["capture", *program, "--scheduler-witness", "--scenario", "reciprocal", "--output", foreign]
        )
        unrelated = invoke(
            comparisons, [*trace, "--capture", foreign, "--capture-sha256", other["capture_sha256"]], (1,)
        )
        require(not unrelated["mutex_comparison"]["overlaps"], "foreign execution acquired a mutex attribution")
        for recorded in (journal, sources(foreign)[1]):
            for actor in [*recorded["actors"], recorded["collector"]]:
                identity = actor["process"]
                current = WindowsFiles().process_identity(identity["pid"])
                require(
                    current is None or current["process_created"] != identity["process_created"],
                    "recorded process still active",
                )
        print(
            f"Scheduler overlaps {counts[0]}, named overlaps {counts[1]}, distinct pairs of wait calls {counts[2]}, foreign matches 0"
        )
    finally:
        owner = folder / "owner.json"
        if owner.is_file():
            recovery = invoke(collector, ["stop-scheduler", "--directory", folder, "--owner-sha256", pin(owner)])
            require(recovery["query_win32"] == 4201, "owned logger still needed recovery")
            print("Final owned logger query 4201", flush=True)


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", type=Path, required=True)
    p.add_argument("--oracle", type=Path, required=True)
    p.add_argument("--typed-switches", type=Path, help="Microsoft TraceEvent test reader for v5 switches")
    args = p.parse_args()
    try:
        exe, oracle = args.exe.resolve(strict=True), args.oracle.resolve(strict=True)
        with tempfile.TemporaryDirectory(prefix="kn-mutex-integration-") as temp:
            run(exe, oracle, Path(temp), args.typed_switches.resolve(strict=True) if args.typed_switches else None)
    except GateFailure as exc:
        print("Live comparison failed -", exc, file=sys.stderr)
        return 1
    except Exception as exc:
        # Original command lines, local filenames, IDs and ETL rows belong to the private acquisition.
        print("Live comparison failed -", type(exc).__name__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
