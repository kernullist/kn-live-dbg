"""Exercise real completion-port waits with independent thread and pending-I/O observations."""
import argparse
import base64
import ctypes
from ctypes import wintypes
from contextlib import ExitStack
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

import io_wait_study as study
from io_wait_sampler import ThreadSampler
from owned_module_benchmark import encoded, sha
from saved_etl_comparison import record_bytes


HERE = Path(__file__).resolve().parent
THREAD_TEST = HERE/"test-io-thread-waits.py"
BASE = runpy.run_path(str(THREAD_TEST))
CLI, invoke, pin = (BASE[k] for k in ("CLI", "invoke", "pin"))


def oracle(program, pid, tid):
    raw = subprocess.check_output([program, str(pid), str(tid), "--pending-io"], timeout=8)
    views = [json.loads(s) for s in raw.splitlines()]
    assert len(views) == 5 and all(v["schema"] == "kn.io_thread_port_witness.v1" for v in views)
    return views


def capture(case, root, args):
    folder = root/case
    folder.mkdir()
    dirs = [folder/name for name in ("a", "b", "c")]
    for directory in dirs:
        directory.mkdir()
    watched = {"ordered": dirs, "shared": [dirs[0], dirs[0]], "quiet": dirs[:1], "absent": [folder/"missing"]}[case]
    stimulated = case in ("ordered", "shared")
    dest, ticks = folder/"original.json", folder/"observation.txt"
    command = ["capture", "--completion-port", "--exe", args.exe, "--exe-sha256", pin(args.exe),
               "--wait-ms", "5500" if stimulated else "650", "--interval-ms", "12", "--samples", "512",
               "--output", dest, *watched]
    entry = [THREAD_TEST, "--capture-fixture", ticks] if stimulated else [CLI]
    witnesses = []
    with subprocess.Popen([sys.executable, "-B", *map(str, [*entry, *command])], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            if stimulated:
                rows = BASE["await_record"](folder, child, lambda rs: any(r["kind"] == "monitor" for r in rs))
                plan = rows[0]
                boundary = next(r["tick"] for r in rows if r["kind"] == "monitor")
                for directory in ([dirs[1], dirs[0]] if case == "ordered" else [dirs[0]]):
                    BASE["await_waiting"](ticks, child, boundary)
                    witnesses.append(oracle(args.oracle, plan["pid"], plan["tid"]))
                    (directory/"change.txt").write_bytes(b"notification")
                    if directory == dirs[1]:
                        rows = BASE["await_record"](folder, child, lambda rs: any(r["kind"] == "release" and r["generation"] == 2 for r in rs))
                        boundary = next(r["tick"] for r in rows if r["kind"] == "release" and r["generation"] == 2)
            stdout, stderr = child.communicate(timeout=20)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()
            ticks.unlink(missing_ok=True)
    assert child.returncode in (0, 1), (case, child.returncode, stderr[-150:])
    receipt = json.loads(stdout)
    original = json.loads(dest.read_bytes())
    assert receipt["schema"] == "kn.io_thread_port_capture_receipt.v1" and receipt["capture_sha256"] == pin(dest)
    report_path = folder/"report.json"
    replay = ["replay", "--capture", dest, "--sha256", pin(dest)]
    result = invoke([*replay, "--output", report_path], child.returncode)
    assert result["schema"] == "kn.io_thread_port_receipt.v1" and result["report_sha256"] == pin(report_path)
    assert result["coverage"] == receipt["coverage"]
    assert invoke([*replay, "--check-report", pin(report_path)], child.returncode) == dict(result, status="matched")
    assert invoke([*replay, "--check-report", "0"*64], 1)["status"] == "mismatch"
    report = json.loads(report_path.read_bytes())
    journal = folder/"journal.jsonl"
    journal.write_bytes(base64.b64decode(original["producer"]["stdout"]["base64"], validate=True))
    standalone = subprocess.run([sys.executable, "-I", "-B", HERE/"replay-io-lifecycle.py", journal, "--sha256", pin(journal),
                                 "--completion-port"], capture_output=True, timeout=20)
    assert standalone.returncode == 0 and report["journal_evidence"]["status"] == ("partial" if case == "absent" else "complete")
    assert json.loads(standalone.stdout) == report["journal_evidence"]
    check_originals(report, journal.read_bytes(), witnesses)
    (folder/"independent.json").write_bytes(encoded(witnesses))
    return original, report


def check_originals(report, raw, witnesses):
    lines = raw.splitlines(keepends=True)
    rows = [json.loads(x) for x in lines]
    assert report["journal_sha256"] == sha(raw)
    offset = 0
    for n, (line, ref) in enumerate(zip(lines, report["journal_lines"], strict=True), 1):
        assert ref == dict(line=n, kind=rows[n-1]["kind"], generation=rows[n-1]["generation"],
                           byte_offset=offset, byte_length=len(line), line_sha256=sha(line))
        offset += len(line)
    samples = report["scheduler_source"]["samples"]
    for call in report["dequeues"]:
        source = rows[call["wait_line"]-1]
        a, b = source["start"], source["tick"]
        assert source["kind"] == "dequeue" and source["selected_generation"] == call["reported_generation"]
        assert rows[call["port_open_line"]-1]["port_handle"] == source["port_handle"]
        for member in call["members"]:
            gen = member["generation"]
            binding, submit = (rows[member[k]-1] for k in ("association_line", "submit_line"))
            assert binding["generation"] == submit["generation"] == gen
            assert binding["directory_handle"] == submit["directory_handle"] and submit["ok"]
            if member["pending_probe_line"]:
                probe = rows[member["pending_probe_line"]-1]
                assert probe["generation"] == gen and probe["error"] == 996 and probe["overlapped"] == submit["overlapped"]
        assert call["has_interior_clock_tick"] == (b-a > 1)
        inside, waiting, pairs, pending = [], [], [], []
        for s in samples:
            if s["before"]["result"] != 258 or s["after"]["result"] != 258 or s["thread_row"] is None:
                continue
            if a < int(s["start_tick_ms"]) <= int(s["end_tick_ms"]) < b:
                slot = s["slot"]
                inside.append(slot)
                state = int.from_bytes(bytes.fromhex(s["thread_row"]["native_fields"]["state_reason_le"])[:4], "little")
                if state == 5:
                    waiting.append(slot)
                f, g = s["pending_before"], s["pending_after"]
                if a < int(f["start_tick_ms"]) and int(g["end_tick_ms"]) < b and f["status"] == g["status"] == "read":
                    pairs.append(slot)
                    if state == 5 and all(int.from_bytes(bytes.fromhex(x["pending_flag_le"]), "little") for x in (f, g)):
                        pending.append(slot)
        assert (inside, waiting, pairs, pending) == tuple(call[k] for k in
                ("inside_samples", "waiting_samples", "paired_flag_samples", "waiting_with_pending_samples"))
        gen = call["corroborated_return_generation"]
        if gen is not None:
            association, submit, final = [rows[call[k]-1] for k in ("association_line", "submit_line", "result_line")]
            assert (association["completion_key"], submit["overlapped"]) == (source["completion_key"], source["overlapped"])
            assert final["overlapped"] == submit["overlapped"] and final["error"] == source["error"]
            assert gen == submit["generation"] == final["generation"] and (not final["ok"] or final["bytes"] == source["bytes"])
        assert call["waiting_then_returned_generation"] == (gen if waiting else None)
    for index, views in enumerate(witnesses):
        call = report["dequeues"][index]
        for v in views:
            assert all(v[k] == rows[0][k] for k in ("pid", "tid", "process_created", "thread_created"))
        measured = [v for v in views if int(call["start_tick_ms"]) < int(v["start_tick_ms"]) <= int(v["end_tick_ms"]) < int(call["end_tick_ms"])]
        assert measured and all(v["managed_thread_state"] == 5 and v["nt_pending_before"] and v["nt_pending_after"] for v in measured)
    assert report["kernel_request_identity"] is report["causing_request_generation"] is report["scheduler_wait_object"] is None


def controls(data, report, foreign):
    def assess(d):
        return study.assess(d, sha(encoded(d)))

    raw = base64.b64decode(data["producer"]["stdout"]["base64"])
    lines = raw.splitlines(keepends=True)
    group = report["dequeues"][0]
    slot = group["waiting_with_pending_samples"][0]
    index = slot-1
    def change_journal(content):
        new = deepcopy(data)
        new["producer"]["stdout"] = record_bytes(io.BytesIO(content), study.JOURNAL_LIMIT)
        return new

    header = json.loads(lines[0])
    foreign_plan = encoded(dict(header, schema=study.IO["SCHEMA"]))
    wrong_mode = assess(change_journal(foreign_plan))
    assert wrong_mode["journal_issue"] == "journal_unavailable" and not wrong_mode["dequeues"]
    legacy = deepcopy(data)
    legacy["schema"] = study.ANY_CAPTURE
    for s in legacy["sampler"]["samples"]:
        del s["pending_before"], s["pending_after"]
    legacy_report = assess(legacy)
    assert legacy_report["schema"] == "kn.io_thread_waits.v1" and legacy_report["journal_timing"] is None
    assert legacy_report["journal_issue"] == "journal_unavailable" and not legacy_report["wait_sets"]
    mismatch = assess(dict(data, sampler=foreign["sampler"]))
    assert mismatch["thread_binding"] == "plan_line_unbound" and not any(g["waiting_samples"] for g in mismatch["dequeues"])
    assert mismatch["dequeues"][0]["corroborated_return_generation"] == 2
    cut = assess(change_journal(b"".join(lines[:group["wait_line"]])))
    start = cut["dequeues"][0]
    assert cut["status"] == "partial" and start["joined_generation"] == 2 and start["corroborated_return_generation"] is None
    assert start["waiting_with_pending_samples"] == group["waiting_with_pending_samples"]
    changed = lines.copy()
    n = group["result_line"]-1
    r = json.loads(changed[n])
    changed[n] = encoded(dict(r, bytes=r["bytes"]+2))
    disputed = assess(change_journal(b"".join(changed)))
    assert disputed["status"] == "partial" and disputed["dequeues"][0]["result_correspondence"] == "conflicting_observations"
    assert disputed["dequeues"][0]["waiting_then_returned_generation"] is None
    changed = lines.copy()
    n = group["wait_line"]-1
    changed[n] = encoded(dict(json.loads(changed[n]), completion_key="1"))
    disputed = assess(change_journal(b"".join(changed)))["dequeues"][0]
    assert disputed["dequeue_relation"] == "selection_conflict" and disputed["joined_generation"] is None
    assert disputed["waiting_samples"] == group["waiting_samples"] and disputed["waiting_then_returned_generation"] is None
    modified = b"\xef\xbb\xbf" + b"".join(x.rstrip(b"\r\n")+b"\r\n" for x in lines)
    crlf = change_journal(modified)
    crlf["sampler"]["plan_line_sha256"] = sha(modified.split(b"\n", 1)[0]+b"\n")
    check_originals(assess(crlf), modified, [])
    first_plan = runpy.run_path(str(CLI))["first_plan"]
    padded = modified.split(b"\n", 1)[0].rstrip(b"\r").ljust(4095) + b"\r\n"
    assert first_plan(io.BytesIO(padded), None, 0) == (header, sha(padded))
    assert first_plan(io.BytesIO(b" " + padded), None, 0) == (None, None)

    def edit():
        d = deepcopy(data)
        return d, d["sampler"]["samples"][index]
    for a, b, pair in ((0, 0, "clear_at_both"), (0, 3, "became_pending"), (7, 0, "became_clear")):
        d, s = edit()
        s["pending_before"]["pending_flag_le"] = a.to_bytes(4, "little").hex()
        s["pending_after"]["pending_flag_le"] = b.to_bytes(4, "little").hex()
        page = assess(d)
        assert page["sample_links"][index]["pending_flag_pair"] == pair
        assert slot not in page["dequeues"][0]["waiting_with_pending_samples"]
        assert page["dequeues"][0]["waiting_then_returned_generation"] == 2
    d, s = edit()
    s["pending_after"].update(status="query_failed", win32_error=5, pending_flag_le=None)
    page = assess(d)
    assert page["sources_status"] == "partial" and slot in page["dequeues"][0]["waiting_samples"]
    assert page["sample_links"][index]["after_io_flag"] == dict(dequeue_line=group["wait_line"], pending=None)
    assert page["dequeues"][0]["corroborated_return_generation"] == 2
    d, s = edit()
    s["pending_before"].update(status="access_unavailable", win32_error=5, pending_flag_le=None)
    try:
        assess(d)
    except ValueError:
        pass
    else:
        raise AssertionError("retained handle access changed between samples")
    for key, value in (("pending_flag_le", "00"), ("end_tick_ms", str(int(s["start_tick_ms"])+1)), ("win32_error", 5)):
        d, s = edit()
        s["pending_before"][key] = value
        try:
            assess(d)
        except ValueError:
            continue
        raise AssertionError("accepted invalid flag observation: " + key)
    # A valid state observation can be interior when its preceding flag query touches the dequeue boundary.
    d, s = edit()
    d["sampler"]["samples"] = [s]
    s["slot"] = 1
    s["pending_before"]["start_tick_ms"] = group["start_tick_ms"]
    d["sample_limit"] = 1
    d["sampler"].update(stopped="sample_limit", terminal_wait=None)
    page = assess(d)
    link, = page["sample_links"]
    assert link["relation"] == "waiting_inside_call" and link["before_io_flag"]["dequeue_line"] is None
    assert link["after_io_flag"]["dequeue_line"] == group["wait_line"] and link["pending_flag_pair"] is None


def scheduler_only_access():
    api = ThreadSampler(pending_io=True)
    tid = threading.get_native_id()
    with ExitStack() as stack:
        h = api.open(0x100800, False, tid)
        assert h
        stack.callback(api.close, h)
        times = [wintypes.FILETIME() for _ in range(4)]
        assert api.times(h, *(ctypes.byref(t) for t in times))
        plan = dict(pid=os.getpid(), tid=tid, thread_created=str(times[0].dwHighDateTime << 32 | times[0].dwLowDateTime))
        original_open = api.open
        def limited(access, inherit, target):
            if access & 0x40:
                ctypes.set_last_error(5)
                return None
            return original_open(access, inherit, target)
        with patch.object(api, "open", limited):
            retained, binding = api.bind(stack, plan)
        assert binding["status"] == "bound"
        s = api.snapshot(retained, os.getpid(), tid, 1)
        assert s["lookup"] == "found" and s["pending_before"]["status"] == "access_unavailable"
        assert s["pending_after"]["win32_error"] == 5 and s["pending_after"]["pending_flag_le"] is None


def protected_outputs(root, args):
    original = root/"ordered"/"original.json"
    expected = pin(original)
    alias = root/"same-capture.json"
    os.link(original, alias)
    command = [sys.executable, "-B", CLI, "replay", "--capture", original, "--sha256", expected, "--check-report", "0"*64]
    for stream in ("stdout", "stderr"):
        with alias.open("ab") as sink:
            handles = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            handles[stream] = sink
            assert subprocess.run(command, timeout=10, **handles).returncode == 2
        assert pin(original) == expected
    alias.unlink()
    out = root/"wrong-pin.json"
    invoke(["replay", "--capture", original, "--sha256", "0"*64, "--output", out], 2)
    invoke(["capture", "--completion-port", "--wait-all", "--exe", args.exe, "--exe-sha256", pin(args.exe),
            "--wait-ms", "100", "--output", out, root], 2)
    assert not out.exists()


def run(root, args):
    results = {case: capture(case, root, args) for case in ("ordered", "shared", "quiet", "absent")}
    original, ordered = results["ordered"]
    for case in ("ordered", "shared", "quiet"):
        page = results[case][1]
        assert page["sources_status"] == "complete" and page["thread_binding"] == "same_live_thread"
        coverage = page["coverage"]
        assert coverage["waiting_samples_with_both_flags_pending"] > 0
        assert (page["status"] == "complete") == (coverage["dequeues_with_interior_clock_tick"] == coverage["dequeues_with_flag_pair"])
    assert [c["corroborated_return_generation"] for c in ordered["dequeues"]] == [2, 1, None, 3]
    assert [c["waiting_then_returned_generation"] for c in ordered["dequeues"][:3]] == [2, 1, None]
    assert ordered["dequeues"][-1]["packet_outcome"] == "operation_aborted"
    shared = results["shared"][1]
    assert sorted(c["corroborated_return_generation"] for c in shared["dequeues"]) == [1, 2]
    assert shared["dequeues"][0]["waiting_with_pending_samples"]
    quiet, drain = results["quiet"][1]["dequeues"]
    assert quiet["dequeue_relation"] == "timeout_without_packet" and quiet["waiting_then_returned_generation"] is None
    assert drain["dequeue_relation"] == "failed_io_packet" and drain["phase"] == "drain"
    assert results["absent"][1]["status"] == "partial" and not results["absent"][1]["dequeues"]
    controls(original, ordered, results["quiet"][0])
    scheduler_only_access()
    protected_outputs(root, args)
    with subprocess.Popen([sys.executable, "-B", __file__, "--clear-fixture"], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        pid, tid = map(int, child.stdout.readline().split())
        assert pid == child.pid
        views = oracle(args.oracle, pid, tid)
        api = ThreadSampler(pending_io=True)
        with ExitStack() as stack:
            handle, binding = api.bind(stack, views[0])
            assert binding["status"] == "bound"
            sample = api.snapshot(handle, pid, tid, 1)
            assert sample["before"]["result"] == sample["after"]["result"] == 258 and sample["thread_row"]["thread_state"] == 5
            assert sample["pending_before"]["pending_flag_le"] == sample["pending_after"]["pending_flag_le"] == "00000000"
        child.stdin.close()
        assert child.wait(timeout=6) == 0
    assert all(v["managed_thread_state"] == 5 and v["nt_pending_before"] == v["nt_pending_after"] == 0 for v in views)
    (root/"clear-control.json").write_bytes(encoded(dict(sample=sample, independent=views)))
    print("Ordered, shared, timeout and missing-directory dequeues, independent pending and clear controls, and pinned replay passed.")


def clear_fixture():
    # The target waits on an event. A different thread handles the parent's pipe.
    release = threading.Event()
    def read_ack():
        try:
            sys.stdin.buffer.read(1)
        finally:
            release.set()
    reader = threading.Thread(target=read_ack)
    reader.start()
    print(os.getpid(), threading.get_native_id(), flush=True)
    release.wait()
    reader.join()


if __name__ == "__main__":
    if sys.argv[1:] == ["--clear-fixture"]:
        clear_fixture()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--exe", type=Path, required=True)
        parser.add_argument("--oracle", type=Path, required=True)
        parser.add_argument("--keep", type=Path, help="retain private data in a new directory")
        args = parser.parse_args()
        args.exe, args.oracle = args.exe.resolve(strict=True), args.oracle.resolve(strict=True)
        if args.keep:
            args.keep.mkdir()
            run(args.keep.resolve(), args)
        else:
            with tempfile.TemporaryDirectory() as folder:
                run(Path(folder), args)
