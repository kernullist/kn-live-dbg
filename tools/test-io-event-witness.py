"""Exercise event identity against live Windows handles and the original directory journal."""
import argparse
import base64
from contextlib import ExitStack
from copy import deepcopy
import ctypes
from ctypes import wintypes as win
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

import io_wait_sampler
import io_wait_study as study
from saved_etl_comparison import record_bytes


HERE = Path(__file__).resolve().parent
CLI = HERE/"measure-io-waits.py"
BASE = runpy.run_path(str(HERE/"test-io-thread-waits.py"))
pin, invoke = BASE["pin"], BASE["invoke"]
CLEAR = 258


def observe_fixture(path):
    """Read the same completion events from the parent of the pinned test collector."""
    native = ctypes.WinDLL("kernel32", use_last_error=True)
    duplicate = native.DuplicateHandle
    duplicate.argtypes = (win.HANDLE, win.HANDLE, win.HANDLE, ctypes.POINTER(win.HANDLE), win.DWORD, win.BOOL, win.DWORD)
    duplicate.restype = win.BOOL
    observe, snapshot = io_wait_sampler.observe, io_wait_sampler.ThreadSampler.snapshot
    with path.open("xb", buffering=0) as output:
        def collect(child, stack, plan, interval_ms, limit, deadline, prepared):
            aliases = []
            api, _ = prepared
            def close(alias):
                assert api.close(alias), ctypes.get_last_error()
            with ExitStack() as held:
                def sampled(api, *query):
                    sample = snapshot(api, *query)
                    if not aliases:
                        journal, = path.parent.glob(".kn-io-wait-*/journal.bin")
                        rows = BASE["journal_lines"](journal)
                        if not any(r["kind"] == "monitor" for r in rows):
                            return sample
                        assert not any(r["kind"] == "wait" for r in rows)
                        assert plan["pid"] == child.pid
                        for r in rows:
                            if r["kind"] == "admit" and r["stage"] == "ready":
                                alias = win.HANDLE()
                                assert duplicate(int(child._handle), int(r["created_event"]), -1, ctypes.byref(alias),
                                                 0x00100000, False, 0), ctypes.get_last_error()
                                aliases.append(alias)
                                held.callback(close, alias)
                    flags = [api.wait(alias, 0) for alias in aliases]
                    assert all(flag in (0, CLEAR) for flag in flags)
                    waiting = (sample["thread_row"] and sample["thread_row"]["thread_state"] == 5 and
                               sample["before"]["result"] == sample["after"]["result"] == CLEAR)
                    if waiting:
                        output.write(json.dumps([int(sample["start_tick_ms"]), flags]).encode("ascii") + b"\n")
                    return sample
                with patch.object(io_wait_sampler.ThreadSampler, "snapshot", sampled):
                    result = observe(child, stack, plan, interval_ms, limit, deadline, prepared)
                assert result["stopped"] == "thread_ended" and len(aliases) == plan["requests"]
                assert all(api.wait(alias, 0) == 0 for alias in aliases)
                return result
        with patch.object(io_wait_sampler, "observe", collect):
            sys.argv = [str(CLI), *sys.argv[3:]]
            runpy.run_path(str(CLI), run_name="__main__")


def await_flags(path, child, wanted, after):
    deadline = time.monotonic()+12
    while child.poll() is None and time.monotonic() < deadline:
        if path.exists():
            for line in path.read_bytes().split(b"\n")[:-1]:
                tick, flags = json.loads(line)
                if tick > after and flags == wanted:
                    return tick
        time.sleep(0.005)
    raise AssertionError(f"missing a live Waiting observation with event states {wanted} (exit={child.poll()})")


def verify_bytes(raw, timing):
    offset = 0
    records = raw.splitlines(keepends=True)
    for line, item in enumerate(timing["event_lines"], 1):
        chunk = records[line-1]
        row = json.loads(chunk)
        assert item == dict(line=line, kind=row["kind"], generation=row["generation"], byte_offset=offset,
                            byte_length=len(chunk), line_sha256=hashlib.sha256(chunk).hexdigest())
        offset += len(chunk)
    assert offset == sum(map(len, records[:timing["qualified_prefix_lines"]]))


def capture(folder, name, exe, count, *, wait_all=False, shared=False):
    work = folder/name
    work.mkdir()
    dirs = [work/f"dir-{i}" for i in range(count)]
    if shared:
        dirs = [dirs[0]]*count
    for d in set(dirs):
        if name != "absent":
            d.mkdir()
    live = name in ("ordered", "all_ordered", "all_mixed", "shared")
    wait = 4000 if live else 600
    output = work/"original.json"
    flags_log = work/"observations.jsonl"
    flags = ["--wait-all"] if wait_all else []
    entry = [__file__, "--observe", flags_log] if live else [CLI]
    child = subprocess.Popen([sys.executable, "-B", *entry, "capture", "--exe", exe, "--exe-sha256", pin(exe),
                              "--event-witness", *flags, "--wait-ms", str(wait), "--interval-ms", "12",
                              "--samples", "512", "--output", output, *dirs], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if live:
            rows = BASE["await_record"](work, child, lambda rs: any(r["kind"] == "monitor" for r in rs))
            start = next(r["tick"] for r in rows if r["kind"] == "monitor")
            await_flags(flags_log, child, [CLEAR]*count, start+100)
            first = 1 if name == "ordered" else 0
            (dirs[first]/"first").write_bytes(b"first")
            if name == "ordered":
                rows = BASE["await_record"](work, child, lambda rs: any(r["kind"] == "release" and r["generation"] == 2 for r in rs))
                release = next(r["tick"] for r in rows if r["kind"] == "release" and r["generation"] == 2)
                await_flags(flags_log, child, [CLEAR, 0, CLEAR], release+100)
                (dirs[0]/"second").write_bytes(b"second")
            elif name == "all_ordered":
                tick = await_flags(flags_log, child, [0, CLEAR], start)
                await_flags(flags_log, child, [0, CLEAR], tick+150)
                (dirs[1]/"second").write_bytes(b"second")
            elif name == "all_mixed":
                await_flags(flags_log, child, [0, CLEAR], start)
        out, err = child.communicate(timeout=22)
    finally:
        if child.poll() is None:
            child.kill()
            child.communicate()
    code = int(name == "absent")
    assert child.returncode == code, (name, child.returncode, out[-500:], err[-800:])
    saved = json.loads(out)
    assert saved["schema"] == "kn.io_event_thread_capture_receipt.v1" and saved["capture_sha256"] == pin(output)
    args = ["replay", "--capture", output, "--sha256", pin(output)]
    report_path = work/"report.json"
    receipt = invoke([*args, "--output", report_path], code)
    assert receipt["schema"] == "kn.io_event_thread_receipt.v1" and receipt["report_sha256"] == pin(report_path)
    assert invoke([*args, "--check-report", pin(report_path)], code) == dict(receipt, status="matched")
    report = json.loads(report_path.read_bytes())
    package = json.loads(output.read_bytes())
    raw = base64.b64decode(package["producer"]["stdout"]["base64"], validate=True)
    timing = report["journal_timing"]
    journal = work/"journal.jsonl"
    journal.write_bytes(raw)
    assert json.loads(subprocess.check_output([sys.executable, "-I", "-B", HERE/"replay-io-lifecycle.py", journal,
                                               "--sha256", pin(journal), "--timing"])) == timing
    verify_bytes(raw, timing)
    assert timing["journal_complete"] and report["kernel_request_identity"] is None
    assert report["scheduler_wait_object"] is report["causing_request_generation"] is None
    for proof, group in zip(timing["event_waits"], report["wait_sets"], strict=True):
        assert proof["wait_line"] == group["wait_line"] and not proof["issues"] and group["waiting_samples"]
        w = proof["observations"]
        n = len(proof["members"])
        assert w["observer_tid"] != timing["provider"]["tid"] and w["sweeps"] > 0
        assert all(s["same_as_wait_inputs"] == [i == j for j in range(n)] for i, s in enumerate(w["slots"]))
        for i, s in enumerate(w["slots"]):
            assert all(code in ((0,) if j == i else (0, 1656)) for j, code in enumerate(s["comparison_win32"]))
        assert group["waiting_with_in_call_signals"] == proof["signaled_during_wait"]
        assert group["waiting_with_sole_signaled_generation"] == proof["sole_signaled_at_return"]
        assert group["waiting_with_last_signal_generation"] == proof["last_signal_generation"]
    return package, report, raw


def assess_raw(raw, timing=False):
    digest = hashlib.sha256(raw).hexdigest()
    refs = []
    data = study.IO["read_journal_stream"](io.BytesIO(raw), digest, event_lines=refs)
    return study.IO["assess"](*data, digest, timing, event_lines=refs)


def encode(rows):
    return b"".join(json.dumps(r, separators=(",", ":")).encode("ascii")+b"\n" for r in rows)


def controls(any_run, all_run):
    package, report, original = any_run
    baseline = list(map(json.loads, original.splitlines()))
    first_line = report["wait_sets"][0]["wait_line"]
    def changed(edit):
        rows = deepcopy(baseline)
        witness = rows[first_line-1]["event_witness"]
        edit(rows, witness, witness["slots"][0])
        raw = encode(rows)
        source = deepcopy(package)
        source["producer"]["stdout"] = record_bytes(io.BytesIO(raw), study.JOURNAL_LIMIT)
        source["sampler"]["plan_line_sha256"] = hashlib.sha256(raw.splitlines(keepends=True)[0]).hexdigest()
        return assess_raw(raw), study.assess(source, report["capture_sha256"])

    def wrong_result(rows, w, s):
        next(r for r in rows if r["kind"] == "result" and r["generation"] == 2)["overlapped"] = "1"

    def wrong_close(rows, w, s):
        next(r for r in rows if r["kind"] == "release" and r["generation"] == 2)["checked_event"] = "1"

    for why, edit in (
        ("handle_identity_unqualified", lambda rs, w, s: s["same_as_wait_inputs"].reverse()),
        ("handle_identity_unqualified", lambda rs, w, s: s["same_as_wait_inputs"].__setitem__(0, None)),
        ("handle_identity_unqualified", lambda rs, w, s: s["comparison_win32"].__setitem__(1, 6)),
        ("handle_identity_unqualified", lambda rs, w, s: s.update(wait_input="1")),
        ("roster_identity_conflict", lambda rs, w, s: s.update(witness_handle=next(r["directory_handle"] for r in rs if r["kind"] == "submit"))),
        ("request_lifetime_unqualified", wrong_result),
        ("request_lifetime_unqualified", wrong_close),
        ("probe_clock_unavailable", lambda rs, w, s: s.update(after=None)),
        ("worker_unavailable", lambda rs, w, s: w.update(observer_tid=rs[0]["tid"])),
        ("worker_observations_inconsistent", lambda rs, w, s: w.update(sweeps=1)),
        ("event_state_conflict", lambda rs, w, s: s["before"].update(wait_result=0)),
        ("wait_clock_unqualified", lambda rs, w, s: w.update(wait_return_qpc=str(1 << 61))),
    ):
        single, paired = changed(edit)
        proof = single["event_waits"][0]
        assert why in proof["issues"] and not proof["satisfied_generations"], (why, proof["issues"])
        group = paired["wait_sets"][0]
        assert group["native_selected_generation"] == 2 and group["qualified_selected_generation"] is None
        assert paired["status"] == "partial" and not group["waiting_with_in_call_signals"]
        if edit in (wrong_result, wrong_close):
            assert single["requests"][1]["outcome"] == "UnknownOutcome"
            assert single["requests"][1]["native_final_result"] is not None
            assert single["requests"][1]["resources_released"] is False
            assert not any(s["state"] == "RetiredWithKnownOutcome" for s in single["requests"][1]["states"])

    # A second event may have signaled after the native selection. Drop the
    # exclusivity claim even though Windows still returned a qualified index.
    rows = deepcopy(baseline)
    waits = [r for r in rows if r["kind"] == "wait"]
    waits[0]["event_witness"]["slots"][0]["after"]["wait_result"] = 0
    next_slot = waits[1]["event_witness"]["slots"][0]
    next_slot["before"]["wait_result"] = 0
    next_slot["first_signal"] = dict(next_slot["first_clear"], wait_result=0)
    next_slot.update(first_clear=None, last_clear=None)
    proof = assess_raw(encode(rows))["event_waits"][0]
    assert proof["satisfied_generations"] == [2] and proof["sole_signaled_at_return"] is None

    # Two confirmed completions can still have an unresolved last signal.
    rows = list(map(json.loads, all_run[2].splitlines()))
    all_wait = next(r for r in rows if r["kind"] == "wait")
    for s in all_wait["event_witness"]["slots"]:
        s["first_signal"] = None
    proof = assess_raw(encode(rows))["event_waits"][0]
    assert proof["satisfied_generations"] == [1, 2] and proof["last_signal_generation"] is None
    all_wait["event_witness"]["slots"][0]["same_as_wait_inputs"][0] = None
    broken = assess_raw(encode(rows))
    assert broken["wait_all"]["native_signaled_generations"] == [1, 2] and not broken["wait_all"]["qualified_signaled_generations"]

    # An interrupted line is retained solely as a byte count. Offsets include
    # the original BOM, CRLF and delimiter even when serialization changes.
    prefix = b"\xef\xbb\xbf"+encode(baseline[:first_line]).replace(b"\n", b"\r\n")
    view = assess_raw(prefix + b"{" + b" "*5000)
    assert view["trailing_bytes"] == 5001 and not view["event_waits"][0]["satisfied_generations"]
    verify_bytes(prefix, view)
    gap = assess_raw(encode(baseline[:first_line] + baseline[first_line+1:]))
    assert gap["missing_sequences"] and not gap["event_waits"][0]["satisfied_generations"]
    # A complete member's later release cannot be joined across the gap.
    assert all(r["line"] <= first_line for r in gap["event_lines"])
    foreign = study.assess(dict(package, sampler=all_run[0]["sampler"]), report["capture_sha256"])
    assert foreign["thread_binding"] == "plan_line_unbound"
    assert all(not w["waiting_with_in_call_signals"] for w in foreign["wait_sets"])


def run(folder, exe):
    ordered = capture(folder, "ordered", exe, 3)
    all_ordered = capture(folder, "all_ordered", exe, 2, wait_all=True)
    mixed = capture(folder, "all_mixed", exe, 2, wait_all=True)
    shared = capture(folder, "shared", exe, 2, wait_all=True, shared=True)
    quiet = capture(folder, "eight", exe, 8)
    absent = capture(folder, "absent", exe, 1)
    proofs = ordered[1]["journal_timing"]["event_waits"]
    assert [p["satisfied_generations"] for p in proofs] == [[2], [1], []]
    assert [p["signaled_during_wait"] for p in proofs] == [[2], [1], []]
    assert [p["sole_signaled_at_return"] for p in proofs] == [2, 1, None]
    assert all_ordered[1]["wait_sets"][0]["waiting_with_last_signal_generation"] == 2
    assert all_ordered[1]["wait_sets"][0]["waiting_with_in_call_signals"] == [1, 2]
    assert mixed[1]["wait_sets"][0]["wait_result"] == CLEAR and not mixed[1]["journal_timing"]["event_waits"][0]["satisfied_generations"]
    assert shared[1]["journal_timing"]["event_waits"][0]["satisfied_generations"] == [1, 2]
    assert len(quiet[1]["wait_sets"][0]["members"]) == 8 and not quiet[1]["wait_sets"][0]["waiting_with_in_call_signals"]
    assert not absent[1]["wait_sets"] and absent[1]["status"] == "partial"
    controls(ordered, all_ordered)
    path = folder/"must-not-exist.json"
    flags = ["capture", "--exe", exe, "--exe-sha256", pin(exe), "--event-witness", "--wait-ms", "20", "--output", path]
    invoke([*flags, "--completion-port", folder], 2)
    assert not path.exists()
    for mode in (["--event-witness", "--completion-port"], ["--completion-port", "--event-witness"]):
        invalid = subprocess.run([exe, "--io-lifecycle", *mode, "20", folder], capture_output=True, timeout=10)
        assert invalid.returncode == 2 and not invalid.stdout
    alias = folder/"same-original.json"
    original = folder/"ordered"/"original.json"
    os.link(original, alias)
    args = ["replay", "--capture", original, "--sha256", pin(original)]
    invoke([*args, "--output", alias], 2)
    assert invoke([*args, "--check-report", "0"*64], 1)["status"] == "mismatch"
    assert pin(original) == ordered[1]["capture_sha256"]
    print("Six live workloads, independent event and Waiting observations, source binding and disagreement controls passed.")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--observe"]:
        observe_fixture(Path(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--exe", type=Path, required=True)
        parser.add_argument("--keep", type=Path, help="retain private results in a new directory")
        args = parser.parse_args()
        exe = args.exe.resolve(strict=True)
        if args.keep:
            args.keep.mkdir()
            run(args.keep.resolve(), exe)
        else:
            with tempfile.TemporaryDirectory() as temp:
                run(Path(temp), exe)
