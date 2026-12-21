"""Exercise real paired CLR progress across two controller deaths and a failed receipt append."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
TEST = runpy.run_path(str(HERE / "test-hunt-clr-publication.py"))
CLI, BATCH, run, pin, read = (TEST[k] for k in ("CLI", "BATCH", "run", "pin", "read"))
command, replay, receipts = (TEST[k] for k in ("command", "replay", "receipts"))

# Observe a real response or an exited reader before the controller reads stdout.
# Query the original handle independently of the capture's process accounting.
BARRIER = """
import ctypes as c
from ctypes import wintypes as w
import json
from pathlib import Path
import runpy
import subprocess
import sys
mode, script = sys.argv[1:3]
sys.path.insert(0, str(Path(script).resolve().parent))
import hunt_clr_progress as ledger
def stop(data):
    print(json.dumps(data), flush=True)
    sys.stdin.buffer.readline()
    raise AssertionError("controller expected to stop here")
record, communicate, append = ledger.Writer.record, subprocess.Popen.communicate, ledger.append
def after_reply(self, admission, **event):
    record(self, admission, **event)
    if self.count == 2 and Path(self.stream.name).parent.name == "01-observe":
        stop(event)
def before_stdout(proc, *a, **kw):
    if "--witness-publication" in proc.args:
        assert proc.poll() in (0, 1)
        handle = w.HANDLE(int(proc._handle))
        times = (c.c_uint64 * 4)()
        io = (c.c_uint64 * 6)()
        memory = (c.c_uint64 * 9)()
        memory[0] = c.sizeof(memory)
        k = c.windll.kernel32
        assert k.GetProcessTimes(handle, *(c.byref(times, 8*i) for i in range(4)))
        assert k.GetProcessIoCounters(handle, c.byref(io))
        peak = memory[1] if k.K32GetProcessMemoryInfo(handle, c.byref(memory), c.sizeof(memory)) else None
        stop(dict(pid=proc.pid, code=proc.returncode, times=list(times), io=list(io), peak=peak or None))
    return communicate(proc, *a, **kw)
def fail(stream, row):
    if row["schema"] == ledger.RECEIPT and row["clr_progress_count"] == 2:
        stream.write(b"{")
        raise OSError("test interrupted progress receipt")
    return append(stream, row)
if mode == "reply":
    ledger.Writer.record = after_reply
elif mode == "exit":
    subprocess.Popen.communicate = before_stdout
else:
    ledger.append = fail
sys.argv = sys.argv[2:]
runpy.run_path(script, run_name="__main__")
"""


def selection(arm, log, admission, count):
    notes = [r for r in map(json.loads, log.read_bytes().splitlines()) if r["clr_checkpoint_sha256"] == admission]
    events = (arm / "progress.jsonl").read_bytes().splitlines(keepends=True)
    assert len(notes) == len(events) == count
    digest = sha256()
    for i, (receipt, raw) in enumerate(zip(notes, events), 1):
        assert raw.endswith(b"\n")
        digest.update(raw)
        assert receipt == dict(schema="kn.hunt_clr_progress_receipt.v1", clr_progress_count=i,
                               clr_checkpoint_sha256=admission, clr_progress_sha256=digest.hexdigest())
        row = json.loads(raw)
        assert row["schema"] == "kn.hunt_clr_progress.v1" and row["clr_progress_count"] == i
        assert row["clr_checkpoint_sha256"] == admission
    return ["--progress", str(count), digest.hexdigest()]


def capture(exe, root, mode):
    folder, checks, log, external = (root / (mode + ending) for ending in ("", ".checks", ".log", ".notices"))
    external.mkdir()
    args = command(exe, folder, checks, 6000 if mode == "reply" else 2400)
    args.extend(["--progress-log", log, "--native-witness-dir", external])
    if mode != "reply":
        args.append("--worker-timing")
    return folder, checks, log, external, args


def instrument(args, mode):
    return [*CLI[:-1], "-c", BARRIER, mode, *args[len(CLI) - 1:]]


def stopped(exe, root, mode):
    folder, checks, log, external, args = capture(exe, root, mode)
    arm = folder / "01-observe"
    handles = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    kernel, live = handles["kernel"], handles["TEST"]["live_child_of"]
    with ThreadPoolExecutor(1) as pool, subprocess.Popen(instrument(args, mode), stdin=subprocess.PIPE,
                                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE) as parent:
        children = []
        try:
            seen = json.loads(pool.submit(parent.stdout.readline).result(45))
            children.append(live(parent.pid, folder / "KnArithmetic.exe"))
            if mode == "reply":
                children.append(live(parent.pid, exe))
            assert all(h and kernel.WaitForSingleObject(h, 0) == 258 for h in children)
            assert kernel.GetProcessId(children[0]) == read(folder / "checkpoint-003.json")["clr_ready_worker"]["pid"]
            assert len(log.read_bytes().splitlines()) == (5 if mode == "reply" else 6)
            parent.kill()
            parent.wait(10)
            assert all(kernel.WaitForSingleObject(h, 10000) == 0 for h in children)
        finally:
            if parent.poll() is None:
                parent.kill()
            for handle in children:
                if handle:
                    kernel.CloseHandle(handle)
    assert not any(p.exists() for p in (folder / "study.json", folder / "checkpoint-004.json", arm / "arm.json", arm / "receipt.json"))
    (arm / "source.etl").unlink(missing_ok=True)
    admission = receipts(folder, checks, 3)[3]
    base = replay(exe, folder, admission, 3)
    extra = selection(arm, log, admission, 2 if mode == "reply" else 3)
    ordinary = run(base, 1)
    result = run([*base, *extra], 1)
    assert result["schema"] == "kn.hunt_clr_progress_replay.v1" and result["complete"] is False
    assert result["clr_checkpoint_replay"] == ordinary and result["clr_native_publication"] is None
    assert ordinary["clr_progress_recording"] == dict(worker_timing=mode == "exit", native_witness=True)
    assert ordinary["sealed_clr_requests"] == 3 and ordinary["unsealed_clr_requests"] == 9
    progress = result["clr_arm_progress"]
    assert progress["clr_acknowledged_requests"] == 2 and progress["clr_unconfirmed_requests"] == 1
    replies = progress["clr_replies"]
    assert [r["clr_call"]["sum"] for r in replies] == [16, 39]
    terminal = progress["clr_reader_exit"]
    if mode == "reply":
        assert terminal is None and replies[1] == seen and seen["clr_worker_reply"] == "2 39"
        print("Interrupted at reply 2 with both children live. Both exited, no terminal counters assigned.")
        return
    native = TEST["proof"](external, arm, admission)
    merged = run([*base, *extra, *native], 1)
    assert merged["clr_arm_progress"] == progress and merged["clr_checkpoint_replay"] == ordinary
    assert merged["clr_native_publication"]["publisher_generation_confirmed"]
    assert merged["clr_native_publication"]["clr_native_observation"]["recorded_rounds"] == 2
    created, exited, kernel_time, user_time = seen["times"]
    assert terminal["launch"] == [seen["pid"], str(created)] and terminal["exit_code"] == seen["code"]
    assert read_exit(arm)["exited_100ns"] == str(exited) and exited > 0
    costs = terminal["clr_reader_cost"]
    assert (costs["kernel_100ns"], costs["user_100ns"], costs["cpu_100ns"]) == (kernel_time, user_time, user_time + kernel_time)
    assert costs["peak_working_set_bytes"] == seen["peak"]
    names = "read_operations write_operations other_operations read_bytes written_bytes other_bytes".split()
    assert [costs[k] for k in names] == seen["io"]
    lo, hi = map(int, terminal["qpc"])
    assert costs["reader_elapsed_ns"] == (hi - lo) * 10**9 // int(read(folder / "plan.json")["qpc_frequency"])
    batch = run([*BATCH, "--reader-costs", *TEST["TEST"]["batch"](exe, folder, admission, 3)], 1)
    row, = batch["workload_studies"]
    assert row["workload_status"] == "incomplete" and row["reader_costs"]["all_reader_costs"]["terminal_processes"] == 0
    print("Interrupted before stdout. Two replies, one exit, original handle times, I/O, peak and publication verified.")
    conflicts(arm, base, extra, native, merged)


def read_exit(arm):
    return json.loads((arm / "progress.jsonl").read_bytes().splitlines()[2])["clr_reader"]["process"]


def conflicts(arm, base, extra, native, expected):
    path = arm / "progress.jsonl"
    raw = path.read_bytes()
    lines = raw.splitlines(keepends=True)
    args = [*base, *extra, *native]
    path.write_bytes(raw[:-1])
    run(args, 2, "progress prefix")
    # Only the selected prefix matters, even with a torn next event or untrusted later files.
    early = run([*base, "--progress", "2", sha256(b"".join(lines[:2])).hexdigest(), *native], 1)
    assert early["clr_arm_progress"]["clr_reader_exit"] is None
    path.write_bytes(raw + b"{")
    assert run(args, 1) == expected
    run([*base, *extra, *extra], 2, "repeated")
    for count in ("0", "5", "257", "18446744073709551616"):
        run([*base, "--progress", count, extra[-1]], 2, "failed")
    for reason in ("sequence", "sum", "reply", "times", "process", "publisher", "exit", "launch", "scan", "bool"):
        rows = list(map(json.loads, lines))
        sample, reader = rows[1], rows[2]["clr_reader"]
        if reason == "sequence":
            rows[1]["clr_progress_count"] = 1
        elif reason == "sum":
            sample["clr_call"]["sum"] = 40
            sample["clr_worker_reply"] = sample["clr_worker_reply"].replace("2 39 ", "2 40 ")
        elif reason == "reply":
            sample["clr_worker_reply"] = "2 40 1 1"
        elif reason == "times":
            sample["clr_call"]["begin_qpc"] = "1"
        elif reason == "process":
            reader["process"]["created_100ns"] = "1"
        elif reason == "publisher":
            reader["process"]["created_100ns"] = reader["launch"][1] = "1"
        elif reason == "exit":
            reader["exit_code"] = 1 - reader["exit_code"]
        elif reason == "launch":
            reader["qpc"][0] = str(int(reader["qpc"][0]) + 1)
        elif reason == "scan":
            q = int(reader["qpc"][0])
            t = int(rows[2]["reader_bounds"][0])
            sample["clr_call"].update(begin_qpc=str(q+1), end_qpc=str(q+4), begin_100ns=str(t+1), end_100ns=str(t+4))
            sample["clr_worker_reply"] = f"2 39 {q+2} {q+3}"
        else:
            rows[0]["clr_progress_count"] = True
        path.write_bytes(b"".join((json.dumps(r, separators=(",", ":")) + "\n").encode() for r in rows))
        run([*base, "--progress", "3", pin(path), *native], 2, "first scan" if reason == "scan" else "failed")
    path.write_bytes(raw)
    assert run(args, 1) == expected


def completed(exe, root):
    folder, checks, log, external, args = capture(exe, root, "normal")
    run([*args[:args.index("--checkpoint-log")], "--progress-log", log], 2, "requires")
    for bad in (checks, folder / "same", external / "unexpected"):
        invalid = args.copy()
        invalid[invalid.index(log)] = bad
        run(invalid, 2, "separate")
    assert not folder.exists() and not checks.exists() and not log.exists()
    ticket = run(args, 0)
    pins = receipts(folder, checks, 8)
    assert len(log.read_bytes().splitlines()) == 14
    for i, name in enumerate(("01-baseline", "01-observe", "02-observe", "02-baseline")):
        index = 2 * i + 1
        admission, arm = pins[index], folder / name
        observed = name.endswith("observe")
        extra = selection(arm, log, admission, 3 + int(observed))
        result = run(replay(exe, folder, admission, index, *extra, "--dispatch-timing"), 1)
        active, sealed = result["clr_arm_progress"], read(arm / "arm.json")
        assert active["clr_acknowledged_requests"] == 3 and active["clr_unconfirmed_requests"] == 0
        assert [r["clr_call"] for r in active["clr_replies"]] == sealed["requests"]
        assert result["clr_checkpoint_replay"]["sealed_clr_requests"] == 3 * i
        if observed:
            assert active["clr_reader_exit"]["qpc"] == sealed["clr_reader"]["qpc"]
            assert active["clr_reader_exit"]["reader_bounds"] == sealed["reader_bounds"]
        else:
            assert active["clr_reader_exit"] is None
    final = [*CLI, "replay-pairs", "--directory", folder, "--exe", exe, "--sha256", ticket["study_sha256"]]
    run([*final, *extra], 2, "worker-ready")
    run(replay(exe, folder, pins[8], 8, *extra), 2, "worker-ready")
    run(replay(exe, folder, pins[1], 1, *extra), 2, "progress prefix")
    profile = dict(worker_timing=True, native_witness=True)
    assert read(folder / "plan.json")["schema"] == "kn.hunt_clr_progress_plan.v1"
    final_report = run(final, 0)
    assert final_report["complete"] and final_report["clr_progress_recording"] == ticket["clr_progress_recording"] == profile
    # A CLR-only batch cannot establish coverage of the game and Defender families.
    batch = run([*BATCH, "--reader-costs", "--clr-pairs", folder, ticket["study_sha256"], exe], 1)
    assert not batch["complete"] and batch["workload_counts"]["clr"] == dict(requested=1, replayed=1, complete=1)
    row, = batch["workload_studies"]
    assert row["workload_status"] == "complete"
    assert row["workload_settings"]["clr_progress_recording"] == profile
    assert row["reader_costs"]["all_reader_costs"]["terminal_processes"] == 2
    for i, (file, argv) in enumerate(((log, [*args, "--help"]), (arm / "progress.jsonl", [*final, "--help"]),
                                     (arm / "progress.jsonl", [*BATCH, "--clr-checkpoint", folder]))):
        alias = root / f"alias-{i}"
        os.link(file, alias)
        before = pin(file)
        with alias.open("ab") as sink:
            proc = subprocess.run(argv, stdout=sink, stderr=sink, timeout=30)
        assert proc.returncode == 2 and pin(file) == before
    plan, first = folder / "plan.json", folder / "checkpoint-001.json"
    old_plan, old_first = plan.read_bytes(), first.read_bytes()
    original = read(plan)
    for item, reason in ((dict(profile, native_witness=1), "invalid CLR progress"), (None, "not registered")):
        changed = dict(original)
        if item is None:
            changed.pop("clr_progress_recording")
            changed["schema"] = "kn.hunt_clr_pairs_plan.v2"
        else:
            changed["clr_progress_recording"] = item
        plan.write_text(json.dumps(changed), encoding="utf-8")
        first.write_text(json.dumps(dict(json.loads(old_first), plan_sha256=pin(plan))), encoding="utf-8")
        run(replay(exe, folder, pin(first), 1, *extra), 2, reason)
    plan.write_bytes(old_plan)
    first.write_bytes(old_first)
    assert run(final, 0) == final_report
    print("Completed control. All 14 prefixes hashed, 12 replies and two exit intervals match the sealed studies.")


def failed(exe, root):
    folder, checks, log, _, args = capture(exe, root, "failure")
    run(instrument(args, "failure"), 2, "interrupted progress receipt")
    admission = receipts(folder, checks, 1)[1]
    first, partial = log.read_bytes().splitlines()
    assert partial == b"{" and not (folder / "checkpoint-002.json").exists()
    assert not (folder / "01-baseline" / "arm.json").exists() and not (folder / "study.json").exists()
    prior = run(replay(exe, folder, admission, 1, "--progress", "1", json.loads(first)["clr_progress_sha256"]), 1)
    assert prior["clr_arm_progress"]["clr_acknowledged_requests"] == 1
    print("Torn second receipt blocked sealing. First baseline reply still verifies.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    exe = parser.parse_args().exe.resolve()
    with tempfile.TemporaryDirectory() as tmp:
        stopped(exe, Path(tmp), "reply")
        stopped(exe, Path(tmp), "exit")
        failed(exe, Path(tmp))
        completed(exe, Path(tmp))
