"""Compare live KnLiveDbg hunt findings and process-hours with independent Windows handles."""
import argparse
from contextlib import ExitStack, contextmanager
from copy import deepcopy
import ctypes
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
REPLAY = [sys.executable, "-I", "-B", HERE / "replay-hunt-process-burden.py"]
kernel = ctypes.WinDLL("kernel32", use_last_error=True)
kernel.GetProcessTimes.argtypes = [w.HANDLE] + [ctypes.POINTER(w.FILETIME)] * 4
kernel.QueryFullProcessImageNameW.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, ctypes.POINTER(w.DWORD)]
clock = ctypes.WinDLL("api-ms-win-core-realtime-l1-1-1").QueryUnbiasedInterruptTimePrecise
clock.argtypes, clock.restype = [ctypes.POINTER(ctypes.c_ulonglong)], None
HOUR = 36_000_000_000


def now():
    value = ctypes.c_ulonglong()
    clock(ctypes.byref(value))
    return value.value


def identity(proc):
    times = [w.FILETIME() for _ in range(4)]
    assert kernel.GetProcessTimes(int(proc._handle), *(ctypes.byref(f) for f in times))
    return [str(proc.pid), str((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)]


def image_name(proc):
    buf, size = ctypes.create_unicode_buffer(32768), w.DWORD(32768)
    assert kernel.QueryFullProcessImageNameW(int(proc._handle), 0, buf, ctypes.byref(size))
    return buf.value


@contextmanager
def child(image=None):
    if image:
        # The positive control uses an unchanged inbox image and its original filename.
        # A suspended process has a real generation and image path before its entry point runs.
        proc = subprocess.Popen([image], creationflags=0x4 | subprocess.CREATE_NO_WINDOW,
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        proc = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import sys; print('ready',flush=True); sys.stdin.readline()"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if not image:
            assert proc.stdout.readline().strip() == b"ready"
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(15)
        for pipe in (proc.stdin, proc.stdout, proc.stderr):
            if pipe:
                pipe.close()
        proc._handle.Close()


def run(args, expected):
    p = subprocess.run(args, capture_output=True, timeout=120)
    assert p.returncode == expected, (expected, p.returncode, p.stderr[:250])
    if expected == 2:
        assert not p.stdout and b"Traceback" not in p.stderr
        return
    assert not p.stderr
    return json.loads(p.stdout)


def replay(path, obj, expected):
    raw = json.dumps(obj, ensure_ascii=True).encode("ascii")
    path.write_bytes(raw)
    return run([*REPLAY, path, "--sha256", hashlib.sha256(raw).hexdigest()], expected)


def trial(exe, tmp):
    system = Path(os.environ["SystemRoot"]) / "System32" / "RuntimeBroker.exe"
    copy = tmp / system.name
    shutil.copyfile(system, copy)
    assert hashlib.sha256(copy.read_bytes()).digest() == hashlib.sha256(system.read_bytes()).digest()
    file = tmp / "source.json"
    cli = [exe, "--hunt-process-burden"]
    with ExitStack() as stack:
        a, b, original, worker = [stack.enter_context(child(path)) for path in (copy, copy, system, None)]
        procs = [a, b, original, worker]
        selected = [part for proc in procs for part in identity(proc)]
        start = now()
        rec = run([*cli, "3", "150", *selected], 0)
        stop = now()
        lo, hi = int(rec["begin_100ns"]), int(rec["end_100ns"])
        assert start <= lo < hi <= stop and hi - lo >= 3000000
        ticks = len(procs) * (hi - lo)
        assert rec["observed_process_hours"] == dict(numerator=str(ticks), denominator=str(HOUR), value=ticks / HOUR)
        assert rec["incidents_per_observed_process_hour"]["value"] == 2 * HOUR / ticks
        assert rec["linked_investigations"] == 2 and rec["linked_finding_rows"] == 12 and rec["unbound_finding_rows"] == 0
        for batch in rec["rounds"]:
            for proc, view in zip(procs, batch["targets"]):
                assert proc.poll() is None and view["pid"] == proc.pid and os.path.samefile(view["image_path"], image_name(proc))
                rows = [batch["findings"][r["index"]] for r in view["finding_rows"]]
                if proc in (a, b):
                    assert len(rows) == len({r["title"] for r in rows}) == 2
                    assert all(r["pid"] == proc.pid and r["class"] == "process_masquerade" and
                               r["evidence"]["process_create_time"] == identity(proc)[1] for r in rows)
                else:
                    assert not rows
        assert replay(file, rec, 0)["linked_investigations"] == 2
        negative = run([*cli, "2", "120", *identity(original), *identity(worker)], 0)
        assert replay(file, negative, 0)["incidents_per_observed_process_hour"]["value"] == 0
        stale = run([*cli, "1", "0", str(a.pid), str(int(identity(a)[1]) + 1), *identity(worker)], 1)
        assert stale["targets"][0]["opening"] == "generation_unconfirmed" and stale["targets"][1]["observed_process_hours"]
        assert replay(file, stale, 1)["observed_process_hours"] is None
        for args in (["65", "1", *identity(a)], ["1", "0", *identity(a), *identity(a)],
                     ["1", "0", str(a.pid), "18446744073709551616"], ["1", "0", "+8", "100"]):
            run([*cli, *args], 2)
        destination = tmp / "owned-trial.json"
        flags = [*cli, "2", "1500", *identity(worker), "--notify-round", "--output", destination]
        with subprocess.Popen(flags, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as interrupted:
            assert interrupted.stderr.readline().strip() == b"hunt-burden-round 1"
            interrupted.kill()
            interrupted.communicate(timeout=15)
        assert not destination.exists()
        with ExitStack() as writers:
            racers = [writers.enter_context(subprocess.Popen(flags, stdout=subprocess.PIPE, stderr=subprocess.PIPE)) for _ in range(2)]
            for racer in racers:
                assert racer.stderr.readline().strip() == b"hunt-burden-round 1"
            answers = [p.communicate(timeout=20) for p in racers]
            assert sorted(p.returncode for p in racers) == [0, 2]
            winner = next(i for i, p in enumerate(racers) if p.returncode == 0)
            assert not answers[1-winner][0]
            receipt = json.loads(answers[winner][0])
        digest = hashlib.sha256(destination.read_bytes()).hexdigest()
        assert receipt["source_sha256"] == digest and run([*REPLAY, destination, "--sha256", digest], 0)["complete"]
        run(flags, 2)
        assert hashlib.sha256(destination.read_bytes()).hexdigest() == digest
        with subprocess.Popen([*cli, "2", "1500", *identity(a), *identity(worker), "--notify-round"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
            assert observer.stderr.readline().strip() == b"hunt-burden-round 1"
            a.kill()
            a.wait(10)
            exited = now()
            data, err = observer.communicate(timeout=30)
            assert observer.returncode == 1 and err.strip() == b"hunt-burden-round 2"
            partial = json.loads(data)
            assert int(partial["rounds"][0]["before_fence_100ns"]) <= exited <= int(partial["rounds"][1]["before_fence_100ns"])
            assert partial["linked_finding_rows"] == 2 and partial["targets"][0]["closing"] == "exited"
            assert int(partial["targets"][0]["verified_minimum_100ns"]) > 0 and partial["targets"][0]["observed_process_hours"] is None
            assert partial["targets"][1]["observed_process_hours"] and replay(file, partial, 1)["incidents_per_observed_process_hour"] is None
    print("Four overlapping generations: 12 original hunt rows, two investigations, two observed zero targets; "
          "independent process handles and the awake clock agreed.", flush=True)

    for field in ("linked_investigations", "linked_finding_rows", "observed_process_hours", "complete"):
        changed = deepcopy(rec)
        changed[field] = False
        replay(file, changed, 2)
    for edit in ("omit", "generation", "index", "source-path", "closing", "interval", "live-after-exit"):
        changed = deepcopy(rec)
        batch = changed["rounds"][0]
        if edit == "omit": batch["findings"].pop(0)
        if edit == "generation": batch["findings"][0]["evidence"]["process_create_time"] = "0"
        if edit == "index": batch["targets"][0]["finding_rows"][0]["index"] += 1
        if edit == "source-path": batch["targets"][0]["image_path"] += ".other"
        if edit == "closing": changed["targets"][0]["closing"] = "exited"
        if edit == "interval": changed["end_100ns"] = str(int(changed["end_100ns"]) + 1)
        if edit == "live-after-exit": changed["rounds"][1]["targets"][0]["fence"] = "exited"
        replay(file, changed, 2)
    replay(file, rec, 0)
    before = file.read_bytes()
    alias = tmp / "input-alias"
    os.link(file, alias)
    with alias.open("ab") as sink:
        q = subprocess.run([*REPLAY, file, "--bad-option"], stderr=sink, stdout=subprocess.PIPE, timeout=15)
    assert q.returncode == 2 and not q.stdout and file.read_bytes() == before
    print("Exit after a witnessed round, wrong generation, missing and altered originals, and output aliases verified.", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    exe = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        trial(exe, Path(tmp))
        control = run([exe, "--self-test", "hunt-process-burden"], 0)
        assert control["mode"] == "self_test"
        source = Path(tmp) / "full-control.json"
        summary = replay(source, control, 0)
        assert summary["linked_investigations"] == 2 and summary["linked_finding_rows"] == 3
        changed = deepcopy(control)
        changed["processes"][0]["hunt_observation_identity"]["creation_filetime"] = "0"
        replay(source, changed, 2)
        changed = deepcopy(control)
        changed["findings"][0]["hunt_observation_identity"]["boot_id"] = "other"
        replay(source, changed, 2)
    print("Full hunt reduction checked distinct classes, repeated pages, foreign findings, generation conflicts and a failed inventory.")
