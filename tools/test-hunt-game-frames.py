"""Exercise the paced game capture, replay, recovery and input-preservation commands."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", HERE / "measure-hunt-game-frames.py"]


def command(args, *codes):
    child = subprocess.run([*CLI, *args], capture_output=True, timeout=960)
    assert child.returncode in codes, (child.returncode, child.stderr[:600], child.stdout[:600])
    if child.returncode == 2:
        assert not child.stdout
        return child.stderr
    assert not child.stderr, child.stderr[:600]
    return json.loads(child.stdout)


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def retained(directory, argv, path):
    if directory.drive.lower() != path.drive.lower():
        with tempfile.TemporaryDirectory(dir=path.parent) as local:
            return retained(Path(local), argv, path)
    alias = directory / "alias.bin"
    os.link(path, alias)
    try:
        original = sha(path)
        for stream in ("stdout", "stderr"):
            with alias.open("r+b") as sink:
                child = subprocess.run([*CLI, *argv, "--help"], timeout=20, **{stream: sink})
                assert child.returncode == 2 and sink.tell() == 0
        assert sha(path) == original
    finally:
        alias.unlink()


def interrupted(args, directory, *, orphan):
    helpers = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    kernel, live = helpers["kernel"], helpers["TEST"]["live_child_of"]
    with subprocess.Popen([*CLI, "capture", *args, "--directory", directory, "--pairs", "1", "--pause-ms", "10000"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as collector:
        game = reader = worker = None
        try:
            deadline = time.monotonic() + (45 if orphan else 360)
            while collector.poll() is None and time.monotonic() < deadline:
                for engine in directory.glob("*/crispy-doom.exe"):
                    # The first arm may be idle. Acquire the game handle only for the work being interrupted.
                    if orphan or (reader := live(collector.pid, args[1])):
                        game = live(collector.pid, engine)
                        break
                if game:
                    break
                if reader:
                    kernel.CloseHandle(reader)
                    reader = None
                time.sleep(.05)
            assert game and kernel.WaitForSingleObject(game, 0) == 258
            if reader:
                assert kernel.WaitForSingleObject(reader, 0) == 258
            ticket = ["recover", "--directory", directory, "--plan-sha256", sha(directory / "plan.json")]
            assert b"collector is live" in command(ticket, 2)
            plan = json.loads((directory / "plan.json").read_bytes())
            session_type = runpy.run_path(str(CLI[-1]))["GraphicsSession"]
            active = [session_type(directory, plan["run"], p.name) for p in directory.iterdir()
                      if p.name.endswith(("-idle", "-observe"))]
            session, = [s for s in active if s.owned_handle()[0] == 0]
            if orphan:
                worker = live(collector.pid, Path(sys.executable))
                assert worker and kernel.WaitForSingleObject(worker, 0) == 258
                os.kill(kernel.GetProcessId(worker), signal.SIGTERM)
                assert kernel.WaitForSingleObject(worker, 5000) == 0
            collector.kill()
            collector.wait(15)
            assert all(kernel.WaitForSingleObject(h, 5000) == 0 for h in (game, reader) if h)
            assert not (directory / "study.json").exists()
            if orphan:
                assert session.owned_handle()[0] == 0
            else:
                deadline = time.monotonic() + 20
                while session.owned_handle()[0] != 4201 and time.monotonic() < deadline:
                    time.sleep(.05)
                assert session.owned_handle()[0] == 4201
            for _ in range(2):
                assert command(ticket, 0)["complete"]
                assert session.owned_handle()[0] == 4201
        finally:
            if collector.poll() is None:
                collector.kill()
            for h in (game, reader, worker):
                if h:
                    kernel.CloseHandle(h)


def exercise(opts, root):
    source = ["--source-reader", opts.source_reader, "--presentmon", opts.presentmon]
    capture = ["--exe", opts.exe, "--assets", opts.assets, *source]
    directory = root / "paired"
    ticket = command(["capture", *capture, "--directory", directory, "--pairs", "2"], 0)
    replay = ["replay", *source, "--directory", directory, "--sha256", ticket["study_sha256"]]
    assert ticket["study_sha256"] == sha(directory / "study.json")
    report = command(replay, 0, 1)
    assert report["registered_pairs"] == 2 and report["registered_gametics_per_arm"] == 5444
    print(json.dumps(dict(registered_pairs=2, matched_submission_pairs=report["matched_submission_pairs"],
                          matched_display_sync_pairs=report["matched_display_sync_pairs"],
                          paired_deltas_ms=report["median_paired_deltas"])), flush=True)
    for arm in report["arms"]:
        print(json.dumps({k: arm[k] for k in ("pair", "arm", "reason", "backend", "game_seconds", "render_seconds",
                                              "submission", "display_sync", "hunt")}), flush=True)
        if arm["graphics"]:
            print("Original-only calls", arm["graphics"]["source_calls_without_submission"],
                  "display-only rows", arm["graphics"]["display_rows_without_submission"],
                  [{k: s[k] for k in ("submitted", "verified", "unmatched", "inconsistent_intervals", "display_states")}
                   for s in arm["graphics"]["streams"]], flush=True)
    assert [a["arm"] for a in report["arms"][:2]] == [a["arm"] for a in reversed(report["arms"][2:])]
    first = directory / ("01-" + report["arms"][0]["arm"])
    for path in (directory / "study.json", first / "arm.json"):
        retained(root, replay, path)
    for flag, executable in (("--presentmon", opts.presentmon), ("--source-reader", opts.source_reader)):
        copy = root / (flag[2:] + ".exe")
        shutil.copyfile(executable, copy)
        arguments = list(replay)
        arguments[arguments.index(flag)+1] = copy
        retained(root, arguments, copy)
    assert command(replay, 0, 1) == report
    assert b"digest mismatch" in command([*replay[:-1], "0"*64], 2)
    recovery = ["recover", "--directory", directory, "--plan-sha256", ticket["plan_sha256"]]
    assert command(recovery, 0)["complete"]
    if not report["submission_complete"]:
        assert opts.expect_denied and not report["matched_submission_pairs"] and not report["matched_display_sync_pairs"]
        assert all(r["state"] == "unavailable" and r["admission"]["start"] == 5 for r in report["arms"])
        print("Four registered slots retained after access denial", flush=True)
        return
    assert not opts.expect_denied and report["matched_submission_pairs"] == 2
    for arm in report["arms"]:
        assert arm["backend"] == "direct3d11"
        assert arm["render_seconds"] > 0 and arm["game_seconds"] > arm["render_seconds"]
        assert arm["submission"]["samples"] >= 2
        stream, = arm["graphics"]["streams"]
        assert stream["submitted"] == stream["verified"] == arm["submission"]["samples"] + 1
        assert sum(stream["display_states"].values()) == stream["verified"]
        if arm["arm"] == "observe":
            assert arm["hunt"]["complete"] and arm["hunt"]["rounds"] == 3
    trace = first / "frames.etl"
    retained(root, replay, trace)
    with trace.open("r+b") as stream:
        original = stream.read(1)
        stream.seek(0)
        stream.write(bytes([original[0] ^ 1]))
    try:
        assert b"original ETL changed" in command(replay, 2)
    finally:
        with trace.open("r+b") as stream:
            stream.write(original)
    assert command(replay, int(not report["complete"])) == report
    for label, options in (("deadline", ["--timeout-ms", "75"]),
                           ("late", ["--renderer", "dummy", "--window-ms", "250"])):
        path = root / label
        t = command(["capture", *capture, "--directory", path, "--pairs", "1", *options], 0)
        incomplete = command(["replay", *source, "--directory", path, "--sha256", t["study_sha256"]], 1)
        assert not incomplete["submission_complete"] and not incomplete["matched_display_sync_pairs"]
        baseline, observed = sorted(incomplete["arms"], key=lambda a: a["arm"])
        if label == "deadline":
            assert all(a["state"] == "timed_out" and a["hunt"] is None for a in incomplete["arms"])
        else:
            assert baseline["reason"] == "submission_unavailable" and not baseline["graphics"]["streams"]
            assert observed["reason"] == "reader_outside_window_or_incomplete" and observed["hunt"]["rounds"] == 3
            assert baseline["backend"] == observed["backend"] == "software"
    interrupted(capture, root / "interrupted", orphan=False)
    interrupted(capture, root / "orphan", orphan=True)
    print("Verified two counterbalanced pairs, late reader, deadline, interrupted actors and orphan session recovery", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "assets", "source-reader", "presentmon"):
        parser.add_argument("--" + name, required=True, type=lambda s: Path(s).resolve(strict=True))
    parser.add_argument("--expect-denied", action="store_true", help="require all four sessions to return access denied")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        exercise(args, Path(temp))


if __name__ == "__main__":
    main()
