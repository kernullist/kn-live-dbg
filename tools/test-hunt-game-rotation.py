"""Exercise the Windows game rotation collector on two crossed pairs and reopen its original evidence."""
import argparse
from contextlib import ExitStack
import ctypes
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import time
import uuid


HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", HERE / "measure-hunt-game-rotation.py"]


def command(args, *codes):
    proc = subprocess.run([*CLI, *args], capture_output=True, timeout=3100)
    assert proc.returncode in codes, (proc.returncode, proc.stderr[:800], proc.stdout[:400])
    if proc.returncode == 2:
        assert not proc.stdout
        return proc.stderr
    result = json.loads(proc.stdout)
    if args[0] == "capture":
        emitted = proc.stderr.decode()
        if "--checkpoint-log" in args:
            assert not emitted
            emitted = Path(args[args.index("--checkpoint-log")+1]).read_text(encoding="ascii")
        assert emitted.splitlines() == [f"game-rotation-checkpoint {i} {result['plan_sha256']} {pin}"
                                        for i, pin in enumerate(result["checkpoints"])]
    else:
        assert not proc.stderr, proc.stderr[:600]
    return result


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def wait_for(test, seconds, reason):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        value = test()
        if value:
            return value
        time.sleep(.04)
    raise AssertionError(reason)


def stop_owned(kernel, handle, code):
    # Reopen this known child for termination and verify that both handles still identify the live generation.
    pid = kernel.GetProcessId(handle)
    terminate = kernel.TerminateProcess
    terminate.argtypes, terminate.restype = [w.HANDLE, w.UINT], w.BOOL
    second = kernel.OpenProcess(0x101001, False, pid)
    assert second
    try:
        def birth(h):
            times = (w.FILETIME * 4)()
            assert kernel.GetProcessTimes(h, *(ctypes.byref(t) for t in times))
            return times[0].dwLowDateTime, times[0].dwHighDateTime
        assert birth(handle) == birth(second) and kernel.WaitForSingleObject(handle, 0) == 258
        assert terminate(second, code) and kernel.WaitForSingleObject(handle, 5000) == 0
    finally:
        kernel.CloseHandle(second)


def child_handle(helpers, guard, collector, executable):
    handle = helpers["TEST"]["live_child_of"](collector.pid, executable)
    if handle:
        guard.callback(helpers["kernel"].CloseHandle, handle)
    return handle


def engine_handle(helpers, guard, collector, directory):
    for engine in directory.glob("*/crispy-doom.exe"):
        if handle := child_handle(helpers, guard, collector, engine):
            return handle


def receipt_lines(path):
    return [line.split() for line in path.read_text().splitlines()
            if re.fullmatch(r"game-rotation-checkpoint \d+ [0-9a-f]{64} [0-9a-f]{64}", line)]


def interrupted(root, args, helpers):
    directory, receipts = root/"interrupted", root/"interrupt-receipts.txt"
    kernel = helpers["kernel"]
    with ExitStack() as guard, receipts.open("xb") as err:
        with subprocess.Popen([*CLI, "capture", *args, "--directory", directory, "--renderer", "dummy", "--pairs", "1",
                               "--timeout-ms", "10000"], stdout=subprocess.PIPE, stderr=err) as collector:
            try:
                zero = wait_for(lambda: receipt_lines(receipts), 30, "initial checkpoint missing")[0]
                first = wait_for(lambda: engine_handle(helpers, guard, collector, directory), 8, "first game absent")
                wait_for(lambda: any(b"Created renderer:" in p.read_bytes() for p in directory.glob("*/game.stderr.log")),
                         8, "actual renderer unavailable")
                stop_owned(kernel, first, 413)
                lines = wait_for(lambda: (v if len(v := receipt_lines(receipts)) > 1 else None), 8, "early exit not sealed")
                assert lines[1][1:3] == ["1", zero[2]]
                second = wait_for(lambda: engine_handle(helpers, guard, collector, directory), 8, "second game absent")
                recovery = ["recover", "--directory", directory, "--plan-sha256", zero[2]]
                assert b"collector is live" in command(recovery, 2)
                collector.kill()
                collector.wait(10)
                assert kernel.WaitForSingleObject(second, 5000) == 0
                assert not (directory/"study.json").exists() and not (directory/"checkpoint-002.json").exists()
                assert digest(directory/"checkpoint-001.json") == lines[1][3] and digest(directory/"plan.json") == zero[2]
                report = command(["replay", "--directory", directory, "--checkpoint", "1", "--sha256", lines[1][3]], 1)
                previous, unknown = report["arms"]
                assert previous["reason"] == "early_exit" and previous["exit_code"] == 413
                assert unknown["reason"] == "outside_checkpoint" and not report["matched_pairs"]
                assert command(recovery, 0) == command(recovery, 0)
            finally:
                if collector.poll() is None:
                    collector.kill()
    print("Reopened the original live checkpoint after an early game exit and collector interruption", flush=True)


def lost_worker(root, args, graphics, helpers):
    directory = root/"worker-lost"
    session_type = runpy.run_path(str(CLI[-1]))["GraphicsSession"]
    kernel = helpers["kernel"]
    control = root/"99-idle-m001"
    control.mkdir()
    other = session_type(root, uuid.uuid4().hex, control.name)
    assert other.start(min_buffers=16, max_buffers=64) == 0
    try:
        with ExitStack() as guard, (root/"worker-receipts.txt").open("xb") as err:
            with subprocess.Popen([*CLI, "capture", *args, *graphics, "--directory", directory, "--pairs", "1",
                                   "--timeout-ms", "65000", "--rounds", "64", "--pause-ms", "10000", "--window-ms", "5000"],
                                  stdout=subprocess.PIPE, stderr=err) as collector:
                try:
                    plan = wait_for(lambda: read(directory/"plan.json") if (directory/"plan.json").exists() else None,
                                    30, "graphics registration missing")
                    def running():
                        slot = "01-observe-m001"
                        if (directory/slot).is_dir():
                            session = session_type(directory, plan["run"], slot)
                            if session.owned_handle()[0] == 0:
                                return session
                    session = wait_for(running, 100, "observed map graphics session missing")
                    game = wait_for(lambda: engine_handle(helpers, guard, collector, directory), 5, "game missing")
                    reader = wait_for(lambda: child_handle(helpers, guard, collector, args[1]), 5, "native reader missing")
                    worker = child_handle(helpers, guard, collector, Path(sys.executable))
                    assert worker and all(kernel.WaitForSingleObject(h, 0) == 258 for h in (game, reader))
                    stop_owned(kernel, worker, 414)
                    out, _ = collector.communicate(timeout=20)
                    assert collector.returncode == 2 and not out and not (directory/"study.json").exists()
                    assert all(kernel.WaitForSingleObject(h, 5000) == 0 for h in (game, reader))
                    assert session.owned_handle()[0] == 0
                    recovery = ["recover", "--directory", directory, "--plan-sha256", digest(directory/"plan.json")]
                    for _ in range(2):
                        result = command(recovery, 0)
                        assert result["complete"] and all(s["win32"] == 4201 for s in result["sessions"])
                        assert session.owned_handle()[0] == 4201 and other.owned_handle()[0] == 0
                finally:
                    if collector.poll() is None:
                        collector.kill()
                    if (directory/"plan.json").exists():
                        collector.wait(10)
                        command(["recover", "--directory", directory, "--plan-sha256", digest(directory/"plan.json")], 0)
    finally:
        assert other.stop(other.handle.value)["final_query_win32"] == 4201
    print("Recovered the orphaned map session twice while a separately owned session stayed live", flush=True)


def controls(opts, root):
    args = ["--exe", opts.exe, "--assets", opts.assets]
    graphics = ["--source-reader", opts.source_reader, "--presentmon", opts.presentmon]
    journal = root/"deadline receipts.txt"
    for name, options in (("deadline", ["--timeout-ms", "75", "--checkpoint-log", journal]),
                          ("unfinished", ["--timeout-ms", "26000", "--rounds", "64", "--pause-ms", "1000",
                                          "--window-ms", "500", *graphics])):
        directory = root/name
        ticket = command(["capture", *args, "--directory", directory, "--pairs", "1", "--renderer", "dummy", *options], 0)
        replay_graphics = graphics if name == "unfinished" else []
        report = command(["replay", *replay_graphics, "--directory", directory, "--sha256", ticket["study_sha256"]], 1)
        assert not report["matched_pairs"] and not report["matched_submission_intervals"]
        for arm in report["arms"]:
            assert arm["reason"] == "deadline" and not arm["qualified"]
            if name == "deadline":
                assert not arm["observed_maps"] and arm["pending_interval"] is arm["hunt"] is None
            else:
                assert arm["observed_maps"] == ["MAP03"] and not arm["intervals"]
                frame = arm["pending_interval"]["frames"]
                assert frame["submission"] is frame["display_sync"] is None
                if opts.expect_denied:
                    assert frame["reason"] == "graphics_unavailable" and frame["start_win32"] == 5
                else:
                    assert frame["reason"] == "map_end_unwitnessed", frame
                if arm["arm"] == "observe":
                    row = read(directory/"01-observe"/"arm.json")
                    assert row["reader"]["state"] == "timed_out" and arm["reader_cost"] and arm["hunt"] is None
    before = digest(journal)
    collision = root/"collision"
    assert command(["capture", *args, "--directory", collision, "--checkpoint-log", journal], 2)
    assert digest(journal) == before and not collision.exists()
    assert command(["capture", *args, "--directory", collision, "--checkpoint-log", collision/"study.json"], 2)
    assert not collision.exists()
    helpers = runpy.run_path(str(HERE/"test-hunt-observation-recovery.py"))
    interrupted(root, args, helpers)
    if not opts.expect_denied:
        lost_worker(root, args, graphics, helpers)
    print("Verified deadlines, incomplete maps, live reader timeout and session results", flush=True)


def originals(directory, report):
    plan = read(directory / "plan.json")
    hz = int(plan["qpc_hz"])
    expected = ["MAP03", "MAP10", "MAP22", "MAP23"]
    maps = [expected[n % 4] for n in range(plan["intervals"]+1)]
    for arm in report["arms"]:
        folder = directory / f"{arm['pair']:02}-{arm['arm']}"
        raw = read(folder/"arm.json")
        marks = raw["marks"]
        stderr = (folder/"game.stderr.log").read_bytes()
        lines = list(re.finditer(rb"(?m)^P_SetupLevel: (MAP[0-9]+) \(freedoom2\.wad\) [^\r\n]+\r?\n", stderr))
        assert [m[1].decode() for m in lines] == arm["observed_maps"] == maps
        assert raw["exit_code"] == 0x4b4e7101 and raw["stop"]["win32"] == 0 and raw["stop"]["live"]
        for line, mark in zip(lines, marks, strict=True):
            assert mark["previous_bytes"] < line.end() <= mark["bytes"]
            assert mark["process"]["pid"] == raw["game"]["pid"]
            assert mark["process"]["created_100ns"] == raw["game"]["created_100ns"]
        native = read(folder/"hunt.json") if arm["arm"] == "observe" else None
        if native:
            assert native["boot_id"] == plan["boot_id"]
            target, = native["targets"]
            assert (target["pid"], target["creation_filetime"]) == (raw["game"]["pid"], raw["game"]["created_100ns"])
        for i, segment in enumerate(arm["intervals"]):
            a, b = marks[i:i+2]
            assert segment["ordinal"] == i+1 and [segment["first"], segment["next"]] == maps[i:i+2]
            bounds = [(int(b["lower"])-int(a["upper"]))*10**9//hz,
                      -(-(int(b["upper"])-int(a["lower"]))*10**9//hz)]
            assert segment["elapsed_ns"] == bounds and 0 < bounds[0] <= bounds[1]
            for key in ("user_100ns", "kernel_100ns"):
                assert segment["game_cost"][key] == int(b["process"][key])-int(a["process"][key])
            if native:
                rounds = [v["qpc_window"] for v in native["rounds"]]
                assert segment["rounds"] == sum(int(a["upper"]) <= int(v["begin"][0]) <= int(v["end"][1])
                                                <= int(b["lower"]) for v in rounds)
                assert segment["rounds"] > 0
            if plan["window_ms"]:
                frames = segment["frames"]
                assert frames["submission"] and frames["reason"] == "verified", (arm["arm"], i, frames["reason"])
                stream, = frames["graphics"]["streams"]
                assert stream["submitted"] == stream["verified"] == frames["submission"]["samples"]+1
                if native:
                    window = raw["samples"][i]["marks"]
                    begin = int(window["open"]["after"])
                    end = begin + (hz*plan["window_ms"]+999)//1000
                    assert frames["native_rounds"] == sum(begin <= int(v["begin"][0]) <= int(v["end"][1]) <= end
                                                          for v in rounds)
                    assert frames["native_rounds"] > 0
        summary = dict(pair=arm["pair"], arm=arm["arm"], backend=arm["backend"], elapsed_ns=arm["elapsed_ns"],
                       rounds=[x["rounds"] for x in arm["intervals"]], unassigned_rounds=arm["unassigned_rounds"])
        if plan["window_ms"]:
            summary["frames"] = [{k: s["frames"][k] for k in ("submission", "display_sync", "native_rounds")}
                                 for s in arm["intervals"]]
        print(json.dumps(summary), flush=True)


def evidence_controls(directory, ticket, report, graphics):
    """Change only private copies. Check both byte pins and contradictions inside a resealed arm."""
    index = next(i for i, r in enumerate(report["arms"], 1) if r["arm"] == "observe")
    path = "01-observe"
    with tempfile.TemporaryDirectory(dir=directory.parent) as temp:
        shadow = Path(temp)
        manifest_name = f"checkpoint-{index:03}.json"
        manifest = read(directory/manifest_name)
        for source in [directory/"plan.json", *directory.glob("demo*.lmp")]:
            os.link(source, shadow/source.name)
        for arm in report["arms"][:index]:
            name = f"{arm['pair']:02}-{arm['arm']}"
            for folder in (directory/name, *directory.glob(name+"-m*")):
                (shadow/folder.name).mkdir()
                for source in folder.iterdir():
                    if folder.name != path or source.name != "arm.json":
                        os.link(source, shadow/folder.name/source.name)
        raw = read(directory/path/"arm.json")
        def replay_change(row, *codes):
            changed = shadow/path/"arm.json"
            changed.write_text(json.dumps(row), encoding="utf-8")
            manifest["arms"][-1] = digest(changed)
            (shadow/manifest_name).write_text(json.dumps(manifest), encoding="utf-8")
            return command(["replay", *graphics, "--directory", shadow, "--checkpoint", str(index),
                            "--sha256", digest(shadow/manifest_name)], *codes)
        original = replay_change(raw, 1)
        assert original["arms"][:index] == report["arms"][:index]
        row = read(directory/path/"arm.json")
        row["exit_code"] = 0
        assert b"exit does not confirm" in replay_change(row, 2)
        row = read(directory/path/"arm.json")
        row["marks"][1]["process"]["created_100ns"] = str(int(row["game"]["created_100ns"])+1)
        assert b"different or exited game" in replay_change(row, 2)
        row = read(directory/path/"arm.json")
        row["marks"][1]["lower"] = row["marks"][0]["upper"]
        row["marks"][1]["previous_bytes"] = row["marks"][0]["bytes"]
        uncertain = replay_change(row, 1)["arms"][index-1]
        assert uncertain["reason"] == "incomplete_rotation_hunt" and uncertain["intervals"][0]["rounds"] == 0
        if graphics:
            assert uncertain["intervals"][0]["frames"]["reason"] == "window_outside_map_interval"
        row = read(directory/path/"arm.json")
        row["marks"][0]["process"]["io"] = None
        partial = replay_change(row, 1)["arms"][index-1]
        assert partial["qualified"] and partial["game_cost"]["read_bytes"] is None
        assert partial["reader_cost"] == report["arms"][index-1]["reader_cost"]
        # The native reader can open the target but fail enrollment when the OS supplies no boot identity.
        source = read(directory/path/"hunt.json")
        receipt = read(directory/path/"receipt.json")
        def replace_hunt(test_source, complete):
            row = read(directory/path/"arm.json")
            test_receipt = dict(receipt, complete=complete, publication=receipt["publication"].copy())
            for name, document in (("hunt.json", test_source), ("receipt.json", test_receipt)):
                dest = shadow/path/name
                dest.unlink()
                dest.write_text(json.dumps(document), encoding="utf-8")
                row["logs"][name] = digest(dest)
                if name == "hunt.json":
                    test_receipt["source_sha256"] = test_receipt["publication"]["source_sha256"] = digest(dest)
            row["reader"]["exit_code"] = int(not complete)
            return row
        missing = dict(source, boot_id="", rounds=[], capture_failure="target_enrollment_incomplete", complete=False,
                       observed_process_hours=None, incidents_per_observed_process_hour=None, linked_finding_rows=0,
                       unbound_finding_rows=0, linked_investigations=0)
        missing["targets"] = [dict(target, observed_rounds=0, verified_minimum_100ns="0", finding_rows_by_class={},
                                   observed_process_hours=None) for target in source["targets"]]
        unenrolled = replay_change(replace_hunt(missing, False), 1)["arms"][index-1]
        assert unenrolled["reason"] == "incomplete_rotation_hunt" and unenrolled["hunt"]["identity_error"] == "boot_unavailable"
        assert unenrolled["hunt"]["capture_failure"] == "target_enrollment_incomplete" and not unenrolled["hunt"]["rounds"]
        changed_boot = ("1" if source["boot_id"][0] == "0" else "0") + source["boot_id"][1:]
        assert replay_change(replace_hunt(dict(source, boot_id=changed_boot), True), 2)
        for name in ("hunt.json", "receipt.json"):
            (shadow/path/name).unlink()
            os.link(directory/path/name, shadow/path/name)
        for name in ("demo3.lmp", path+"/game.stderr.log", *([path+"-m001/frames.etl"] if graphics else [])):
            source = shadow/name
            source.unlink()  # Remove this test's link before creating its independent replacement.
            source.write_bytes(b"changed")
            try:
                message = replay_change(raw, 2)
                assert b"digest mismatch" in message or b"ETL changed" in message, message
            finally:
                source.unlink()
                os.link(directory/name, source)
        for name in ("plan.json", manifest_name, path+"/arm.json", "demo3.lmp",
                     *([path+"-m001/frames.etl"] if graphics else [])):
            alias = shadow/"sink.bin"
            os.link(shadow/name, alias)
            try:
                for output in ("stdout", "stderr"):
                    with alias.open("r+b") as sink:
                        child = subprocess.run([*CLI, "replay", "--directory", shadow, "--help"],
                                               timeout=15, **{output:sink})
                        assert child.returncode == 2 and sink.tell() == 0
            finally:
                alias.unlink()
        assert replay_change(raw, 1) == original
        assert digest(directory/manifest_name) == ticket["checkpoints"][index]
    print("Rejected changed originals, generations, exit codes and output aliases; preserved uncertain and missing costs",
          flush=True)


def exercise(opts, root):
    directory = root / "rotation"
    graphics = ["--source-reader", opts.source_reader, "--presentmon", opts.presentmon]
    args = ["--exe", opts.exe, "--assets", opts.assets]
    ticket = command(["capture", *args, *graphics, "--directory", directory, "--pairs", "2", "--map-intervals", "4"], 0)
    assert ticket["study_sha256"] == digest(directory/"study.json")
    replay = ["replay", *graphics, "--directory", directory, "--sha256"]
    report = command([*replay, ticket["study_sha256"]], 0, 1)
    print(json.dumps({k:report[k] for k in ("registered_pairs", "matched_pairs", "matched_submission_intervals",
                                           "matched_display_sync_intervals", "hunt_totals", "median_elapsed_delta_ns",
                                           "game_cost_summary")}), flush=True)
    print(json.dumps(report["pairs"]), flush=True)
    for arm in report["arms"]:
        print(arm["arm"], arm["reason"], arm["observed_maps"], [r["frames"]["reason"] if r["frames"] else None
                                                               for r in arm["intervals"]], flush=True)
    assert report["rotation_complete"] and report["matched_pairs"] == 2 and report["registered_frame_comparisons"] == 8
    assert report["matched_submission_intervals"] == 8 and report["hunt_totals"]["rounds"] == 90
    assert [r["arm"] for r in report["arms"][:2]] == [r["arm"] for r in report["arms"][3:1:-1]]
    assert all(r["backend"] == "direct3d11" for r in report["arms"])
    originals(directory, report)
    assert [d["source_tics"] for d in report["source_demos"]] == [2664, 5444, 2743, 4662]
    assert report["source_demos"][2]["trailing_bytes"] == 197
    for i in (0, 1, 2, 4):
        pin = ticket["checkpoints"][i]
        assert pin == digest(directory/f"checkpoint-{i:03}.json")
        partial = command([*replay, pin, "--checkpoint", str(i)], 0, 1)
        assert partial["sealed_arms"] == i and partial["arms"][:i] == report["arms"][:i]
        assert all(a["reason"] == "outside_checkpoint" for a in partial["arms"][i:])
        assert partial["matched_pairs"] == i//2
    assert command([*replay, "0"*64], 2)
    assert command(["recover", "--directory", directory, "--plan-sha256", ticket["plan_sha256"]], 0)["complete"]
    evidence_controls(directory, ticket, report, graphics)
    print("Verified four-map cycles, counterbalanced pairs, original clocks and checkpoint prefixes", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "assets", "source-reader", "presentmon"):
        parser.add_argument("--" + name, required=True, type=lambda value: Path(value).resolve(strict=True))
    parser.add_argument("--controls-only", action="store_true", help="run the bounded interruption and deadline cases")
    parser.add_argument("--expect-denied", action="store_true", help="expect access denial in the graphics control")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        if not options.controls_only:
            exercise(options, Path(temp))
        controls(options, Path(temp))


if __name__ == "__main__":
    main()
