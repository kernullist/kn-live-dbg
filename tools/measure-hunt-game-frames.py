"""Measure paced Freedoom frame submissions and OS display sync during a paired image-path hunt."""
import argparse
from contextlib import ExitStack, contextmanager, nullcontext
import ctypes
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, check_running_image, file_hash, own_reader_lifetime
from game_frame_session import GraphicsSession, INSTANCE_NOT_FOUND
from hunt_game_cost import DEMO_SHA, PACKAGES, game_ticks, rendering
from hunt_game_frames import (ARM, LOGS, PLAN, PRESENTMON, STUDY, compare, csv_rows,
                              raw_source, review_arm, schedule)
from hunt_workload_process import BURDEN, ProcessSamples, finish, launch, read_original, run_reader, store
from mutex_wait_capture import Windows
from owned_module_benchmark import check, encoded, fields, sha
from saved_etl_comparison import local_path, outputs_safe, write_result


GAME = runpy.run_path(str(HERE / "measure-hunt-game-cost.py"))
ETL_LIMIT = 128 << 20
OUTPUT_LIMIT = 64 << 20


def safe_output(argv):
    if not any(stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s is not None):
        return True
    paths = list(argv)
    for i, arg in enumerate(argv):
        key, equal, val = arg.partition("=")
        if key not in ("--directory", "--assets") or not equal and i + 1 == len(argv):
            continue
        try:
            base = local_path(val if equal else argv[i + 1])
        except (ValueError, OSError):
            return False
        if key == "--assets":
            paths.extend(base / name for name in PACKAGES)
        else:
            paths.extend(base / name for name in ("plan.json", "study.json", "demo.lmp"))
            for pair in range(1, 17):
                for arm in ("idle", "observe"):
                    path = base / f"{pair:02}-{arm}"
                    paths.extend(path / name for name in ("arm.json", "frames.etl", *LOGS))
    return outputs_safe(list(map(str, paths)))


@contextmanager
def worker(directory, plan, pin):
    # EOF stops the session even when Windows terminates the collector and its game/reader job.
    proc = subprocess.Popen([sys.executable, "-I", "-B", HERE / "game_frame_session.py", directory, plan["run"], pin],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW)
    def request(op, **values):
        proc.stdin.write(encoded(dict(op=op, **values)).rstrip() + b"\n")
        proc.stdin.flush()
        line = proc.stdout.readline(4096)
        check(line.endswith(b"\n"), "graphics worker stopped before acknowledgment")
        return json.loads(line)
    try:
        yield request
    finally:
        try:
            proc.stdin.close()
        finally:
            proc.stdout.close()
            check(proc.wait(timeout=40) == 0, "graphics session worker did not close cleanly")


def wait_until(child, clock, tick, deadline):
    while child.poll() is None:
        remaining = min((tick - clock.qpc()) / clock.hz, deadline - time.monotonic())
        if remaining <= 0:
            break
        time.sleep(min(0.05, remaining))


def paced_command(runtime, work, renderer, *, rotation=False):
    software = renderer == "dummy"
    (work / "game.cfg").write_bytes(b"")
    (work / "video.cfg").write_bytes(b"fullscreen 0\nwindow_width 640\nwindow_height 480\ngrabmouse 0\n"
                                     b"show_endoom 0\nforce_software_renderer " + (b"1\n" if software else b"0\n"))
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("SDL_", "DOOMWAD"))}
    env.update(SDL_VIDEODRIVER="dummy" if software else "windows", SDL_AUDIODRIVER="dummy", SDL_LOGGING="render=info",
               SDL_RENDER_DRIVER="software" if software else "direct3d11")
    playback = [] if rotation else ["-playdemo", "demo2"]
    cmd = [runtime / "crispy-doom.exe", "-iwad", runtime / "freedoom2.wad", *playback,
           "-window", "-nosound", "-nojoy", "-nomouse", "-nogui", "-noautoload", "-config", work / "game.cfg",
           "-extraconfig", work / "video.cfg", "-savedir", work]
    return cmd, env


def play(row, path, runtime, engine, exe, pinned, files, clock, plan, request):
    with tempfile.TemporaryDirectory(dir=runtime) as temp:
        work = Path(temp)
        cmd, env = paced_command(runtime, work, plan["renderer"])
        source = path / "game.stderr.log"
        with (path / "game.stdout.log").open("xb") as out, source.open("xb") as err:
            start = clock.qpc()
            deadline = time.monotonic() + plan["timeout_ms"] / 1000
            with launch(cmd, work, out, err, env) as child:
                check_running_image(files, child, engine)
                identity = files.process_identity(child.pid, process_handle=int(child._handle))
                check(identity and identity["process_created"] != "0", "no game process generation")
                while child.poll() is None and time.monotonic() < deadline:
                    prefix = GAME["diagnostic"](source)
                    if rendering(prefix) and child.poll() is None:
                        row["render"] = dict(bytes=len(prefix), qpc=str(clock.qpc()))
                        break
                    time.sleep(.05)

                def mark(phase):
                    before = clock.qpc()
                    status = request(phase)
                    after = clock.qpc()
                    row["marks"][phase] = dict(before=str(before), after=str(after), live=child.poll() is None, **status)
                    return after

                if row["render"]:
                    row["providers"] = request("enable", pid=child.pid, created=identity["process_created"])
                    if not any(row["providers"].values()):
                        wait_until(child, clock, clock.qpc() + clock.hz, deadline)
                        if child.poll() is None and time.monotonic() < deadline:
                            opened = mark("open")
                            end = opened + (plan["window_ms"] * clock.hz + 999) // 1000
                            if row["arm"] == "observe" and row["marks"]["open"]["win32"] == 0:
                                row["reader"] = run_reader(exe, pinned, files, clock, child, identity["process_created"],
                                                           path, plan, deadline)
                                row["after_reader"] = dict(live=child.poll() is None, qpc=str(clock.qpc()))
                            wait_until(child, clock, end, deadline)
                            mark("close")
                            wait_until(child, clock, clock.qpc() + clock.hz // 2, deadline)
                row["cleanup"] = request("stop")
                row["state"] = finish(child, deadline)
                row["qpc"] = [str(start), str(clock.qpc())]
                row["game"] = clock.terminal(files, child)
                row["exit_code"] = child.returncode
                check(row["game"]["created_100ns"] == identity["process_created"], "game handle changed generation")


def pin_etl(stream):
    size = os.fstat(stream.fileno()).st_size
    check(0 < size <= ETL_LIMIT, "invalid graphics ETL size")
    return dict(bytes=size, sha256=file_hash(stream))


def capture(args, directory, files, stack):
    exe, assets = local_path(args.exe), local_path(args.assets)
    held = set()
    files.parents(stack, assets, held)
    files.parents(stack, exe.parent, held)
    pinned = stack.enter_context(files.hold(exe))
    decoders = pin_decoders(args, files, stack, held)
    clock = ProcessSamples()
    plan = dict(schema=PLAN, run=uuid.uuid4().hex, pairs=args.pairs, rounds=args.rounds, pause_ms=args.pause_ms,
                timeout_ms=args.timeout_ms, window_ms=args.window_ms, renderer=args.renderer, qpc_hz=str(clock.hz),
                boot_id=Windows().boot(), os_build=sys.getwindowsversion().build, collector_pid=os.getpid(),
                collector_created=files.process_identity(os.getpid())["process_created"], demo_sha256=DEMO_SHA,
                packages={name: spec[1] for name, spec in PACKAGES.items()}, reader_sha256=file_hash(pinned),
                source_reader_sha256=decoders["source_reader"][1], presentmon_sha256=decoders["presentmon"][1])
    order = schedule(plan)
    directory.mkdir()
    stack.enter_context(files.hold(directory, directory=True))
    pins = []
    with tempfile.TemporaryDirectory(dir=directory) as temp, ExitStack() as inputs:
        runtime = Path(temp)
        inputs.enter_context(files.hold(runtime, directory=True))
        engine, demo = GAME["extract_game"](assets, runtime, files, inputs)
        store(directory / "demo.lmp", demo)
        plan_pin = store(directory / "plan.json", encoded(plan))
        with worker(directory, plan, plan_pin) as request:
            own_reader_lifetime()
            for pair, arm in order:
                slot = f"{pair:02}-{arm}"
                path = directory / slot
                path.mkdir()
                with files.hold(path, directory=True):
                    admitted = request("begin", slot=slot)
                    row = dict(schema=ARM, plan_sha256=plan_pin, pair=pair, arm=arm, admission=admitted,
                               state="unavailable", providers={}, marks={}, render=None, reader=None, after_reader=None,
                               cleanup=None, etl=None)
                    if admitted["start"] == 0:
                        try:
                            if admitted["marker"] == 0:
                                play(row, path, runtime, engine, exe, pinned, files, clock, plan, request)
                        except (ValueError, OSError) as error:
                            row.update(state="acquisition_error", diagnostic=str(error))
                        finally:
                            if row["cleanup"] is None:
                                row["cleanup"] = request("stop")
                        check(row["cleanup"]["final_query_win32"] == INSTANCE_NOT_FOUND, "graphics session still active")
                        if (path / "frames.etl").exists():
                            with files.hold(path / "frames.etl") as stream:
                                row["etl"] = pin_etl(stream)
                    row["logs"] = {name: sha(read_original(files, path / name, limit)) for name, limit in LOGS.items()
                                   if (path / name).exists()}
                    pins.append(store(path / "arm.json", encoded(row)))
    pin = store(directory / "study.json", encoded(dict(schema=STUDY, plan_sha256=plan_pin, arms=pins)))
    return dict(schema="kn.game_frames_capture.v1", study_sha256=pin, plan_sha256=plan_pin, registered_pairs=plan["pairs"])


def pin_decoders(args, files, stack, held):
    decoders = {}
    for key in ("source_reader", "presentmon"):
        path = local_path(getattr(args, key))
        files.parents(stack, path.parent, held)
        opened = stack.enter_context(files.hold(path))
        decoders[key] = path, file_hash(opened)
    check(decoders["presentmon"][1] == PRESENTMON, "expected original PresentMon 2.6.1 x64")
    return decoders


def decode_frames(decoders, path, pid):
    with tempfile.TemporaryDirectory() as td:
        temp = Path(td)
        native = temp / "events.csv"
        with native.open("xb") as out:
            result = subprocess.run([decoders["source_reader"][0], path, str(pid)], cwd=temp, stdout=out,
                                    stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=90)
        check(result.returncode == 0 and native.stat().st_size <= OUTPUT_LIMIT, "native graphics replay failed")
        source = raw_source(native.read_bytes())
        passes = []
        for display in (False, True):
            output = temp / ("display.csv" if display else "submission.csv")
            cmd = [decoders["presentmon"][0], "--etl_file", path, "--process_id", str(pid), "--v1_metrics", "--qpc_time",
                   "--no_track_gpu", "--no_track_input", "--no_console_stats", "--output_file", output]
            if not display:
                cmd.append("--no_track_display")
            result = subprocess.run(cmd, cwd=temp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    stdin=subprocess.DEVNULL, timeout=90)
            check(result.returncode == 0, "PresentMon graphics replay failed")
            check(not output.exists() or output.stat().st_size <= OUTPUT_LIMIT, "oversized presentation CSV")
            passes.append(csv_rows(output.read_bytes() if output.exists() else b"", pid, display=display))
        return source, *passes


def document(files, base, name, limit, pin):
    return BURDEN["decode"](read_original(files, base / name, limit, pin))


def replay(args, directory, files, stack):
    study = document(files, directory, "study.json", 8192, args.sha256)
    fields(study, "schema plan_sha256 arms", "graphics study")
    check(study["schema"] == STUDY, "invalid graphics study")
    pin = study["plan_sha256"]
    plan = document(files, directory, "plan.json", 8192, pin)
    order = schedule(plan)
    decoders = pin_decoders(args, files, stack, set())
    check(all(plan[k + "_sha256"] == v[1] for k, v in decoders.items()), "frame decoder image changed")
    ticks = game_ticks(read_original(files, directory / "demo.lmp", 65536, plan["demo_sha256"]))
    check(type(study["arms"]) is list and len(order) == len(study["arms"]), "registered graphics arms missing")
    results, seen, previous = [], set(), 0
    for (pair, arm), arm_pin in zip(order, study["arms"]):
        slot = f"{pair:02}-{arm}"
        path = directory / slot
        with files.hold(path, directory=True), ExitStack() as scope:
            row = document(files, path, "arm.json", 16384, arm_pin)
            check(row["schema"] == ARM and row["plan_sha256"] == pin and type(row["pair"]) is int and
                  (row["pair"], row["arm"]) == (pair, arm), "different registered graphics arm")
            check(type(row["logs"]) is dict and row["logs"].keys() <= LOGS.keys(), "unknown game outputs")
            for name in LOGS:
                check(os.path.lexists(path / name) == (name in row["logs"]), "unregistered or missing game original")
            raw = {k: read_original(files, path / k, LOGS[k], v) for k, v in row["logs"].items()}
            etl = path / "frames.etl"
            check(os.path.lexists(etl) == (row["etl"] is not None), "unregistered or missing original ETL")
            if row["etl"] is not None:
                original = scope.enter_context(files.hold(etl))
                check(row["etl"] == pin_etl(original), "original ETL changed")
            result, previous = review_arm(plan, pin, slot, row, raw, seen, previous,
                                          lambda pid: decode_frames(decoders, etl, pid))
            results.append(result)
    return dict(study_sha256=args.sha256, registered_gametics_per_arm=ticks, renderer=plan["renderer"],
                window_ms=plan["window_ms"], **compare(plan, results))


def collector_exited(plan, files, windows):
    handle = files.open_process(0x101000, False, plan["collector_pid"])  # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
    if not handle:
        return ctypes.get_last_error() == 87
    try:
        owner = files.process_identity(plan["collector_pid"], process_handle=handle)
        return bool(owner and (owner["process_created"] != plan["collector_created"] or windows.wait(handle, 0) == 0))
    finally:
        files.close(handle)


def recover(args, directory, files):
    plan = document(files, directory, "plan.json", 8192, args.plan_sha256)
    order = schedule(plan)
    windows = Windows()
    boot = windows.boot()
    check(boot, "cannot identify current boot")
    if boot == plan["boot_id"]:
        check(collector_exited(plan, files, windows), "collector is live or its exit cannot be verified")
    results = []
    for pair, arm in order:
        slot = f"{pair:02}-{arm}"
        path = directory / slot
        with files.hold(path, directory=True) if os.path.lexists(path) else nullcontext():
            session = GraphicsSession(directory, plan["run"], slot)
            query, handle = session.owned_handle()
            cleanup = session.stop(handle) if not query else None
            final = cleanup["final_query_win32"] if cleanup else query
            results.append(dict(slot=slot, final_query_win32=final))
    return dict(schema="kn.game_frames_recovery.v1", sessions=results,
                complete=all(r["final_query_win32"] == INSTANCE_NOT_FOUND for r in results))


def main():
    if not safe_output(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("capture", "replay", "recover"):
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument("--directory", required=True, help="private study directory, new for capture")
        if name != "recover":
            p.add_argument("--source-reader", required=True, help="compiled game-frame-source.exe")
            p.add_argument("--presentmon", required=True, help="original PresentMon 2.6.1 x64 console executable")
        if name == "capture":
            p.add_argument("--exe", required=True, help="KnLiveDbg executable")
            p.add_argument("--assets", required=True, help="original Crispy Doom and Freedoom release ZIP directory")
            p.add_argument("--pairs", type=int, default=2)
            p.add_argument("--rounds", type=int, default=3)
            p.add_argument("--pause-ms", type=int, default=1000)
            p.add_argument("--window-ms", type=int, default=15000)
            p.add_argument("--timeout-ms", type=int, default=210000)
            p.add_argument("--renderer", choices=("direct3d11", "dummy"), default="direct3d11")
        elif name == "replay":
            p.add_argument("--sha256", required=True, help="separately retained study digest")
        else:
            p.add_argument("--plan-sha256", required=True, help="original registration digest")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows is required")
        directory, files = local_path(args.directory), WindowsFiles()
        with ExitStack() as stack:
            files.parents(stack, directory.parent if args.command == "capture" else directory, set())
            if args.command == "capture":
                return write_result(encoded(capture(args, directory, files, stack)))
            if args.command == "recover":
                result = recover(args, directory, files)
            else:
                own_reader_lifetime()
                result = replay(args, directory, files, stack)
            return write_result(encoded(result)) or int(not result["complete"])
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError,
            subprocess.SubprocessError, zipfile.BadZipFile) as error:
        if safe_output(sys.argv[1:]):
            print("Game frame study failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
