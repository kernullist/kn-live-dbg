"""Compare a sustained image-path hunt across successive built-in Freedoom demos on Windows."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
from threading import Event
import time
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, check_running_image, file_hash, own_reader_lifetime
from game_frame_session import GraphicsSession, INSTANCE_NOT_FOUND
from hunt_game_cost import LOG_LIMITS, PACKAGES
from hunt_game_rotation import (ARM, CHECKPOINT, DEMOS, ENGINE_PIN, MAX_INTERVALS, MAX_PAIRS, PLAN, STOP, STUDY, WAD_PIN,
                                demo_info, demo_originals, empty_arm, expected_maps, map_entries, review_arm, schedule)
from hunt_workload_process import ProcessSamples, launch, read_original, run_reader, store
from mutex_wait_capture import Windows
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import local_path, outputs_safe, write_result


FRAME = runpy.run_path(str(HERE / "measure-hunt-game-frames.py"))


def safe_output(argv):
    if not any(stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s is not None):
        return True
    paths = list(argv)
    for i, arg in enumerate(argv):
        key, eq, val = arg.partition("=")
        if key not in ("--directory", "--assets") or not eq and i+1 == len(argv):
            continue
        try:
            base = local_path(val if eq else argv[i+1])
        except (OSError, ValueError):
            return False
        if key == "--assets":
            paths.extend(base / name for name in PACKAGES)
            continue
        paths.extend(base / name for name in ("plan.json", "study.json", *DEMOS))
        paths.extend(base / f"checkpoint-{i:03}.json" for i in range(2*MAX_PAIRS+1))
        for pair in range(1, MAX_PAIRS+1):
            for arm in ("idle", "observe"):
                slot = f"{pair:02}-{arm}"
                paths.extend(base / slot / name for name in ("arm.json", *LOG_LIMITS))
                paths.extend(base / f"{slot}-m{n:03}" / "frames.etl" for n in range(1, MAX_INTERVALS+1))
    return outputs_safe(list(map(str, paths)))


def game_stop(child, clock, reason):
    # Only the process handle returned by our own Popen is passed to TerminateProcess.
    before = clock.qpc()
    live = child.poll() is None
    status = None
    if live:
        terminate = ctypes.WinDLL("kernel32", use_last_error=True).TerminateProcess
        terminate.argtypes, terminate.restype = [w.HANDLE, w.UINT], w.BOOL
        status = 0 if terminate(int(child._handle), STOP[reason]) else ctypes.get_last_error()
    after = clock.qpc()
    child.wait(10)
    state = (reason if not status else "stop_raced") if live else "early_exit"
    return state, dict(reason=reason if live else state, before=str(before), after=str(after), live=live, win32=status)


def capture_sample(directory, slot, child, created, clock, files, plan, request, deadline):
    folder = directory / slot
    folder.mkdir()
    with files.hold(folder, directory=True):
        admission = request("begin", slot=slot)
        sample = dict(slot=slot, admission=admission, providers={}, marks={}, cleanup=None, etl=None)
        if admission["start"]:
            return sample
        try:
            if admission["marker"] == 0:
                sample["providers"] = request("enable", pid=child.pid, created=created)
            if sample["providers"] and not any(sample["providers"].values()):
                FRAME["wait_until"](child, clock, clock.qpc()+clock.hz, deadline)
                if child.poll() is None and time.monotonic() < deadline:
                    def mark(phase):
                        before = clock.qpc()
                        ack = request(phase)
                        after = clock.qpc()
                        sample["marks"][phase] = dict(before=str(before), after=str(after), live=child.poll() is None, **ack)
                        return after
                    start = mark("open")
                    FRAME["wait_until"](child, clock, start+(plan["window_ms"]*clock.hz+999)//1000, deadline)
                    mark("close")
                    FRAME["wait_until"](child, clock, clock.qpc()+clock.hz//2, deadline)
        finally:
            sample["cleanup"] = request("stop")
            check(sample["cleanup"]["final_query_win32"] == INSTANCE_NOT_FOUND, "graphics session still active")
        etl = folder / "frames.etl"
        if etl.exists():
            with files.hold(etl) as original:
                sample["etl"] = FRAME["pin_etl"](original)
        return sample


def run_arm(directory, row, path, runtime, engine, exe, pinned, files, clock, plan, request):
    wanted = expected_maps(plan["intervals"])
    with tempfile.TemporaryDirectory(dir=runtime) as temp:
        work = Path(temp)
        cmd, env = FRAME["paced_command"](runtime, work, plan["renderer"], rotation=True)
        source = path / "game.stderr.log"
        with (path / "game.stdout.log").open("xb") as out, source.open("xb") as err:
            deadline, start = time.monotonic() + plan["timeout_ms"]/1000, clock.qpc()
            cutoff = start + (plan["timeout_ms"]*clock.hz+999)//1000
            with launch(cmd, work, out, err, env) as child, ThreadPoolExecutor(max_workers=1) as pool, ExitStack() as guard:
                cancel = Event()
                guard.callback(cancel.set)
                check_running_image(files, child, engine)
                ident = files.process_identity(child.pid, process_handle=int(child._handle))
                check(ident and ident["process_created"] != "0", "rotation process generation unavailable")
                previous, size, future = start, 0, None
                reason = "deadline"
                while child.poll() is None and clock.qpc() < cutoff:
                    if future is not None and future.done():
                        future.result()
                    before = clock.qpc()
                    prefix = FRAME["GAME"]["diagnostic"](source)
                    after = clock.qpc()
                    entries = map_entries(prefix)
                    n = len(row["marks"])
                    check(len(prefix) >= size, "game diagnostic was truncated during capture")
                    if len(entries) not in (n, n+1) or entries != wanted[:len(entries)]:
                        reason = "map_mismatch"
                        break
                    if len(entries) > n:
                        sample_start = clock.qpc()
                        process = clock.accounting(files, child)
                        ws = clock.memory_bytes(child, "working_set")
                        sample_end = clock.qpc()
                        if child.poll() is not None:
                            break
                        check(process["created_100ns"] == ident["process_created"] and process["exited_100ns"] == "0",
                              "map snapshot lost its live game generation")
                        row["marks"].append(dict(map=entries[-1], lower=str(previous), upper=str(after), previous_bytes=size,
                                                 bytes=len(prefix), sample_qpc=[str(sample_start), str(sample_end)],
                                                 process=process, working_set_bytes=ws))
                        if n == plan["intervals"]:
                            reason = "rotation_complete" if sample_end <= cutoff else "deadline"
                            break
                        if n == 0 and row["arm"] == "observe":
                            future = pool.submit(run_reader, exe, pinned, files, clock, child, ident["process_created"],
                                                 path, plan, deadline, cancel)
                        if request is not None:
                            slot = f"{row['pair']:02}-{row['arm']}-m{n+1:03}"
                            row["samples"].append(capture_sample(directory, slot, child, ident["process_created"], clock,
                                                                 files, plan, request, deadline))
                    previous, size = before, len(prefix)
                    time.sleep(.025)
                row["state"], row["stop"] = game_stop(child, clock, reason)
                row["game_done_qpc"] = str(clock.qpc())
                row["game"] = clock.terminal(files, child)
                row["exit_code"] = child.returncode
                check(row["game"]["created_100ns"] == ident["process_created"], "terminal game generation changed")
                if future is not None:
                    row["reader"] = future.result()
                row["qpc"] = [str(start), str(clock.qpc())]


def capture(args, directory, files, stack):
    exe, assets = local_path(args.exe), local_path(args.assets)
    held = set()
    files.parents(stack, exe.parent, held)
    files.parents(stack, assets, held)
    pinned = stack.enter_context(files.hold(exe))
    check(bool(args.source_reader) == bool(args.presentmon), "supply both graphics decoders")
    window_ms = (12000 if args.presentmon else 0) if args.window_ms is None else args.window_ms
    check(bool(window_ms) == bool(args.presentmon), "graphics windows require both registered decoders")
    decoders = FRAME["pin_decoders"](args, files, stack, held) if window_ms else {}
    clock, boot = ProcessSamples(), Windows().boot()
    plan = dict(schema=PLAN, run=uuid.uuid4().hex, pairs=args.pairs, intervals=args.map_intervals, rounds=args.rounds,
                pause_ms=args.pause_ms, timeout_ms=args.timeout_ms, window_ms=window_ms, renderer=args.renderer,
                qpc_hz=str(clock.hz), os_build=sys.getwindowsversion().build, boot_id=boot, collector_pid=os.getpid(),
                collector_created=files.process_identity(os.getpid())["process_created"], reader_sha256=file_hash(pinned),
                engine_sha256=ENGINE_PIN, iwad_sha256=WAD_PIN, demos=DEMOS, packages={k: v[1] for k, v in PACKAGES.items()},
                source_reader_sha256=decoders["source_reader"][1] if decoders else None,
                presentmon_sha256=decoders["presentmon"][1] if decoders else None)
    order = schedule(plan)
    journal = sys.stderr
    if args.checkpoint_log:
        journal_path = local_path(args.checkpoint_log)
        check(not journal_path.is_relative_to(directory) and not os.path.lexists(directory),
              "choose a new study directory and an external receipt log")
        files.parents(stack, journal_path.parent, held)
        journal = stack.enter_context(journal_path.open("x", encoding="ascii", newline="\n"))
    check(journal is not None, "checkpoint receipt stream unavailable")
    directory.mkdir()
    stack.enter_context(files.hold(directory, directory=True))
    pins, checkpoints = [], []
    with tempfile.TemporaryDirectory(dir=directory) as temp, ExitStack() as inputs:
        runtime = Path(temp)
        inputs.enter_context(files.hold(runtime, directory=True))
        engine, _ = FRAME["GAME"]["extract_game"](assets, runtime, files, inputs)
        check(file_hash(engine) == ENGINE_PIN, "different rotation engine")
        with files.hold(runtime / "freedoom2.wad") as source:
            demos = demo_originals(source.read())
        for name, blob in demos.items():
            demo_info(name, blob)
            store(directory / name, blob)
        pin = store(directory / "plan.json", encoded(plan))
        def checkpoint():
            manifest = dict(schema=CHECKPOINT, plan_sha256=pin, arms=pins)
            head = store(directory / f"checkpoint-{len(pins):03}.json", encoded(manifest))
            print("game-rotation-checkpoint", len(pins), pin, head, file=journal, flush=True)
            if args.checkpoint_log:
                os.fsync(journal.fileno())
            return head
        checkpoints.append(checkpoint())
        with FRAME["worker"](directory, plan, pin) if decoders else nullcontext(None) as request:
            own_reader_lifetime()
            for pair, arm in order:
                path = directory / f"{pair:02}-{arm}"
                path.mkdir()
                with files.hold(path, directory=True):
                    row = dict(schema=ARM, plan_sha256=pin, pair=pair, arm=arm, marks=[], reader=None, samples=[])
                    run_arm(directory, row, path, runtime, engine, exe, pinned, files, clock, plan, request)
                    row["logs"] = {k: sha(read_original(files, path/k, limit)) for k, limit in LOG_LIMITS.items()
                                   if os.path.lexists(path/k)}
                    pins.append(store(path/"arm.json", encoded(row)))
                    checkpoints.append(checkpoint())
    study = store(directory/"study.json", encoded(dict(schema=STUDY, plan_sha256=pin, arms=pins)))
    return dict(schema="kn.game_rotation_capture.v1", study_sha256=study, plan_sha256=pin, checkpoints=checkpoints)


def recover(args, directory, files):
    plan = FRAME["document"](files, directory, "plan.json", 8192, args.plan_sha256)
    order = schedule(plan)
    windows = Windows()
    boot = windows.boot()
    check(boot and (boot != plan["boot_id"] or FRAME["collector_exited"](plan, files, windows)),
          "collector is live or its exit cannot be verified")
    codes = []
    if plan["window_ms"]:
        for pair, arm in order:
            for n in range(1, plan["intervals"]+1):
                slot = f"{pair:02}-{arm}-m{n:03}"
                folder = directory/slot
                with files.hold(folder, directory=True) if os.path.lexists(folder) else nullcontext():
                    session = GraphicsSession(directory, plan["run"], slot)
                    query, handle = session.owned_handle()
                    codes.append(dict(slot=slot, win32=session.stop(handle)["final_query_win32"] if not query else query))
    return dict(schema="kn.game_rotation_recovery.v1", sessions=codes, complete=all(v["win32"] == INSTANCE_NOT_FOUND for v in codes))


def replay(args, directory, files, stack):
    from hunt_game_rotation import compare
    checkpoint = args.checkpoint
    if checkpoint is not None:
        uint(checkpoint, 2*MAX_PAIRS)
    filename = "study.json" if checkpoint is None else f"checkpoint-{checkpoint:03}.json"
    manifest = FRAME["document"](files, directory, filename, 8192, args.sha256)
    fields(manifest, "schema plan_sha256 arms", "rotation manifest")
    check(manifest["schema"] == (STUDY if checkpoint is None else CHECKPOINT), "different rotation manifest type")
    pin = manifest["plan_sha256"]
    plan = FRAME["document"](files, directory, "plan.json", 8192, pin)
    order = schedule(plan)
    count = len(order) if checkpoint is None else checkpoint
    check(type(manifest["arms"]) is list and len(manifest["arms"]) == count <= len(order), "wrong number of sealed arms")
    catalog = [demo_info(k, read_original(files, directory/k, 65536, v)) for k, v in DEMOS.items()]
    if plan["window_ms"]:
        check(args.source_reader and args.presentmon, "this rotation requires its original graphics decoders")
        decoders = FRAME["pin_decoders"](args, files, stack, set())
        check(all(plan[k+"_sha256"] == v[1] for k,v in decoders.items()), "rotation decoder image changed")
    seen, previous, rows = set(), 0, []
    for (pair, arm), armpin in zip(order, manifest["arms"]):
        slot = f"{pair:02}-{arm}"
        path = directory/slot
        with files.hold(path, directory=True), ExitStack() as inputs:
            row = FRAME["document"](files, path, "arm.json", 262144, armpin)
            check(row["schema"] == ARM and row["plan_sha256"] == pin and type(row["pair"]) is int and
                  (row["pair"], row["arm"]) == (pair, arm), "arm is not in its registered rotation slot")
            original_names = {name for name in LOG_LIMITS if os.path.lexists(path/name)}
            check(type(row["logs"]) is dict and row["logs"].keys() == original_names, "unregistered or missing rotation original")
            raw = {k: read_original(files, path/k, LOG_LIMITS[k], v) for k,v in row["logs"].items()}
            samples = row["samples"]
            check(type(samples) is list and len(samples) <= plan["intervals"] and (plan["window_ms"] or not samples),
                  "unexpected rotation ETLs")
            for n in range(1, plan["intervals"]+1):
                sample_slot = f"{slot}-m{n:03}"
                folder = directory/sample_slot
                if os.path.lexists(folder):
                    inputs.enter_context(files.hold(folder, directory=True))
                sample = samples[n-1] if n <= len(samples) else None
                if sample is not None:
                    check(sample["slot"] == sample_slot, "different registered frame window")
                etl = folder/"frames.etl"
                has_trace = sample is not None and sample["etl"] is not None
                check(os.path.lexists(etl) == has_trace, "unregistered or missing rotation ETL")
                if has_trace:
                    original = inputs.enter_context(files.hold(etl))
                    check(FRAME["pin_etl"](original) == sample["etl"], "rotation ETL changed")
            def decode(sample_slot, pid):
                return FRAME["decode_frames"](decoders, directory/sample_slot/"frames.etl", pid)
            result, previous = review_arm(plan, pin, row, raw, seen, previous, decode)
        rows.append(result)
    rows.extend(empty_arm(pair, arm, "outside_checkpoint") for pair, arm in order[count:])
    return dict(original_sha256=args.sha256, sealed_arms=count, source_demos=catalog, **compare(plan, rows))


def main():
    if not safe_output(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("capture", "replay", "recover"):
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument("--directory", required=True, help="private rotation directory, new for capture")
        if name != "recover":
            p.add_argument("--source-reader", help="compiled original graphics event reader")
            p.add_argument("--presentmon", help="pinned PresentMon 2.6.1 x64 console executable")
        if name == "capture":
            p.add_argument("--exe", required=True, help="local KnLiveDbg executable")
            p.add_argument("--assets", required=True, help="original Crispy Doom and Freedoom ZIP directory")
            p.add_argument("--checkpoint-log", help="new external file for checkpoint digests, defaults to standard error")
            p.add_argument("--pairs", type=int, default=2)
            p.add_argument("--map-intervals", type=int, default=4, help="number of successive map-entry intervals in each game")
            p.add_argument("--rounds", type=int, default=45)
            p.add_argument("--pause-ms", type=int, default=10000)
            p.add_argument("--timeout-ms", type=int, default=650000)
            p.add_argument("--window-ms", type=int, help="per-map graphics window, default 12000 with both decoders, 0 without")
            p.add_argument("--renderer", choices=("dummy", "direct3d11"), default="direct3d11")
        elif name == "replay":
            p.add_argument("--sha256", required=True, help="original study or numbered checkpoint digest")
            p.add_argument("--checkpoint", type=int, help="replay a sealed prefix with its original digest")
        else:
            p.add_argument("--plan-sha256", required=True, help="original rotation plan digest")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "rotation capture files require Windows")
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
    except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, RecursionError,
            subprocess.SubprocessError, zipfile.BadZipFile) as error:
        if safe_output(sys.argv[1:]):
            print("Game rotation failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
