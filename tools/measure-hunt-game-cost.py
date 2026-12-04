"""Measure the cost of an image-path hunt during a pinned Freedoom timedemo on Windows."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, check_running_image, clock_reader, file_hash, own_reader_lifetime
from hunt_game_cost import (BURDEN, DEMO_SHA, ENGINE, GAME, LOG_LIMITS, PACKAGES, demo_from_wad, game_ticks,
                            rendering, review_arm, schedule, summarize)
from owned_module_benchmark import IO_FIELDS, check, encoded, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


VIDEO = b"force_software_renderer 1\nfullscreen 0\nwindow_width 640\nwindow_height 480\n"
PLAN, DEMO, STUDY, ARM = "plan.json", "demo.lmp", "study.json", "arm.json"


def safe_output(arguments):
    paths = list(arguments)
    for i, arg in enumerate(arguments):
        flag, equal, value = arg.partition("=")
        if flag not in ("--assets", "--directory") or not equal and i + 1 == len(arguments):
            continue
        base = Path(value if equal else arguments[i + 1])
        if flag == "--assets":
            paths.extend(base / name for name in PACKAGES)
        else:
            paths.extend(base / name for name in (PLAN, DEMO, STUDY))
            for pair in range(1, 33):
                for arm in ("idle", "observe"):
                    paths.extend(base / f"{pair:02}-{arm}" / name for name in (ARM, *LOG_LIMITS))
    return outputs_safe(list(map(str, paths)))


def store(path, data):
    return publish_new(path, lambda f: f.write(data))


def read_original(files, path, limit, pin=None):
    with files.hold(path) as opened:
        data = opened.read(limit + 1)
    check(len(data) <= limit and (pin is None or sha(data) == digest(pin)), "size or digest mismatch for " + path.name)
    return data


def extract_game(assets, runtime, files, stack):
    held = {}
    for name, (size, pin) in PACKAGES.items():
        with files.hold(assets / name) as source:
            check(os.fstat(source.fileno()).st_size == size and file_hash(source) == pin, "unexpected package bytes for " + name)
            with zipfile.ZipFile(source) as package:
                if name == ENGINE:
                    names = [n for n in package.namelist() if n == "crispy-doom.exe" or n.endswith(".dll") and Path(n).name == n]
                else:
                    names = ["freedoom-0.13.0/freedoom2.wad"]
                for member in names:
                    target = runtime / Path(member).name
                    data = package.read(member)
                    pin = store(target, data)
                    original = stack.enter_context(files.hold(target))
                    check(file_hash(original) == pin, "extracted game member changed")
                    held[target.name] = original
    wad = held["freedoom2.wad"]
    wad.seek(0)
    demo = demo_from_wad(wad.read())
    game_ticks(demo)
    return held["crispy-doom.exe"], demo


class ProcessSamples:
    class Memory(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD), ("peak", ctypes.c_size_t),
                    ("working_set", ctypes.c_size_t), ("other", ctypes.c_size_t * 6)]

    def __init__(self):
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        self.qpc = clock_reader(kernel, "QueryPerformanceCounter", True)
        self.hz = clock_reader(kernel, "QueryPerformanceFrequency", True)()
        self.io = kernel.GetProcessIoCounters
        self.io.argtypes, self.io.restype = [wintypes.HANDLE, ctypes.POINTER(ctypes.c_ulonglong * 6)], wintypes.BOOL
        self.memory = kernel.K32GetProcessMemoryInfo
        self.memory.argtypes = [wintypes.HANDLE, ctypes.POINTER(self.Memory), wintypes.DWORD]
        self.memory.restype = wintypes.BOOL

    def memory_bytes(self, process, field):
        value = self.Memory()
        value.cb = ctypes.sizeof(value)
        if self.memory(int(process._handle), ctypes.byref(value), value.cb) and getattr(value, field):
            return str(getattr(value, field))
        return None

    def terminal(self, files, process):
        row = files.final_process_times(process)
        check(row.pop("win32") == 0, "terminal process accounting unavailable")
        values = (ctypes.c_ulonglong * 6)()
        ok = self.io(int(process._handle), ctypes.byref(values))
        row["io"] = dict(zip(IO_FIELDS, map(str, values))) if ok else None
        row["peak_working_set_bytes"] = self.memory_bytes(process, "peak")
        return row


@contextmanager
def launch(command, cwd, stdout, stderr, env=None):
    child = subprocess.Popen(command, cwd=cwd, env=env, stdout=stdout, stderr=stderr, stdin=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        yield child
    finally:
        if child.poll() is None:
            child.kill()
        child.wait()


def finish(child, deadline):
    try:
        child.wait(max(0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
        return "timed_out"
    return "exited"


def diagnostic(path):
    with path.open("rb") as source:
        data = source.read(LOG_LIMITS["game.stderr.log"] + 1)
    check(len(data) <= LOG_LIMITS["game.stderr.log"], "game diagnostic exceeded its limit")
    return data


def run_reader(exe, pinned, files, samples, child, generation, path, plan, deadline):
    command = [exe, "--hunt-process-burden", str(plan["rounds"]), str(plan["pause_ms"]), str(child.pid), generation,
               "--latency", "--qpc-windows", "--output", path / "hunt.json"]
    with (path / "receipt.json").open("xb") as out, (path / "reader.stderr.log").open("xb") as err:
        begin = samples.qpc()
        with launch(command, path, out, err) as proc:
            check_running_image(files, proc, pinned)
            state = finish(proc, deadline)
            end = samples.qpc()
            return dict(state=state, exit_code=proc.returncode, process=samples.terminal(files, proc), qpc=[str(begin), str(end)])


def run_arm(arm, path, runtime, engine, exe, pinned, files, samples, plan, env):
    # The engine prints its config and save paths. Give both arms fresh paths of equal length.
    with tempfile.TemporaryDirectory(dir=runtime) as temp:
        work = Path(temp)
        (work / "misc.cfg").write_bytes(b"")
        (work / "video.cfg").write_bytes(VIDEO)
        command = [runtime / "crispy-doom.exe", "-iwad", runtime / "freedoom2.wad", "-timedemo", "demo2", "-window",
                   "-nosound", "-nojoy", "-nomouse", "-nogui", "-noautoload", "-config", work / "misc.cfg",
                   "-extraconfig", work / "video.cfg", "-savedir", work]
        marker = reader = after = working_set = None
        source = path / "game.stderr.log"
        with (path / "game.stdout.log").open("xb") as out, source.open("xb") as err:
            deadline = time.monotonic() + plan["timeout_ms"] / 1000
            start = samples.qpc()
            with launch(command, work, out, err, env) as child:
                check_running_image(files, child, engine)
                identity = files.process_identity(child.pid, process_handle=int(child._handle))
                check(identity and identity["process_created"] != "0", "game creation time unavailable")
                while child.poll() is None and time.monotonic() < deadline:
                    prefix = diagnostic(source)
                    if rendering(prefix) and child.poll() is None:
                        marker = dict(bytes=len(prefix), qpc=str(samples.qpc()))
                        working_set = samples.memory_bytes(child, "working_set")
                        break
                    time.sleep(0.005)
                if arm == "observe" and marker is not None and time.monotonic() < deadline:
                    reader = run_reader(exe, pinned, files, samples, child, identity["process_created"], path, plan, deadline)
                    prefix = diagnostic(source)
                    after = dict(bytes=len(prefix), qpc=str(samples.qpc()), live=child.poll() is None)
                state = finish(child, deadline)
                end = samples.qpc()
                accounting = samples.terminal(files, child)
                check(accounting["created_100ns"] == identity["process_created"], "game handle generation changed")
                return dict(state=state, exit_code=child.returncode, game=accounting, qpc=[str(start), str(end)],
                            render_marker=marker, marker_working_set_bytes=working_set, reader=reader, after_reader=after)


def capture(args, directory, files, stack):
    exe, assets = local_path(args.exe), local_path(args.assets)
    held = set()
    files.parents(stack, exe.parent, held)
    files.parents(stack, assets, held)
    pinned = stack.enter_context(files.hold(exe))
    samples = ProcessSamples()
    plan = dict(schema="kn.hunt_game_plan.v1", run=uuid.uuid4().hex, pairs=args.pairs, rounds=args.rounds,
                pause_ms=args.pause_ms, timeout_ms=args.timeout_ms, qpc_hz=str(samples.hz), os_build=sys.getwindowsversion().build,
                reader_sha256=file_hash(pinned), packages={k: v[1] for k, v in PACKAGES.items()}, demo_sha256=DEMO_SHA)
    order = schedule(plan)
    own_reader_lifetime()
    directory.mkdir()
    stack.enter_context(files.hold(directory, directory=True))
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("SDL_", "DOOMWAD"))}
    env.update(SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy", SDL_RENDER_DRIVER="software")
    pins = []
    with tempfile.TemporaryDirectory(dir=directory) as temp, ExitStack() as inputs:
        runtime = Path(temp)
        inputs.enter_context(files.hold(runtime, directory=True))
        engine, demo = extract_game(assets, runtime, files, inputs)
        store(directory / DEMO, demo)
        plan_pin = store(directory / PLAN, encoded(plan))
        for pair, arm in order:
            path = directory / f"{pair:02}-{arm}"
            path.mkdir()
            with files.hold(path, directory=True):
                try:
                    row = run_arm(arm, path, runtime, engine, exe, pinned, files, samples, plan, env)
                except (OSError, ValueError) as error:
                    row = dict(state="acquisition_error", diagnostic=str(error))
                logs = {name: sha(read_original(files, path / name, limit)) for name, limit in LOG_LIMITS.items() if (path / name).exists()}
                pins.append(store(path / ARM, encoded(dict(schema="kn.hunt_game_arm.v1", plan_sha256=plan_pin,
                                                           pair=pair, arm=arm, logs=logs, **row))))
    study = dict(schema="kn.hunt_game_cost.v1", plan_sha256=plan_pin, arms=pins)
    pin = store(directory / STUDY, encoded(study))
    return dict(study_sha256=pin, plan_sha256=plan_pin, registered_pairs=plan["pairs"])


def replay(args, directory, files):
    def get(base, name, limit, pin):
        return BURDEN["decode"](read_original(files, base / name, limit, pin))

    study = get(directory, STUDY, 8192, args.sha256)
    check(study["schema"] == "kn.hunt_game_cost.v1", "invalid game study")
    plan = get(directory, PLAN, 4096, study["plan_sha256"])
    order = schedule(plan)
    check(type(study["arms"]) is list and len(study["arms"]) == len(order), "registered game arms missing")
    ticks = game_ticks(read_original(files, directory / DEMO, 65536, plan["demo_sha256"]))
    rows, seen, previous = [], set(), 0
    for (pair, arm), pin in zip(order, study["arms"]):
        path = directory / f"{pair:02}-{arm}"
        with files.hold(path, directory=True):
            row = get(path, ARM, 8192, pin)
            check(row["schema"] == "kn.hunt_game_arm.v1" and row["plan_sha256"] == study["plan_sha256"] and
                  type(row["pair"]) is int and (row["pair"], row["arm"]) == (pair, arm), "game arm differs from registration")
            check(type(row["logs"]) is dict and row["logs"].keys() <= LOG_LIMITS.keys(), "unknown game output")
            raw = {k: read_original(files, path / k, LOG_LIMITS[k], v) for k, v in row["logs"].items()}
        result, previous = review_arm(plan, row, raw, ticks, seen, previous)
        rows.append(result)
    return dict(study_sha256=args.sha256, registered_gametics_per_arm=ticks, **summarize(plan, rows))


def main():
    if not safe_output(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("capture", "replay"):
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument("--directory", required=True, help="private study directory, new for capture")
        if name == "capture":
            p.add_argument("--exe", required=True, help="local x64 KnLiveDbg executable")
            p.add_argument("--assets", required=True, help="directory containing the two original release ZIP files")
            p.add_argument("--pairs", type=int, default=2)
            p.add_argument("--rounds", type=int, default=3)
            p.add_argument("--pause-ms", type=int, default=50)
            p.add_argument("--timeout-ms", type=int, default=30000, help="deadline for each game and its reader")
        else:
            p.add_argument("--sha256", required=True, help="separately retained study digest")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows is required")
        directory, files = local_path(args.directory), WindowsFiles()
        with ExitStack() as stack:
            files.parents(stack, directory.parent if args.command == "capture" else directory, set())
            if args.command == "capture":
                return write_result(encoded(capture(args, directory, files, stack)))
            report = replay(args, directory, files)
            return write_result(encoded(report)) or int(not report["complete"])
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError, zipfile.BadZipFile) as error:
        if safe_output(sys.argv[1:]):
            print("Game cost study failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
