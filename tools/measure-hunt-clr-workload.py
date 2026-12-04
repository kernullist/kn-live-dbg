"""Record an owned .NET Framework JIT workload or replay its private ETL against the original image-path hunt."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time
import uuid
from xml.etree.ElementTree import ParseError

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from hunt_clr_workload import adjudicate, settings, PRIVATE_FILE, STUDY
from owned_module_benchmark import check, encoded, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, write_result

BURDEN = runpy.run_path(str(HERE / "replay-hunt-process-burden.py"))
SOURCE = HERE / "HuntClrWorkload.cs"
WORKER, TRACE, HUNT, RECEIPT, MANIFEST = "KnArithmetic.exe", "source.etl", "hunt.json", "receipt.json", "study.json"
MEMBERS = (WORKER, SOURCE.name, TRACE, HUNT, RECEIPT, MANIFEST)


def safe_output(arguments):
    paths = [*arguments, str(SOURCE)]
    for i, arg in enumerate(arguments):
        if arg == "--directory" and i + 1 < len(arguments):
            directory = arguments[i + 1]
        elif arg.startswith("--directory="):
            directory = arg.partition("=")[2]
        else:
            continue
        paths.extend(str(Path(directory) / name) for name in MEMBERS)
    return outputs_safe(paths)


def clock_reader(dll, name, returns_bool):
    fn = getattr(dll, name)
    fn.argtypes = [ctypes.POINTER(ctypes.c_longlong)]
    fn.restype = ctypes.c_int if returns_bool else None

    def read():
        tick = ctypes.c_longlong()
        ok = fn(ctypes.byref(tick))
        check((not returns_bool or ok) and tick.value > 0, "workload clock unavailable")
        return tick.value
    return read


@contextmanager
def child(argv):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(15)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def check_running_image(files, proc, pinned):
    name = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(len(name))
    if not files.image_name(int(proc._handle), 0, name, ctypes.byref(size)):
        raise ctypes.WinError(ctypes.get_last_error())
    path = local_path(name.value)
    with ExitStack() as stack:
        files.parents(stack, path.parent, set())
        opened = stack.enter_context(files.hold(path))
        expected = files.file_key(pinned)
        check(any(expected[1]) and files.file_key(opened) == expected,
              "running process image differs from the pinned file")


def capture(args, directory, exe, files, stack):
    settings(args.rounds, args.pause_ms, args.per_gap)
    own_reader_lifetime()
    directory.mkdir()
    stack.enter_context(files.hold(directory, directory=True))
    with files.hold(SOURCE) as source:
        text = source.read((1 << 20) + 1)
    check(0 < len(text) <= 1 << 20, "unexpected workload source size")
    compiled_source = directory / SOURCE.name
    source_pin = publish_new(compiled_source, lambda f: f.write(text))
    held_source = stack.enter_context(files.hold(compiled_source))
    check(file_hash(held_source) == source_pin, "workload source changed before compilation")
    worker = directory / WORKER
    csc = files.system_directory.parent / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    comp = subprocess.run([csc, "/nologo", "/platform:x64", "/optimize+", "/r:System.Core.dll", "/out:" + str(worker), compiled_source],
                          capture_output=True, timeout=45)
    check(comp.returncode == 0, "x64 .NET Framework workload compilation failed")
    binary = stack.enter_context(files.hold(worker))
    session = uuid.uuid4().hex
    kernel = ctypes.WinDLL("kernel32")
    awake = clock_reader(ctypes.WinDLL("api-ms-win-core-realtime-l1-1-1"), "QueryUnbiasedInterruptTimePrecise", False)
    qpc = clock_reader(kernel, "QueryPerformanceCounter", True)
    frequency = clock_reader(kernel, "QueryPerformanceFrequency", True)()
    requests = []
    with ThreadPoolExecutor(1) as io, child([worker, directory / TRACE, session, "no-provider" if args.no_clr_events else "jit"]) as work:
        def line(pipe, timeout=15):
            return io.submit(pipe.readline, 256).result(timeout).strip()

        def calculate():
            i = len(requests) + 1
            a, lo = awake(), qpc()
            work.stdin.write(b"next\n")
            response = line(work.stdout)
            hi, b = qpc(), awake()
            serial, total = map(int, response.split())
            check((serial, total) == (i, 7 * i * (i + 1) // 2 + 9 * i), "unexpected arithmetic result")
            requests.append(dict(serial=i, sum=total, begin_100ns=str(a), end_100ns=str(b), begin_qpc=str(lo), end_qpc=str(hi)))

        if line(work.stdout) != b"ready":
            _, error = work.communicate(timeout=5)
            detail = error.strip().decode("ascii", errors="replace")[:80]
            raise ValueError("private CLR trace did not start (" + detail + ")")
        identity = files.process_identity(work.pid, process_handle=int(work._handle))
        check(identity and identity["process_created"] != "0", "cannot read workload process creation time")
        check_running_image(files, work, binary)
        calculate()
        before = awake()
        command = [args.exe, "--hunt-process-burden", str(args.rounds), str(args.pause_ms), str(work.pid),
                   identity["process_created"], "--latency", "--qpc-windows", "--notify-round", "--output", directory / HUNT]
        with child(command) as reader:
            check_running_image(files, reader, exe)
            for n in range(1, args.rounds + 1):
                check(line(reader.stderr, 20 + args.pause_ms/1000) == f"hunt-burden-round {n}".encode(), "missing native round notice")
                if n != args.rounds:
                    started = time.monotonic()
                    for slot in range(args.per_gap):
                        delay = started + slot * args.pause_ms / (1000 * args.per_gap) - time.monotonic()
                        if delay > 0:
                            time.sleep(delay)
                        calculate()
            result, errors = reader.communicate(timeout=20)
            check(reader.returncode in (0, 1) and result and not errors, "native hunt failed")
        after = awake()
        calculate()
        work.stdin.write(b"stop\n")
        stopped = line(work.stdout).split()
        tail, errors = work.communicate(timeout=15)
        check(work.returncode == 0 and stopped[:1] == [b"stopped"] and len(stopped) == 4 and not tail and not errors,
              "private worker did not close its trace")
    receipt_pin = publish_new(directory / RECEIPT, lambda f: f.write(result))
    native_receipt = BURDEN["decode"](result)
    with files.hold(directory / HUNT) as hunt, files.hold(directory / TRACE) as trace:
        hunt_pin = file_hash(hunt)
        check(hunt_pin == native_receipt["source_sha256"], "native hunt digest mismatch")
        trace_pin = file_hash(trace)
    cfg = dict(schema=STUDY, run=session, pid=identity["pid"], created=identity["process_created"], qpc_frequency=str(frequency),
               reader_sha256=file_hash(exe), worker_sha256=file_hash(binary), workload_source_sha256=source_pin,
               hunt_sha256=hunt_pin, receipt_sha256=receipt_pin, etl_sha256=trace_pin, rounds=args.rounds, pause_ms=args.pause_ms,
               per_gap=args.per_gap, provider_requested=not args.no_clr_events, reader_bounds=[str(before), str(after)],
               requests=requests, stop_loss=list(map(int, stopped[1:])))
    pin = publish_new(directory / MANIFEST, lambda f: f.write(encoded(cfg)))
    return dict(study_sha256=pin, registered_requests=len(requests)), 0


def replay(args, directory, exe, files, stack):
    def read_json(name, expected, maximum):
        opened = stack.enter_context(files.hold(directory / name))
        raw = opened.read(maximum + 1)
        check(0 < len(raw) <= maximum and sha(raw) == digest(expected), "invalid size or digest for " + name)
        return BURDEN["decode"](raw)

    cfg = read_json(MANIFEST, args.sha256, 128 << 10)
    check(cfg["schema"] == STUDY and file_hash(exe) == digest(cfg["reader_sha256"]), "reader or study identity mismatch")
    for name, key in ((WORKER, "worker_sha256"), (SOURCE.name, "workload_source_sha256")):
        with files.hold(directory / name) as original:
            check(0 < os.fstat(original.fileno()).st_size <= 1 << 20 and file_hash(original) == digest(cfg[key]),
                  "workload source or binary digest mismatch")
    source = read_json(HUNT, cfg["hunt_sha256"], 8 << 20)
    receipt = read_json(RECEIPT, cfg["receipt_sha256"], 16384)
    trace = directory / TRACE
    opened = stack.enter_context(files.hold(trace))
    check(0 < os.fstat(opened.fileno()).st_size <= 8 << 20 and file_hash(opened) == digest(cfg["etl_sha256"]),
          "private ETL size or digest mismatch")
    native = subprocess.run([args.exe, "--etl-profile", trace, "--sha256", cfg["etl_sha256"], "--clr-evidence", "--limit", "1"],
                            capture_output=True, timeout=45)
    check(native.returncode in (0, 1) and native.stdout, "native CLR reader failed")
    profile = BURDEN["decode"](native.stdout)
    check(profile["source_sha256"] == cfg["etl_sha256"] and 0 < profile["records_seen"] <= 65536 and
          profile["log_header"]["log_mode"] == PRIVATE_FILE, "unexpected private ETL mode or size")
    with tempfile.TemporaryDirectory() as scratch:
        xml = Path(scratch) / "events.xml"
        decoded = subprocess.run([files.tracerpt, trace, "-o", xml, "-of", "XML", "-rts", "-y"],
                                 cwd=scratch, capture_output=True, timeout=45)
        check(decoded.returncode == 0 and 0 < xml.stat().st_size <= 96 << 20, "Windows ETL decoding failed or exceeded the limit")
        report = adjudicate(cfg, source, receipt, BURDEN, profile, xml)
    report["study_sha256"] = args.sha256
    return report, int(not report["complete"])


def main():
    if not safe_output(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("capture", "replay"):
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument("--exe", required=True, help="local x64 KnLiveDbg executable")
        p.add_argument("--directory", required=True, help="private study directory, new for capture")
        if name == "capture":
            p.add_argument("--rounds", type=int, default=3)
            p.add_argument("--pause-ms", type=int, default=1500)
            p.add_argument("--per-gap", type=int, default=4, help="arithmetic requests per interval between hunt rounds")
            p.add_argument("--no-clr-events", action="store_true", help="negative control with the CLR provider left disabled")
        else:
            p.add_argument("--sha256", required=True, help="separately retained study digest")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows is required to read this private ETL")
        args.exe, directory = local_path(args.exe), local_path(args.directory)
        files = WindowsFiles()
        with ExitStack() as stack:
            held = set()
            files.parents(stack, args.exe.parent, held)
            files.parents(stack, directory.parent if args.command == "capture" else directory, held)
            exe = stack.enter_context(files.hold(args.exe))
            result, status = (capture if args.command == "capture" else replay)(args, directory, exe, files, stack)
            return write_result(encoded(result)) or status
    except (OSError, ValueError, KeyError, TypeError, AttributeError, TimeoutError, subprocess.TimeoutExpired, ParseError,
            RecursionError, OverflowError) as error:
        if safe_output(sys.argv[1:]):
            print("CLR workload study failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
