"""Prepare, approve once, or recover an owned Windows event and semaphore wait."""
import argparse
from contextlib import ExitStack
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import own_reader_lifetime
from owned_module_benchmark import check, encoded, sha, uint
from saved_etl_comparison import digest, write_result
from wait_lab_journal import READER, ROLE, WITNESS, approval_frame, native_source, slot
import wait_lab_signal as signal
from wait_lab_store import K, Operation, Store, api, checked, close


def number(text):
    check(text.isascii() and text.isdecimal() and len(text) <= 5, "decimal number required")
    return int(text)


class Options(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, allow_abbrev=False, **kwargs)

    def error(self, message):
        raise ValueError("invalid command")


class Once(argparse.Action):
    def __call__(self, parser, args, value, option_string=None):
        check(getattr(args, self.dest, None) is None, "repeated argument")
        setattr(args, self.dest, value)


def arguments():
    cli = Options(description=__doc__)
    subs = cli.add_subparsers(dest="command", required=True)
    for command, help_text in (
        ("init", "create a new private lab directory"),
        ("prepare", "register new unnamed objects, one wait and state probes without launching"),
        ("run", "approve a prepared request by digest and attempt it once"),
        ("status", "read durable status without dispatch"),
        ("investigate", "replay one slot from the pinned operation without dispatch"),
        ("graph", "replay the wait graph and any verified parent signal from a pinned operation"),
    ):
        parser = subs.add_parser(command, help=help_text, description=help_text)
        parser.add_argument("--store", action=Once, required=True)
        if command in ("prepare", "run"):
            parser.add_argument("--exe", action=Once, required=True, help="trusted local KnLiveDbg executable")
        if command == "prepare":
            parser.add_argument("--sha256", action=Once, required=True, help="expected executable digest")
            parser.add_argument("--mode", action=Once, choices=("any", "all"), required=True)
            parser.add_argument("--timeout-ms", action=Once, type=number, required=True, help="0..30000")
            parser.add_argument("--signal-slot", action=Once, type=number,
                                help="zero-based unready slot for one parent signal after observing Waiting")
            parser.add_argument("--object", dest="objects", action="append", required=True,
                                help="1..16 ordered objects: auto:0|1, manual:0|1, sem:count:maximum (maximum 1..16)")
        if command in ("run", "status", "investigate", "graph"):
            parser.add_argument("--operation", action=Once, required=True, help="operation ID from prepare")
        if command == "run":
            parser.add_argument("--approve", action=Once, required=True, help="reviewed request_sha256")
        if command in ("status", "investigate", "graph"):
            parser.add_argument("--head", action=Once, required=command != "status", help="expected latest checkpoint digest")
        if command == "graph":
            parser.add_argument("--check-graph", action=Once, help="compare graph output with an independently saved SHA-256")
        if command == "investigate":
            parser.add_argument("--slot", action=Once, type=number, required=True)
    return cli.parse_args()


class Fixtures:
    """The only operands come from fresh unnamed parent objects."""
    def __init__(self):
        self.handles = []
        self.passed = []
        self.selectors = []

    def create(self, states):
        event = api(K, "CreateEventW", w.HANDLE, w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR)
        semaphore = api(K, "CreateSemaphoreW", w.HANDLE, w.LPVOID, w.LONG, w.LONG, w.LPCWSTR)
        duplicate = api(K, "DuplicateHandle", w.BOOL, w.HANDLE, w.HANDLE, w.HANDLE, c.POINTER(w.HANDLE),
                        w.DWORD, w.BOOL, w.DWORD)
        current = api(K, "GetCurrentProcess", w.HANDLE)()
        for state in states:
            if "manual_reset" in state:
                kind = "event"
                h = checked(event(None, state["manual_reset"], state["signaled"], None))
            else:
                kind = "semaphore"
                h = checked(semaphore(None, state["current_count"], state["maximum_count"], None))
            self.handles.append(h)
            child = w.HANDLE()
            checked(duplicate(current, h, current, c.byref(child), 0x100001, True, 0))
            self.passed.append(child.value)
            self.selectors.extend(["--inherited-" + kind, str(child.value)])

    def observe(self, states):
        wait = api(K, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        results, errors = [], []
        for h, state in zip(self.handles, states):
            probes = []
            for _ in range(state.get("maximum_count", 1) + 1):
                probes.append(wait(h, 0))
                if probes[-1] != 0:
                    break
            errors.append(c.get_last_error() if probes[-1] == 0xffffffff else 0)
            results.append(probes)
        return results, errors

    def release(self):
        errors = []
        for h in self.passed + self.handles:
            errors.append(0 if close(h) else c.get_last_error())
        self.passed.clear()
        self.handles.clear()
        return errors


def dispatch(op, report, path, pinned, fixtures, caller):
    request = report["request"]
    files = op.store.files
    cmd = [str(path), "--mode", "lab", "--wait-objects", request["mode"], str(request["timeout_ms"]),
           "--allow-capture", "--allow-consume", "--max-satisfied", str(report["expected"]["max_satisfied"]),
           *fixtures.selectors]
    startup = subprocess.STARTUPINFO()
    startup.lpAttributeList = {"handle_list": fixtures.passed}
    with subprocess.Popen(cmd, executable=path, cwd=path.parent, startupinfo=startup, close_fds=True,
                          creationflags=subprocess.CREATE_NO_WINDOW, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        watchdog = threading.Timer(15 + request["timeout_ms"] / 1000, child.kill)
        watchdog.start()
        try:
            generation = files.process_identity(child.pid, process_handle=int(child._handle))
            binding = files.image_binding(child.pid, pinned, process_handle=int(child._handle))
            op.append("started", dict(child=generation, image_binding=binding["status"]))
            prefix = b"".join(child.stdout.readline(24577) for _ in range(4))
            # Validating, flushing and reopening the exact offer are required
            # before releasing the single approval frame to the live child.
            op.append("dispatched", native_source(prefix))
            reply = approval_frame(prefix)
            # One unbuffered write. On expiration Windows may report EINVAL
            # for a closed pipe. Never flush the same reply again on close.
            try:
                sent, error = os.write(child.stdin.fileno(), reply), 0
            except OSError as exc:
                sent, error = None, exc.errno
            extra = {}
            if caller:
                extra["signal"] = None
                if sent == len(reply):
                    prefix += b"".join(child.stdout.readline(24577) for _ in range(2))
                    view = READER["assess"](prefix, sha(prefix))
                    extra["signal"] = caller.observe(prefix, view, request, fixtures)
            check(len(prefix) <= READER["LIMIT"], "journal prefix exceeds limit")
            raw = prefix + child.stdout.read(READER["LIMIT"] + 1 - len(prefix))
            check(len(raw) <= READER["LIMIT"], "journal exceeds limit")
            code = child.wait(timeout=5)
        finally:
            watchdog.cancel()
            watchdog.join()
            if child.poll() is None:
                child.kill()
                child.wait()
    op.append("engine_returned", dict(exit_code=code, approval_bytes=sent, approval_errno=error,
                                      **native_source(raw), **extra))


def run(op, args, report):
    check(report["state"] == "prepared" and digest(args.approve) == report["request_sha256"],
          "operation is not available for this approval")
    path, pinned, image = op.store.image(args.exe)
    check(image == report["request"]["executable"], "approved image changed")
    own_reader_lifetime()
    caller = None
    if "signal" in report["request"]:
        from wait_lab_signal_capture import ParentSignal
        caller = ParentSignal(op.store.files)
        parent = caller.parent
    else:
        parent = op.store.files.process_identity(os.getpid())
    op.append("admitted", dict(approval_sha256=args.approve, parent=parent))
    fixtures = Fixtures()
    try:
        states = report["expected"]["before"]
        fixtures.create(states)
        dispatch(op, report, path, pinned, fixtures, caller)
        probes, probe_errors = fixtures.observe(states)
    finally:
        errors = fixtures.release()
    return op.append("effect_checked", dict(probe_results=probes, probe_win32=probe_errors, close_win32=errors))[0]


def execute(args, stack):
    store = Store(stack, args.store, initialize=args.command == "init")
    if args.command == "init":
        return dict(schema="kn.lab_wait_store.v1", **store.binding), 0
    if args.command == "prepare":
        _, _, image = store.image(args.exe)
        check(image["sha256"] == digest(args.sha256), "image digest mismatch")
        plan = dict(role=ROLE, executable=image, mode=args.mode, timeout_ms=args.timeout_ms,
                    objects=args.objects, witness=WITNESS)
        if args.signal_slot is not None:
            index = uint(args.signal_slot, len(args.objects)-1)
            plan.update(role=signal.ROLE, signal=signal.plan(index, slot(args.objects[index])))
        report, _ = Operation(store, uuid.uuid4().hex).append("prepared", plan)
        return report, 0

    op = Operation(store, args.operation)
    report, source = op.load()
    if args.command == "run":
        report = run(op, args, report)
    elif args.head is not None:
        check(report["head_sha256"] == digest(args.head), "operation head changed")
    if args.command == "graph":
        check(source is not None, "no retained journal")
        return READER["graph"](source, report["journal_sha256"], args.check_graph, records=op.raw,
                               scope=op.scope, head=args.head)
    if args.command == "investigate":
        check(source is not None, "no retained journal")
        result = READER["investigate"](source, report["journal_sha256"], uint(args.slot, 15), READER["MAX_LINES"])
        if "parent_signal" in report:
            combined = dict(schema="kn.lab_wait_investigation.v2", head_sha256=report["head_sha256"],
                            parent=report["parent"], parent_signal=report["parent_signal"],
                            effect_verified=report["effect_verified"], journal_investigation=result)
            return combined, 0 if report["effect_verified"] and result["replay_status"] == "complete" else 1
        return result, 0 if result["replay_status"] == "complete" else 1
    return report, 0 if report["effect_verified"] else 1


def main():
    # Denials, parser output and successful responses must not be redirected
    # onto a checkpoint, even through a different name.
    for stream in (sys.stdout, sys.stderr):
        if stream is None or not (stream.isatty() or stat.S_ISFIFO(os.fstat(stream.fileno()).st_mode)):
            return 3
    try:
        with ExitStack() as stack:
            result, code = execute(arguments(), stack)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError, subprocess.SubprocessError):
        result = dict(schema="kn.lab_wait_error.v1", state="unavailable", automatic_retry=False)
        code = 2
    return 3 if write_result(encoded(result)) else code


if __name__ == "__main__":
    raise SystemExit(main())
