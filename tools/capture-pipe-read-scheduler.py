"""Record both owned pipe READs and their scheduler events in a private Windows test directory."""

import argparse
from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes as w
import os
from pathlib import Path
import queue
import runpy
import stat
import subprocess
import sys
import threading
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from mutex_scheduler_session import Session, recover_session, save
from mutex_wait_evidence import decode
from owned_module_benchmark import check, encoded, publish_new, sha
from pipe_read_control import replay
from pipe_scheduler_clock import PAIRS, PREFIX, READ_PREFIX, clean_stop, read_session, validate_marks
from saved_etl_comparison import local_path, outputs_safe, write_result


class Descriptor(ct.Structure):
    _fields_ = [("id", w.USHORT), ("version", ct.c_ubyte), ("channel", ct.c_ubyte),
                ("level", ct.c_ubyte), ("opcode", ct.c_ubyte), ("task", w.USHORT), ("keyword", ct.c_ulonglong)]


def guid(value):
    return (ct.c_ubyte * 16).from_buffer_copy(value.bytes_le)


class Markers:
    """One run-specific provider. Separate activity IDs allow no positional fallback."""

    def __init__(self):
        adv = ct.WinDLL("advapi32")
        self.register = adv.EventRegister
        self.register.argtypes = [w.LPVOID, w.LPVOID, w.LPVOID, ct.POINTER(ct.c_ulonglong)]
        self.unregister = adv.EventUnregister
        self.unregister.argtypes = [ct.c_ulonglong]
        self.enable = adv.EnableTraceEx2
        self.enable.argtypes = [ct.c_ulonglong, w.LPVOID, w.ULONG, ct.c_ubyte, ct.c_ulonglong,
                                ct.c_ulonglong, w.ULONG, w.LPVOID]
        self.write = adv.EventWriteTransfer
        self.write.argtypes = [ct.c_ulonglong, ct.POINTER(Descriptor), w.LPVOID, w.LPVOID, w.ULONG, w.LPVOID]
        self.register.restype = self.unregister.restype = self.enable.restype = self.write.restype = w.ULONG
        self.clock = ct.WinDLL("kernel32").QueryPerformanceCounter
        self.clock.argtypes, self.clock.restype = [ct.POINTER(ct.c_longlong)], w.BOOL
        self.provider = uuid.uuid4()
        self.activities = [uuid.uuid4() for _ in range(PAIRS)]
        self.handle = ct.c_ulonglong()

    def begin(self, session, note):
        provider = guid(self.provider)
        note["trace_pipe_register"] = self.register(provider, None, None, ct.byref(self.handle))
        if note["trace_pipe_register"] == 0:
            note["trace_pipe_enable"] = self.enable(session.handle, provider, 1, 5, 1, 0, 5000, None)
        return note["trace_pipe_enable"] == 0

    def emit(self, opcode, note):
        for task, activity in enumerate(self.activities, 1):
            descriptor = ct.byref(Descriptor(opcode, 1, 0, 4, opcode, task, 1))
            key = guid(activity)
            a, b = ct.c_longlong(), ct.c_longlong()
            addr_a, addr_b = ct.byref(a), ct.byref(b)
            before = self.clock(addr_a)
            status = self.write(self.handle, descriptor, key, None, 0, None)
            after = self.clock(addr_b)
            note["trace_pipe_marks"].append(dict(activity_id=str(activity), opcode=opcode, task=task,
                                                   before_qpc=str(a.value) if before else None,
                                                   after_qpc=str(b.value) if after else None, win32=status))


def finish_session(session, writer, note, files):
    try:
        if note["trace_pipe_register"] == 0:
            note["trace_pipe_unregister"] = writer.unregister(writer.handle)
    finally:
        if note["start_win32"] == 0:
            note["cleanup"] = session.stop(session.handle.value)
            if clean_stop(note["cleanup"]):
                with files.hold(session.path) as stream:
                    note["etl_sha256"] = file_hash(stream)


def acquire(directory, *, pending=None, event_waits=False):
    """Bracket one workload. The fixture callback returns the published launch path and hash."""
    check(pending is None or not event_waits, "pipe event waits require the pipe workload")
    files = WindowsFiles()
    folder = local_path(directory)
    prefix, link, capture = READ_PREFIX, "trace_launch_sha256", pending
    if pending is None:
        prefix, link = PREFIX, "trace_pipe_sha256"
        capture = runpy.run_path(str(Path(__file__).with_name("run-pipe-read-control.py")))["capture"]
    with ExitStack() as stack:
        parents = set()
        files.parents(stack, folder.parent, parents)
        folder.mkdir()
        files.parents(stack, folder, parents)
        session = Session(folder, uuid.uuid4())
        writer = Markers()
        owner = dict(schema=prefix + "_owner.v1", session_id=session.identity.hex)
        owner_pin = save(folder / "owner.json", owner)
        note = dict(schema=prefix + ".v1", status="partial", owner_sha256=owner_pin,
                    trace_pipe_provider=str(writer.provider), trace_pipe_writer_pid=os.getpid(),
                    trace_pipe_writer_tid=threading.get_native_id(), trace_pipe_marks=[],
                    start_win32=None, trace_pipe_register=None, trace_pipe_enable=None, trace_pipe_unregister=None,
                    cleanup=None, etl_file=session.path.name, etl_sha256=None)
        note[link] = None
        raw = None
        try:
            try:
                note["start_win32"] = session.start()
                if note["start_win32"] == 0:
                    save(folder / "started.json", dict(schema=prefix + "_started.v1", owner_sha256=owner_pin,
                                                       session_handle=str(session.handle.value)))
                    if writer.begin(session, note):
                        writer.emit(1, note)
                        raw = capture(event_waits=True) if event_waits else capture()
                        writer.emit(2, note)
            finally:
                finish_session(session, writer, note, files)
            if raw is not None:
                if pending is None:
                    if event_waits:
                        check(decode(raw)["schema"] == "kn.pipe_read_control.v2", "missing event wait capture")
                    pin = publish_new(folder / "reads.knpipecontrol", lambda f: f.write(raw))
                    note[link] = pin
                    evaluated = replay(raw, pin)["status"] == "evaluated"
                else:
                    path, pin = raw
                    with files.hold(path) as stream:
                        raw = stream.read(4097)
                    check(0 < len(raw) <= 4096 and sha(raw) == pin, "issuer launch changed")
                    note[link] = pin
                    evaluated = True
                marks = note["trace_pipe_marks"]
                if (evaluated and note["etl_sha256"]
                        and note["trace_pipe_unregister"] == 0 and len(marks) == 2*PAIRS
                        and all(m["win32"] == 0 and m["before_qpc"] and m["after_qpc"] for m in marks)):
                    validate_marks(note, decode(raw))
                    note["status"] = "captured"
        finally:
            saved = read_session(note) if pending is not None else note
            note_pin = save(folder / "session.knioschedule", saved)
    receipt = dict(schema=prefix + "_receipt.v1", session_sha256=note_pin,
                   **{key: note[key] for key in ("status", "start_win32", "owner_sha256", "etl_file",
                                                "etl_sha256", link)})
    return receipt, int(note["status"] != "captured")


def safe():
    # Even help or a failed recovery must not append to one of the implicit
    # sibling files. This acquisition CLI emits only to pipes or a console.
    return all(not stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s) and outputs_safe(sys.argv[1:])


def main():
    if not safe():
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", required=True, action="append", help="new private local directory, existing for recovery")
    parser.add_argument("--event-waits", action="store_true", help="observe the event pair for each cancellation order")
    recovery = parser.add_mutually_exclusive_group()
    recovery.add_argument("--stop", metavar="OWNER_SHA256", action="append",
                          help="only recover this directory's interrupted pipe scheduler session")
    recovery.add_argument("--stop-read", metavar="OWNER_SHA256", action="append",
                          help="only recover an interrupted pending READ scheduler session")
    args = parser.parse_args()
    stop = args.stop or args.stop_read
    check(not (stop and args.event_waits), "event waits are only available during capture")
    check(len(args.directory) == 1 and (stop is None or len(stop) == 1), "one directory and owner required")
    if stop:
        args.directory, args.owner_sha256 = args.directory[0], stop[0]
        result, code = recover_session(args, prefix=READ_PREFIX if args.stop_read else PREFIX)
    else:
        own_reader_lifetime()
        result, code = acquire(args.directory[0], event_waits=args.event_waits)
    return write_result(encoded(result)) or code


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, AssertionError, queue.Empty,
            RecursionError, subprocess.TimeoutExpired) as error:
        if safe():
            print("pipe scheduler collection failed:", type(error).__name__, file=sys.stderr)
        raise SystemExit(2)
