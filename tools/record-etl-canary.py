"""Observe a private ETW canary writer using its parent's retained Windows handles."""
import argparse
from contextlib import ExitStack
import ctypes
from ctypes import wintypes as w
import json
import msvcrt
import os
import re
import stat
import struct
import subprocess
import sys
import time
import uuid

from etl_reader_process import WindowsFiles, check_running_image, clock_reader, file_hash
from owned_module_benchmark import check, encoded, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


HELLO = struct.Struct("<4sIIIQ16s")
SUPERVISOR = struct.Struct("<4sIIIQQ16s")
REPORT_LIMIT = 512 << 10
CAPTURE_SCHEMA = "kn.etl_canary_observation.v1"


class Observer:
    """Use only handles supplied by creation of this child or duplicated from it."""

    def __init__(self):
        api = ctypes.WinDLL("kernel32", use_last_error=True)

        def fn(name, result, *args):
            f = getattr(api, name)
            f.argtypes, f.restype = args, result
            return f

        self.peek = fn("PeekNamedPipe", w.BOOL, w.HANDLE, w.LPVOID, w.DWORD, w.LPVOID,
                       ctypes.POINTER(w.DWORD), w.LPVOID)
        self.duplicate = fn("DuplicateHandle", w.BOOL, w.HANDLE, w.HANDLE, w.HANDLE, ctypes.POINTER(w.HANDLE),
                            w.DWORD, w.BOOL, w.DWORD)
        self.current = fn("GetCurrentProcess", w.HANDLE)
        self.get_pid = fn("GetProcessId", w.DWORD, w.HANDLE)
        self.get_tid = fn("GetThreadId", w.DWORD, w.HANDLE)
        self.owner = fn("GetProcessIdOfThread", w.DWORD, w.HANDLE)
        self.wait = fn("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.thread_times = fn("GetThreadTimes", w.BOOL, w.HANDLE, *(ctypes.POINTER(w.FILETIME),) * 4)
        self.exit_code = fn("GetExitCodeThread", w.BOOL, w.HANDLE, ctypes.POINTER(w.DWORD))
        self.tick = clock_reader(api, "QueryPerformanceCounter", True)
        self.frequency = clock_reader(api, "QueryPerformanceFrequency", True)

    def greeting(self, child):
        # Wait for the complete frame. Process creation alone says nothing
        # about when the writer thread exists or whether it can still run.
        pipe = msvcrt.get_osfhandle(child.stderr.fileno())
        size = w.DWORD()
        deadline = time.monotonic() + 30
        while self.peek(pipe, None, 0, None, ctypes.byref(size), None):
            if size.value >= HELLO.size:
                magic, pid, tid, reserved, remote, session = HELLO.unpack(child.stderr.read(HELLO.size))
                check(magic == b"KNW1" and pid == child.pid and tid and not reserved and remote, "invalid writer frame")
                return tid, remote, session
            if child.poll() is not None or time.monotonic() > deadline:
                break
            time.sleep(.005)
        raise ValueError("writer handshake unavailable")

    def times(self, query, handle):
        data = [w.FILETIME() for _ in range(4)]
        if not query(handle, *(ctypes.byref(t) for t in data)):
            raise ctypes.WinError(ctypes.get_last_error())
        created, exited = [t.dwHighDateTime << 32 | t.dwLowDateTime for t in data[:2]]
        check(created > 0, "missing object creation time")
        return str(created), str(exited)

    def bind(self, stack, files, pinned, child, row):
        tid, remote, session = self.greeting(child)
        row["session_id"] = str(uuid.UUID(bytes_le=session)).upper()
        process = int(child._handle)
        check_running_image(files, child, pinned)
        check(files.image_binding(child.pid, pinned, process_handle=process)["status"] == "matched",
              "child image name mismatch")
        thread = w.HANDLE()
        # SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION. No reopen by TID.
        if not self.duplicate(process, remote, self.current(), ctypes.byref(thread), 0x100800, False, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        stack.callback(files.close, thread)
        row.update(image_identity_matched=True, writer_pid=self.get_pid(process), writer_tid=self.get_tid(thread),
                   thread_owner_pid=self.owner(thread))
        check(row["writer_pid"] == child.pid == row["thread_owner_pid"] and row["writer_tid"] == tid,
              "writer identity mismatch")
        row["process_create_filetime"], _ = self.times(files.process_times, process)
        row["thread_create_filetime"], _ = self.times(self.thread_times, thread)
        row.update(process_wait_before=self.wait(process, 0), thread_wait_before=self.wait(thread, 0))
        check(row["process_wait_before"] == row["thread_wait_before"] == 258, "premature exit")
        row["witness_ready_qpc"] = str(self.tick())
        return thread, session

    def supervisor_gate(self, child, thread, session, row):
        # These are values in this observer's handle table. Only the
        # launching supervisor may query them, while both objects are live.
        frame = SUPERVISOR.pack(b"KNL1", child.pid, row["writer_tid"], 0, int(child._handle), thread.value, session)
        check(sys.stderr.buffer.write(frame) == len(frame), "incomplete writer gate")
        sys.stderr.buffer.flush()
        pipe = msvcrt.get_osfhandle(sys.stdin.fileno())
        size = w.DWORD()
        deadline = time.monotonic() + 8
        while self.peek(pipe, None, 0, None, ctypes.byref(size), None):
            if size.value:
                check(size.value == 16 and sys.stdin.buffer.read(16) == session, "wrong supervisor session")
                return
            if child.poll() is not None or time.monotonic() >= deadline:
                break
            time.sleep(.005)
        raise ValueError("supervisor release unavailable")

    def finish(self, files, child, thread, row):
        process = int(child._handle)
        row.update(process_wait_after=self.wait(process, 0), thread_wait_after=self.wait(thread, 0))
        check(row["process_wait_after"] == row["thread_wait_after"] == 0, "exit unobserved")
        row["witness_end_qpc"] = str(self.tick())
        row["process_create_filetime_at_exit"], row["process_exit_filetime"] = self.times(files.process_times, process)
        row["thread_create_filetime_at_exit"], row["thread_exit_filetime"] = self.times(self.thread_times, thread)
        code = w.DWORD()
        if not self.exit_code(thread, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        row.update(process_exit_code=child.returncode, thread_exit_code=code.value)
        check(child.returncode == code.value == 0, "unsuccessful exit")
        for kind in ("process", "thread"):
            check(row[kind + "_create_filetime"] == row[kind + "_create_filetime_at_exit"], "creation time changed")
        times = [int(row[key]) for key in ("observer_create_filetime", "process_create_filetime", "thread_create_filetime",
                                           "thread_exit_filetime", "process_exit_filetime")]
        check(times == sorted(times), "unordered lifetime")


def observe(files, pinned, command, result, supervisor_gate=False):
    api = Observer()
    created, _ = api.times(files.process_times, api.current())
    row = dict(schema="kn.etl_canary_writer_witness.v1", status="observed", observer_pid=os.getpid(),
               observer_create_filetime=created, qpc_frequency=str(api.frequency()), witness_begin_qpc=str(api.tick()))
    with ExitStack() as stack:
        child = stack.enter_context(subprocess.Popen(command, executable=command[0], bufsize=0, stdin=subprocess.PIPE,
                                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, close_fds=True))
        try:
            result["stage"] = "writer_gate"
            thread, session = api.bind(stack, files, pinned, child, row)
            if supervisor_gate:
                result["stage"] = "supervisor_gate"
                api.supervisor_gate(child, thread, session, row)
            result["stage"] = "writer_exit"
            raw, errors = child.communicate(input=session, timeout=60)
            api.finish(files, child, thread, row)
            check(not errors and 0 < len(raw) <= REPORT_LIMIT, "invalid writer output")
            return raw, row
        finally:
            if child.poll() is None:
                # EOF cancels the gate. Allow the controller to stop its
                # private session even when the parent could not bind.
                try:
                    child.communicate(timeout=15)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.communicate(timeout=15)


def compare(raw, row, exe_pin):
    report = json.loads(raw)
    check(report["schema"] == "kn.etl_canary.v3" and report["status"] == "matched" and
          report["canary_code"]["exe_sha256"] == exe_pin and report["writer_tid"] == row["writer_tid"],
          "unmatched writer")
    placement = report["canary_placement"]
    for key in ("writer_pid", "process_create_filetime", "thread_create_filetime", "qpc_frequency"):
        check(placement[key] == row[key], "writer placement mismatch")
    life = placement["writer_lifetime"]
    for key in ("thread_create_filetime_at_exit", "thread_exit_filetime", "thread_exit_code"):
        check(life[key] == row[key], "writer exit mismatch")
    check(int(row["witness_begin_qpc"]) <= int(row["witness_ready_qpc"]) <= int(life["writer_release_qpc"]) <=
          int(life["writer_exit_observed_qpc"]) <= int(row["witness_end_qpc"]), "writer clock mismatch")
    etl = f"kn-etw-canary-{str(uuid.UUID(report['session_id'])).upper()}.etl"
    check(report["session_id"] == row["session_id"] and report["etl_name"] == etl, "unexpected recording identity")
    row.update(exe_sha256=exe_pin, canary_report_sha256=sha(raw), etl_sha256=digest(report["etl_sha256"]),
               provider_id=report["provider_id"])
    return etl


def acquire(args, result):
    files, held = WindowsFiles(), set()
    exe = local_path(args.exe)
    folder = local_path(args.output)
    pin = digest(args.exe_sha256.lower())
    challenge = args.supervisor_challenge
    if challenge is not None:
        check(digest(challenge) != "0" * 64, "invalid supervisor challenge")
    check(exe.suffix.lower() == ".exe" and len(args.cpu) <= 64, "invalid executable or CPU count")
    check(len(set(args.cpu)) == len(args.cpu) and all(re.fullmatch(r"0:(?:[0-9]|[1-5][0-9]|6[0-3])", cpu)
                                                     for cpu in args.cpu), "invalid or repeated CPU")
    with ExitStack() as stack:
        files.parents(stack, exe.parent, held)
        image = stack.enter_context(files.hold(exe))
        check(0 < os.fstat(image.fileno()).st_size <= 64 << 20 and file_hash(image) == pin, "writer hash mismatch")
        result["stage"] = "output_directory"
        files.parents(stack, folder.parent, held)
        folder.mkdir()
        files.parents(stack, folder, held)
        command = [exe, "--etl-canary", folder, "--verify-code", pin, "--witness-writer"]
        if args.probe_loss:
            command.append("--probe-loss")
        for cpu in args.cpu:
            command.extend(("--cpu", cpu))
        result["stage"] = "launch"
        raw, row = observe(files, image, command, result, args.supervisor_writer_gate)
        result["stage"] = "writer_comparison"
        name = compare(raw, row, pin)
        etl, receipt, witness = folder / name, folder / "writer.json", folder / "writer-witness.json"
        result["stage"] = "recording"
        recording = stack.enter_context(files.hold(etl))
        check(0 < os.fstat(recording.fileno()).st_size <= 4 << 20 and file_hash(recording) == row["etl_sha256"],
              "recording hash mismatch")
        result["stage"] = "publication"
        retained = [(image, pin), (recording, row["etl_sha256"])]
        for path, data in ((receipt, raw), (witness, encoded(row))):
            expected = sha(data)
            check(publish_new(path, lambda out: out.write(data)) == expected, "publication failed")
            stream = stack.enter_context(files.hold(path))
            check(file_hash(stream) == expected, "published file mismatch")
            retained.append((stream, expected))

        result["stage"] = "replay"
        witness_pin = retained[-1][1]
        replay = subprocess.run([exe, "--etl-canary-replay", etl, "--sha256", row["etl_sha256"],
                                 "--report", receipt, row["canary_report_sha256"], "--reference-image", exe, pin,
                                 "--writer-witness", witness, witness_pin],
                                executable=exe, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        check(replay.returncode == 0 and not replay.stderr and len(replay.stdout) <= REPORT_LIMIT, "replay refused")
        proof = json.loads(replay.stdout)
        check(proof["schema"] == "kn.etl_canary_replay.v2" and proof["status"] == "matched" and
              proof["writer_witness"]["writer_witness_sha256"] == witness_pin and
              proof["writer_witness"]["status"] == "matched" and
              all(proof[key] == row[key] for key in ("etl_sha256", "exe_sha256", "canary_report_sha256")) and
              all(file_hash(stream) == expected for stream, expected in retained), "replay mismatch")
        result.update(status="matched", stage=None, exe_sha256=pin, etl_name=name, etl_sha256=row["etl_sha256"],
                      canary_report_sha256=row["canary_report_sha256"], writer_witness_sha256=witness_pin,
                      contexts_replayed=proof["contexts_replayed"], rejected_writes_reported=proof["rejected_writes_reported"],
                      verified_level=proof["verified_level"])
        if challenge is not None:
            # An echo alone grants no trust. Only the supervising process
            # holds the key and observes the recorder's lifetime from outside.
            result["observer_challenge"] = challenge
            for field in ("session_id", "provider_id", "observer_pid", "observer_create_filetime", "process_exit_filetime",
                          "qpc_frequency", "witness_begin_qpc", "witness_end_qpc"):
                result[field] = row[field]


def safe_launch(argv):
    # Argument errors and retries must not append diagnostics to a previous
    # capture, even through a hard link to a file inside that directory.
    if not any(s is not None and stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr)):
        return True
    try:
        paths = []
        for i, arg in enumerate(argv):
            for key in ("--output", "--exe"):
                if arg == key and i + 1 < len(argv):
                    value = argv[i + 1]
                elif arg.startswith(key + "="):
                    value = arg[len(key) + 1:]
                else:
                    continue
                path = local_path(value)
                if key == "--output" and os.path.lexists(path):
                    return False
                paths.append(str(path))
        return outputs_safe(paths)
    except (OSError, ValueError):
        return False


def main():
    if not safe_launch(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--exe", required=True, help="Trusted x64 KnLiveDbg executable")
    parser.add_argument("--exe-sha256", required=True)
    parser.add_argument("--output", required=True, help="New private directory on a local fixed drive")
    parser.add_argument("--cpu", action="append", default=[], metavar="0:N")
    parser.add_argument("--probe-loss", action="store_true")
    parser.add_argument("--supervisor-challenge", help="Exchange a live launch receipt with the signing supervisor")
    parser.add_argument("--supervisor-writer-gate", action="store_true",
                        help="Wait for the supervisor to hold both live writer handles before releasing the writer")
    args = parser.parse_args()
    schema = "kn.etl_canary_observation.v2" if args.supervisor_challenge is not None else CAPTURE_SCHEMA
    if args.supervisor_writer_gate:
        if args.supervisor_challenge is None or not all(
                s is not None and stat.S_ISFIFO(os.fstat(s.fileno()).st_mode) for s in (sys.stdin, sys.stderr)):
            return 2
        schema = "kn.etl_canary_observation.v3"
    result = dict(schema=schema, status="unavailable", stage="inputs")
    try:
        acquire(args, result)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, struct.error, subprocess.SubprocessError):
        pass
    if not outputs_safe([args.exe, args.output]):
        return 2
    return write_result(encoded(result)) or int(result["status"] != "matched")


if __name__ == "__main__":
    raise SystemExit(main())
