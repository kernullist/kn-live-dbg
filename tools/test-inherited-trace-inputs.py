"""Compare inherited trace read receipts with files and Windows byte-range locks."""

import argparse
import ctypes
from ctypes import wintypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time


TRACE = runpy.run_path(str(Path(__file__).with_name("test-execution-trace.py")))
V8 = runpy.run_path(str(Path(__file__).with_name("test-v8-profile.py")))
BLOCK = 65536
LIMIT = 2 << 20
LOG_LIMIT = 64 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


def unique(items):
    value = dict(items)
    if len(value) != len(items):
        raise ValueError("duplicate output field")
    return value


def expect(stage, status, *, size=None, final=None, calls=0, requested=0, count=0, pin=None,
           reopen=0, error=None, limit=LIMIT):
    def decimal(value):
        return str(value) if value is not None else None

    return dict(schema="kn.inherited_trace_input.v1", scope="standard_input", stage=stage, status=status,
                limit_bytes=str(limit), file_bytes=decimal(size), final_file_bytes=decimal(final),
                read_calls=str(calls), requested_bytes=str(requested), bytes_read=str(count), bytes_sha256=pin,
                reopen_ntstatus=decimal(reopen), failed_query_ntstatus=None, win32_error=decimal(error))


def complete(data, limit=LIMIT):
    size = len(data)
    return expect("complete", "complete", size=size, final=size, calls=(size + BLOCK - 1) // BLOCK,
                  requested=size, count=size, pin=sha(data), limit=limit)


def exercise(exe, previous=None):
    if not __debug__:
        raise RuntimeError("assertions required")
    stats = dict(receipts=0, legacy=0, locks=0, guards=0)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    for function in (kernel.LockFile, kernel.UnlockFile):
        function.argtypes = [wintypes.HANDLE, *([wintypes.DWORD] * 4)]
        function.restype = wintypes.BOOL
    kernel.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    kernel.CreateFileW.restype = wintypes.HANDLE

    with tempfile.TemporaryDirectory(prefix="kn-trace-reads-") as tmp:
        root = Path(tmp)
        trace = root / "private-marker.kntrace"
        report = root / "report"
        contents = json.dumps(TRACE["fixture"](), separators=(",", ":")).encode()
        v8log = root / "saved.log"
        V8["write_log"](v8log, [*V8["HEADER"], V8["decl"](), V8["tick"](), "profiler,end"])
        log = v8log.read_bytes()
        v8 = ["/v8", sha(log)]
        data = contents.ljust(2 * BLOCK + 37, b" ")
        trace.write_bytes(data)

        def run(program, args, source, code, out=subprocess.PIPE, err=subprocess.PIPE):
            before = source.tell() if hasattr(source, "seekable") and source.seekable() else None
            result = subprocess.run([program, *args], stdin=source, stdout=out, stderr=err, timeout=45, cwd=root)
            assert result.returncode == code, (args[:4], code, result.returncode)
            if before is not None:
                assert source.tell() == before
            return result

        def compare(source, expected, code=0, opts=(), disk=False):
            query = [*prefix, *opts]
            basic = run(exe, query, source, code)
            assert not basic.stderr
            if previous:
                assert basic.stdout == run(previous, query, source, code).stdout
                stats["legacy"] += 1
            args = [*query, "/input-reads"]
            if disk:
                with report.open("xb") as sink:
                    assert not run(exe, args, source, code, out=sink).stderr
                raw = report.read_bytes()
                report.unlink()
            else:
                result = run(exe, args, source, code)
                assert not result.stderr
                raw = result.stdout
            assert b"private-marker" not in raw
            record = json.loads(raw, object_pairs_hook=unique)
            read = record.pop("input_reads")
            assert read == expected, (read, expected)
            assert record == json.loads(basic.stdout, object_pairs_hook=unique)
            if read["status"] != "complete":
                assert record["status"] == "unavailable" and "samples" not in record
            stats["receipts"] += 1
            return record

        for mode in ("offline", "observe"):
            prefix = ["--mode", mode, "trace", "-"]
            with trace.open("rb", buffering=0) as source:
                source.seek(17)
                first = compare(source, complete(data), opts=["/limit", "2"], disk=True)
                assert first["file_sha256"] == sha(data) and not first["live_backend_opened"]
                second = compare(source, complete(data), opts=["/limit", "2", "/cursor", first["next_cursor"]])
                assert [row["sequence"] for row in second["samples"]] == ["3", "4"]
                assert "cursor" in compare(source, complete(data), 1, ["/cursor", "wrong"])["error"]
                for opts, limit in (([], LIMIT), (v8, LOG_LIMIT)):
                    for block in range(3):
                        offset = block * BLOCK
                        length = min(len(data), offset + BLOCK)
                        lock = (msvcrt.get_osfhandle(source.fileno()), length - 1, 0, 1, 0)
                        if not kernel.LockFile(*lock):
                            raise ctypes.WinError(ctypes.get_last_error())
                        try:
                            measured = expect("read", "read_failed", size=len(data), calls=block + 1,
                                              requested=length, count=offset, error=33, limit=limit)
                            compare(source, measured, 1, opts)
                            stats["locks"] += 1
                        finally:
                            if not kernel.UnlockFile(*lock):
                                raise ctypes.WinError(ctypes.get_last_error())
                compare(source, complete(data))

            with v8log.open("rb") as source:
                source.seek(3)
                page = compare(source, complete(log, LOG_LIMIT), opts=v8, disk=True)
                assert page["profile_sha256"] == sha(log) and page["samples_total"] == 1
                wrong = compare(source, complete(log, LOG_LIMIT), 1, ["/v8", "0" * 64])
                assert wrong["error"] == "profile_digest_mismatch"
            short = root / "partial.log"
            short.write_bytes(log.removesuffix(b"profiler,end\n"))
            partial = short.read_bytes()
            with short.open("rb") as source:
                page = compare(source, complete(partial, LOG_LIMIT), 1, ["/v8", sha(partial)])
                assert page["status"] == "partial" and not page["execution_independently_verified"]

            with trace.open("r+b") as writer:
                compare(writer, expect("lease_open", "reopen_failed", reopen=0xC0000043, error=32), 1)
            access = kernel.CreateFileW(str(trace), 0x80, 7, None, 3, 0, None)
            if access == wintypes.HANDLE(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            with os.fdopen(msvcrt.open_osfhandle(access, os.O_RDONLY), "rb") as metadata:
                compare(metadata, expect("input_check", "read_access_missing", reopen=None), 1)
            alternate = Path(str(trace) + ":another")
            alternate.write_bytes(contents)
            with alternate.open("rb") as source:
                compare(source, expect("input_check", "volume_path_rejected", reopen=None), 1)

            # Output admission and grammar must precede the read, including
            # malformed options and an alias opened under a second name.
            for path, opts in ((trace, []), (v8log, v8)):
                original = path.read_bytes()
                alias = root / "alias"
                os.link(path, alias)
                try:
                    with path.open("rb") as source, alias.open("ab") as sink:
                        source.seek(2)
                        args = [*prefix, *opts, "/input-reads"]
                        assert not run(exe, args, source, 2, out=sink).stderr
                        assert not run(exe, [*args, "/input-reads"], source, 2, err=sink).stdout
                        assert not run(exe, [*args, "/code-log", trace, sha(data)], source, 2, err=sink).stdout
                        stats["guards"] += 3
                    named = ["--offline", "!kmon", "trace", path, *opts, "/input-reads"]
                    assert not run(exe, named, subprocess.DEVNULL, 2).stdout
                    stats["guards"] += 1
                finally:
                    alias.unlink()
                assert path.read_bytes() == original

            samples = root / "sizes"
            for body in (b"", b"{", b"\xff", contents.ljust(LIMIT, b" "), b" " * (LIMIT + 1)):
                samples.write_bytes(body)
                if not body or len(body) > LIMIT:
                    status = "size_limit_exceeded" if body else "empty_file"
                    read = expect("read", status, size=len(body))
                else:
                    read = complete(body)
                with samples.open("rb") as source:
                    compare(source, read, int(len(body) != LIMIT), disk=True)

            with samples.open("wb") as stream:
                stream.truncate(LOG_LIMIT + 1)
            with samples.open("rb") as source:
                compare(source, expect("read", "size_limit_exceeded", size=LOG_LIMIT + 1, limit=LOG_LIMIT), 1, v8)
            # A pipe kept open by a silent writer must never reach ReadFile.
            with subprocess.Popen([exe, *prefix, "/input-reads"], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=root) as child:
                try:
                    assert child.wait(timeout=10) == 1
                finally:
                    if child.poll() is None:
                        child.kill()
                out, err = child.communicate()
                info = json.loads(out, object_pairs_hook=unique)["input_reads"]
                assert not err and info["stage"] == "input_check" and info["read_calls"] == "0"
                assert info["file_bytes"] is info["bytes_sha256"] is info["reopen_ntstatus"] is None
                assert info["status"] in ("read_access_missing", "not_disk_file")
                stats["receipts"] += 1

        for mode in ("collect", "lab"):
            with trace.open("rb") as source:
                result = run(exe, ["--mode", mode, "trace", "-", "/input-reads"], source, 5)
            decision = json.loads(result.stdout)
            assert decision["status"] == "blocked_by_policy" and "input_reads" not in decision
            stats["guards"] += 1
        assert trace.read_bytes() == data and v8log.read_bytes() == log
    print("Inherited trace inputs passed", stats)


def interrupt(exe, event):
    """Run only in the dedicated console created below."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handler_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)
    handler = handler_type(lambda kind: kind in (0, 1))
    kernel.SetConsoleCtrlHandler.argtypes = [handler_type, wintypes.BOOL]
    kernel.GetConsoleProcessList.argtypes = [ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    kernel.GenerateConsoleCtrlEvent.argtypes = [wintypes.DWORD, wintypes.DWORD]

    class Counters(ctypes.Structure):
        _fields_ = [(key, ctypes.c_uint64) for key in ("reads", "writes", "other", "received", "sent", "rest")]

    kernel.GetProcessIoCounters.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters)]

    def members():
        pids = (wintypes.DWORD * 3)()
        count = kernel.GetConsoleProcessList(pids, len(pids))
        if not 0 < count <= len(pids):
            raise RuntimeError("unexpected console membership")
        return set(pids[:count])

    if members() != {os.getpid()} or event not in (0, 1):
        raise RuntimeError("isolated test console required")
    if not kernel.SetConsoleCtrlHandler(handler_type(), False) or not kernel.SetConsoleCtrlHandler(handler, True):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        with tempfile.TemporaryDirectory(prefix="kn-trace-interrupt-") as tmp:
            path = Path(tmp) / "owned-input"
            with path.open("wb") as output:
                output.truncate(LOG_LIMIT)
            args = [exe, "--mode", "offline", "trace", "-", "/v8", "0" * 64, "/input-reads"]
            with path.open("rb") as source:
                source.seek(7)
                with subprocess.Popen(args, stdin=source, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                    try:
                        deadline = time.monotonic() + 20
                        io = Counters()
                        while child.poll() is None and time.monotonic() < deadline:
                            if not kernel.GetProcessIoCounters(int(child._handle), ctypes.byref(io)):
                                raise ctypes.WinError(ctypes.get_last_error())
                            if io.reads >= 32 and io.received >= 2 << 20:
                                break
                            time.sleep(0.001)
                        else:
                            raise RuntimeError("input transfer was not observed")
                        if members() != {os.getpid(), child.pid}:
                            raise RuntimeError("unexpected console membership at interruption")
                        if not kernel.GenerateConsoleCtrlEvent(event, 0):
                            raise ctypes.WinError(ctypes.get_last_error())
                        out, err = child.communicate(timeout=30)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait(timeout=10)
                assert source.tell() == 7 and child.returncode == 1 and not err
            result = json.loads(out, object_pairs_hook=unique)
            read = result["input_reads"]
            assert result["status"] == "unavailable" and result["error"] == "cancelled"
            assert result["profile_sha256"] is None and "samples" not in result
            count = int(read["bytes_read"])
            assert 0 < count < LOG_LIMIT and count % BLOCK == 0
            assert read == expect("read", "cancelled", limit=LOG_LIMIT, size=LOG_LIMIT, calls=count // BLOCK,
                                  requested=count, count=count)
            print("Console event", event, "bytes before stop", count)
    finally:
        kernel.SetConsoleCtrlHandler(handler, False)


def interrupt_trials(exe):
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = subprocess.SW_HIDE
    for event in ("0", "1"):
        command = [sys.executable, "-I", "-B", str(Path(__file__).resolve()), "--exe", str(exe),
                   "--console-event", event]
        trial = subprocess.run(command, timeout=65, stdout=subprocess.PIPE, check=True,
                               creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup)
        print(trial.stdout.decode("ascii").strip())


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--interrupts", action="store_true", help="require two real isolated console interruptions")
    parser.add_argument("--console-event", type=int, choices=(0, 1), help=argparse.SUPPRESS)
    args = parser.parse_args()
    cli = args.exe.resolve(strict=True)
    if args.console_event is not None:
        interrupt(cli, args.console_event)
    else:
        exercise(cli, args.previous.resolve(strict=True) if args.previous else None)
        if args.interrupts:
            interrupt_trials(cli)
