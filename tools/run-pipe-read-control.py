"""Exercise cancellation isolation on two real Windows pipe READs or replay a private recording."""

import argparse
from contextlib import ExitStack
import ctypes as c
from ctypes import wintypes as w
import os
from pathlib import Path
import queue
import runpy
import subprocess
import sys
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles, own_reader_lifetime
from owned_module_benchmark import check, encoded, publish_new, sha
from pipe_read_control import LIMIT, replay
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


class Pipe:
    """One local outbound instance. Only a fixed test pattern is written."""

    def __init__(self, stack):
        api = c.WinDLL("kernel32", use_last_error=True)
        create = api.CreateNamedPipeW
        create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, w.DWORD, c.c_void_p]
        create.restype = w.HANDLE
        api.CloseHandle.argtypes = [w.HANDLE]
        self.client = api.GetNamedPipeClientProcessId
        self.client.argtypes = [w.HANDLE, c.POINTER(w.ULONG)]
        self.send = api.WriteFile
        self.send.argtypes = [w.HANDLE, c.c_void_p, w.DWORD, c.POINTER(w.DWORD), c.c_void_p]
        self.name = r"\\.\pipe\kn-read-" + os.urandom(16).hex()
        self.handle = create(self.name, 0x80002, 8, 1, 8192, 8192, 1000, None)
        if self.handle == w.HANDLE(-1).value:
            raise c.WinError(c.get_last_error())
        stack.callback(self.close, api)

    def close(self, api):
        if not api.CloseHandle(self.handle):
            raise c.WinError(c.get_last_error())

    def client_id(self, child):
        pid = w.ULONG()
        if not self.client(self.handle, c.byref(pid)):
            raise c.WinError(c.get_last_error())
        check(child.proc.poll() is None and pid.value == child.proc.pid, "unexpected pipe client")
        return pid.value

    def write(self):
        sent = w.DWORD()
        if not self.send(self.handle, b"P" * 4096, 4096, c.byref(sent), None):
            raise c.WinError(c.get_last_error())
        check(sent.value == 4096, "incomplete pipe write")
        return sent.value


def exercise(pipe, child, workers, tick, cancelled):
    samples = workers.start()
    sent, pending, admitted = [], [], []
    for slot, phase in enumerate(("first", "both")):
        sent.append(tick())
        child.send(read=True, slot=slot, trace_read=True, trace_pipe_ack=True)
        entry = child.receive()
        admitted.append(tick())
        check(entry["kind"] == "pending" and entry["slot"] == slot
              and entry["tid"] == child.ready["tids"][slot], "missing pending READ")
        pending.append(entry)
        workers.sample(samples, phase)
    held = workers.sample_events(child)
    cancel = [tick()]
    child.send(cancel=True, slot=cancelled)
    # The cancellation acknowledgement and the terminal reply can race.
    pair = [child.receive(), child.receive()]
    cancel.append(tick())
    check(sorted(v["kind"] for v in pair) == ["cancel", "io"], "unexpected cancellation replies")
    ack, failed = sorted(pair, key=lambda v: v["kind"])
    check(ack["ok"] and failed["slot"] == cancelled and failed["error"] == 995, "unexpected cancellation")
    workers.sample(samples, "separated")
    separated = workers.sample_events(child)
    start = tick()
    written = pipe.write()
    end = tick()
    result = child.receive()
    done = tick()
    workers.sample(samples, "final")
    return dict(trace_send_qpc=sent, trace_pipe_pending=pending, trace_pipe_admitted_qpc=admitted,
                trace_event_cut=held, trace_pipe_cancel_qpc=cancel, trace_caller_cancel=ack,
                trace_pipe_separated=separated, trace_pipe_write_qpc=[start, end], trace_pipe_written=written,
                trace_pipe_done_qpc=done, trace_caller_replies=[failed, result], trace_wait_capture=samples)


def capture():
    live = runpy.run_path(str(Path(__file__).with_name("run-pending-io-trace-e2e.py")))
    race = live["race"]
    with ExitStack() as stack:
        pipe = Pipe(stack)
        suite = SimpleNamespace(path=pipe.name, children=[])
        try:
            child, launch = live["start_issuer"](suite)
            client = pipe.client_id(child)
            workers = live["ReadWorkers"](stack, child, True)
            hz = race["tick"](race["kernel"].QueryPerformanceFrequency)
            rounds = [exercise(pipe, child, workers, race["tick"], slot) for slot in (0, 1)]
            live["retire_issuer"](child, launch)
        finally:
            for child in suite.children:
                if child.proc.poll() is None or child.reader.is_alive() or not child.proc.stdin.closed:
                    child.close(force=True)
    launch.update(schema="kn.pipe_read_control.v1", trace_pipe_client=client,
                  trace_control_hz=hz, trace_pipe_rounds=rounds)
    return encoded(launch)


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--capture", action="append", metavar="NEW.knpipecontrol",
                        help="run both cancellation orders without a driver or ETW and save the private recording")
    source.add_argument("--replay", action="append", nargs=2, metavar=("FILE", "SHA256"),
                        help="check one pinned recording after issuer exit, with no new READs")
    parser.add_argument("--details", action="store_true", help="print the private replay analysis instead of counts")
    args = parser.parse_args()
    check(len(args.capture or args.replay) == 1, "select one control input or destination")
    path = local_path(args.capture[0] if args.capture else args.replay[0][0])
    files = WindowsFiles()
    with ExitStack() as stack:
        files.parents(stack, path.parent, set())
        if args.capture:
            check(path.suffix.lower() == ".knpipecontrol" and not os.path.lexists(path), "new .knpipecontrol file required")
            own_reader_lifetime()
            raw = capture()
            pin = sha(raw)
        else:
            pin = digest(args.replay[0][1].lower())
            stream = stack.enter_context(files.hold(path))
            check(outputs_safe(sys.argv[1:], stream) and 0 < os.fstat(stream.fileno()).st_size <= LIMIT,
                  "recording size or output alias")
            raw = stream.read(LIMIT + 1)
        report = replay(raw, pin)
        check(outputs_safe(sys.argv[1:]), "unsafe output")
        if args.capture:
            check(publish_new(path, lambda out: out.write(raw)) == pin, "published recording changed")
        receipt = dict(schema="kn.pipe_read_receipt.v1", status=report["status"], trace_pipe_sha256=pin,
                       trace_pipe_verified=sum(r["status"] == "observed" for r in report["trace_pipe_results"]),
                       trace_pipe_report_sha256=sha(encoded(report)))
        return write_result(encoded(report if args.details else receipt)) or int(report["status"] == "partial")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, TypeError, OSError, RuntimeError, RecursionError, AssertionError,
            queue.Empty, subprocess.TimeoutExpired) as error:
        if outputs_safe(sys.argv[1:]):
            print("pipe READ control failed:", type(error).__name__, file=sys.stderr)
        raise SystemExit(2)
