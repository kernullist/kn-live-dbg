"""Record two cooperating mutex owners and a separately launched Windows WCT collector."""
from contextlib import ExitStack, contextmanager
import ctypes as ct
from ctypes import wintypes as w
import io
import json
import os
from pathlib import Path
import queue
import secrets
import subprocess
import sys
import tempfile
import threading

from etl_reader_process import WindowsFiles, file_hash
from mutex_wait_evidence import ACQUIRED, ABANDONED, TIMEOUT, FAILED, SERIES_LIMIT, ACTOR_LIMIT, token
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import DIAGNOSTIC, digest, local_path, record_bytes


class UnicodeName(ct.Structure):
    _fields_ = [("length", w.USHORT), ("maximum", w.USHORT), ("buffer", w.LPVOID)]


class Windows:
    def __init__(self):
        def api(module, name, result, *args):
            f = getattr(ct.WinDLL(module, use_last_error=True), name)
            f.restype, f.argtypes = result, args
            return f

        def kernel(name, result, *args):
            return api("kernel32", name, result, *args)

        count = ct.POINTER(ct.c_longlong)
        self.counter = kernel("QueryPerformanceCounter", w.BOOL, count)
        self.frequency = kernel("QueryPerformanceFrequency", w.BOOL, count)
        self.create = kernel("CreateMutexW", w.HANDLE, w.LPVOID, w.BOOL, w.LPCWSTR)
        self.open = kernel("OpenMutexW", w.HANDLE, w.DWORD, w.BOOL, w.LPCWSTR)
        self.compare = api("kernelbase", "CompareObjectHandles", w.BOOL, w.HANDLE, w.HANDLE)
        self.wait = kernel("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.release = kernel("ReleaseMutex", w.BOOL, w.HANDLE)
        self.close = kernel("CloseHandle", w.BOOL, w.HANDLE)
        self.get_thread = kernel("GetCurrentThread", w.HANDLE)
        self.tid = kernel("GetCurrentThreadId", w.DWORD)
        self.times = kernel("GetThreadTimes", w.BOOL, w.HANDLE, *([ct.POINTER(w.FILETIME)] * 4))
        self.boot_query = api("ntdll", "NtQuerySystemInformation", w.LONG, w.ULONG, w.LPVOID, w.ULONG, ct.POINTER(w.ULONG))
        self.query_object = api("ntdll", "NtQueryObject", w.LONG, w.HANDLE, w.ULONG, w.LPVOID, w.ULONG, ct.POINTER(w.ULONG))

    def tick(self, *, hz=False):
        out = ct.c_longlong()
        if not (self.frequency if hz else self.counter)(ct.byref(out)) or out.value <= 0:
            raise ct.WinError(ct.get_last_error())
        return str(out.value)

    def boot(self):
        buf, length = (ct.c_ubyte * 64)(), w.ULONG()
        if self.boot_query(90, buf, len(buf), ct.byref(length)) >= 0 and length.value >= 16 and any(buf[:16]):
            return bytes(buf[:16]).hex()
        return None

    def thread_birth(self):
        stamps = [w.FILETIME() for _ in range(4)]
        if not self.times(self.get_thread(), *(ct.byref(s) for s in stamps)):
            raise ct.WinError(ct.get_last_error())
        return str(stamps[0].dwHighDateTime << 32 | stamps[0].dwLowDateTime)

    def object_name(self, handle):
        buf, used = ct.create_string_buffer(1024), w.ULONG()
        status = self.query_object(handle, 1, buf, len(buf), ct.byref(used)) & FAILED
        name = None
        if status == 0 and ct.sizeof(UnicodeName) <= used.value <= len(buf):
            native = UnicodeName.from_buffer(buf)
            offset = (native.buffer or 0) - ct.addressof(buf)
            if (ct.sizeof(UnicodeName) <= offset and 0 < native.length <= native.maximum and
                    native.length % 2 == 0 and offset + native.length <= used.value):
                name = bytes(buf[offset:offset+native.length]).hex()
        return dict(ntstatus=status, utf16le=name)


def object_name(run, slot):
    return f"Local\\KnLiveDbg-Mutex-{run}-{slot}"


def emit(**row):
    sys.stdout.buffer.write(encoded(row))
    sys.stdout.buffer.flush()


def release(api, slot, handle):
    begin = api.tick()
    ok = bool(api.release(handle))
    error = None if ok else ct.get_last_error()
    emit(event="release", object=slot, begin=begin, end=api.tick(), ok=ok, error=error)
    check(ok, "owned mutex release failed")


def actor(args):
    witnessed = len(args) == 5 and args[-1] == "--scheduler-witness"
    check(witnessed or len(args) == 4, "invalid fixture arguments")
    run, slot = token(args[0]), int(args[1])
    handles = [int(x) for x in args[2:4]]
    check(slot in (0, 1) and len(set(handles)) == 2 and all(0 < h < (1 << (8*ct.sizeof(w.HANDLE)))-2 for h in handles),
          "invalid inherited handles or slot")
    api = Windows()
    with ExitStack() as stack:
        matches = []
        for i, h in enumerate(handles):
            stack.callback(api.close, h)
            opened = api.open(0x100001, False, object_name(run, i))
            if not opened:
                raise ct.WinError(ct.get_last_error())
            stack.callback(api.close, opened)
            matches.append(bool(api.compare(h, opened)))
        identity = WindowsFiles().process_identity(os.getpid())
        check(identity is not None, "cannot identify mutex participant")
        identity.update(tid=api.tid(), thread_created=api.thread_birth())
        start = dict(event="start", schema="kn.mutex_actor.v1", witness_id=run, slot=slot, boot_id=api.boot(), qpc_hz=api.tick(hz=True),
                     root=identity, same_objects=matches)
        if witnessed:
            native_command = ct.WinDLL("kernel32").GetCommandLineW
            native_command.restype, native_command.argtypes = w.LPCWSTR, []
            start.update(schema="kn.mutex_actor.v2", command_utf16le_sha256=sha(native_command().encode("utf-16-le")))
        emit(**start)
        check(all(matches), "inherited mutex differs from its named object")
        before = api.tick()
        result = api.wait(handles[slot], 0)
        error = ct.get_last_error() if result == FAILED else None
        emit(event="acquire", object=slot, begin=before, end=api.tick(), result=result, error=error)
        check(result == ACQUIRED, "initial mutex unavailable")
        attempt = 0
        for line in sys.stdin.buffer:
            op = json.loads(line)
            if op == "release" or op == "abandon":
                if op == "release":
                    release(api, slot, handles[slot])
                emit(event="finish", qpc=api.tick(), owning=op == "abandon")
                return 0
            check(type(op) is int and 1 <= op <= 30000 and attempt < 8, "unexpected wait command")
            attempt += 1
            peer = 1 - slot
            emit(event="wait_begin", attempt=attempt, object=peer, timeout_ms=op, qpc=api.tick())
            result = api.wait(handles[peer], op)
            error = ct.get_last_error() if result == FAILED else None
            emit(event="wait_end", attempt=attempt, qpc=api.tick(), result=result, error=error)
            if result in (ACQUIRED, ABANDONED):
                release(api, peer, handles[peer])
        return 1


class Output:
    """Consume bounded lines while the coordinator waits for observable milestones."""
    def __init__(self, proc, limit):
        self.proc, self.data, self.lines = proc, bytearray(), queue.Queue()
        self.overflow = False

        def read():
            try:
                for n, line in enumerate(iter(lambda: proc.stdout.readline(limit + 1), b"")):
                    if n >= 64 or len(self.data) + len(line) > limit:
                        self.overflow = True
                        break
                    self.data.extend(line)
                    self.lines.put(line)
            finally:
                self.lines.put(b"")

        self.thread = threading.Thread(target=read, daemon=True)
        self.thread.start()

    def line(self):
        try:
            line = self.lines.get(timeout=12)
        except queue.Empty as exc:
            raise ValueError("timed out waiting for a participant or collector") from exc
        check(line, "source stopped before a capture milestone")
        return line

    def command(self, value):
        self.proc.stdin.write(encoded(value))
        self.proc.stdin.flush()

    def finish(self, error, limit):
        self.proc.wait(timeout=12)
        self.thread.join(timeout=5)
        check(not self.thread.is_alive() and not self.overflow, "source output incomplete or too large")
        return dict(exit_code=self.proc.returncode, stdout=record_bytes(io.BytesIO(self.data), limit),
                    stderr=record_bytes(error, DIAGNOSTIC))


@contextmanager
def launched(command, limit, handles=()):
    with tempfile.TemporaryFile() as err:
        si = subprocess.STARTUPINFO()
        if handles:
            si.lpAttributeList = {"handle_list": list(handles)}
        with subprocess.Popen(list(map(str, command)), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err,
                              startupinfo=si, close_fds=True, creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            reader = Output(proc, limit)
            try:
                yield reader, err
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=8)
                reader.thread.join(timeout=4)


def run_plan(wct, left, right, run, scenario, killed):
    header = wct.line()
    first = json.loads(header + wct.line() + b"]}")
    check(first["schema"] == "kn.wait_process_series.v2" and first["witness_id"] == run, "collector did not bind the run")
    left.command(1650 if scenario in ("retry", "serial") else 12000)
    if scenario in ("reciprocal", "retry", "interrupted"):
        right.command({"reciprocal": 2700, "retry": 6000, "interrupted": 12000}[scenario])
    if scenario in ("retry", "serial"):
        start, stop = json.loads(left.line()), json.loads(left.line())
        check(start["event"] == "wait_begin" and stop["event"] == "wait_end" and
              start["attempt"] == stop["attempt"] == 1 and stop.get("result") == TIMEOUT,
              "first attempt did not time out")
        # The serial control keeps both original owners. Only a confirmed
        # return can authorize starting the reverse wait.
        (left if scenario == "retry" else right).command(12000)
    elif scenario in ("abandoned", "interrupted"):
        selected = (0,) if scenario == "abandoned" else (0, 1)
        sightings = 0
        for _ in range(1, first["planned_rounds"]):
            line = wct.line()
            check(line.startswith(b","), "collector stopped before the selected wait was observed")
            views = json.loads(line[1:])["views"]
            if all(any(m["node"] == 1 and m["slot"] == 1-i for m in views[i]["mutex_names"]) for i in selected):
                sightings += 1
                if sightings == 2:
                    break
        check(sightings == 2, "selected mutex wait was not observed twice before owner exit")
        if scenario == "abandoned":
            right.command("abandon")
        else:
            right.proc.kill()
            killed.add(1)


def record(args):
    api, files = Windows(), WindowsFiles()
    exe, output = local_path(args.exe), local_path(args.output)
    run = secrets.token_hex(16)
    objects, handles, actors, targets, launches = [], [], [], [], []
    with ExitStack() as stack:
        held = set()
        files.parents(stack, output.parent, held)
        check(not os.path.lexists(output), "a new capture file is required")
        files.parents(stack, exe.parent, held)
        image = stack.enter_context(files.hold(exe))
        reader_sha = file_hash(image)
        check(reader_sha == digest(args.exe_sha256.lower()), "collector SHA-256 mismatch")
        for i in range(2):
            ct.set_last_error(0)
            h = api.create(None, False, object_name(run, i))
            created = ct.get_last_error()
            if not h:
                raise ct.WinError(created)
            stack.callback(api.close, h)
            check(created != 183, "mutex name already in use")
            objects.append(dict(slot=i, held_from=api.tick(), create_error=created, native_name=api.object_name(h)))
            handles.append(h)
            os.set_handle_inheritable(h, True)
        # On Windows a venv redirector has a different PID from the thread
        # owning the mutex. Bind the process handle and launch digest to the actor.
        python = sys._base_executable if sys.prefix != sys.base_prefix else sys.executable
        for i in range(2):
            command = list(map(str, [python, "-I", "-B", Path(__file__).resolve().with_name("measure-mutex-waits.py"),
                                     "--actor", run, i, *handles]))
            if args.scheduler_witness:
                command.append("--scheduler-witness")
                launches.append(dict(command_utf16le_sha256=sha(subprocess.list2cmdline(command).encode("utf-16-le")),
                                     before_qpc=api.tick()))
            source, err = stack.enter_context(launched(command, ACTOR_LIMIT, handles))
            start, own = json.loads(source.line()), json.loads(source.line())
            if args.scheduler_witness:
                launches[i]["admitted_qpc"] = api.tick()
            process = files.process_identity(source.proc.pid, process_handle=source.proc._handle)
            check(start.get("event") == "start" and start.get("witness_id") == run and own.get("event") == "acquire"
                  and own.get("result") == ACQUIRED and process and all(start["root"][k] == val for k, val in process.items()),
                  "participant was not bound and holding its mutex")
            targets.append(start["root"])
            actors.append((source, err, process))
        for h in handles:
            os.set_handle_inheritable(h, False)
        def root_args(r):
            return [r[k] for k in ("pid", "process_created", "tid", "thread_created")]
        command = [exe, "--wait-chain", *root_args(targets[0]), "--corroborate-process", *root_args(targets[1]),
                   8, 420 if args.scenario in ("retry", "serial") else 180, "--witness-id", run]
        begin = api.tick()
        wct, err = stack.enter_context(launched(command, SERIES_LIMIT))
        collector = files.process_identity(wct.proc.pid, process_handle=wct.proc._handle)
        matched = files.image_binding(wct.proc.pid, image, process_handle=wct.proc._handle)
        check(collector is not None and matched["status"] == "matched", "launched WCT collector differs from the pinned image")
        left, right = actors[0][0], actors[1][0]
        killed = set()
        control = "completed"
        try:
            run_plan(wct, left, right, run, args.scenario, killed)
            native = wct.finish(err, SERIES_LIMIT)
            end = api.tick()
            if args.scenario not in ("abandoned", "interrupted"):
                right.command("release")
            left.command("release")
        except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired):
            control = "incomplete"
            if wct.proc.poll() is None:
                wct.proc.kill()
            for i, (source, _, _) in enumerate(actors):
                if source.proc.poll() is None:
                    source.proc.kill()
                    killed.add(i)
            native = wct.finish(err, SERIES_LIMIT)
            end = api.tick()
        participants = []
        for i, (source, diagnostics, identity) in enumerate(actors):
            item = source.finish(diagnostics, ACTOR_LIMIT)
            if args.scheduler_witness:
                launches[i]["retired_by_qpc"] = api.tick()
            item.update(process=identity, terminated_by_coordinator=i in killed)
            participants.append(item)
        wct_output = native.pop("stdout")
        native.update(process=collector, exe_sha256=reader_sha, image_binding=matched, begin=begin, end=end, control=control)
        body = dict(schema="kn.mutex_lifetimes.v1", scenario=args.scenario, wct_sha256=wct_output["original_sha256"],
                    witness_id=run, boot_id=api.boot(), qpc_hz=api.tick(hz=True), objects=objects,
                    held_until=api.tick(), collector=native, actors=participants)
        if launches:
            body.update(schema="kn.mutex_lifetimes.v2", actor_launches=launches)
        journal = encoded(body)
        return dict(schema="kn.mutex_wait_capture.v1", wct=wct_output, journal=record_bytes(io.BytesIO(journal), len(journal)))
