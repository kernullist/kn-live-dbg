"""Own one uniquely named file-mode ETW session for a cooperative mutex measurement."""

from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes as w
import os
from pathlib import Path
from types import SimpleNamespace
import uuid

from etl_reader_process import WindowsFiles, file_hash
from mutex_wait_capture import record
from mutex_wait_evidence import assess, decode, unpack
from owned_module_benchmark import check, decimal, encoded, fields, publish_new, sha
from saved_etl_comparison import digest, local_path


SYSTEM_SEQUENTIAL = 0x02000001
PROCESS_THREAD_CSWITCH_DISPATCHER = 0x813
INSTANCE_NOT_FOUND = 4201


class Wnode(ct.Structure):
    _fields_ = [
        ("size", w.ULONG),
        ("provider", w.ULONG),
        ("context", ct.c_ulonglong),
        ("timestamp", ct.c_longlong),
        ("guid", ct.c_ubyte * 16),
        ("clock", w.ULONG),
        ("flags", w.ULONG),
    ]


class Properties(ct.Structure):
    _fields_ = (
        [("node", Wnode)]
        + [
            (n, w.ULONG)
            for n in (
                "buffer_kb",
                "min_buffers",
                "max_buffers",
                "file_mb",
                "mode",
                "flush",
                "enable",
                "age",
                "buffers",
                "free",
                "lost",
                "written",
                "file_lost",
                "realtime_lost",
            )
        ]
        + [("thread", w.HANDLE), ("file_offset", w.ULONG), ("name_offset", w.ULONG)]
    )


class Buffer(ct.Structure):
    _fields_ = [("p", Properties), ("name", w.WCHAR * 1024), ("file", w.WCHAR * 1024)]

    def __init__(self, identity):
        super().__init__()
        self.p.node.size = ct.sizeof(self)
        self.p.node.guid[:] = identity.bytes_le
        self.p.name_offset = type(self).name.offset
        self.p.file_offset = type(self).file.offset


class Session:
    mode = SYSTEM_SEQUENTIAL
    buffer_kb = 64
    file_mb = 64

    def __init__(self, folder, identity, enable_flags=PROCESS_THREAD_CSWITCH_DISPATCHER):
        self.identity = identity
        self.enable_flags = enable_flags
        self.name = "KnLiveDbg-KernelWait-" + identity.hex
        self.path = folder / ("scheduler-" + identity.hex + ".etl")
        dll = ct.WinDLL("advapi32")
        self.start_api = dll.StartTraceW
        self.start_api.restype, self.start_api.argtypes = (
            w.ULONG,
            [ct.POINTER(ct.c_ulonglong), w.LPCWSTR, ct.POINTER(Properties)],
        )
        self.control = dll.ControlTraceW
        self.control.restype, self.control.argtypes = (
            w.ULONG,
            [ct.c_ulonglong, w.LPCWSTR, ct.POINTER(Properties), w.ULONG],
        )
        self.handle = ct.c_ulonglong()

    def start(self, *, min_buffers=0, max_buffers=0):
        check(
            not os.path.lexists(self.path) and len(str(self.path)) < 1024, "a new local scheduler ETL path is required"
        )
        buf = Buffer(self.identity)
        buf.p.node.clock, buf.p.node.flags = 1, 0x20000  # QPC, WNODE_FLAG_TRACED_GUID
        buf.p.mode, buf.p.enable = self.mode, self.enable_flags
        buf.p.buffer_kb, buf.p.file_mb, buf.p.flush = self.buffer_kb, self.file_mb, 1
        buf.p.min_buffers, buf.p.max_buffers = min_buffers, max_buffers
        buf.file = str(self.path)
        return self.start_api(ct.byref(self.handle), self.name, ct.byref(buf.p))

    def owned_handle(self, handle=0):
        buf = Buffer(self.identity)
        code = self.control(handle, None if handle else self.name, ct.byref(buf.p), 0)
        if code:
            return code, 0
        # Recovery may cross process lifetimes or a reboot. A saved number alone is never authority to stop a session.
        check(
            bytes(buf.p.node.guid) == self.identity.bytes_le
            and buf.name == self.name
            and os.path.normcase(buf.file) == os.path.normcase(str(self.path))
            and buf.p.mode & self.mode == self.mode
            and buf.p.enable & self.enable_flags == self.enable_flags
            and buf.p.node.context
            and (not handle or handle == buf.p.node.context),
            "session ownership could not be verified",
        )
        return 0, buf.p.node.context

    def current_handle(self, handle):
        query, owned = self.owned_handle(handle)
        if query in (6, INSTANCE_NOT_FOUND):
            return self.owned_handle()
        return query, owned

    def stop(self, handle):
        buf = Buffer(self.identity)
        code = retry = None
        query, owned = self.current_handle(handle)
        if not query:
            check(owned == handle, "original scheduler handle changed")
            code = self.control(handle, None, ct.byref(buf.p), 1)
            query, owned = self.current_handle(handle)
            if not query and owned == handle:
                buf = Buffer(self.identity)
                retry = self.control(handle, None, ct.byref(buf.p), 1)
                query, _ = self.current_handle(handle)
        return dict(
            stop_win32=code,
            retry_stop_win32=retry,
            final_query_win32=query,
            events_lost=buf.p.lost,
            file_buffers_lost=buf.p.file_lost,
            buffers_written=buf.p.written,
        )


def save(path, value):
    return publish_new(path, lambda f: f.write(encoded(value)))


def capture_session(args):
    folder = local_path(args.directory)
    files = WindowsFiles()
    with ExitStack() as stack:
        parents = set()
        files.parents(stack, folder.parent, parents)
        exe = local_path(args.exe)
        files.parents(stack, exe.parent, parents)
        image = stack.enter_context(files.hold(exe))
        check(file_hash(image) == digest(args.exe_sha256.lower()), "collector SHA-256 mismatch")
        folder.mkdir()
        files.parents(stack, folder, parents)
        session = Session(folder, uuid.uuid4())
        owner = dict(schema="kn.mutex_scheduler_owner.v1", session_id=session.identity.hex)
        owner_pin = save(folder / "owner.json", owner)
        details = dict(
            schema="kn.mutex_scheduler_session.v1",
            session_id=session.identity.hex,
            owner_sha256=owner_pin,
            enable_flags=PROCESS_THREAD_CSWITCH_DISPATCHER,
            clock_type=1,
            start_win32=None,
            cleanup=None,
            etl_file=session.path.name,
            etl_sha256=None,
            capture_sha256=None,
            wait_status=None,
            status="partial",
        )
        start = session.start()
        details["start_win32"] = start
        try:
            if start == 0:
                save(
                    folder / "started.json",
                    dict(
                        schema="kn.mutex_scheduler_started.v1",
                        owner_sha256=owner_pin,
                        session_handle=str(session.handle.value),
                    ),
                )
            path = folder / "waits.json"
            package = record(
                SimpleNamespace(
                    output=str(path),
                    exe=str(exe),
                    exe_sha256=args.exe_sha256,
                    scenario=args.scenario,
                    scheduler_witness=True,
                )
            )
            streams = unpack(package)
            details["wait_status"] = assess(streams["wct"], streams["journal"])["status"]
            details["capture_sha256"] = save(path, package)
        finally:
            try:
                if start == 0:
                    details["cleanup"] = session.stop(session.handle.value)
                    if details["cleanup"]["final_query_win32"] == INSTANCE_NOT_FOUND and session.path.is_file():
                        with files.hold(session.path) as trace:
                            details["etl_sha256"] = file_hash(trace)
            finally:
                cleanup = details["cleanup"]
                if (
                    details["etl_sha256"]
                    and details["wait_status"] == "evaluated"
                    and cleanup["stop_win32"] == 0
                    and cleanup["buffers_written"]
                    and not (cleanup["events_lost"] or cleanup["file_buffers_lost"])
                ):
                    details["status"] = "captured"
                session_pin = save(folder / "session.json", details)
    return dict(
        schema="kn.mutex_scheduler_receipt.v1",
        status=details["status"],
        start_win32=start,
        owner_sha256=owner_pin,
        session_sha256=session_pin,
        capture_sha256=details["capture_sha256"],
        etl_sha256=details["etl_sha256"],
        etl_file=details["etl_file"],
    ), int(details["status"] != "captured")


def recover_session(args, *, prefix="kn.mutex_scheduler", enable_flags=PROCESS_THREAD_CSWITCH_DISPATCHER):
    folder = local_path(args.directory)
    files = WindowsFiles()
    with ExitStack() as stack:
        files.parents(stack, folder, set())
        with files.hold(folder / "owner.json") as stream:
            raw = stream.read(4097)
        check(len(raw) <= 4096 and sha(raw) == digest(args.owner_sha256.lower()), "invalid session owner receipt")
        owner = decode(raw)
        fields(owner, "schema session_id", "scheduler session owner")
        identity = uuid.UUID(hex=owner["session_id"])
        check(
            owner["schema"] == prefix + "_owner.v1" and identity.hex == owner["session_id"] and identity.int,
            "invalid session owner identity",
        )
        session = Session(folder, identity, enable_flags)
        code, handle = session.owned_handle()
        # StartTrace returns an exact handle. Retain it before the workload so an interrupted capture
        # can be found even if Windows cannot resolve the name. Recheck GUID, path and flags above.
        started = folder / "started.json"
        if code in (6, INSTANCE_NOT_FOUND) and started.is_file():
            with files.hold(started) as stream:
                data = stream.read(4097)
            check(len(data) <= 4096, "invalid session handle receipt")
            launched = decode(data)
            fields(launched, "schema owner_sha256 session_handle", "owned scheduler handle")
            check(
                launched["schema"] == prefix + "_started.v1" and launched["owner_sha256"] == sha(raw),
                "scheduler handle belongs to another session",
            )
            original_handle = decimal(launched["session_handle"])
            check(original_handle > 0, "empty scheduler handle")
            via_handle, verified = session.owned_handle(original_handle)
            if via_handle not in (6, INSTANCE_NOT_FOUND):
                code, handle = via_handle, verified
        result = dict(schema=prefix + "_cleanup.v1", query_win32=code, cleanup=None)
        if code == 0:
            result["cleanup"] = session.stop(handle)
            code = result["cleanup"]["final_query_win32"]
        return result, int(code != INSTANCE_NOT_FOUND)
