"""A file-backed Windows graphics session owned by a worker watching the collector's pipe."""
from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import re
import struct
import sys
import uuid

if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles
from mutex_scheduler_session import INSTANCE_NOT_FOUND, Session
from owned_module_benchmark import check
from saved_etl_comparison import digest, local_path


MARKER = "b5b71b6b-ec44-4cc0-9065-244399530116"
# Only graphics presentation events. Win32k contributes its two composition token events.
PROVIDERS = {
    "dxgi": ("ca11c036-0102-4a2d-a6ad-f03cfed5d3c9", (42, 43, 55, 56)),
    "d3d9": ("783aca0a-790e-4d7f-8451-aa850511c6b9", (1, 2)),
    "dxgkrnl": ("802ec45a-1e99-4b83-9920-87c98277ba9d",
                (17, 116, 166, 168, 171, 172, 178, 180, 184, 215, 244, 252, 259, 266, 273, 382, 501)),
    "win32k": ("8c416c79-d49b-4f01-a467-e56d3aa8234c", (201, 301)),
    "dwm": ("9e9bba3c-2e38-40cb-99f4-9e8281425164", (15, 64, 69, 70, 101, 196)),
}
Guid = ct.c_ubyte * 16


class Filter(ct.Structure):
    _fields_ = [("pointer", ct.c_ulonglong), ("size", w.ULONG), ("kind", w.ULONG)]


class EnableParameters(ct.Structure):
    _fields_ = [("version", w.ULONG), ("properties", w.ULONG), ("flags", w.ULONG), ("source", Guid),
                ("filters", ct.POINTER(Filter)), ("count", w.ULONG)]


def guid(value):
    return Guid.from_buffer_copy(uuid.UUID(value).bytes_le)


def marker_text(plan_pin, slot, pid, created, phase):
    check(phase in ("open", "close") and type(pid) is int and 4 < pid <= 0xffffffff and
          isinstance(created, str) and re.fullmatch("[1-9][0-9]{0,19}", created), "invalid game generation for marker")
    return f"knf1|{digest(plan_pin)}|{slot}|{pid}|{created}|{phase}"


class GraphicsSession(Session):
    mode = 1  # EVENT_TRACE_FILE_MODE_SEQUENTIAL
    buffer_kb = 256
    file_mb = 128

    def __init__(self, root, run, slot):
        check(re.fullmatch(r"[0-9]{2}-(idle|observe)(?:-m[0-9]{3})?", slot) and re.fullmatch("[0-9a-f]{32}", run),
              "invalid graphics session slot")
        identity = uuid.uuid5(uuid.UUID(hex=run), slot)
        super().__init__(root / slot, identity, enable_flags=0)
        self.name = "KnLiveDbg-GameFrames-" + identity.hex
        self.path = root / slot / "frames.etl"
        self.enable = ct.WinDLL("advapi32").EnableTraceEx2
        self.enable.argtypes = [ct.c_ulonglong, ct.POINTER(Guid), w.ULONG, ct.c_ubyte, ct.c_ulonglong,
                                ct.c_ulonglong, w.ULONG, ct.POINTER(EnableParameters)]
        self.enable.restype = w.ULONG

    def enable_provider(self, provider, ids=()):
        parameters = EnableParameters()
        parameters.version = 2
        if ids:
            data = ct.create_string_buffer(struct.pack("<BBH" + "H" * len(ids), 1, 0, len(ids), *ids))
            descriptor = Filter(ct.addressof(data), ct.sizeof(data)-1, 0x80000200)  # EVENT_FILTER_TYPE_EVENT_ID
            parameters.filters, parameters.count = ct.pointer(descriptor), 1
        return self.enable(self.handle.value, ct.byref(guid(provider)), 1, 5, 0, 0, 5000, ct.byref(parameters))


class Markers:
    def __init__(self):
        api = ct.WinDLL("advapi32")
        register = api.EventRegister
        register.argtypes = [ct.POINTER(Guid), w.LPVOID, w.LPVOID, ct.POINTER(ct.c_ulonglong)]
        register.restype = w.ULONG
        self.handle = ct.c_ulonglong()
        self.write = api.EventWriteString
        self.write.argtypes = [ct.c_ulonglong, ct.c_ubyte, ct.c_ulonglong, w.LPCWSTR]
        self.write.restype = w.ULONG
        self.close = api.EventUnregister
        self.close.argtypes, self.close.restype = [ct.c_ulonglong], w.ULONG
        self.status = register(ct.byref(guid(MARKER)), None, None, ct.byref(self.handle))


def serve(root, run, pin):
    files, markers = WindowsFiles(), Markers()
    session = slot = process = None
    active = False
    with ExitStack() as stack, ExitStack() as arm:
        files.parents(stack, root, set())
        if not markers.status:
            stack.callback(markers.close, markers.handle.value)
        try:
            # The worker is launched before the collector joins its kill-on-close job.
            # Closing the last writer (including abrupt collector exit) releases this loop.
            for line in sys.stdin.buffer:
                request = json.loads(line)
                op = request["op"]
                if op == "begin":
                    check(not active, "graphics session already running")
                    slot = request["slot"]
                    session = GraphicsSession(root, run, slot)
                    arm.close()
                    arm.enter_context(files.hold(root / slot, directory=True))
                    process = None
                    status = session.start(min_buffers=16, max_buffers=64)
                    active = status == 0
                    admitted = {"start": status, "marker": None}
                    if active:
                        admitted["marker"] = markers.status or session.enable_provider(MARKER)
                    else:
                        arm.close()
                    reply = admitted
                elif op == "enable" and active:
                    check(process is None, "graphics collection already enabled")
                    process = request["pid"], request["created"]
                    marker_text(pin, slot, *process, "open")
                    reply = {key: session.enable_provider(provider, ids) for key, (provider, ids) in PROVIDERS.items()}
                elif op in ("open", "close") and active and process:
                    message = marker_text(pin, slot, *process, op)
                    reply = {"win32": markers.status or markers.write(markers.handle.value, 4, 1, message)}
                elif op == "stop" and active:
                    reply = session.stop(session.handle.value)
                    active = reply["final_query_win32"] != INSTANCE_NOT_FOUND
                    if not active:
                        arm.close()
                else:
                    raise ValueError("unexpected graphics session command")
                print(json.dumps(reply, separators=(",", ":")), flush=True)
        finally:
            if active:
                session.stop(session.handle.value)


if __name__ == "__main__":
    if len(sys.argv) != 4 or os.name != "nt":
        raise SystemExit(2)
    serve(local_path(sys.argv[1]), sys.argv[2], digest(sys.argv[3]))
