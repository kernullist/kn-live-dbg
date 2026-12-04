"""Capture an unfiltered local Event Log subscription between two bracketed channel watermarks."""
from contextlib import ExitStack, contextmanager
import ctypes
from ctypes import wintypes as w
import os
from pathlib import Path
import struct
import sys
import tempfile
import time
from xml.etree.ElementTree import ParseError

from capture_event_source import export_channel
from etl_reader_process import WindowsFiles, file_hash
import event_alert_burden as burden
from event_source_provenance import export_query, local_dns_name, local_instance
from file_read_scope import canonical, signing_key
from owned_module_benchmark import check, sha
import retained_corpus as archive
from saved_etl_comparison import local_path, outputs_safe


def bind(dll, name, result, *args):
    function = getattr(dll, name, None)
    check(function is not None, "required Windows API is unavailable")
    function.restype, function.argtypes = result, args
    return function


@contextmanager
def handle(value, close):
    if not value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield value
    finally:
        close(value)


class Channel:
    def __init__(self, library_path):
        self.library = dll = ctypes.WinDLL(str(library_path), use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        ptr = ctypes.POINTER
        self.create = bind(kernel, "CreateEventW", w.HANDLE, w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR)
        self.close_handle = bind(kernel, "CloseHandle", w.BOOL, w.HANDLE)
        self.wait = bind(kernel, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.reset = bind(kernel, "ResetEvent", w.BOOL, w.HANDLE)
        realtime = ctypes.WinDLL("api-ms-win-core-realtime-l1-1-1", use_last_error=True)
        self.clock = bind(realtime, "QueryUnbiasedInterruptTimePrecise", None, ptr(ctypes.c_ulonglong))
        self.subscribe = bind(dll, "EvtSubscribe", w.HANDLE, w.HANDLE, w.HANDLE, w.LPCWSTR, w.LPCWSTR,
                              w.HANDLE, w.LPVOID, w.LPVOID, w.DWORD)
        self.query = bind(dll, "EvtQuery", w.HANDLE, w.HANDLE, w.LPCWSTR, w.LPCWSTR, w.DWORD)
        self.query_info = bind(dll, "EvtGetQueryInfo", w.BOOL, w.HANDLE, w.DWORD, w.DWORD, w.LPVOID, ptr(w.DWORD))
        self.next = bind(dll, "EvtNext", w.BOOL, w.HANDLE, w.DWORD, ptr(w.HANDLE), w.DWORD, w.DWORD, ptr(w.DWORD))
        self.render = bind(dll, "EvtRender", w.BOOL, w.HANDLE, w.HANDLE, w.DWORD, w.DWORD, w.LPVOID, ptr(w.DWORD), ptr(w.DWORD))
        self.close = bind(dll, "EvtClose", w.BOOL, w.HANDLE)

    def now(self):
        value = ctypes.c_ulonglong()
        self.clock(ctypes.byref(value))
        return value.value

    def status(self, subscription):
        # EvtQueryStatuses returns an EVT_VARIANT with a UInt32 array, one status per queried channel.
        class Variant(ctypes.Structure):
            _fields_ = [("storage", ctypes.c_ulonglong), ("count", w.DWORD), ("kind", w.DWORD)]
        buf = ctypes.create_string_buffer(128)
        used = w.DWORD()
        if not self.query_info(subscription, 1, len(buf), buf, ctypes.byref(used)):
            raise ctypes.WinError(ctypes.get_last_error())
        value = Variant.from_buffer(buf)
        location = ctypes.c_void_p.from_buffer(buf).value
        begin = ctypes.addressof(buf)
        check(value.kind == 0x88 and value.count == 1 and ctypes.sizeof(Variant) <= used.value <= len(buf) and
              location is not None and begin + ctypes.sizeof(Variant) <= location <= begin + used.value - 4,
              "unexpected subscription status array")
        return w.DWORD.from_address(location).value

    def read(self, result, timeout):
        event, count = w.HANDLE(), w.DWORD()
        if not self.next(result, 1, ctypes.byref(event), timeout, 0, ctypes.byref(count)):
            error = ctypes.get_last_error()
            if error in (259, 1460):  # No more items / timeout.
                return None
            raise ctypes.WinError(error)
        with handle(event.value, self.close):
            check(count.value == 1, "unexpected subscription batch size")
            size, properties = w.DWORD(), w.DWORD()
            if self.render(None, event, 1, 0, None, ctypes.byref(size), ctypes.byref(properties)) or ctypes.get_last_error() != 122:
                raise ValueError("cannot size event XML")
            check(2 <= size.value <= burden.MAX_XML * 2 + 2, "oversize native event")
            buf = ctypes.create_unicode_buffer((size.value + 1) // 2)
            if not self.render(None, event, 1, ctypes.sizeof(buf), buf, ctypes.byref(size), ctypes.byref(properties)):
                raise ctypes.WinError(ctypes.get_last_error())
            raw = buf.value.encode("utf-8")
            check(0 < len(raw) <= burden.MAX_XML, "oversize subscription XML")
            return raw

    def watermark(self, channel):
        before = self.now()
        with handle(self.query(None, channel, "*", 0x201), self.close) as result:  # Channel path, newest first.
            raw = self.read(result, 5000)
            after = self.now()
        check(raw is not None, "no usable channel watermark")
        return dict(before_100ns=str(before), after_100ns=str(after), xml_sha256=sha(raw)), raw


def observe(plan, body, stage, library_path, notify):
    channel = plan["channel"]
    members = {}

    def retain(raw):
        pin = sha(raw)
        if pin not in members:
            path = stage / pin
            path.write_bytes(raw)
            members[pin] = path
        return pin

    def mark(name):
        bracket, raw = api.watermark(channel)
        number = burden.project(raw, plan, body["dns_name_sha256"]).number
        retain(raw)
        body[name] = bracket
        return number

    ledger = bytearray(burden.STREAM_MAGIC)
    last_seen = None
    phase = "subscribe"
    try:
        api = Channel(library_path)
        with ExitStack() as handles:
            # The first enumeration arms future notifications even on a quiet channel.
            signal = handles.enter_context(handle(api.create(None, True, True, None), api.close_handle))
            subscription = handles.enter_context(handle(api.subscribe(None, signal, channel, "*", None, None, None, 0x10001), api.close))
            body["opening_channel_status"] = api.status(subscription)
            check(body["opening_channel_status"] == 0, "channel subscription unavailable")
            # Prime delivery before the opening watermark. A queued earlier record belongs to the pre-observation prefix.
            if api.read(subscription, 0xffffffff) is None and not api.reset(signal):
                raise ctypes.WinError(ctypes.get_last_error())
            phase = "start_watermark"
            start = mark("start")
            deadline = int(body["start"]["after_100ns"]) + plan["duration_ms"] * 10000
            if notify:
                sys.stderr.write("subscription-ready\n")
                sys.stderr.flush()

            def pull(timeout, stop=None):
                nonlocal last_seen
                waited = api.wait(signal, timeout)
                if waited == 258:  # WAIT_TIMEOUT
                    return
                if waited != 0:
                    raise ctypes.WinError(ctypes.get_last_error())
                raw = api.read(subscription, 0xffffffff)
                if raw is None:
                    if not api.reset(signal):
                        raise ctypes.WinError(ctypes.get_last_error())
                    return
                n = burden.project(raw, plan, body["dns_name_sha256"]).number
                check(last_seen is None or n > last_seen, "subscription record order changed")
                last_seen = n
                if n > start and (stop is None or n <= stop):
                    check(n - start <= burden.MAX_EVENTS and len(ledger) + len(raw) + 4 <= burden.MAX_SOURCE, "subscription source limit")
                    ledger.extend(struct.pack("<I", len(raw)))
                    ledger.extend(raw)

            phase = "subscription_read"
            while (remaining := deadline - api.now()) > 0:
                pull(min(250, (remaining + 9999) // 10000))
            phase = "stop_watermark"
            stop = mark("stop")
            phase = "record_limit"
            check(0 <= stop - start <= burden.MAX_EVENTS, "channel reset or range over limit")
            phase = "drain"
            grace = time.monotonic() + 10
            while True:
                pull(100, stop)
                if stop == start or last_seen is not None and last_seen >= stop:
                    break
                check(time.monotonic() < grace, "final watermark missing from subscription")
            body["closing_channel_status"] = api.status(subscription)
            check(body["closing_channel_status"] == 0, "final channel subscription unavailable")
        phase = "export"
        path = stage / "channel.evtx"
        query = export_query(dict(first_record_id=str(start), last_record_id=str(stop)))
        error = export_channel(channel, query, path, library=api.library)
        if error:
            raise ctypes.WinError(error)
        with archive.regular_file(path) as source:
            check(0 < os.fstat(source.fileno()).st_size <= burden.MAX_SOURCE, "unsupported channel export size")
            pin = sha(source.read(burden.MAX_SOURCE + 1))
        members[pin] = path
        body["export_sha256"] = pin
    except (OSError, ValueError, OverflowError, ParseError) as exc:
        body.update(failure=phase, win32_error=getattr(exc, "winerror", None) or None)
    body["subscriber_stream_sha256"] = retain(ledger)
    return members


def capture(args, raw_plan, plan, decode):
    check(os.name == "nt", "live channel acquisition requires Windows")
    target, secret = map(local_path, (args.output, args.signing_key))
    nonce = plan["capture_nonce"]
    host = local_instance(nonce)
    check(host == plan["host_sha256"], "local instance differs from the enrolled host")
    files = WindowsFiles()
    with ExitStack() as stack:
        held = set()
        for directory in (target.parent, secret.parent):
            files.parents(stack, directory, held)
        check(not os.path.lexists(target), "choose a new capture package")
        key_file = stack.enter_context(files.hold(secret))
        if not outputs_safe((), key_file):
            raise archive.OutputCollision("output aliases the collector key")
        key = signing_key(key_file)
        public = key.public_key().public_bytes_raw()
        check(sha(public) == plan["collector_key_sha256"], "collector signing key differs from registration")
        stage = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=target.parent, prefix=".kn-subscription-")))
        files.parents(stack, stage, held)
        paths = dict(python=Path(sys.executable), capture_module=Path(__file__), policy_module=Path(burden.__file__),
                     wevtapi=files.system_directory / "wevtapi.dll")
        builds = {role: file_hash(stack.enter_context(files.hold(path))) for role, path in paths.items()}
        body = dict(plan_sha256=sha(raw_plan), host_sha256=host, dns_name_sha256=local_dns_name(nonce),
                    os_build=sys.getwindowsversion().build, clock="QueryUnbiasedInterruptTimePrecise", method="EvtSubscribeStrictFutureLocalChannel",
                    collector_files_sha256=builds, opening_channel_status=None, closing_channel_status=None,
                    start=None, stop=None, subscriber_stream_sha256=None, export_sha256=None, failure=None, win32_error=None)
        members = observe(plan, body, stage, paths["wevtapi"], args.notify_ready)
        signed = canonical(dict(schema=burden.SIGNED, body=body, public_key=public.hex(),
                                signature=key.sign(burden.SIGNED.encode() + b"\0" + canonical(body)).hex()))
        saved = archive.seal(target, raw_plan, signed, members.values(), members.keys(), require_all=True)
        with archive.regular_file(target) as stream:
            verified = burden.open_capture(stream, saved["package_sha256"], sha(raw_plan), decode)
            report, status = burden.replay(stream, saved["package_sha256"], *verified)
    return dict(schema="kn.event_alert_burden_capture.v1", package_sha256=saved["package_sha256"], plan_sha256=sha(raw_plan),
                acquisition_failure=body["failure"], win32_error=body["win32_error"], observation_issue=report["observation_issue"]), status
