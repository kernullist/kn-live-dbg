"""Record an owned NTFS rename between two identifiable opens in a kernel ETW session."""
from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes as w
import os
from pathlib import Path
import runpy
from types import SimpleNamespace
import uuid

from etl_reader_process import WindowsFiles, file_hash
from io_rename_trace_evidence import (DRIVER_FLAGS, DRIVER_SESSION, RESULT_SESSION, OBJECT_SESSION, OBJECT_READY_FLAGS,
                                      OBJECT_READY_SESSION, DELAY_SESSION, DELAY_READY_SESSION, PREFIX, FLAGS, STACK_FLAGS, STACK_SESSION, closing_leaf)
from io_rename_evidence import MATCHED_RELATIONS
from mutex_scheduler_session import INSTANCE_NOT_FOUND, Session, save
from mutex_wait_capture import Windows
from owned_module_benchmark import check
from saved_etl_comparison import InputPinMismatch, digest, local_path


NAME_FORMS = {"dos": 0, "nt": 2, "volume_relative": 4, "opened_dos": 8, "opened_nt": 10, "opened_volume_relative": 12}


def enable_kernel_file(session):
    enable = ct.WinDLL("advapi32").EnableTraceEx2
    enable.argtypes = [ct.c_ulonglong, ct.c_void_p, w.ULONG, ct.c_ubyte, ct.c_ulonglong, ct.c_ulonglong, w.ULONG, ct.c_void_p]
    enable.restype = w.ULONG
    provider = (ct.c_ubyte * 16).from_buffer_copy(uuid.UUID("edd08927-9cc4-4e65-b970-c2560fb5c289").bytes_le)
    # File I/O, operation ends and rename/set-link paths on this owned session.
    return enable(session.handle, ct.byref(provider), 1, 5, 0x860, 0, 5000, None)


def enable_stacks(session, triggers):
    class ClassicEventId(ct.Structure):
        _fields_ = [("guid", ct.c_ubyte * 16), ("opcode", ct.c_ubyte), ("reserved", ct.c_ubyte * 7)]

    events = (ClassicEventId * len(triggers))()
    for event, (provider, opcode) in zip(events, triggers, strict=True):
        event.guid[:] = uuid.UUID(provider).bytes_le
        event.opcode = opcode
    configure = ct.WinDLL("advapi32").TraceSetInformation
    configure.restype = w.ULONG
    configure.argtypes = [ct.c_ulonglong, ct.c_int, ct.POINTER(ClassicEventId), w.ULONG]
    # TraceStackTracingInfo replaces its previous list on every call.
    return configure(session.handle, 3, events, ct.sizeof(events))


def handle_names(files, handle):
    names = {}
    for form, flag in NAME_FORMS.items():
        buf = ct.create_unicode_buffer(32768)
        length = files.final_name(handle, buf, len(buf), flag)
        error = 0 if 0 < length < len(buf) else ct.get_last_error() if not length else 122
        names[form] = dict(win32=error, utf16le=ct.string_at(ct.addressof(buf), 2*length).hex() if not error else None)
    return names


def file_marker(files, clock, path):
    # Each open is synchronous, exclusive and CREATE_NEW. Delete-on-close also
    # retires an admitted marker if the capturing process stops unexpectedly.
    before = clock.tick()
    handle = files.create(str(path), 0x10080, 0, None, 1, 0x04000100, None)
    failed = handle == ct.c_void_p(-1).value
    error = ct.get_last_error() if failed else 0
    try:
        after = clock.tick()
        names = None if failed else handle_names(files, handle)
    finally:
        if not failed and not files.close(handle):
            raise ct.WinError(ct.get_last_error())
    return dict(before_qpc=before, after_qpc=after, win32=error, names=names)


def watched_directory(files, path):
    from io_rename_actor import snapshot
    # The fixture already holds every ancestor and this directory against deletion.
    handle = files.create(str(path), 0x80, 3, None, 3, 0x02200000, None)
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        return dict(identity=snapshot(files, handle), names=handle_names(files, handle))
    finally:
        if not files.close(handle):
            raise ct.WinError(ct.get_last_error())


def capture(args, *, session_id=None):
    folder, exe = local_path(args.directory), local_path(args.exe)
    api = getattr(args, "notification_api", "extended")
    with_stack = getattr(args, "ready_stack", False)
    with_objects = getattr(args, "wait_objects", False)
    with_driver = with_objects or getattr(args, "driver_notify", False)
    terminal = getattr(args, "terminal_source", None) or ("event" if with_objects else None)
    joint = with_objects and with_stack
    check(joint or not (with_driver and with_stack), "combined stacks require retained directory events")
    check(not terminal or (terminal in ("event", "port") and with_driver),
          "terminal results require a driver notification capture")
    check(not with_stack or joint or api == "basic", "standalone ReadyThread stack comparison requires the basic notification API")
    check(api in ("basic", "extended"), "invalid notification API")
    check(1 <= args.wait_ms <= 30000 and args.slot in (1, 2), "invalid rename plan")
    delay_ms = getattr(args, "rename_delay_ms", None)
    if delay_ms is not None:
        from io_rename_delay import record as record_delay, source as delay_source
        check(with_objects, "a controlled rename delay requires retained directory events")
        pause = delay_source(delay_ms)
    files, clock = WindowsFiles(), Windows()
    record = runpy.run_path(str(Path(__file__).with_name("measure-directory-rename.py")))["capture"]
    with ExitStack() as stack:
        parents = set()
        files.parents(stack, folder.parent, parents)
        files.parents(stack, exe.parent, parents)
        image = stack.enter_context(files.hold(exe))
        exe_pin = digest(args.exe_sha256.lower())
        observed_pin = file_hash(image)
        if observed_pin != exe_pin:
            raise InputPinMismatch("issuer", exe_pin, observed_pin)
        folder.mkdir()
        files.parents(stack, folder, parents)
        flags = OBJECT_READY_FLAGS if joint else DRIVER_FLAGS if with_driver else STACK_FLAGS if with_stack else FLAGS
        session = Session(folder, session_id if session_id is not None else uuid.uuid4(), flags)
        owner = save(folder/"owner.json", dict(schema=PREFIX+"_owner.v1", session_id=session.identity.hex))
        note = dict(schema=PREFIX+"_session.v1", session_id=session.identity.hex, owner_sha256=owner,
                    exe_sha256=exe_pin, enable_flags=session.enable_flags, actor_pid=os.getpid(), actor_tid=clock.tid(),
                    qpc_frequency=clock.tick(hz=True), start_win32=None, file_provider_win32=None, cleanup=None, etl_sha256=None,
                    capture_sha256=None, open_marker=None, close_marker=None, directory_names=None)
        if with_stack:
            note.update(schema=STACK_SESSION, ready_stack_win32=None)
        if with_driver:
            note.update(schema=DRIVER_SESSION, watched_directories=[], notification_api=api, driver_stack_win32=None)
        if terminal:
            note.update(schema=OBJECT_SESSION if with_objects else RESULT_SESSION, terminal_source=terminal)
        if joint:
            note["schema"] = OBJECT_READY_SESSION
        before_rename = None
        if delay_ms is not None:
            note.update(schema=DELAY_READY_SESSION if joint else DELAY_SESSION, rename_delay=pause)
            def before_rename():
                record_delay(pause, note["session_id"], clock.tick, lambda leaf: file_marker(files, clock, folder/leaf))
        note["start_win32"] = session.start(min_buffers=64, max_buffers=256)
        try:
            if note["start_win32"] == 0:
                save(folder/"started.json", dict(schema=PREFIX+"_started.v1", owner_sha256=owner, session_handle=str(session.handle.value)))
                note["file_provider_win32"] = enable_kernel_file(session)
                triggers = {}
                if with_stack:
                    triggers["ready_stack_win32"] = ("3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c", 50)
                if with_driver:
                    triggers["driver_stack_win32"] = ("3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c", 34)
                if triggers:
                    note.update(dict.fromkeys(triggers, enable_stacks(session, triggers.values())))
            note["open_marker"] = file_marker(files, clock, folder/("begin-"+session.identity.hex))
            plan = SimpleNamespace(exe=exe, exe_sha256=exe_pin, slot=args.slot, wait_ms=args.wait_ms,
                                   notification_api=api, time_submission=with_driver, terminal_source=terminal,
                                   wait_objects=with_objects, output=folder/"rename.json")
            def sample_directory(actor):
                note["directory_names"] = handle_names(files, actor.parent)
            def sample_watches(folders):
                note["watched_directories"] = [watched_directory(files, path) for path in folders]
            live, note["capture_sha256"], _ = record(plan, observe_directory=sample_directory,
                                                     observe_watches=sample_watches if with_driver else None, before_rename=before_rename)
            # The actual last Create in the ETL can attest to these exact original capture bytes.
            note["close_marker"] = file_marker(files, clock, folder/closing_leaf(note))
        finally:
            try:
                if note["start_win32"] == 0:
                    cleanup = note["cleanup"] = session.stop(session.handle.value)
                    if cleanup["final_query_win32"] == INSTANCE_NOT_FOUND and session.path.is_file():
                        with files.hold(session.path) as trace:
                            note["etl_sha256"] = file_hash(trace)
            finally:
                pin = save(folder/"session.json", note)
    cleanup = note["cleanup"] or {}
    captured = (note["etl_sha256"] and (not with_stack or note["ready_stack_win32"] == 0) and
                not cleanup.get("stop_win32") and cleanup.get("buffers_written") and
                not cleanup.get("events_lost") and not cleanup.get("file_buffers_lost") and
                not note["open_marker"]["win32"] and not note["close_marker"]["win32"] and live["relation"] in MATCHED_RELATIONS)
    if with_objects:
        captured = captured and live["held_wait_objects"]["status"] == "both_dispatcher_events_observed"
    if delay_ms is not None:
        captured = captured and all(pause[k] and not pause[k]["win32"] for k in ("before_marker", "after_marker"))
    return dict(schema=PREFIX+"_receipt.v1", status="captured" if captured else "partial", session_sha256=pin,
                owner_sha256=owner, rename_relation=live["relation"], start_win32=note["start_win32"]), int(not captured)
