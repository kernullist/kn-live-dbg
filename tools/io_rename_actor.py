"""Record a non-replacing Windows rename of a new, exclusively held fixture file."""
import ctypes as ct
from ctypes import wintypes as w
import uuid

from owned_module_benchmark import check, sha
from windows_private_archive import RenameInfo, set_file_info
import io_wait_study as study


def snapshot(files, handle):
    ident = (ct.c_ubyte * 24)()  # FILE_ID_INFO contains the volume serial and FILE_ID_128.
    ok = files.info(handle, 18, ident, len(ident))
    id_error = 0 if ok else ct.get_last_error()
    name = ct.create_unicode_buffer(32768)
    size = files.final_name(handle, name, len(name), 0)  # Normalized DOS volume path.
    name_error = 0 if 0 < size < len(name) else ct.get_last_error() if not size else 122
    return dict(file_id_info_hex=bytes(ident).hex() if ok else None, id_win32=id_error,
                final_name_utf16le=ct.string_at(ct.addressof(name), 2*size).hex() if not name_error else None,
                name_win32=name_error)


class RenameActor:
    def __init__(self, files, stack, directory, journal, *, before_rename=None):
        self.files, self.journal = files, journal
        self.wait_objects = None
        self.before_rename = before_rename
        token = uuid.uuid4().hex
        self.prior_slot = None
        self.new_name = "new-" + token
        old_name = "old-" + token
        dll = ct.WinDLL("kernel32", use_last_error=True)

        def api(name, result, *args):
            func = getattr(dll, name)
            func.restype, func.argtypes = result, args
            return func

        self.counter = api("QueryPerformanceCounter", w.BOOL, ct.POINTER(ct.c_longlong))
        self.clock = api("GetTickCount64", ct.c_ulonglong)
        hz = self.tick(api("QueryPerformanceFrequency", w.BOOL, ct.POINTER(ct.c_longlong)))
        pid = api("GetCurrentProcessId", w.DWORD)()
        self.tid = api("GetCurrentThreadId", w.DWORD)
        process = files.process_identity(pid, process_handle=-1)
        times = [w.FILETIME() for _ in range(4)]
        thread_times = api("GetThreadTimes", w.BOOL, w.HANDLE, *([ct.POINTER(w.FILETIME)]*4))
        check(process is not None and thread_times(-2, *(ct.byref(t) for t in times)), "actor generation unavailable")
        created = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime

        def open_owned(path, access, share, disposition, flags):
            handle = files.create(str(path), access, share, None, disposition, flags, None)
            if handle == ct.c_void_p(-1).value:
                raise ct.WinError(ct.get_last_error())
            stack.callback(files.close, handle)
            return handle

        self.parent = open_owned(directory, 0x80, 3, 3, 0x02200000)
        # DELETE | FILE_READ_ATTRIBUTES, zero sharing, non-inheritable, CREATE_NEW.
        self.file = open_owned(directory/old_name, 0x10080, 0, 1, 0x00200080)
        duplicate = api("DuplicateHandle", w.BOOL, w.HANDLE, w.HANDLE, w.HANDLE, ct.POINTER(w.HANDLE), w.DWORD, w.BOOL, w.DWORD)
        copies = []
        for source, access in ((-2, 0x100800), (self.file, 0x80)):
            copy = w.HANDLE()
            if not duplicate(-1, source, -1, ct.byref(copy), access, False, 0):
                raise ct.WinError(ct.get_last_error())
            stack.callback(files.close, copy.value)
            copies.append(copy.value)
        self.references = tuple(copies)
        self.evidence = dict(schema="kn.io_rename_actor.v1", process=process, tid=self.tid(), thread_created=str(created),
                             qpc_frequency=hz, access=0x10080, share=0, disposition=1, inheritable=False,
                             file_handle=str(self.file), thread_reference=str(copies[0]), file_reference=str(copies[1]), parent_before=snapshot(files, self.parent),
                             file_before=snapshot(files, self.file), call=None, file_final=None, parent_final=None)

    def tick(self, query=None):
        tick = ct.c_longlong()
        return str(tick.value) if (query or self.counter)(ct.byref(tick)) and tick.value > 0 else None

    def sample(self, plan, row):
        if self.evidence["call"] is not None:
            return
        # The worker flushes this only after probing every event clear. Replay
        # verifies the original timed probes independently of this trigger.
        with self.journal.with_name("observer.bin").open("rb") as stream:
            ready = stream.readline(64) in (b"kn-io-clear-sweep\n", b"kn-io-clear-sweep\r\n")
        if not ready:
            self.prior_slot = None
            return
        observed = row["thread_row"]
        if (row["lookup"] != "found" or not observed or observed["thread_state"] != 5 or
                row["before"]["result"] != 258 or row["after"]["result"] != 258):
            self.prior_slot = None
            return
        # The recorder flushes the monitor row before it calls the kernel wait.
        # Offline replay checks the observed sample against the actual returned call.
        with self.journal.open("rb") as stream:
            raw = stream.read(32769)
        complete = raw.split(b"\n")[:-1]
        if not complete or len(raw) > 32768:
            return
        monitor = study.decode(complete[-1])
        if (monitor["kind"] != "monitor" or monitor["run"] != plan["run"] or
                int(row["start_tick_ms"]) <= monitor["tick"]):
            return
        previous, self.prior_slot = self.prior_slot, row["slot"]
        if previous is None or previous + 1 != row["slot"]:
            return
        parent = self.evidence["parent_before"]["final_name_utf16le"]
        if not parent:
            return
        destination = bytes.fromhex(parent) + ("\\" + self.new_name).encode("utf-16-le")
        argument = ct.create_string_buffer(RenameInfo.name.offset + len(destination) + 2)
        info = RenameInfo.from_buffer(argument)
        info.length = len(destination)
        ct.memmove(ct.addressof(argument) + RenameInfo.name.offset, destination, len(destination))
        call = dict(run=plan["run"], plan_line_sha256=sha(complete[0]+b"\n"), monitor_line=len(complete),
                    monitor_line_sha256=sha(complete[-1]+b"\n"), sample_slots=[previous, row["slot"]],
                    tid=self.tid(), handle=str(self.file), info_class=3, rename_info_hex=argument.raw.hex())
        if self.wait_objects is not None:
            self.wait_objects.before(plan, [line+b"\n" for line in complete])
        if self.before_rename is not None:
            self.before_rename()
        call["begin_ms"] = str(self.clock())
        call["begin_qpc"] = self.tick()
        try:
            set_file_info(self.file, 3, argument)
            error = 0
        except OSError as exc:
            error = exc.winerror
        call.update(end_qpc=self.tick(), end_ms=str(self.clock()), win32=error,
                    file_after=snapshot(self.files, self.file))
        self.evidence["call"] = call
        if self.wait_objects is not None:
            self.wait_objects.after()

    def finish(self):
        self.evidence["file_final"] = snapshot(self.files, self.file)
        self.evidence["parent_final"] = snapshot(self.files, self.parent)
        return self.evidence
