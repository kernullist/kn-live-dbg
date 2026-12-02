"""Retain read-only references to the two pending directory events of this launcher's own child."""
import ctypes as ct
from ctypes import wintypes as w

from io_wait_objects import live_inputs
from owned_module_benchmark import sha


class TypeName(ct.Structure):
    _fields_ = [("length", w.USHORT), ("maximum", w.USHORT), ("buffer", ct.c_void_p)]


class HeldWaitObjects:
    def __init__(self, actor):
        self.actor = actor
        self.files = actor.files
        kernel = ct.WinDLL("kernel32", use_last_error=True)
        base = ct.WinDLL("kernelbase", use_last_error=True)
        native = ct.WinDLL("ntdll")

        def api(dll, name, result, *args):
            func = getattr(dll, name, None)
            if func:
                func.restype, func.argtypes = result, args
            return func

        self.copy = api(kernel, "DuplicateHandle", w.BOOL, w.HANDLE, w.HANDLE, w.HANDLE, ct.POINTER(w.HANDLE), w.DWORD, w.BOOL, w.DWORD)
        self.same = api(base, "CompareObjectHandles", w.BOOL, w.HANDLE, w.HANDLE)
        self.wait = api(kernel, "WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.group = api(kernel, "WaitForMultipleObjects", w.DWORD, w.DWORD, ct.POINTER(w.HANDLE), w.BOOL, w.DWORD)
        args = (w.HANDLE, w.ULONG, ct.c_void_p, w.ULONG, ct.POINTER(w.ULONG))
        self.query_type = api(native, "NtQueryObject", ct.c_uint32, *args)
        self.query_state = api(native, "NtQueryEvent", ct.c_uint32, *args)
        self.held = []
        self.process_handle = None
        self.ready = False
        self.evidence = dict(schema="kn.io_held_wait_objects.v1", controller=actor.evidence["process"], tid=actor.tid(),
                             thread_created=actor.evidence["thread_created"], qpc_frequency=actor.evidence["qpc_frequency"],
                             issuer=None, plan_line_sha256=None, monitor_line_sha256=None, roster_line_sha256=None,
                             copies=[], types=[], comparisons=[], initial_states=None, before=None, after=None, exit_wait=None, exited=None, closes=[])

    def bind(self, child, identity, plan_pin):
        # acquire() has authenticated this existing Popen handle against the pinned image and the child's original plan.
        self.process_handle = int(child._handle)
        self.evidence.update(issuer=identity, plan_line_sha256=plan_pin)

    def object_type(self, handle):
        raw, length = ct.create_string_buffer(4096), w.ULONG()
        status = self.query_type(handle, 2, raw, len(raw), ct.byref(length)) if self.query_type else None
        name = None
        if status == 0 and ct.sizeof(TypeName) <= length.value <= len(raw):
            value = TypeName.from_buffer(raw)
            start = ct.addressof(raw)
            if (value.length == 10 and value.maximum >= value.length and value.buffer and
                    start + ct.sizeof(TypeName) <= value.buffer and value.buffer + value.length <= start + length.value):
                data = ct.string_at(value.buffer, value.length)
                if data == "Event".encode("utf-16-le"):
                    name = data.hex()
        return dict(handle=str(handle), ntstatus=status, returned_length=length.value, event_name_hex=name)

    def state(self, handle):
        raw, length = ct.create_string_buffer(8), w.ULONG()
        status = self.query_state(handle, 0, raw, len(raw), ct.byref(length)) if self.query_state else None
        return dict(handle=str(handle), ntstatus=status, returned_length=length.value,
                    basic_hex=raw.raw.hex() if status == 0 and length.value == len(raw) else None)

    def snapshot(self, timeout):
        # The cross comparisons and type queries finished while all four handles were held.
        inputs, aliases = self.held[::2], self.held[1::2]
        start = self.actor.tick()
        handles = (w.HANDLE * 2)(*aliases)
        result = self.group(2, handles, False, timeout)
        error = ct.get_last_error() if result == 0xffffffff else 0
        states = [self.state(h) for h in inputs]
        probes = []
        for h in aliases:
            rc = self.wait(h, 0)
            probes.append(dict(handle=str(h), result=rc, win32=ct.get_last_error() if rc == 0xffffffff else 0))
        return dict(begin_qpc=start, end_qpc=self.actor.tick(), wait_inputs=list(map(str, aliases)), wait_all=False, timeout_ms=timeout,
                    wait_result=result, win32=error, states=states, alias_probes=probes)

    def before(self, plan, journal):
        if not self.process_handle or self.evidence["monitor_line_sha256"]:
            return
        with self.actor.journal.with_name("observer.bin").open("rb") as stream:
            diagnostic = stream.read(2049)
        roles = live_inputs(plan, journal, diagnostic)
        if roles is None:
            return
        _, raw_roster, slots = roles
        data = self.evidence
        data.update(monitor_line_sha256=sha(journal[-1]), roster_line_sha256=sha(raw_roster))
        for g, slot in enumerate(slots, 1):
            for role, access in (("wait_input", 0x100001), ("witness_handle", 0x100000)):
                dest = w.HANDLE()
                begin = self.actor.tick()
                ok = self.copy(self.process_handle, int(slot[role]), -1, ct.byref(dest), access, False, 0)
                error = 0 if ok else ct.get_last_error()
                if ok:
                    self.held.append(dest.value)
                data["copies"].append(dict(generation=g, role=role, source=slot[role], retained=str(dest.value) if ok else None,
                                           access=access, win32=error, begin_qpc=begin, end_qpc=self.actor.tick()))
                if not ok:
                    return
        inputs, aliases = self.held[::2], self.held[1::2]
        data["types"] = [self.object_type(h) for h in inputs]
        if any(t["event_name_hex"] is None for t in data["types"]) or not self.same:
            return
        for i, alias in enumerate(aliases):
            for j, original in enumerate(inputs):
                ct.set_last_error(0)
                equal = bool(self.same(alias, original))
                error = 0 if equal else ct.get_last_error()
                data["comparisons"].append(dict(witness=str(alias), original=str(original), same=equal, win32=error))
                if equal != (i == j) or error not in (0, 1656):
                    return
        # A zero-time wait on an auto-reset event would change it. Check both native classes first.
        data["initial_states"] = [self.state(h) for h in inputs]
        if any(s["basic_hex"] != "0000000000000000" for s in data["initial_states"]):
            return
        self.ready = True
        data["before"] = self.snapshot(0)

    def after(self):
        if self.ready:
            self.evidence["after"] = self.snapshot(250)

    def after_exit(self, child):
        if not self.process_handle:
            return
        rc = self.wait(self.process_handle, 0)
        error = ct.get_last_error() if rc == 0xffffffff else 0
        self.evidence["exit_wait"] = dict(qpc=self.actor.tick(), pid=child.pid, result=rc, win32=error, exit_code=child.returncode)
        if self.ready and rc == 0:
            self.evidence["exited"] = self.snapshot(0)
        self.process_handle = None

    def close(self):
        while self.held:
            h = self.held.pop()
            ok = self.files.close(h)
            error = 0 if ok else ct.get_last_error()
            self.evidence["closes"].append(dict(retained=str(h), win32=error, qpc=self.actor.tick()))
