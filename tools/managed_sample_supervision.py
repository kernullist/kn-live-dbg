"""Check a live managed collector's own child and authenticate its receipt."""
import ctypes
from ctypes import wintypes as w
import struct
import time

from managed_sample_trace import positive
from owned_module_benchmark import check, encoded, fields, sha, uint
from saved_etl_comparison import digest


SCHEMA = "kn.managed_sample_run.v3"
RESULT = "kn.managed_sample_replay.v3"
DOMAIN = b"kn.managed_supervision.v1\0"
VERSION_SCHEMA = "kn.managed_sample_run.v4"
VERSION_DOMAIN = b"kn.managed_supervision.v2\0"
SIGNATURES = {
    None: (SCHEMA, DOMAIN),
    "versions": (VERSION_SCHEMA, VERSION_DOMAIN),
    "reuse": ("kn.managed_sample_run.v5", b"kn.managed_supervision.v3\0"),
    "unload": ("kn.managed_sample_run.v6", b"kn.managed_supervision.v4\0"),
    "arithmetic": ("kn.managed_sample_run.v7", b"kn.managed_supervision.v5\0"),
}
GATE = struct.Struct("<4sIIQQ16s")


class TargetObservation:
    """Observe only objects held by the pinned collector we just launched."""

    def __init__(self, files, tick):
        self.files, self.tick = files, tick
        api = ctypes.WinDLL("kernel32", use_last_error=True)

        def fn(name, result, *args):
            f = getattr(api, name)
            f.argtypes, f.restype = args, result
            return f

        self.peek = fn("PeekNamedPipe", w.BOOL, w.HANDLE, w.LPVOID, w.DWORD, w.LPVOID, ctypes.POINTER(w.DWORD), w.LPVOID)
        self.duplicate = fn("DuplicateHandle", w.BOOL, w.HANDLE, w.HANDLE, w.HANDLE, ctypes.POINTER(w.HANDLE),
                            w.DWORD, w.BOOL, w.DWORD)
        self.current = fn("GetCurrentProcess", w.HANDLE)
        self.pid = fn("GetProcessId", w.DWORD, w.HANDLE)
        self.tid = fn("GetThreadId", w.DWORD, w.HANDLE)
        self.owner = fn("GetProcessIdOfThread", w.DWORD, w.HANDLE)
        self.wait = fn("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
        self.thread_times = fn("GetThreadTimes", w.BOOL, w.HANDLE, *(ctypes.POINTER(w.FILETIME),) * 4)
        self.process_exit_code = fn("GetExitCodeProcess", w.BOOL, w.HANDLE, ctypes.POINTER(w.DWORD))
        self.thread_exit_code = fn("GetExitCodeThread", w.BOOL, w.HANDLE, ctypes.POINTER(w.DWORD))

    @staticmethod
    def times(query, handle):
        times = [w.FILETIME() for _ in range(4)]
        if not query(handle, *(ctypes.byref(t) for t in times)):
            raise ctypes.WinError(ctypes.get_last_error())
        return tuple(t.dwHighDateTime << 32 | t.dwLowDateTime for t in times[:2])

    def hold(self, stack, source, value, access):
        handle = w.HANDLE()
        if not self.duplicate(source, value, self.current(), ctypes.byref(handle), access, False, 0):
            raise ctypes.WinError(ctypes.get_last_error())
        stack.callback(self.files.close, handle)
        return handle

    def bind(self, stack, child, pinned, challenge):
        import msvcrt
        pipe = msvcrt.get_osfhandle(child.stdout.fileno())
        count = w.DWORD()
        deadline = time.monotonic() + 20
        while self.peek(pipe, None, 0, None, ctypes.byref(count), None):
            if count.value >= GATE.size:
                break
            check(child.poll() is None and time.monotonic() < deadline, "missing collector gate")
            time.sleep(.005)
        check(count.value == GATE.size, "invalid collector gate size")
        magic, pid, tid, process, thread, ticket = GATE.unpack(child.stdout.read(GATE.size))
        check(magic == b"KMS1" and pid > 4 and pid != child.pid and tid and
              0 < process < 1 << 63 and 0 < thread < 1 << 63, "invalid collector gate")
        source = int(child._handle)
        # SYNCHRONIZE and limited query only. Neither object is reopened by ID.
        self.process = self.hold(stack, source, process, 0x101000)
        self.thread = self.hold(stack, source, thread, 0x100800)
        check(self.pid(self.process) == self.owner(self.thread) == pid and self.tid(self.thread) == tid,
              "target handle identity")
        check(self.files.image_binding(pid, pinned, process_handle=self.process)["status"] == "matched",
              "unexpected target image")
        self.created = self.times(self.files.process_times, self.process)[0]
        self.started = self.times(self.thread_times, self.thread)[0]
        check(self.wait(self.process, 0) == self.wait(self.thread, 0) == 258, "premature exit")
        self.row = dict(target_pid=pid, target_tid=tid, process_created=self.created, thread_created=self.started,
                        supervisor_ready_qpc=self.tick())
        return (ticket.hex() + challenge + "\n").encode("ascii")

    def finish(self):
        check(self.wait(self.process, 0) == self.wait(self.thread, 5000) == 0, "target still active")
        created, exited = self.times(self.files.process_times, self.process)
        started, ended = self.times(self.thread_times, self.thread)
        pc, tc = w.DWORD(), w.DWORD()
        check(self.process_exit_code(self.process, ctypes.byref(pc)) and
              self.thread_exit_code(self.thread, ctypes.byref(tc)) and pc.value == tc.value == 0, "target failed")
        check(created == self.created and started == self.started and 0 < created <= started <= ended <= exited,
              "inconsistent target lifetime")
        return dict(**self.row, process_exited=exited, thread_exited=ended, process_exit_code=pc.value,
                    thread_exit_code=tc.value, supervisor_end_qpc=self.tick())


def policy(collector, public, challenge):
    check(collector and public and challenge, "incomplete supervisor policy")
    expected = dict(collector_sha256=digest(collector.lower()), supervisor_key_sha256=digest(public.lower()),
                    supervisor_challenge=digest(challenge.lower()))
    check(expected["supervisor_challenge"] != "0" * 64, "empty supervisor challenge")
    return expected


def load_key(stream, expected):
    from file_read_scope import signing_key

    key = signing_key(stream)
    check(sha(key.public_key().public_bytes_raw()) == expected["supervisor_key_sha256"], "wrong signing key")
    return key


def check_lifetime(run, live):
    fields(live, "target_pid target_tid process_created thread_created supervisor_ready_qpc process_exited "
           "thread_exited process_exit_code thread_exit_code supervisor_end_qpc", "target observation")
    control = run["controller"]
    for name in ("target_pid", "target_tid", "process_created", "thread_created", "process_exited", "thread_exited"):
        check(positive(live[name]) == control[name], "independent lifetime disagreement")
    check(uint(live["process_exit_code"]) == uint(live["thread_exit_code"]) == 0 and
          control["launch_qpc"] <= positive(live["supervisor_ready_qpc"]) <= control["session_start_qpc"] and
          run["collector_end_qpc"] <= positive(live["supervisor_end_qpc"]), "invalid supervision timing")


def seal(run, live, expected, key, track=None):
    check_lifetime(run, live)
    check(run["collector_sha256"] == expected["collector_sha256"], "collector approval mismatch")
    body = dict(**expected, supervisor_target=live, run=run)
    schema, domain = SIGNATURES[track]
    signature = key.sign(domain + encoded(body))
    return encoded(dict(schema=schema, body=body,
                        public_key=key.public_key().public_bytes_raw().hex(),
                        signature=signature.hex()))


def open_signed(envelope, expected, track=None):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    fields(envelope, "schema body public_key signature", "signed receipt")
    schema, domain = SIGNATURES[track]
    check(envelope["schema"] == schema, "expected supervised capture")
    body = envelope["body"]
    fields(body, "collector_sha256 supervisor_key_sha256 supervisor_challenge supervisor_target run",
           "supervised observation")
    check(all(body[k] == v for k, v in expected.items()), "supervisor policy mismatch")
    public = bytes.fromhex(digest(envelope["public_key"]))
    check(sha(public) == expected["supervisor_key_sha256"], "unexpected supervisor key")
    signature = bytes.fromhex(envelope["signature"])
    check(len(signature) == 64 and signature.hex() == envelope["signature"], "signature format")
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, domain + encoded(body))
    except InvalidSignature:
        raise ValueError("invalid supervisor signature") from None
    run = body["run"]
    check(type(run) is dict and run.get("collector_sha256") == expected["collector_sha256"], "unapproved collector")
    return run, body["supervisor_target"]
