"""Windows persistence for one-shot, user-scoped lab wait requests."""
import ctypes as c
from ctypes import wintypes as w
import json
import os
import stat
import time

from etl_reader_process import WindowsFiles, file_hash
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import local_path
from wait_lab_journal import LIMIT, PHASES, checkpoint_schema, evaluate, operation_id
from windows_private_archive import (SecurityAttributes, archive_descriptor, descriptor_text, local_free,
                                     private_archive_stream, verify_pending_file)


def api(dll, name, result, *params):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = params, result
    return fn


K = c.WinDLL("kernel32", use_last_error=True)
A = c.WinDLL("advapi32", use_last_error=True)
P = w.LPVOID
close = api(K, "CloseHandle", w.BOOL, w.HANDLE)


def checked(ok):
    if not ok:
        raise c.WinError(c.get_last_error())
    return ok


def owner_sid():
    current = api(K, "GetCurrentProcess", w.HANDLE)
    open_token = api(A, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, P)
    query = api(A, "GetTokenInformation", w.BOOL, w.HANDLE, c.c_int, P, w.DWORD, P)
    convert = api(A, "ConvertSidToStringSidW", w.BOOL, P, P)
    token, user, used, text = w.HANDLE(), c.create_string_buffer(1024), w.DWORD(), P()
    checked(open_token(current(), 8, c.byref(token)))  # TOKEN_QUERY
    try:
        checked(query(token, 1, user, len(user), c.byref(used)))  # TokenUser
        checked(convert(P.from_buffer(user), c.byref(text)))
        try:
            return c.wstring_at(text)
        finally:
            local_free(text)
    finally:
        checked(close(token))


def open_store(files, stack, root, initialize, *, share_directory_writes=False):
    files.parents(stack, root.parent, set())
    check(root != root.parent, "dedicated directory required")
    policy = dict(owner_sid=owner_sid(), efs_required=False)
    with archive_descriptor(policy) as descriptor:
        if initialize:
            create = api(K, "CreateDirectoryW", w.BOOL, w.LPCWSTR, P)
            security = SecurityAttributes(c.sizeof(SecurityAttributes), descriptor, False)
            checked(create(str(root), c.byref(security)))
        stack.enter_context(files.hold(root, directory=True, share_directory_writes=share_directory_writes))
        # READ_CONTROL plus attributes, with no delete sharing. Inspect the
        # directory itself, including when the caller supplied another name.
        handle = files.create(str(root), 0x20080, 3, None, 3, 0x02200000, None)
        if handle == c.c_void_p(-1).value:
            raise c.WinError(c.get_last_error())
        try:
            security_info = api(A, "GetKernelObjectSecurity", w.BOOL, w.HANDLE, w.DWORD, P, w.DWORD, P)
            actual, length = c.create_string_buffer(65536), w.DWORD()
            checked(security_info(handle, 5, actual, len(actual), c.byref(length)))
            check(descriptor_text(actual) == descriptor_text(descriptor), "private lab directory required")
            key = c.create_string_buffer(24)
            checked(files.info(handle, 18, key, len(key)))  # FILE_ID_INFO
            policy["efs_required"] = bool(root.stat().st_file_attributes & stat.FILE_ATTRIBUTE_ENCRYPTED)
            return policy, dict(store_sha256=sha(key.raw), principal_sha256=sha(policy["owner_sid"].encode("ascii")),
                                encrypted=policy["efs_required"])
        finally:
            checked(close(handle))


class Store:
    def __init__(self, stack, directory, *, initialize=False):
        self.files = WindowsFiles()
        self.stack = stack
        self.root = local_path(directory)
        self.protection, self.binding = open_store(self.files, stack, self.root, initialize)

    def image(self, name):
        path = local_path(name)
        check(path.suffix.lower() == ".exe", "trusted .exe required")
        self.files.parents(self.stack, path.parent, set(), share_directory_writes=False)
        pinned = self.stack.enter_context(self.files.hold(path))
        info = self.files.file_identity(pinned)
        check(0 < info["file_bytes"] <= 512 << 20, "image size exceeds budget")
        return path, pinned, dict(sha256=file_hash(pinned), **info)


class Operation:
    def __init__(self, store, key):
        self.store = store
        self.scope = dict(store.binding, operation=operation_id(key))
        self.paths = [store.root / f"{key}-{i}.knlab" for i in range(len(PHASES))]
        self.raw = []

    def read(self, path):
        stream = self.store.stack.enter_context(self.store.files.hold(path))
        verify_pending_file(self.store.files, stream, self.store.protection)
        raw = stream.read(LIMIT + 1)
        check(0 < len(raw) <= LIMIT, "invalid checkpoint length")
        return raw

    def load(self):
        for i, path in enumerate(self.paths):
            try:
                path.lstat()
            except FileNotFoundError:
                continue
            check(i == len(self.raw), "operation checkpoint gap")
            self.raw.append(self.read(path))
        return evaluate(self.raw, self.scope)

    def append(self, phase, payload):
        n = len(self.raw)
        check(n < len(PHASES) and phase == PHASES[n], "unexpected checkpoint phase")
        schema = json.loads(self.raw[0])["schema"] if self.raw else checkpoint_schema(payload)
        raw = encoded(dict(schema=schema, scope=self.scope, phase=phase,
                           previous_sha256=sha(self.raw[-1]) if self.raw else None,
                           unix_ns=str(time.time_ns()), clock_ns=str(time.perf_counter_ns()), payload=payload))
        report, source = evaluate([*self.raw, raw], self.scope)
        # CREATE_NEW with no sharing elects one dispatcher. An interrupted
        # reservation stays occupied even when only a partial write survived.
        path = self.paths[n]
        with private_archive_stream(self.store.files, path, self.store.protection, create=True) as stream:
            check(stream.write(raw) == len(raw), "incomplete checkpoint write")
            stream.flush()
            os.fsync(stream.fileno())
            stream.seek(0)
            check(stream.read(LIMIT + 1) == raw, "checkpoint verification failed")
            verify_pending_file(self.store.files, stream, self.store.protection)
        check(self.read(path) == raw, "published checkpoint changed")
        self.raw.append(raw)
        return report, source
