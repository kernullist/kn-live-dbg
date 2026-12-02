"""Read a held local PDB for a recorded Windows wait. No live process is attached."""
from contextlib import contextmanager
import ctypes as ct
from ctypes import wintypes as w
import os
import uuid

from owned_module_benchmark import check


class Module(ct.Structure):
    _fields_ = [
        ("size", w.DWORD), ("base", ct.c_uint64),
        *((name, w.DWORD) for name in ("image_size", "stamp", "checksum", "symbols", "kind")),
        ("module", w.WCHAR*32), ("image", w.WCHAR*256), ("loaded", w.WCHAR*256), ("pdb", w.WCHAR*256),
        ("cv_sig", w.DWORD), ("cv", w.WCHAR*780), ("sig", w.DWORD), ("guid", ct.c_ubyte*16), ("age", w.DWORD),
        *((name, w.BOOL) for name in ("pdb_unmatched", "dbg_unmatched", "lines", "globals", "types", "source_index", "publics")),
        ("machine", w.DWORD), ("reserved", w.DWORD)]


class Symbol(ct.Structure):
    _fields_ = [
        ("size", w.ULONG), ("type", w.ULONG), ("reserved", ct.c_uint64*2), ("index", w.ULONG), ("length", w.ULONG),
        ("module", ct.c_uint64), ("flags", w.ULONG), ("value", ct.c_uint64), ("address", ct.c_uint64),
        *((name, w.ULONG) for name in ("register", "scope", "tag", "name_len", "max_name")), ("name", w.WCHAR*1)]


@contextmanager
def open_wait_pdb(path, stream, reference):
    import msvcrt
    # DbgHelp accepts a unique nonzero session key when fInvadeProcess is false.
    # Only the PDB is loaded, at a synthetic base local to this symbol session.
    key = ct.c_byte()
    session, base = ct.addressof(key), 0x10000000
    dll = ct.WinDLL("dbghelp.dll", winmode=0x800, use_last_error=True)
    def api(name, result, *arguments):
        fn = getattr(dll, name)
        fn.restype, fn.argtypes = result, arguments
        return fn
    init = api("SymInitializeW", w.BOOL, w.HANDLE, w.LPCWSTR, w.BOOL)
    cleanup = api("SymCleanup", w.BOOL, w.HANDLE)
    options = api("SymSetOptions", w.DWORD, w.DWORD)
    old_options = api("SymGetOptions", w.DWORD)()
    load = api("SymLoadModuleExW", ct.c_uint64, w.HANDLE, w.HANDLE, w.LPCWSTR, w.LPCWSTR, ct.c_uint64, w.DWORD, w.LPVOID, w.DWORD)
    info = api("SymGetModuleInfoW64", w.BOOL, w.HANDLE, ct.c_uint64, ct.POINTER(Module))
    find = api("SymFromAddrW", w.BOOL, w.HANDLE, ct.c_uint64, ct.POINTER(ct.c_uint64), ct.POINTER(Symbol))
    options(0x020a5600)  # Local public symbols only, exact matches, no image/server search or prompts.
    installed = False
    try:
        installed = bool(init(session, ".", False))
        check(installed, "could not initialize local symbols")
        module = Module()
        module.size = ct.sizeof(Module)
        # A standalone PDB has no companion PE inside DbgHelp. Compare its
        # reported identity to the separately pinned PE and recorded RSDS.
        matched = (load(session, msvcrt.get_osfhandle(stream.fileno()), str(path), None, base, reference.size, None, 0) == base and
                   info(session, base, ct.byref(module)) and module.base == base and module.kind in (3, 7) and
                   os.path.normcase(module.pdb) == os.path.normcase(str(path)) and
                   str(uuid.UUID(bytes_le=bytes(module.guid))) == reference.guid and module.age == reference.age)
        def lookup(rva, begin):
            room = 1024
            buf = ct.create_string_buffer(ct.sizeof(Symbol)+room*ct.sizeof(w.WCHAR))
            symbol = ct.cast(buf, ct.POINTER(Symbol))
            symbol.contents.size, symbol.contents.max_name = ct.sizeof(Symbol), room
            displacement = ct.c_uint64()
            if not find(session, base+rva, ct.byref(displacement), symbol):
                return None
            s = symbol.contents
            if (s.module != base or s.address != base+begin or displacement.value != rva-begin or not 0 < s.name_len < room or
                    s.tag not in (5, 10)):  # SymTagFunction / SymTagPublicSymbol
                return None
            name = ct.wstring_at(ct.addressof(buf)+Symbol.name.offset, s.name_len)
            return name if name and all(32 < ord(c) < 127 for c in name) else None
        yield lookup if matched else None
    finally:
        try:
            if installed:
                check(cleanup(session), "could not retire local symbol session")
        finally:
            options(old_options)
