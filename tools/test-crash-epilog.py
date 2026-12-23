"""Compare fixed stack boundaries with Windows controls and generated AMD64 small dumps."""
import argparse
import ctypes as c
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

from crash_image_reference import ReferenceImage, Unavailable
from crash_unwind import conventional, version_three, v2_return_suffix


HERE = Path(__file__).resolve().parent
WINDOW = runpy.run_path(str(HERE/"test-crash-window.py"))
FAULT = WINDOW["FAULT"]
BASE = FAULT["KERNEL"]
OTHER = FAULT["IMAGE"]+0x300
digest = WINDOW["digest"]
V2 = bytes([2, 8, 5, 0, 4, 22, 0, 6, 8, 0x22, 4, 0xc0, 1, 0x30])
V3 = bytes([3, 6, 8, 66, 2, 0, 16, 0xf8, 0xff, 0, 0, 6, 0, 4, 0, 0xf0, 0xff, 0x28, 0x1c, 0])
ALLOCATIONS = tuple(bytes([3, 0, 1, 1, 0, 8+16*n]) for n in range(16))
ZERO_PROLOG = ALLOCATIONS[4]
SUFFIX = bytes.fromhex("41 5c 5b c3")


FRAME_V2 = bytes([2, 10, 4, 0x15, 10, 0x53, 7, 0x22, 3, 0x30, 2, 0x50])
FRAME_V3 = bytes([3, 10, 5, 4, 7, 3, 2, 0, 0, 0x15, 0x28, 0x1c, 0x2c, 0])
SAVE_V2 = bytes([2, 9, 3, 0, 9, 0x54, 2, 0, 4, 0x42])
SAVE_V3 = bytes([3, 9, 3, 2, 4, 0, 0x2e, 2, 0, 0x48])
FRAME_CONTROLS = (FRAME_V2, FRAME_V3, SAVE_V2, SAVE_V3)


PAIR = bytes([3, 5, 1, 1, 0, 0x2f])
PUSH2 = bytes([3, 5, 2, 1, 0, 0x60, 0x69, 0])
REVERSE = bytes([3, 5, 2, 1, 0, 0x60, 0x2b, 0])
PENDING = bytes([3, 10, 6, 34, 4, 0, 16, 0xf8, 0xff, 0, 0, 7, 0, 4, 0x28, 0x2f])
PENDING2 = bytes([3, 10, 7, 34, 4, 0, 16, 0xf8, 0xff, 0, 0, 7, 0, 4, 0x28, 0x60, 0x69, 0])
FPE = bytes([3, 10, 8, 35, 8, 4, 0, 24, 0xf6, 0xff, 0, 0, 9, 0, 4, 8, 0, 0x15, 0x28, 0x2c])
PAIR_CONTROLS = (PAIR, PUSH2, REVERSE, PENDING, PENDING2, FPE)


TRAP_V2 = bytes.fromhex("02000100000a")
TRAP_ERROR_V2 = bytes.fromhex("02000100001a")
TRAP_V3 = bytes.fromhex("0300020100030000")
TRAP_ERROR_V3 = bytes.fromhex("0300020100030100")
TRAP_ENTRY = bytes.fromhex("031e02011e030000")
TRAP_ALLOC_V2 = bytes.fromhex("020402000432000a")
TRAP_ALLOC_V3 = bytes.fromhex("03040302000048030000")
TRAP_LATE = bytes.fromhex("03080302040408030000")
TRAP_GROUP = bytes.fromhex("03000302000038030100")
MACHINE_CONTROLS = (TRAP_V2, TRAP_ERROR_V2, TRAP_V3, TRAP_ERROR_V3, TRAP_ENTRY,
                    TRAP_ALLOC_V2, TRAP_ALLOC_V3, TRAP_LATE, TRAP_GROUP)


def native(metadata, pc, *, extended):
    """Only hardcoded controls enter ntdll. No dump, PE or caller-supplied memory enters these calls."""
    controls = (V2, V3, *ALLOCATIONS, *FRAME_CONTROLS, *PAIR_CONTROLS, *MACHINE_CONTROLS)
    if (type(metadata) is not bytes or metadata not in controls or
            not 0 <= pc < 64 or c.sizeof(c.c_void_p) != 8):
        raise ValueError("unsupported Windows test control")
    dword, qword, ptr = c.c_uint32, c.c_uint64, c.c_void_p
    ntdll = c.WinDLL("ntdll.dll", winmode=0x800)
    # These are inert data arrays, never executable memory or registered function tables.
    image = c.create_string_buffer(8192)
    stack = c.create_string_buffer(8192)
    context = c.create_string_buffer(1232+16)
    base = c.addressof(image)
    start = (c.addressof(stack)+2063) & ~15
    ctx = (c.addressof(context)+15) & ~15
    ip = base+256+pc
    for i in range(64):
        qword.from_address(start+i*8).value = base+4096+i
    struct.pack_into("<III", image, 128, 256, 320, 1024)
    image[1024:1024+len(metadata)] = metadata
    if metadata == V2:
        image[316:320] = SUFFIX
    dword.from_address(ctx+48).value = 0x100003
    qword.from_address(ctx+152).value = start
    qword.from_address(ctx+248).value = ip
    if metadata in FRAME_CONTROLS:
        qword.from_address(ctx+160).value = start+48
    if metadata in PAIR_CONTROLS:
        for reg in (5, 6, 13):
            qword.from_address(ctx+120+8*reg).value = start+48
    if metadata in MACHINE_CONTROLS:
        # Distinct in-buffer values for every candidate instruction and stack pointer.
        for at in range(0, 128, 8):
            qword.from_address(start+at).value = start+256+at
    handler, frame = ptr(), qword()
    if extended:
        fn = ntdll.RtlVirtualUnwind2
        fn.argtypes = [dword, qword, qword, ptr, ptr, ptr, ptr, ptr, ptr, ptr, ptr, ptr, dword]
        fn.restype = dword
        machine, routine = c.c_ubyte(), ptr()
        low, high = qword(c.addressof(stack)), qword(c.addressof(stack)+len(stack))
        status = fn(0, base, ip, base+128, ctx, c.byref(machine), c.byref(handler), c.byref(frame),
                    None, c.byref(low), c.byref(high), c.byref(routine), 0)
        if status or (machine.value and metadata not in MACHINE_CONTROLS) or routine.value:
            raise ValueError("unexpected extended control result")
    else:
        fn = ntdll.RtlVirtualUnwind
        fn.argtypes = [dword, qword, qword, ptr, ptr, ptr, ptr, ptr]
        fn.restype = ptr
        if fn(0, base, ip, base+128, ctx, c.byref(handler), c.byref(frame), None):
            raise ValueError("unexpected handler")
    adjustment = qword.from_address(ctx+152).value-start-8
    restored = qword.from_address(ctx+248).value
    if metadata in MACHINE_CONTROLS:
        return restored-start-256, adjustment+8, machine.value if extended else None
    if adjustment != (restored-base-4096)*8:
        raise ValueError("the Windows stack and return value disagree")
    if metadata in PAIR_CONTROLS:
        regs = (qword.from_address(ctx+120+8*reg).value for reg in (5, 6, 13))
        return adjustment, tuple(None if word == start+48 else (word-base-4096)*8 for word in regs)
    if metadata in FRAME_CONTROLS:
        rbp = qword.from_address(ctx+160).value
        return adjustment, None if rbp == start+48 else (rbp-base-4096)*8
    return adjustment


def v3_at(meta, pc):
    edge = {}
    _, ops = version_three(meta[4:], meta[3], False, meta[1], 64, pc, boundary=edge)
    return edge.get("unwind_stack_adjustment", sum(n for active, n in ops if active))


class Boundaries(unittest.TestCase):
    def test_windows_v3(self):
        for meta, positions in (
            (ZERO_PROLOG, {0: 0, 1: 40, 52: 40, 63: 40}),
            (V3, {0: 0, 1: 8, 2: 8, 3: 32, 39: 32, 40: 32, 41: 8, 44: 8, 45: 0, 46: 0,
                  47: 32, 55: 32, 56: 32, 57: 8, 60: 8, 61: 0, 62: 0, 63: 32})):
            for pc, expected in positions.items():
                with self.subTest(pc=pc, tag=meta[1]):
                    self.assertEqual(v3_at(meta, pc), expected)
                    for extended in (False, True):
                        self.assertEqual(native(meta, pc, extended=extended), expected)

    def test_zero_length_allocations(self):
        for n, meta in enumerate(ALLOCATIONS, 1):
            for pc, expected in ((0, 0), (1, n*8), (52, n*8)):
                with self.subTest(pc=pc, size=n*8):
                    self.assertEqual(v3_at(meta, pc), expected)
                    for extended in (False, True):
                        self.assertEqual(native(meta, pc, extended=extended), expected)

    def test_windows_v2(self):
        # The two interfaces can disagree for V2. Keep both observations visible.
        observations = []
        for pc, expected in ((8, 40), (59, 40), (60, 16), (62, 8), (63, 0)):
            edge = {}
            _, ops = conventional(V2[4:], 5, 2, 8, 64, pc, boundary=edge)
            if edge:
                v2_return_suffix(Fragment(), 0, pc, edge)
            actual = edge.get("unwind_stack_adjustment", sum(n for active, n in ops if active))
            self.assertEqual(actual, expected)
            legacy = native(V2, pc, extended=False)
            bounded = native(V2, pc, extended=True)
            self.assertEqual(legacy, expected)
            self.assertIn(bounded, {expected, 40})
            observations.append((pc, legacy, bounded))
        print("V2 position, RtlVirtualUnwind, RtlVirtualUnwind2", observations)

    def test_v2_bytes_and_positions(self):
        for pc, suffix, reason in ((61, SUFFIX, "not_epilog_instruction_start"),
                                   (60, SUFFIX[1:]+b'\0', "epilog_instruction_conflict"),
                                   (62, SUFFIX[:2]+b'\x5d\xc3', "epilog_instruction_conflict"),
                                   (63, SUFFIX[:-1]+b'\0', "unsupported_epilog_transfer")):
            with self.subTest(pc=pc, reason=reason), self.assertRaisesRegex(Unavailable, reason):
                edge = {}
                conventional(V2[4:], 5, 2, 8, 64, pc, boundary=edge)
                v2_return_suffix(Fragment(suffix), 0, pc, edge)

    def test_invalid_and_partial_v3(self):
        for payload, counts in ((bytes([0, 0x1c]), 1), (bytes([0, 0, 8, 8]), 2),
                                (bytes([1, 0x48]), 1), (bytes([0, 0x48, 0, 0]), 1)):
            with self.assertRaises(Unavailable):
                version_three(payload, counts, False, 0, 64, 12, boundary={})
        for offset, value, reason in ((6, 17, "epilog_parent_transfer"),
                                      (13, 6, "epilog_restore_at_transfer"),
                                      (9, 1, "inconsistent_epilog_adjustment")):
            invalid = bytearray(V3)
            invalid[offset] = value
            if offset == 9:
                invalid[-1] = 0x18
            with self.assertRaisesRegex(Unavailable, reason):
                v3_at(invalid, 62)


class Fragment:
    def __init__(self, suffix=SUFFIX):
        self.data = bytes(60)+suffix

    def extent(self, begin, length, *, code):
        if not code or (begin, length) != (60, 4):
            raise AssertionError("unexpected control extent")
        return begin, length


def reference_positions():
    image = ReferenceImage(KERNEL)
    begin, size = image.directories[3]
    offset, _ = image.extent(begin, size)
    found = {}
    for lo, hi, info in struct.iter_unpack("<III", KERNEL[offset:offset+size]):
        pos, _ = image.extent(info, 4)
        if KERNEL[pos] != 3:
            continue
        record = KERNEL[pos:pos+4+KERNEL[pos+2]*2]
        if record == ZERO_PROLOG and hi-lo == 66:
            found.setdefault("zero", lo)
        if record == bytes.fromhex("030205210008fbff000004000800"):
            found.setdefault("end", hi)
        if len(found) == 2:
            return found["zero"], found["end"]
    raise ValueError("supply a signed AMD64 kernel with both fixed V3 controls")


def fixture(rva, caller=OTHER, extra=None):
    ip = BASE+rva
    b = FAULT["dump"](instruction=ip)
    struct.pack_into("<Q", b, 0x440, ip)
    for to, src in ((0x6048, OPT+56), (0x6080, OPT+64), (0x6088, OPT-16)):
        b[to:to+4] = KERNEL[src:src+4]
    stack = struct.unpack_from("<I", b, 0x2028)[0]
    struct.pack_into("<QQ", b, stack, caller, OTHER)
    struct.pack_into("<Q", b, stack+40, 0)
    blocks = []
    image = ReferenceImage(KERNEL)
    for i, item in enumerate([rva] if extra is None else [rva, extra]):
        pos, _ = image.extent(item, 16, code=True)
        blocks.append((BASE+item, 0xa000+32*i, KERNEL[pos:pos+16]))
    return WINDOW["blocks"](blocks, b)


class SavedReturns(unittest.TestCase):
    def check(self, data, status, reason=None, *, legacy=False):
        with tempfile.TemporaryDirectory(prefix="kn-epilogs-") as temp:
            dump = Path(temp)/"input.dmp"
            dump.write_bytes(data)
            args = [sys.executable, "-E", "-s", "-B", "-X", "utf8", HERE/"compare-crash-image.py",
                    "--mode", "fault", "--exe", CONFIG.exe, "--exe-sha256", digest(CONFIG.exe.read_bytes()),
                    "--dump", dump, "--dump-sha256", digest(data),
                    "--image", CONFIG.image, "--image-sha256", digest(KERNEL),
                    "--signer-sha256", CONFIG.signer_sha256, "--unwind" if legacy else "--unwind-modules"]
            proc = subprocess.run(args, capture_output=True, timeout=120)
            self.assertEqual(proc.stderr, b"")
            self.assertEqual(dump.read_bytes(), data)
        report = json.loads(proc.stdout)
        self.assertEqual(report["schema"], "kn.crash_image.v2" if legacy else "kn.crash_image.v3")
        self.assertEqual((report["status"], report.get("reason")), (status, reason))
        self.assertEqual(proc.returncode, int(status != "unwind_prefix_agrees"))
        self.assertIsNone(report["attributed_cause"])
        self.assertFalse(report["instruction_execution_verified"] or report["loaded_image_identity_verified"])
        u = report["reference_unwind"]
        self.assertFalse(u["unwind_verified"])
        self.assertEqual("unwind_terminal_slot" in u, reason == "zero_return_slot")
        if "unwind_terminal_slot" in u:
            self.assertIn("/reference_unwind/unwind_terminal_slot", report["assessment"]["missing"])
        return u

    def test_zero_prolog(self):
        for pc in (0, 1, 52):
            with self.subTest(pc=pc):
                data = fixture(ZERO+pc)
                if pc == 0:
                    u = self.check(data, "unwind_prefix_agrees")
                    self.assertEqual(u["unwind_steps"][0]["unwind_stack_adjustment"], 0)
                else:
                    u = self.check(data, "unresolved", "zero_return_slot")
                    self.assertEqual(u["unwind_stop"], "zero_return_slot")
                    self.assertEqual(u["unwind_steps"], [])
                    self.assertEqual(u["reader_agreement_prefix"], 0)
                    slot = u["unwind_terminal_slot"]
                    self.assertTrue(slot["unwind_slot_zero"])
                    self.assertEqual(slot["unwind_slot_offset"], 40)
                    self.assertEqual(slot["unwind_slot_sha256"], digest(bytes(8)))
                    self.assertEqual(slot["unwind_adjustment_basis"], "v3_zero_prolog_small_allocation")
                    self.assertNotIn("unwind_caller_entry", slot)
        self.check(fixture(ZERO+52), "unresolved", "unsupported_zero_length_prolog", legacy=True)

    def test_missing_slot(self):
        data = fixture(ZERO+52)
        struct.pack_into("<I", data, 0x202c, 40)
        self.check(data, "unresolved", "return_outside_saved_stack")

    def test_v2_v3_return(self):
        for rva, body, basis in ((EPILOG, FIXED[3], "v2_pop_return"), (END-1, 8, "v3_epilog_descriptors")):
            with self.subTest(basis=basis):
                u = self.check(fixture(rva), "unwind_prefix_agrees")
                row, = u["unwind_steps"]
                self.assertEqual(row["unwind_adjustment_basis"], basis)
                self.assertEqual(row["unwind_body_stack_bytes"], body)
                self.assertEqual(row["unwind_stack_adjustment"], 0)
                self.assertEqual(row["unwind_epilog_remaining"], 0)
                if rva == EPILOG:
                    self.assertEqual(row["unwind_epilog_code_sha256"], digest(b"\xc3"))
                self.check(fixture(rva), "unresolved", "inside_epilog", legacy=True)

    def test_unsaved_v2(self):
        self.check(fixture(FIXED[0], BASE+EPILOG), "unresolved", "unconfirmed_epilog_bytes")
        u = self.check(fixture(FIXED[0], BASE+EPILOG, EPILOG), "unwind_prefix_agrees")
        self.assertEqual(u["reader_agreement_prefix"], 2)
        self.assertEqual(u["unwind_steps"][1]["unwind_adjustment_basis"], "v2_pop_return")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--signer-sha256", required=True)
    CONFIG = parser.parse_args()
    KERNEL = CONFIG.image.read_bytes()
    OPT = struct.unpack_from("<I", KERNEL, 60)[0]+24
    FIXED = runpy.run_path(str(HERE/"test-crash-image.py"))["fixed_function"](KERNEL, OPT)
    EPILOG = FIXED[0]+FIXED[4]
    ZERO, END = reference_positions()
    unittest.main(argv=[sys.argv[0]], verbosity=2)
