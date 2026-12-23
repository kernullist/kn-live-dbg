"""Verify AMD64 frame setup and caller register recovery against Windows and generated dumps."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

from crash_image_reference import ReferenceImage, Unavailable
from crash_unwind import RegisterPlan, context_registers, conventional, version_three


HERE = Path(__file__).resolve().parent
EDGE = runpy.run_path(str(HERE/"test-crash-epilog.py"))
WINDOW, OTHER, BASE, FAULT, digest = (EDGE[k] for k in ("WINDOW", "OTHER", "BASE", "FAULT", "digest"))


def parsed(meta, pc, plan):
    version, prolog, count, descriptor = meta[:4]
    if version == 3:
        return version_three(meta[4:], descriptor, False, prolog, 64, pc, plan=plan)[1]
    return conventional(meta[4:], count, version, prolog, 64, pc, plan=plan, frame=descriptor)[1]


class RegisterControls(unittest.TestCase):
    def test_windows_frame_and_restore(self):
        # Independently set the expected return position and the offset containing caller RBP.
        cases = {
            "FRAME_V2": {0: (0, None), 2: (8, 0), 3: (16, 8), 7: (40, 32), 9: (40, 32), 10: (72, 64)},
            "FRAME_V3": {0: (0, None), 1: (8, 0), 3: (16, 8), 4: (40, 32), 7: (40, 32), 8: (72, 64)},
            "SAVE_V2": {0: (0, None), 4: (40, None), 8: (40, None), 9: (40, 16)},
            "SAVE_V3": {0: (0, None), 1: (40, None), 4: (40, None), 5: (40, 16)},
        }
        for name, checks in cases.items():
            for pc, expected in checks.items():
                with self.subTest(control=name, pc=pc):
                    meta = EDGE[name]
                    for extended in (False, True):
                        self.assertEqual(EDGE["native"](meta, pc, extended=extended), expected)
                    plan = RegisterPlan()
                    ops = parsed(meta, pc, plan)
                    regs = {5: (struct.pack("<Q", 0x10030), 0x3e8, "header_context", None)}
                    row = dict(unwind_stack_adjustment=sum(n for active, n in ops if active), unwind_stack_offset=0)
                    plan.apply(row, regs, 0x10000, 0x10000, 128, 0x5000)
                    row["unwind_slot_offset"] = row["unwind_stack_adjustment"]
                    plan.restore(row, regs, 0, 0x10000, bytes(128), 0x5000, [])
                    slot = regs[5][1]-0x5000 if regs[5][3] == 0 else None
                    self.assertEqual((row["unwind_stack_adjustment"], slot), expected)

    def test_windows_pairs_and_partial_restores(self):
        # Expected RBP, RSI and R13 sources relative to RSP. None means retain the input.
        untouched = (0, (None, None, None))
        cases = {
            "PAIR": {0: untouched, 1: (16, (8, 0, None)), 32: (16, (8, 0, None))},
            "PUSH2": {0: untouched, 1: (16, (8, None, 0)), 32: (16, (8, None, 0))},
            "REVERSE": {0: untouched, 1: (16, (0, None, 8)), 32: (16, (0, None, 8))},
            "PENDING": {32: (40, (32, 24, None)), 56: (40, (32, 24, None)), 57: (16, (8, 0, None)),
                        60: (16, (8, 0, None)), 61: untouched, 63: untouched},
            "PENDING2": {32: (40, (32, None, 24)), 56: (40, (32, None, 24)), 57: (16, (8, None, 0)),
                         60: (16, (8, None, 0)), 61: untouched, 63: untouched},
            "FPE": {32: (64, (56, None, None)), 54: (64, (56, None, None)), 55: (32, (24, None, None)),
                    58: (32, (24, None, None)), 59: (8, (0, None, None)), 62: (8, (0, None, None)),
                    63: untouched},
        }
        for name, checks in cases.items():
            meta = EDGE[name]
            for pc, expected in checks.items():
                with self.subTest(control=name, pc=pc):
                    for extended in (False, True):
                        self.assertEqual(EDGE["native"](meta, pc, extended=extended), expected)
                    plan, boundary = RegisterPlan(), {}
                    _, ops = version_three(meta[4:], meta[3], False, meta[1], 64, pc, boundary=boundary, plan=plan)
                    row = dict(unwind_stack_offset=0, unwind_stack_adjustment=sum(n for active, n in ops if active))
                    row.update(boundary)
                    regs = {r: (struct.pack("<Q", 0x10030), 0x348+0x78+8*r, "header_context", None)
                            for r in (5, 6, 13)}
                    original = regs.copy()
                    plan.apply(row, regs, 0x10000, 0x10000, 128, 0x5000)
                    self.assertEqual(row["unwind_stack_adjustment"], expected[0])
                    row["unwind_slot_offset"] = expected[0]
                    data = bytes(range(128))
                    plan.restore(row, regs, 0, 0x10000, data, 0x5000, [])
                    for reg, at in zip((5, 6, 13), expected[1]):
                        if at is None:
                            self.assertEqual(regs[reg], original[reg])
                        else:
                            origin = "push" if name == "FPE" else "pair_word"
                            if boundary:
                                origin = "epilog_pop" if name == "FPE" else "epilog_pair_word"
                            self.assertEqual(regs[reg], (data[at:at+8], 0x5000+at, origin, 0))

    def test_inconsistent_epilog_layout(self):
        for bad_pair in (0x29, 0x21):
            meta = bytearray(EDGE["PUSH2"])
            meta[6] = bad_pair
            with self.assertRaisesRegex(Unavailable, "invalid_v3_register_pair"):
                parsed(meta, 32, RegisterPlan())
        # The alternate epilog has the same total adjustment and a different register pair.
        meta = bytearray(EDGE["PENDING"])
        meta[2], meta[9] = 7, 2
        meta.extend([0x28, 0x37])
        with self.assertRaisesRegex(Unavailable, "inconsistent_epilog_restores"):
            version_three(meta[4:], meta[3], False, meta[1], 64, 60, boundary={}, plan=RegisterPlan())
        for actions, reason in (
            ([("push", 5, 8), ("push", 5, 8)], "duplicate_epilog_register"),
            ([("xmm", 7, 0), ("save", 5, 8), ("alloc", None, 24)], "overlapping_epilog_saves"),
            ([("alloc", None, 16), ("save", 5, 0)], "unsupported_epilog_restore_order"),
        ):
            plan = RegisterPlan()
            for action in actions:
                plan.add(action, True)
            with self.assertRaisesRegex(Unavailable, reason):
                plan.select_epilog(actions, 1, version=3)

    def test_v2_save_cannot_alias_a_pending_pop(self):
        class Image:
            data = bytes.fromhex("41 5d c3")

            def extent(self, start, size, *, code):
                return 0, len(self.data)

        # A prior save of RBP and the pending R13 pop refer to the same word.
        plan, boundary = RegisterPlan(), {}
        conventional(bytes([3, 22, 0, 6, 8, 0x54, 0, 0, 4, 0xd0]), 5, 2, 8, 64, 61,
                     boundary=boundary, plan=plan)
        with self.assertRaisesRegex(Unavailable, "overlapping_epilog_saves"):
            EDGE["v2_return_suffix"](Image(), 0, 61, boundary, plan=plan)

    def test_v3_displacement_save_before_and_after_restore(self):
        meta = bytes([3, 10, 7, 34, 4, 0, 16, 0xf8, 0xff, 0, 0, 7, 0, 4, 0x2e, 1, 0, 0x28])
        for pc in (56, 57):
            plan, row = RegisterPlan(), dict(unwind_stack_offset=0)
            version_three(meta[4:], meta[3], False, meta[1], 64, pc, boundary=row, plan=plan)
            current = (bytes(8), 0x3e8, "header_context", None)
            regs = {5: current}
            plan.apply(row, regs, 0, 0, 32, 0x5000)
            row["unwind_slot_offset"] = row["unwind_stack_adjustment"]
            plan.restore(row, regs, 0, 0, bytes(range(32)), 0x5000, [])
            self.assertEqual(regs[5], (bytes(range(8, 16)), 0x5008, "epilog_save", 0) if pc == 56 else current)

    def test_windows_machine_frames(self):
        # (first active PC, RIP offset, error word). The native stack embeds
        # distinct in-buffer pointers at each candidate position.
        cases = {"TRAP_V2": (0, 0, False), "TRAP_ERROR_V2": (0, 8, True),
                 "TRAP_V3": (1, 0, False), "TRAP_ERROR_V3": (1, 8, True),
                 "TRAP_ALLOC_V2": (0, 32, False), "TRAP_ALLOC_V3": (1, 40, False),
                 "TRAP_ENTRY": (31, 0, False), "TRAP_LATE": (5, 8, False), "TRAP_GROUP": (1, 40, True)}
        for name, (active, rip, error) in cases.items():
            meta = EDGE[name]
            span = 31 if name == "TRAP_ENTRY" else 64
            for pc in range(span):
                with self.subTest(name=name, pc=pc):
                    plan = RegisterPlan()
                    if meta[0] == 3:
                        _, ops = version_three(meta[4:], meta[3], False, meta[1], span, pc, boundary={}, plan=plan)
                    else:
                        ops = parsed(meta, pc, plan)
                    expected = rip if pc >= active and (name != "TRAP_ALLOC_V2" or pc >= 4) else 0
                    self.assertEqual(sum(n for done, n in ops if done), expected)
                    self.assertEqual(plan.machine, 8*error if pc >= active else None)
                    resume = 256+expected+24 if pc >= active else 8
                    for extended in (False, True):
                        actual = EDGE["native"](meta, pc, extended=extended)
                        self.assertEqual(actual, (expected, resume, int(pc >= active) if extended else None))

    def test_invalid_machine_plans(self):
        for meta, reason in (
            ("02000100002a", "invalid_machine_frame"),
            ("02040200040a0122", "invalid_machine_frame"),
            ("0300020100030200", "unsupported_machine_type"),
            ("0300020100032000", "unsupported_machine_type"),
            ("03040302020003000800", "invalid_machine_order"),
        ):
            with self.subTest(meta=meta), self.assertRaisesRegex(Unavailable, reason):
                parsed(bytes.fromhex(meta), 20, RegisterPlan())
        plan = RegisterPlan()
        plan.add(("machine", None, 0), True)
        with self.assertRaisesRegex(Unavailable, "machine_epilog"):
            plan.select_epilog([], 0, version=2)
        plan = RegisterPlan()
        for action in (("frame", 5, 0), ("save", 13, 48), ("alloc", None, 16), ("machine", None, 8)):
            plan.add(action, True)
        regs = {5: (struct.pack("<Q", 0), 0x5030, "save", 1)}
        with self.assertRaisesRegex(Unavailable, "frame_source_is_machine"):
            plan.apply(dict(unwind_stack_adjustment=24), regs, 0, 0, 128, 0x5000)
        plan.restore(dict(unwind_stack_offset=0, unwind_slot_offset=24), regs, 2, 0, bytes(128), 0x5000, [])
        self.assertEqual(regs, {})

    def test_invalid_frame_descriptors(self):
        for meta, reason in (
            ([2, 8, 2, 4, 8, 3, 4, 0x42], "invalid_frame_register"),
            ([2, 8, 2, 5, 8, 3, 4, 3], "invalid_frame_setup"),
            ([2, 8, 2, 5, 8, 0x42, 4, 3], "invalid_frame_setup"),
            ([2, 8, 1, 5, 8, 0x42], "missing_frame_setup"),
            ([3, 8, 2, 1, 4, 0, 1, 0], "invalid_frame_register"),
            ([3, 8, 3, 2, 4, 0, 0, 5, 0, 5], "invalid_frame_register"),
        ):
            with self.subTest(meta=meta), self.assertRaisesRegex(Unavailable, reason):
                parsed(bytes(meta), 12, RegisterPlan())
        with self.assertRaisesRegex(Unavailable, "frame_register_required"):
            conventional(bytes([8, 3, 4, 0x42]), 2, 1, 8, 64, 12, frame=5)

    def test_unavailable_spills_cannot_reuse_an_older_value(self):
        for saves, excluded in (
            ([("save", 5, 8), ("save", 5, 16)], []),
            ([("save", 5, 8), ("xmm", 7, 12)], []),
            ([("save", 5, 8), ("save", 13, 9)], []),
            ([("save", 5, 8), ("save", 3, 8)], []),
            ([("save", 5, 40)], []),
            ([("save", 5, 80)], []),
            ([("save", 5, 8)], [(8, 16)]),
            ([("save", 5, 8), ("pair", 5, 6)], []),
        ):
            with self.subTest(saves=saves, excluded=excluded):
                plan = RegisterPlan()
                for action in saves:
                    plan.add(action, True)
                plan.add(("alloc", None, 24 if saves[-1][0] == "pair" else 40), True)
                regs = {5: (bytes(8), 0x3e8, "header_context", None)}
                plan.restore(dict(unwind_stack_offset=0, unwind_slot_offset=40), regs, 0, 0, bytes(128),
                             0x5000, excluded)
                self.assertNotIn(5, regs)

    def test_far_and_home_saves(self):
        for meta in (bytes([2, 9, 4, 0, 9, 0x55, 72, 0, 0, 0, 4, 0x42]),
                     bytes([3, 9, 4, 2, 4, 0, 0x2d, 72, 0, 0, 0, 0x48])):
            with self.subTest(meta=meta):
                plan = RegisterPlan()
                parsed(meta, 10, plan)
                regs = {}
                plan.restore(dict(unwind_stack_offset=0, unwind_slot_offset=40), regs, 2, 0, bytes(80), 0x5000, [])
                self.assertEqual(regs[5][1:], (0x5048, "save", 2))

    def test_chain_and_epilog_guards(self):
        plan = RegisterPlan()
        conventional(b"", 0, 2, 0, 64, 1, chained=True, plan=plan, frame=5)
        parsed(EDGE["FRAME_V2"], 16, plan)
        with self.assertRaisesRegex(Unavailable, "inconsistent_frame_register"):
            plan.apply({}, {}, 0, 0, 128, 0x5000)
        plan = RegisterPlan()
        parsed(EDGE["FRAME_V3"], 16, plan)
        with self.assertRaisesRegex(Unavailable, "frame_dependent_epilog"):
            plan.apply(dict(unwind_version=3, unwind_epilog_start=10), {}, 0, 0, 128, 0x5000)
        regs = {5: (bytes(8), 0x3e8, "header_context", None)}
        plan.restore(dict(unwind_epilog_start=10), regs, 0, 0, bytes(128), 0x5000, [])
        self.assertEqual(regs, {})

    def test_register_source_cannot_supply_its_own_return(self):
        plan = RegisterPlan()
        parsed(EDGE["FRAME_V2"], 16, plan)
        with self.assertRaisesRegex(Unavailable, "frame_source_is_return"):
            plan.apply(dict(unwind_stack_adjustment=40), {5: (struct.pack("<Q", 16), 0x5028, "save", 1)},
                       0, 0, 128, 0x5000)
        self.assertEqual(context_registers(bytes(256), 0x348, "header_context"), {})


def controls(image):
    # Select by the actual record and code extent, without relying on private sample addresses.
    patterns = {
        "rbp_v2": "020a0605031600060a53072203300250",
        "rbp_v3": "030b0b250804030200288dfd00000a00030708090005583c342c",
        "r13": "02210d2d0d060e06182313012f000cf00ae008c0067005600430035002d0",
        "r15": "020c040f011600060cf30462",
        "push_v2": "02090400097205d003600250",
        "push_v3": "0306062202001054ff0000050004582c",
        "save_v2": "020a04000a5408000a320670",
    }
    wanted = {bytes.fromhex(v): k for k, v in patterns.items()}
    rva, length = image.directories[3]
    pos, _ = image.extent(rva, length)
    result = {}
    for lo, hi, info in struct.iter_unpack("<III", image.data[pos:pos+length]):
        pos, _ = image.extent(info, 4)
        size = 4+image.data[pos+2]*2
        meta = image.data[pos:pos+size]
        if meta in wanted and hi-lo >= meta[1]+16:
            image.extent(lo, hi-lo, code=True)
            result.setdefault(wanted[meta], lo+meta[1])
            if len(result) == len(wanted):
                return result
    raise ValueError("missing signed AMD64 controls "+str(sorted(set(patterns)-set(result))))


def fixture(rva, mode="fault"):
    ip = BASE+rva
    if mode == "top":
        b = WINDOW["DRIVER"]["driver"]()
    elif mode == "exception":
        b = WINDOW["EXCEPTION"]["fixture"](ip=ip, reported=ip)
    else:
        b = FAULT["dump"](instruction=ip)
    if mode != "exception":
        struct.pack_into("<Q", b, 0x440, ip)
    for to, src in ((0x6048, OPT+56), (0x6080, OPT+64), (0x6088, OPT-16)):
        b[to:to+4] = KERNEL[src:src+4]
    stack = struct.unpack_from("<I", b, 0x2028)[0]+(128 if mode == "exception" else 0)
    ctx = 0x5200 if mode == "exception" else 0x348
    sp = struct.unpack_from("<Q", b, ctx+0x98)[0]
    struct.pack_into("<Q", b, stack, OTHER)
    pos, _ = IMAGE.extent(rva, 16, code=True)
    return WINDOW["blocks"]([(ip, 0xa000, KERNEL[pos:pos+16])], b), stack, ctx, sp


def return_sites():
    """Find the starts of the explicit epilogs of the signed frame controls."""
    directory, size = IMAGE.directories[3]
    disk, _ = IMAGE.extent(directory, size)
    result = {}
    for lo, hi, rva in struct.iter_unpack("<III", KERNEL[disk:disk+size]):
        if lo <= RVAS["r13"] < hi:
            header, _ = IMAGE.extent(rva, 8)
            result["v2"] = hi-KERNEL[header+6]
        if lo <= RVAS["rbp_v3"] < hi:
            header, _ = IMAGE.extent(rva, 12)
            result["v3"] = hi+struct.unpack_from("<h", KERNEL, header+10)[0]
    for name, code in (("v2", "41 5f 41 5e 41 5c 5f 5e 5b 5d 41 5d c3"),
                       ("v3", "48 8b e5 48 83 c4 30 5f 5e 5d c3")):
        expected = bytes.fromhex(code)
        start, _ = IMAGE.extent(result[name], len(expected), code=True)
        if KERNEL[start:start+len(expected)] != expected:
            raise ValueError("unexpected frame control epilog")
    return result


def two_frames(version, at, *, invalid_context=False):
    # At each boundary supply only the remaining allocation/pops in the first frame.
    rva = SITES[version]+at
    b, stack, ctx, sp = fixture(rva)
    first = ({"v2": {0: 64, 9: 16, 10: 8, 12: 0},
              "v3": {0: 104, 3: 72, 7: 24, 8: 16, 9: 8, 10: 0}})[version][at]
    second = first+8+32+40
    # Set up the caller's RBP either in its still-pending saved word or in the live context.
    rbp = sp+first+8+32
    distance = 16 if version == "v2" else 8
    if first >= distance:
        struct.pack_into("<Q", b, stack+first-distance, rbp)
        current = sp+32 if version == "v3" and at == 0 else sp+1024
    else:
        current = rbp
    struct.pack_into("<Q", b, ctx+0xa0, 0 if invalid_context else current)
    struct.pack_into("<Q", b, stack+first, BASE+RVAS["rbp_v2"])
    struct.pack_into("<Q", b, stack+second, OTHER+second)
    return b, stack, sp, first, second


MACHINE_CASES = {
    # Metadata, PC offset, stack bytes up to the machine frame, error word, frame pointer.
    "late": ("031a0705120b0a06060085022b002c080300", 32, 360, False, True),
    "zero_error": ("1b000302000038030100", 6, 32, True, False),
    "zero_frame": ("1b001465000000000020ecff09001200030b12004aff00e9ff0085022a00342c030100052e1b00021d000300",
                   12, 352, True, True),
    "zero_shared": ("03001024000000002094ff08001200030b120085022b002c030100052e1b00021c000301",
                    12, 352, True, True),
    "plain": ("0300020100030000", 16, 0, False, False),
    "error": ("0300020100030100", 16, 0, True, False),
    "entry": ("031e02011e030000", 30, 0, False, False),
    "allocation": ("03040302000048030000", 4, 40, False, False),
    "pushes": ("03050605040302000014040c44030000", 8, 32, False, False),
    "v2": ("021408850216000614530c012b0005500402000a", 24, 360, False, True),
    "v2_error": ("0210078502160006105308012b000150001a", 24, 352, True, True),
    "v3": ("031407050c050400000085022b002c080300", 24, 360, False, True),
    "v3_error": ("03100604080100000085022b002c0301", 24, 352, True, True),
}


def machine_sites(image):
    wanted = {bytes.fromhex(case[0]): name for name, case in MACHINE_CASES.items()}
    rva, length = image.directories[3]
    pos, _ = image.extent(rva, length)
    result = {}
    for lo, hi, info in struct.iter_unpack("<III", image.data[pos:pos+length]):
        pos, _ = image.extent(info, 4)
        size = 4+image.data[pos+2]*2
        name = wanted.get(image.data[pos:pos+size])
        if name is not None and lo+MACHINE_CASES[name][1] < hi:
            result.setdefault(name, lo+MACHINE_CASES[name][1])
    if set(MACHINE_CASES) != set(result):
        raise ValueError("missing machine frame controls")
    return result


def interrupt(name, *, mode="fault", gap=64):
    _, _, delta, error, frame = MACHINE_CASES[name]
    b, stack, ctx, sp = fixture(MACHINES[name], mode)
    if frame:
        struct.pack_into("<Q", b, ctx+0xa0, sp+32+128)
        delta += 32
    pos = delta+8*error
    resume = pos+40+gap
    caller = BASE+RVAS["push_v2"]
    if error:
        struct.pack_into("<Q", b, stack+delta, OTHER)
    struct.pack_into("<5Q", b, stack+pos, caller, 0x10, 0x202, sp+resume, 0x18)
    struct.pack_into("<Q", b, stack+resume+88, OTHER+128)
    return b, stack, sp, pos, resume


def switched(name, *, mode="fault", back=False, start=24):
    b, stack, sp, pos, resume = interrupt(name, mode=mode)
    target = sp+(-0x10000 if back else 0x10000)
    struct.pack_into("<Q", b, stack+pos+24, target)
    struct.pack_into("<Q", b, stack+resume+88, 0)
    p = bytearray(256)
    struct.pack_into("<Q", p, start+88, OTHER+128)
    loc = struct.unpack_from("<QII", b, WINDOW["TABLE"])
    ip, off, size = loc
    WINDOW["blocks"]([(ip, off, b[off:off+size]), (target-start, 0xb000, p)], b)
    return b, stack, sp, pos, target


class SavedFrames(unittest.TestCase):
    def check(self, data, mode="fault", reason="zero_return_slot", *, conflict=False, legacy=False, report=False):
        with tempfile.TemporaryDirectory(prefix="kn-registers-") as tmp:
            p = Path(tmp)/"input.dmp"
            p.write_bytes(data)
            args = [sys.executable, "-E", "-s", "-B", "-X", "utf8", HERE/"compare-crash-image.py",
                    "--mode", mode, "--exe", CONFIG.exe, "--exe-sha256", digest(CONFIG.exe.read_bytes()),
                    "--dump", p, "--dump-sha256", digest(data), "--image", CONFIG.image,
                    "--image-sha256", digest(KERNEL), "--signer-sha256", CONFIG.signer_sha256,
                    "--unwind" if legacy else "--unwind-modules"]
            run = subprocess.run(args, capture_output=True, timeout=120)
            self.assertEqual(run.stderr, b"")
            self.assertEqual(p.read_bytes(), data)
        d = json.loads(run.stdout)
        self.assertEqual(d["schema"], "kn.crash_image.v2" if legacy else "kn.crash_image.v3")
        self.assertEqual(run.returncode, 1)
        self.assertEqual(d["status"], "unwind_conflict" if conflict else "unresolved")
        self.assertIsNone(d["attributed_cause"])
        self.assertFalse(d["instruction_execution_verified"] or d["loaded_image_identity_verified"])
        u = d["reference_unwind"]
        self.assertFalse(u["unwind_verified"])
        self.assertEqual(u["unwind_stop"], reason)
        self.assertEqual("unwind_terminal_slot" in u, reason == "zero_return_slot")
        return d if report else u

    def test_machine_frames(self):
        for name, (_, _, _, error, uses_fp) in MACHINE_CASES.items():
            with self.subTest(name=name):
                b, stack, sp, pos, resume = interrupt(name)
                if name == "entry":
                    # At the last byte of the stub the synthetic operation has not run.
                    u = self.check(b)
                    step, = u["unwind_steps"]
                    self.assertNotIn("unwind_machine_frame", step)
                    self.assertEqual(u["unwind_terminal_slot"]["unwind_stack_offset"], 8)
                    continue
                d = self.check(b, reason="different_loaded_module", conflict=True, report=True)
                self.assertEqual(d["assessment"]["candidate"], "calculated_stack_transitions_match_reader")
                u = d["reference_unwind"]
                step, following = u["unwind_steps"]
                self.assertNotIn("unwind_machine_boundary", u)
                self.assertEqual(step["unwind_slot_offset"], pos)
                self.assertEqual(step["unwind_caller_rva"], RVAS["push_v2"])
                self.assertEqual("unwind_frame_register" in step, uses_fp)
                lo = pos-8*error
                frame = step["unwind_machine_frame"]
                self.assertEqual(frame, dict(machine_frame_offset=lo, machine_frame_bytes=40+8*error,
                                             machine_frame_sha256=digest(b[stack+lo:stack+pos+40]),
                                             machine_error_code_present=error, machine_rsp_offset=pos+24,
                                             machine_rsp_sha256=digest(b[stack+pos+24:stack+pos+32]),
                                             machine_resume_offset=resume))
                self.assertEqual(following["unwind_stack_offset"], resume)
                self.assertEqual(following["unwind_slot_offset"], resume+88)
                self.assertNotIn(hex(sp+resume), json.dumps(d))
                self.assertEqual(u["reader_divergence"]["reader_slot_status"], "machine_frame")
                self.assertFalse(u["reader_divergence"]["reader_next_sp_matches_machine"])
                self.assertNotIn("reader_slot_offset", u["reader_divergence"])
        self.check(interrupt("plain")[0], reason="machine_frame", legacy=True)

    def test_switched_stacks(self):
        for mode in ("fault", "exception", "top"):
            for back in (False, True):
                with self.subTest(mode=mode, back=back):
                    b, _, _, _, target = switched("plain", back=back, mode=mode)
                    d = self.check(b, mode, "different_loaded_module", conflict=True, report=True)
                    u = d["reference_unwind"]
                    step, following = u["unwind_steps"]
                    block, = u["unwind_stack_blocks"]
                    self.assertEqual(block, dict(unwind_stack_block_index=1, stack_file_offset=0xb000,
                                                 stack_byte_count=256, stack_block_sha256=digest(b[0xb000:0xb100])))
                    frame = step["unwind_machine_frame"]
                    self.assertEqual(frame["machine_resume_block_index"], 1)
                    self.assertEqual(frame["machine_resume_offset"], 24)
                    self.assertEqual(following["unwind_stack_block_index"], 1)
                    self.assertEqual(following["unwind_slot_offset"], 112)
                    self.assertEqual(following["unwind_slot_sha256"], digest(b[0xb070:0xb078]))
                    self.assertNotIn(hex(target), json.dumps(d))
                    if mode == "top":
                        w = d["whea_return_comparison"]
                        self.assertEqual([r["unwind_step_index"] for r in w["projected_return_rows"]], [1])
                        self.assertEqual((w["referenced_driver_returns"], w["range_only_driver_returns"]), (0, 1))
                        self.assertEqual(d["whea_return_assessment"]["state"], "unresolved")

    def test_machine_state_guards(self):
        for field, value, reason in (
            (0, 0, "invalid_machine_control"), (8, 0x33, "machine_privilege_transition"),
            (32, 0x2b, "machine_privilege_transition"), (16, 0, "invalid_machine_control"),
            (24, 32, "invalid_machine_rsp"), (24, 45, "invalid_machine_rsp"),
            (24, 0x3000, "machine_stack_not_saved"),
        ):
            with self.subTest(field=field, value=value):
                b, stack, sp, _, _ = interrupt("plain")
                struct.pack_into("<Q", b, stack+field, sp+value if field == 24 else value)
                d = self.check(b, reason=reason, report=True)
                u = d["reference_unwind"]
                self.assertEqual(u["unwind_steps"], [])
                self.assertIn("/reference_unwind/unwind_machine_boundary", d["assessment"]["missing"])
                frame = u["unwind_machine_boundary"]["unwind_machine_frame"]
                self.assertEqual(frame["machine_frame_sha256"], digest(b[stack:stack+40]))
                self.assertNotIn("machine_resume_offset", frame)
        b = interrupt("plain")[0]
        struct.pack_into("<I", b, 0x202c, 32)
        self.assertNotIn("unwind_machine_boundary", self.check(b, reason="truncated_machine_frame"))

    def test_machine_stack_guards(self):
        b, _, _, _, target = switched("plain")
        table = WINDOW["TABLE"]
        struct.pack_into("<I", b, 0x207c, 3)
        struct.pack_into("<QII", b, table+32, target+8, 0xc000, 48)
        self.check(b, reason="ambiguous_machine_stack")
        b, stack, _, _, _ = switched("plain")
        struct.pack_into("<Q", b, stack+24, BASE+0x5000)
        struct.pack_into("<Q", b, table+16, BASE+0x5000-24)
        self.check(b, reason="machine_stack_in_image")
        b, stack, _, _, target = switched("plain")
        struct.pack_into("<Q", b, stack, BASE+MACHINES["plain"])
        struct.pack_into("<5Q", b, 0xb018, BASE+MACHINES["plain"], 0x10, 0x202, target, 0x18)
        u = self.check(b, reason="invalid_machine_rsp", conflict=True)
        self.assertEqual(len(u["unwind_steps"]), 1)
        self.assertEqual(u["unwind_machine_boundary"]["unwind_stack_block_index"], 1)

        # Two separate saved stacks lead back to the first one.
        other = target+0x20000
        pc = BASE+MACHINES["plain"]
        struct.pack_into("<5Q", b, 0xb018, pc, 0x10, 0x202, other, 0x18)
        struct.pack_into("<I", b, 0x207c, 3)
        struct.pack_into("<QII", b, table+32, other-24, 0xc000, 256)
        struct.pack_into("<5Q", b, 0xc018, pc, 0x10, 0x202, target, 0x18)
        u = self.check(b, reason="repeated_machine_stack", conflict=True)
        self.assertEqual(len(u["unwind_steps"]), 2)
        self.assertEqual(u["unwind_machine_boundary"]["unwind_stack_block_index"], 2)

    def test_machine_frame_register_across_blocks(self):
        for name in ("v2", "v3_error"):
            b, stack, _, pos, target = switched(name)
            saved = stack+pos-16
            struct.pack_into("<Q", b, saved, target+32)
            struct.pack_into("<Q", b, stack+pos, BASE+RVAS["rbp_v2"])
            struct.pack_into("<Q", b, 0xb000+24+32+40, OTHER+64)
            u = self.check(b, reason="different_loaded_module", conflict=True)
            first, second = u["unwind_steps"]
            self.assertNotIn("unwind_stack_block_index", first)
            self.assertEqual(second["unwind_stack_block_index"], 1)
            self.assertEqual(second["unwind_frame_file_offset"], saved)
            self.assertEqual(second["unwind_frame_sha256"], digest(b[saved:saved+8]))
            self.assertEqual(second["unwind_frame_saved_by"], 0)
            self.assertEqual(second["unwind_slot_offset"], 96)

    def test_machine_record_boundaries(self):
        for mode, pointer in (("top", 0x48), ("exception", 0x50)):
            b, stack, _, _, _ = interrupt("plain", mode=mode)
            b[stack+24:stack+32] = b[pointer:pointer+8]
            u = self.check(b, mode, "overlaps_saved_record")
            self.assertEqual(u["unwind_steps"], [])
        # An interruption inside a driver with a matching name is not a call return.
        b, stack, _, _, _ = interrupt("plain", mode="top")
        struct.pack_into("<Q", b, stack, OTHER+128)
        d = self.check(b, "top", "different_loaded_module", conflict=True, report=True)
        self.assertEqual(d["whea_return_comparison"]["reason"], "no_projected_returns")
        self.assertEqual(d["whea_return_assessment"]["support"], [])

    def test_two_returns_through_epilogs(self):
        for name, pcs, pops in (
            ("v2", (0, 9, 10, 12), ["r15", "r14", "r12", "rdi", "rsi", "rbx", "rbp", "r13"]),
            ("v3", (0, 3, 7, 8, 9, 10), ["rdi", "rsi", "rbp"]),
        ):
            for pc in pcs:
                with self.subTest(version=name, pc=pc):
                    b, stack, _, first, second = two_frames(name, pc)
                    u = self.check(b, reason="different_loaded_module", conflict=first != 0)
                    row, caller = u["unwind_steps"]
                    self.assertEqual((row["unwind_slot_offset"], caller["unwind_slot_offset"]), (first, second))
                    pending = pops[-(first//8):] if first else []
                    self.assertEqual(row["unwind_epilog_pending_registers"], pending)
                    self.assertEqual(row.get("unwind_frame_base_offset"), 32 if name == "v3" and pc == 0 else None)
                    if "rbp" in pending:
                        source = stack+first-(16 if name == "v2" else 8)
                        self.assertEqual(caller["unwind_frame_source"], "epilog_pop")
                        self.assertEqual(caller["unwind_frame_saved_by"], 0)
                    else:
                        source = 0x3e8
                        self.assertEqual(caller["unwind_frame_source"], "header_context")
                        self.assertNotIn("unwind_frame_saved_by", caller)
                    self.assertEqual(caller["unwind_frame_file_offset"], source)
                    self.assertEqual(caller["unwind_frame_sha256"], digest(b[source:source+8]))

    def test_epilog_cannot_replay_a_completed_restore(self):
        for name, pc, reason, steps in (
            ("v2", 9, "different_loaded_module", 2), ("v2", 10, "invalid_frame_base", 1),
            ("v3", 0, "invalid_frame_base", 0), ("v3", 3, "different_loaded_module", 2),
            ("v3", 10, "invalid_frame_base", 1),
        ):
            with self.subTest(version=name, pc=pc):
                b, _, _, first, _ = two_frames(name, pc, invalid_context=True)
                u = self.check(b, reason=reason, conflict=first != 0 and steps != 0)
                self.assertEqual(len(u["unwind_steps"]), steps)

    def test_origins_and_versions(self):
        for key, fixed in (("rbp_v2", 40), ("rbp_v3", 72)):
            for mode in ("top", "fault", "exception"):
                with self.subTest(key=key, mode=mode):
                    b, stack, ctx, sp = fixture(RVAS[key], mode)
                    struct.pack_into("<Q", b, ctx+0xa0, sp+32)
                    u = self.check(b, mode)
                    r = u["unwind_terminal_slot"]
                    rel = stack-u["stack_file_offset"]
                    self.assertEqual(r["unwind_frame_source"], "exception_context" if mode == "exception" else "header_context")
                    self.assertEqual(r["unwind_frame_register"], "rbp")
                    self.assertEqual(r["unwind_frame_base_offset"], rel+32)
                    self.assertEqual(r["unwind_fixed_adjustment"], fixed)
                    self.assertEqual(r["unwind_frame_file_offset"], ctx+0xa0)
                    self.assertEqual(r["unwind_frame_sha256"], digest(b[ctx+0xa0:ctx+0xa8]))
                    self.assertEqual(r["unwind_slot_offset"], rel+32+fixed)
                    self.assertNotIn("unwind_frame_saved_by", r)
            self.check(fixture(RVAS[key])[0], reason="frame_register_required", legacy=True)

    def test_extended_registers(self):
        for name, reg, displacement, fixed in (("r13", 13, 32, 440), ("r15", 15, 0, 56)):
            b, stack, ctx, sp = fixture(RVAS[name])
            struct.pack_into("<Q", b, ctx+0x78+reg*8, sp+32+displacement)
            row = self.check(b)["unwind_terminal_slot"]
            self.assertEqual(row["unwind_frame_displacement"], displacement)
            self.assertEqual(row["unwind_frame_register"], name)
            self.assertEqual(row["unwind_slot_offset"], 32+fixed)

    def test_before_setup(self):
        for name, before, expected in (("rbp_v2", 1, 40), ("rbp_v3", 3, 72)):
            b, stack, ctx, sp = fixture(RVAS[name]-before)
            struct.pack_into("<Q", b, ctx+0xa0, sp+32)
            row = self.check(b)["unwind_terminal_slot"]
            self.assertEqual(row["unwind_stack_adjustment"], expected)
            self.assertNotIn("unwind_frame_source", row)

    def test_caller_recovery(self):
        for name, fixed, saved, origin in (("push_v2", 88, 80, "push"), ("push_v3", 56, 48, "push"),
                                            ("save_v2", 40, 64, "save")):
            with self.subTest(key=name):
                b, stack, ctx, sp = fixture(RVAS[name])
                struct.pack_into("<Q", b, ctx+0xa0, sp+1024)
                struct.pack_into("<Q", b, stack+fixed, BASE+RVAS["rbp_v2"])
                struct.pack_into("<Q", b, stack+saved, sp+fixed+8+32)
                u = self.check(b, conflict=True)
                self.assertEqual(len(u["unwind_steps"]), 1)
                last = u["unwind_terminal_slot"]
                self.assertEqual(last["unwind_frame_source"], origin)
                self.assertEqual(last["unwind_frame_saved_by"], 0)
                self.assertEqual(last["unwind_frame_file_offset"], stack+saved)
                self.assertEqual(last["unwind_frame_sha256"], digest(b[stack+saved:stack+saved+8]))
                self.assertEqual(last["unwind_slot_offset"], fixed+8+32+40)
                self.assertNotIn(hex(sp+fixed+8+32), json.dumps(u))

    def test_nonzero_return(self):
        b, stack, ctx, sp = fixture(RVAS["rbp_v2"])
        struct.pack_into("<Q", b, ctx+0xa0, sp+32)
        struct.pack_into("<Q", b, stack+72, OTHER+128)
        u = self.check(b, reason="different_loaded_module", conflict=True)
        r, = u["unwind_steps"]
        self.assertEqual(r["unwind_slot_offset"], 72)
        self.assertEqual(r["unwind_caller_rva"], 0x380)
        self.assertEqual(r["unwind_frame_source"], "header_context")
        self.assertEqual(u["reader_divergence"]["reader_slot_offset"], 0)

    def test_missing_or_invalid_source(self):
        for offset, reason in ((-8, "invalid_frame_base"), (20, "invalid_frame_base"),
                               (0x800, "invalid_frame_base"), (0x7e0, "return_outside_saved_stack"),
                               (None, "frame_register_unavailable")):
            with self.subTest(offset=offset):
                b, stack, ctx, sp = fixture(RVAS["rbp_v2"])
                struct.pack_into("<Q", b, ctx+0xa0, sp+(offset if offset is not None else 32))
                if offset is None:
                    struct.pack_into("<I", b, ctx+0x30, 0x100001)
                u = self.check(b, reason=reason)
                self.assertEqual(u["unwind_steps"], [])
        b, stack, ctx, sp = fixture(RVAS["rbp_v2"], "exception")
        struct.pack_into("<Q", b, 0x348+0xa0, sp+32)
        struct.pack_into("<Q", b, ctx+0xa0, sp+0x180)
        self.check(b, "exception", "overlaps_saved_record")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--image", type=Path, required=True)
    parser.add_argument("--signer-sha256", required=True)
    CONFIG = parser.parse_args()
    KERNEL = CONFIG.image.read_bytes()
    OPT = struct.unpack_from("<I", KERNEL, 60)[0]+24
    IMAGE = ReferenceImage(KERNEL)
    RVAS = controls(IMAGE)
    SITES = return_sites()
    MACHINES = machine_sites(IMAGE)
    unittest.main(argv=[sys.argv[0]], verbosity=2)
