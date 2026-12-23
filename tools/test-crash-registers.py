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


class SavedFrames(unittest.TestCase):
    def check(self, data, mode="fault", reason="zero_return_slot", *, conflict=False, legacy=False):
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
        return u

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
    unittest.main(argv=[sys.argv[0]], verbosity=2)
