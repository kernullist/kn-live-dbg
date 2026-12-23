"""Drive the signed-image comparison with locally supplied test images and generated dumps."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

from crash_image_reference import ReferenceImage, Unavailable
from crash_unwind import Functions, conventional, reader_step, version_three


HERE = Path(__file__).resolve().parent
WINDOW = runpy.run_path(str(HERE / "test-crash-window.py"))
BASE = WINDOW["FAULT"]["KERNEL"]
ZERO = "0" * 64


def digest(b):
    return hashlib.sha256(b).hexdigest()


def sample(data):
    """Locate a full DIR64 field inside .text without using the comparison parser."""
    nt, = struct.unpack_from("<I", data, 60)
    opt = nt + 24
    preferred, = struct.unpack_from("<Q", data, opt+24)
    table = opt + struct.unpack_from("<H", data, nt+20)[0]
    count, = struct.unpack_from("<H", data, nt+6)
    sections = {}
    for pos in range(table, table+40*count, 40):
        sections[data[pos:pos+8].rstrip(b"\0")] = struct.unpack_from("<IIII", data, pos+8)
    vs, start, raw, off = sections[b".text"]
    rd, length = struct.unpack_from("<II", data, opt+152)
    _, page_base, _, disk = sections[b".reloc"]
    cursor = disk + rd - page_base
    end = cursor + length
    while cursor < end:
        page, block = struct.unpack_from("<II", data, cursor)
        if not 8 <= block <= end-cursor:
            raise ValueError("expected an intact test image")
        for word, in struct.iter_unpack("<H", data[cursor+8:cursor+block]):
            target = page + (word & 4095)
            if word >> 12 == 10 and start+16 <= target < start+min(vs, raw)-24:
                pos = off + target - start
                old = int.from_bytes(data[pos:pos+8], "little")
                moved = ((old - preferred + BASE) & 0xffffffffffffffff).to_bytes(8, "little")
                return opt, target, pos, moved, disk + rd - page_base
        cursor += block
    raise ValueError("supply a signed AMD64 ntoskrnl.exe with a DIR64 field in .text")


def generated(mode="fault", shift=0, conflict=False, split=False):
    ip = BASE + RVA + shift
    if mode == "fault":
        b = WINDOW["FAULT"]["dump"](instruction=ip)
    elif mode == "exception":
        b = WINDOW["EXCEPTION"]["fixture"](ip=ip, reported=ip)
    else:
        b = WINDOW["DRIVER"]["driver"]()
        struct.pack_into("<Q", b, 0x440, ip)
    for to, source in ((0x6048, OPT+56), (0x6080, OPT+64), (0x6088, OPT-16)):
        b[to:to+4] = PE[source:source+4]
    saved = bytearray(PE[POS-16:POS] + MOVED + PE[POS+8:POS+24])[16+shift:32+shift]
    if conflict:
        saved[-1] ^= 1
    pieces = [(ip, 0xa000, saved[:6]), (ip+6, 0xb000, saved[6:])] if split else [(ip, 0xa000, saved)]
    return WINDOW["blocks"](pieces, b)


class Compare(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="kn ref ")
        self.addCleanup(tmp.cleanup)
        self.dump = Path(tmp.name) / "saved \u0394.dmp"

    def command(self, b, mode="fault", *, catalog=False):
        self.dump.write_bytes(b)
        cmd = [sys.executable, "-E", "-s", "-B", "-X", "utf8", HERE / "compare-crash-image.py",
               "--mode", mode, "--exe", CONFIG.exe, "--exe-sha256", READER_HASH,
               "--dump", self.dump, "--dump-sha256", digest(b), "--image", CONFIG.image,
               "--image-sha256", IMAGE_HASH, "--signer-sha256",
               CONFIG.catalog_signer_sha256 if catalog else CONFIG.signer_sha256]
        if catalog:
            cmd.extend(["--catalog", CONFIG.catalog, "--catalog-sha256", CATALOG_HASH])
        return cmd

    def check(self, cmd, status="unresolved", reason=None):
        before = self.dump.read_bytes()
        result = subprocess.run(cmd, capture_output=True, timeout=110)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.returncode, 0 if status == "reference_window_equal" else 1)
        d = json.loads(result.stdout)
        self.assertEqual(d["schema"], "kn.crash_image.v1")
        self.assertEqual(d["status"], status, d.get("reason"))
        self.assertEqual(d.get("reason"), reason)
        self.assertEqual(self.dump.read_bytes(), before)
        self.assertNotIn(self.dump.name, result.stdout.decode())
        self.assertFalse(d["loaded_image_identity_verified"] or d["instruction_execution_verified"] or
                         d["source_authenticated"])
        self.assertIsNone(d["attributed_cause"])
        a = d["assessment"]
        self.assertTrue(a["next"])
        for key, state in zip(("support", "contrary", "missing"),
                              ("reference_window_equal", "reference_window_differs", "unresolved")):
            self.assertEqual(bool(a[key]), status == state)
            for path in a[key]:
                self.assertIsNotNone(WINDOW["follow"](d, path))
        if status == "unresolved":
            self.assertNotIn("crash_image_comparison", d)
        else:
            self.assertEqual(d["crash_reference_signature"]["status"], "verified")
            self.assertEqual(d["crash_reader_binding"]["status"], "matched")
            self.assertEqual(d["crash_reader_exit"], 0)
            self.assertTrue(all(d["crash_build_agreement"].values()))
        return d

    def test_full_and_partial_dir64(self):
        for mode, shift in (("top", 0), ("fault", 2), ("exception", -10)):
            with self.subTest(mode=mode):
                data = generated(mode, shift, split=mode == "fault")
                d = self.check(self.command(data, mode), "reference_window_equal")
                self.assertEqual(d["crash_reference_mode"], mode)
                row = d["crash_image_comparison"]
                self.assertEqual(row["window_dir64_rvas"], [RVA])
                self.assertEqual(row["compared_ip_bytes"], 16)
                self.assertEqual(row["reference_window_offset"], POS+shift)
                self.assertEqual(row["reference_original_sha256"], digest(PE[POS+shift:POS+shift+16]))
                self.assertEqual(row["reference_normalized_sha256"], row["saved_window_sha256"])
                self.assertFalse(row["raw_window_equal"])
                self.assertTrue(row["normalized_window_equal"])

    def test_different_bytes_are_not_a_cause(self):
        d = self.check(self.command(generated(conflict=True)), "reference_window_differs")
        self.assertFalse(d["crash_image_comparison"]["normalized_window_equal"])

    def test_catalog(self):
        cmd = self.command(generated(), catalog=True)
        d = self.check(cmd, "reference_window_equal")
        self.assertEqual(d["crash_reference_signature"]["catalog_sha256"], CATALOG_HASH)
        cmd[-1] = ZERO
        self.assertNotIn("crash_reader_exit", self.check(cmd, reason="catalog_pin_mismatch"))

    def test_independent_pins(self):
        for key, reason in (("exe", "reader_pin_mismatch"), ("dump", "dump_pin_mismatch"),
                            ("image", "image_pin_mismatch"), ("signer", "unverified_reference")):
            with self.subTest(key=key):
                cmd = self.command(generated())
                cmd[cmd.index("--"+key+"-sha256")+1] = ZERO
                self.assertNotIn("crash_reader_binding", self.check(cmd, reason=reason))

    def test_build_fields(self):
        for key, offset in (("leaf", 0x7004), ("checksum", 0x6080), ("timestamp", 0x6088), ("image_size", 0x6049)):
            with self.subTest(key=key):
                data = generated()
                data[offset] ^= 1 if key != "image_size" else 16
                d = self.check(self.command(data), reason="different_reference_build")
                self.assertEqual([k for k, same in d["crash_build_agreement"].items() if not same], [key])
        data = generated()
        data[0x6080:0x6084] = bytes(4)
        self.check(self.command(data), reason="missing_build_fields")

    def test_invalid_reference_and_reader(self):
        cmd = self.command(generated())
        path = self.dump.with_name("invalid.bin")
        path.write_bytes(b"unavailable")
        cmd[cmd.index("--image")+1] = path
        cmd[cmd.index("--image-sha256")+1] = digest(path.read_bytes())
        row = self.check(cmd, reason="unverified_reference")
        self.assertEqual(row["crash_reference_signature"]["status"], "invalid_pe_reference")
        self.assertNotIn("crash_reader_binding", row)
        cmd[cmd.index("--exe")+1] = path
        self.check(cmd, reason="invalid_reader")

    def test_incomplete_window(self):
        data = generated()
        struct.pack_into("<I", data, WINDOW["TABLE"]+12, 8)
        self.check(self.command(data), reason="saved_window_unavailable")

    def test_usage(self):
        cmd = self.command(generated())
        for extra in (["--mode", "fault"], ["--image-sha256="+ZERO], ["--catalog", CONFIG.catalog],
                      ["--catalog-sha256", CATALOG_HASH], ["--unknown", "private-value"]):
            result = subprocess.run(cmd+extra, capture_output=True, timeout=15)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertNotIn(b"private-value", result.stderr)

    def test_file_aliases(self):
        data = generated()
        cmd = self.command(data)
        alias = self.dump.with_name("alias.dmp")
        os.link(self.dump, alias)
        with alias.open("ab", buffering=0) as sink:
            for stream in ("stdout", "stderr"):
                opts = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                opts[stream] = sink
                self.assertEqual(subprocess.run(cmd, timeout=15, **opts).returncode, 2)
        self.assertEqual(self.dump.read_bytes(), data)
        cmd[cmd.index("--image")+1] = alias
        self.check(cmd, reason="aliased_inputs")

    def test_parser_limits(self):
        # Change only in-memory copies. These never go through the signature verifier.
        for kind, reason in (("unsupported", "unsupported_relocation_kind"), ("overlap", "overlapping_relocations"),
                             ("iat", "import_slot_overlap"), ("certificate", "invalid_certificate_extent"),
                             ("stripped", "relocation_data_unavailable"), ("writable", "not_read_only_executable")):
            with self.subTest(kind=kind), self.assertRaisesRegex(Unavailable, reason):
                data = bytearray(PE)
                if kind in ("overlap", "unsupported"):
                    struct.pack_into("<I", data, OPT+156, 12)
                    item = 0xa000 + (RVA & 4095)
                    struct.pack_into("<IIHH", data, RELOC, RVA & ~4095, 12, item, item if kind == "overlap" else 0x3000)
                elif kind in ("iat", "certificate"):
                    struct.pack_into("<II", data, OPT+112+(12 if kind == "iat" else 4)*8,
                                     RVA+1 if kind == "iat" else POS, 8)
                elif kind == "stripped":
                    struct.pack_into("<II", data, OPT+152, 0, 0)
                else:
                    table = OPT + struct.unpack_from("<H", data, OPT-4)[0]
                    data[data.index(b".text\0", table)+39] |= 128
                ReferenceImage(data).normalized(BASE, RVA, 16)


def fixed_function(data, opt):
    """Select a V2 .text function with just one small allocation and an explicit epilog."""
    table = opt + struct.unpack_from("<H", data, opt-4)[0]
    sections = {}
    for i in range(struct.unpack_from("<H", data, opt-18)[0]):
        pos = table+40*i
        sections[data[pos:pos+8].rstrip(b"\0")] = struct.unpack_from("<IIII", data, pos+8)

    def file_at(rva):
        return next(pos+rva-start for vs, start, raw, pos in sections.values()
                    if start <= rva < start+min(vs, raw))

    rva, size = struct.unpack_from("<II", data, opt+112+3*8)
    directory = file_at(rva)
    vs, start, raw, pos = sections[b".text"]
    for entry in range(directory, directory+size, 12):
        lo, end, info = struct.unpack_from("<III", data, entry)
        if not start <= lo < end <= start+min(vs, raw):
            continue
        record = file_at(info)
        v, prolog, count, fp, width, tag, dist, tag2, after, alloc = data[record:record+10]
        if (v == 2 and count == 3 and not fp and prolog == after and 0 < prolog < 16 and
                tag == 6 and tag2 == 6 and width <= dist < end-lo-prolog and
                end-lo >= prolog+48 and alloc & 15 == 2 and alloc >> 4 >= 3):
            return lo, file_at(lo), prolog, 8*(1+(alloc >> 4)), end-lo-dist, entry, record
    raise ValueError("supply a signed AMD64 kernel with a fixed V2 allocation in .text")


def saved(mode="fault", *, depth=1, body=False, at=None):
    lo, pos, prolog, adjustment, _, _, _ = FIXED
    offset = (prolog if body else 0) if at is None else at
    ip = BASE+lo+offset
    if mode == "top":
        b = WINDOW["DRIVER"]["driver"]()
    elif mode == "exception":
        b = WINDOW["EXCEPTION"]["fixture"](ip=ip, reported=ip)
    else:
        b = WINDOW["FAULT"]["dump"](instruction=ip)
    if mode != "exception":
        struct.pack_into("<Q", b, 0x440, ip)
    for to, source in ((0x6048, OPT+56), (0x6080, OPT+64), (0x6088, OPT-16)):
        b[to:to+4] = PE[source:source+4]
    stack = 0x5080 if mode == "exception" else struct.unpack_from("<I", b, 0x2028)[0]
    for i in range(depth):
        stack += adjustment if body else 0
        ret = ip if i+1 < depth else WINDOW["FAULT"]["IMAGE"]+0x300
        struct.pack_into("<Q", b, stack, ret)
        stack += 8
    return WINDOW["blocks"]([(ip, 0xa000, PE[pos+offset:pos+offset+16])], b)


class Unwind(unittest.TestCase):
    setUp = Compare.setUp
    command = Compare.command

    def run_case(self, data, mode, status, reason=None, catalog=False):
        cmd = self.command(data, mode, catalog=catalog)
        c = subprocess.run(cmd+["--unwind"], capture_output=True, timeout=110)
        self.assertEqual(c.stderr, b"")
        d = json.loads(c.stdout)
        self.assertEqual(d["schema"], "kn.crash_image.v2")
        self.assertEqual(d["status"], status, d.get("reason"))
        self.assertEqual(c.returncode, int(status != "unwind_prefix_agrees"))
        self.assertEqual(d.get("reason"), reason)
        self.assertEqual(self.dump.read_bytes(), data)
        self.assertIsNone(d["attributed_cause"])
        self.assertFalse(d["instruction_execution_verified"] or d["loaded_image_identity_verified"])
        for key in ("support", "contrary", "missing"):
            for path in d["assessment"][key]:
                self.assertIsNotNone(WINDOW["follow"](d, path))
        if "reference_unwind" in d:
            self.assertFalse(d["reference_unwind"]["unwind_verified"])
            self.assertTrue(d["crash_image_comparison"]["normalized_window_equal"])
        return d

    def test_prolog_entry_at_all_origins(self):
        for mode in ("top", "fault", "exception"):
            with self.subTest(mode=mode):
                b = saved(mode)
                d = self.run_case(b, mode, "unwind_prefix_agrees", catalog=mode == "top")
                u = d["reference_unwind"]
                self.assertEqual(u["unwind_stop"], "different_loaded_module")
                self.assertEqual(u["reader_agreement_prefix"], 1)
                row, = u["unwind_steps"]
                self.assertEqual(row["runtime_entry_offset"], FIXED[5])
                self.assertEqual(row["unwind_record_offset"], FIXED[6])
                self.assertEqual(row["unwind_record_sha256"], digest(PE[FIXED[6]:FIXED[6]+10]))
                self.assertEqual(row["unwind_version"], 2)
                self.assertEqual(row["applied_unwind_operations"], 0)
                self.assertTrue(row["unwind_inside_prolog"])
                self.assertEqual(row["unwind_slot_offset"], 128 if mode == "exception" else 0)
                self.assertEqual(row["unwind_caller_entry"], 0x6090)
                self.assertEqual(row["unwind_caller_rva"], 0x300)
                self.assertTrue(row["reader_transition_agrees"])
                self.assertEqual(d["assessment"]["support"], ["/reference_unwind/unwind_steps/0"])

    def test_reader_divergence_does_not_redirect_calculation(self):
        for mode in ("top", "fault", "exception"):
            with self.subTest(mode=mode):
                b = saved(mode, body=True, depth=2)
                d = self.run_case(b, mode, "unwind_conflict")
                u = d["reference_unwind"]
                self.assertEqual(u["reader_agreement_prefix"], 0)
                self.assertEqual(u["unwind_stop"], "different_loaded_module")
                first, second = u["unwind_steps"]
                self.assertIs(first["reader_transition_agrees"], False)
                self.assertIsNone(second["reader_transition_agrees"])
                start = 128 if mode == "exception" else 0
                for index, row in enumerate((first, second)):
                    slot = start+(1+index)*FIXED[3]+index*8
                    pos = u["stack_file_offset"]+slot
                    self.assertEqual(row["unwind_stack_adjustment"], FIXED[3])
                    self.assertEqual(row["unwind_slot_offset"], slot)
                    self.assertEqual(row["unwind_slot_sha256"], digest(b[pos:pos+8]))
                self.assertEqual(d["assessment"]["contrary"], ["/reference_unwind/unwind_steps/0"])

    def test_unqualified_origin_and_bytes(self):
        b = saved()
        b[0xa000] ^= 1
        self.assertNotIn("reference_unwind", self.run_case(b, "fault", "reference_window_differs"))
        b = saved()
        struct.pack_into("<Q", b, 0x440, WINDOW["FAULT"]["IP"])
        self.run_case(b, "fault", "unresolved", "unconfirmed_starting_frame")
        b = saved()
        b[0x6088] ^= 1
        self.assertNotIn("reference_unwind", self.run_case(b, "fault", "unresolved", "different_reference_build"))

    def test_stack_and_frame_limits(self):
        b = saved(body=True)
        struct.pack_into("<I", b, 0x202c, FIXED[3])
        self.run_case(b, "fault", "unresolved", "return_outside_saved_stack")
        b = saved()
        struct.pack_into("<Q", b, 0x5000, 0)
        self.run_case(b, "fault", "unresolved", "unmapped_return")
        d = self.run_case(saved(depth=33), "fault", "unresolved", "frame_limit")
        self.assertEqual(len(d["reference_unwind"]["unwind_steps"]), 32)

    def test_exception_record_variants(self):
        for code in (0x3b, 0x1000007e):
            with self.subTest(code=code):
                data = saved("exception")
                struct.pack_into("<I", data, 0x38, code)
                if code == 0x3b:
                    struct.pack_into("<QQ", data, 0x50, WINDOW["EXCEPTION"]["CTX"], 0)
                d = self.run_case(data, "exception", "unwind_prefix_agrees")
                self.assertEqual(d["reference_unwind"]["unwind_steps"][0]["unwind_slot_offset"], 128)

    def test_reader_rejoin_and_missing_values(self):
        frames = [{"ip": hex(i), "sp": hex(i*8), "return": hex(i+1)} for i in (1, 2, 3)]
        self.assertIs(reader_step(frames, 0, 0, 1, 8, 3, 16), False)
        self.assertIsNone(reader_step(frames, 1, 0, 2, 16, 3, 24))
        self.assertTrue(reader_step(frames, 1, 1, 2, 16, 3, 24))
        frames[1]["return"] = "0x0"
        self.assertIsNone(reader_step(frames, 1, 1, 2, 16, 3, 24))

    def test_stack_sources_cannot_alias(self):
        data = saved()
        struct.pack_into("<II", data, 0x2070, 0x5004, 4)
        self.run_case(data, "fault", "unresolved", "invalid_stack_block")
        data = saved()
        table = WINDOW["TABLE"]
        struct.pack_into("<I", data, 0x207c, 2)
        struct.pack_into("<QII", data, table+16, struct.unpack_from("<Q", data, 0x2048)[0]+8, 0xb000, 8)
        self.run_case(data, "fault", "unresolved", "ambiguous_stack_bytes")
        data = saved("exception")
        struct.pack_into("<Q", data, 0x5200+0x98, WINDOW["EXCEPTION"]["CTX"])
        self.run_case(data, "exception", "unresolved", "overlaps_saved_record")

    def test_unwind_table_and_epilog_limits(self):
        with self.assertRaisesRegex(Unavailable, "inside_epilog"):
            Functions(ReferenceImage(PE)).position(FIXED[0]+FIXED[4])
        for bad in ("overlap", "misaligned", "chain", "version", "frame"):
            with self.subTest(bad=bad), self.assertRaises(Unavailable):
                data = bytearray(PE)
                if bad == "overlap":
                    struct.pack_into("<I", data, FIXED[5]+12, FIXED[0])
                elif bad == "misaligned":
                    data[FIXED[5]+8] |= 1
                elif bad == "chain":
                    data[FIXED[6]] |= 32
                elif bad == "version":
                    data[FIXED[6]] = 7
                else:
                    data[FIXED[6]+3] = 5
                Functions(ReferenceImage(data)).position(FIXED[0])

    def test_conventional_multi_slot_codes(self):
        payload = bytes([18, 0x34, 2, 0, 12, 1, 20, 0, 2, 0x30])
        self.assertEqual(conventional(payload, 5, 2, 18, 50, 12)[1], [(False, 0), (True, 160), (True, 8)])
        self.assertEqual(conventional(payload, 5, 1, 18, 50, 1)[1][-1], (False, 8))
        for data in (bytes([1, 1]), bytes([1, 10]), bytes([1, 6]), bytes([1, 0x21]),
                     bytes([1, 2, 2, 2]), bytes([1, 0x16, 0, 6, 1, 2])):
            with self.subTest(data=data), self.assertRaises(Unavailable):
                conventional(data, len(data)//2, 2, 18, 50, 49)

    def test_equal_offsets_do_not_double_count(self):
        # Both saves share the end of the allocation instruction.
        group = bytes([9, 0x64, 7, 0, 9, 0x34, 6, 0, 9, 0x32])
        for pc, total in ((8, 0), (9, 32), (30, 32)):
            ops = conventional(group, 5, 2, 9, 48, pc)[1]
            self.assertEqual(sum(n for active, n in ops if active), total)
        with self.assertRaisesRegex(Unavailable, "invalid_code_order"):
            conventional(bytes([9, 0x32, 9, 0x32]), 2, 2, 9, 48, 30)
        with self.assertRaisesRegex(Unavailable, "invalid_v3_code_order"):
            version_three(bytes([1, 1, 8, 8]), 2, False, 3, 48, 30)
        with self.assertRaisesRegex(Unavailable, "machine_frame"):
            version_three(bytes([0, 3, 0, 0]), 1, False, 0, 48, 30)
        with self.assertRaisesRegex(Unavailable, "unsupported_zero_length_prolog"):
            version_three(bytes([0, 0x48]), 1, False, 0, 48, 30)

    def test_v3_instruction_boundaries(self):
        # Two separate allocation instructions at offsets 1 and 5.
        for pc, applied in ((0, (False, False)), (1, (False, False)), (5, (False, True)), (9, (True, True))):
            ops = version_three(bytes([5, 1, 0x28, 8]), 2, False, 9, 48, pc)[1]
            self.assertEqual(ops, [(applied[0], 24), (applied[1], 8)])
        large = bytes([1, 0, 1, 2, 18, 0])
        self.assertEqual(version_three(large, 1, True, 5, 300, 260), (261, [(True, 144)]))

    def test_v3_epilogs_and_bad_descriptors(self):
        # Two tail-relative epilogs share a single operation and offset list.
        data = bytes([2, 8, 0xf8, 0xff, 0, 0, 4, 0, 0, 0xf0, 0xff, 0x48])
        self.assertEqual(version_three(data, 65, False, 4, 64, 12)[1], [(True, 40)])
        for pc in (40, 44, 56, 60):
            with self.assertRaisesRegex(Unavailable, "inside_epilog"):
                version_three(data, 65, False, 4, 64, pc)
        for payload, counts in ((bytes([2, 0xff]), 1), (bytes([2, 3]), 1), (bytes([2, 2]), 1),
                                (bytes([2, 0]), 1), (bytes([0, 6, 0, 0]), 32), (data[:-1], 65)):
            with self.subTest(payload=payload), self.assertRaises(Unavailable):
                version_three(payload, counts, False, 4, 64, 12)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "image", "catalog"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--signer-sha256", required=True)
    parser.add_argument("--catalog-signer-sha256", required=True)
    CONFIG = parser.parse_args()
    PE = CONFIG.image.read_bytes()
    OPT, RVA, POS, MOVED, RELOC = sample(PE)
    FIXED = fixed_function(PE, OPT)
    READER_HASH = digest(CONFIG.exe.read_bytes())
    IMAGE_HASH = digest(PE)
    CATALOG_HASH = digest(CONFIG.catalog.read_bytes())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
