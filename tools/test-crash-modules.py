"""Check signed cross-module projections with local test images and generated dump bytes."""
import argparse
from pathlib import Path
import json
import os
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

from crash_image_reference import ReferenceImage, Unavailable
from crash_unwind import Functions


HERE = Path(__file__).resolve().parent
TEST = runpy.run_path(str(HERE / "test-crash-image.py"))
WINDOW = TEST["WINDOW"]
FAULT = WINDOW["FAULT"]
BASE = FAULT["KERNEL"]
SECOND = BASE+0x10000000
EXTERNAL = FAULT["IMAGE"]+0x300
ENTRY = 0x6120
digest = TEST["digest"]
ZERO = "0"*64


def fixed(data):
    opt = struct.unpack_from("<I", data, 60)[0]+24
    return TEST["fixed_function"](data, opt)[:2]


def fixture(slices="full", *, cross=True):
    ip = BASE+START
    ret = SECOND+CALLER
    b = FAULT["dump"](instruction=ip)
    struct.pack_into("<Q", b, 0x440, ip)
    struct.pack_into("<I", b, 0x2034, 3)
    for row, start, name_at, name, image in ((0x6000, BASE, 0x7000, "ntoskrnl.exe", KERNEL),
                                            (ENTRY, SECOND, 0x70c0, CONFIG.driver.name, DRIVER)):
        opt = struct.unpack_from("<I", image, 60)[0]+24
        struct.pack_into("<I", b, row, name_at)
        struct.pack_into("<QQ", b, row+56, start, start+0x200)
        for at, field in ((72, 56), (128, 64), (136, -16)):
            b[row+at:row+at+4] = image[opt+field:opt+field+4]
        value = name.encode("utf-16-le")
        assert len(value)+4 <= 64
        struct.pack_into("<I", b, name_at, len(name))
        b[name_at+4:name_at+4+len(value)] = value
    struct.pack_into("<QQQ", b, 0x5000, ret if cross else EXTERNAL, ip, EXTERNAL)
    pieces = [(ip, 0xa000, KERNEL[POS:POS+16])]
    if slices != "none":
        data = bytearray(DRIVER[RAW:RAW+16])
        if slices == "different":
            data[-1] ^= 1
        pieces.append((ret, 0xa100, data[:7]))
        if slices != "partial":
            pieces.append((ret+7, 0xa200, data[7:]))
        if slices == "conflict":
            data[2] ^= 1
            pieces.append((ret, 0xa300, data))
    return WINDOW["blocks"](pieces, b)



def chain_image(depth=2):
    """File-backed parser control in memory only. Its contents are never submitted for signature validation."""
    data = bytearray(DRIVER)
    opt = struct.unpack_from("<I", data, 60)[0]+24
    directory = opt+112+3*8
    rva, size = struct.unpack_from("<II", data, directory)
    disk = ReferenceImage(data).extent(rva, size)[0]
    assert size > 2048 and depth <= 17
    struct.pack_into("<I", data, directory+4, 12*depth)
    start = CALLER
    for i in range(depth):
        struct.pack_into("<III", data, disk+i*12, start+32*i, start+32*i+32, rva+512+32*i)
        pos = disk+512+32*i
        if i == 0:
            data[pos:pos+6] = bytes([2, 4, 1, 0, 4, 0x42])
        else:
            data[pos:pos+8] = bytes([0x22, 0, 2, 0, 0, 0x34, 2, 0])
            data[pos+8:pos+20] = data[disk+12*(i-1):disk+12*i]
    return data, disk, disk+512+32*(depth-1), start+32*(depth-1)


class ChainedRecords(unittest.TestCase):
    def test_parent_once_and_limits(self):
        for depth in (2, 3, 16):
            data, disk, pos, ip = chain_image(depth)
            table = Functions(ReferenceImage(data))
            with self.assertRaisesRegex(Unavailable, "chained_unwind"):
                table.position(ip)
            row = table.position(ip, chains=True)
            self.assertEqual(row["unwind_stack_adjustment"], 40)
            self.assertEqual(row["unwind_record_sha256"], digest(data[pos:pos+20]))
            parents = row["unwind_parents"]
            self.assertEqual([p["runtime_entry_offset"] for p in parents],
                             [disk+12*i for i in reversed(range(depth-1))])
            self.assertTrue(all(p["unwind_ip_rva"] is None for p in parents))
            self.assertEqual(sum(p["unwind_stack_adjustment"] for p in parents), 40)
        data, disk, pos, ip = chain_image(17)
        with self.assertRaisesRegex(Unavailable, "unwind_chain_limit"):
            Functions(ReferenceImage(data)).position(ip, chains=True)

    def test_rejected_chains(self):
        for case, reason in (("cycle", "cyclic_unwind_chain"), ("tuple", "unconfirmed_unwind_parent"),
                             ("extra", "secondary_stack_change"), ("flags", "unsupported_unwind_flags"),
                             ("frame", "frame_register_required")):
            with self.subTest(case=case), self.assertRaisesRegex(Unavailable, reason):
                data, disk, pos, ip = chain_image(3)
                if case == "cycle":
                    data[pos-24:pos-12] = data[disk+24:disk+36]
                elif case == "tuple":
                    data[pos+12] ^= 1
                elif case == "extra":
                    data[pos+5] = 0x42
                elif case == "flags":
                    data[pos] |= 8
                else:
                    data[disk+515] = 5
                Functions(ReferenceImage(data)).position(ip, chains=True)

    def test_odd_count_alignment(self):
        data, disk, pos, ip = chain_image()
        data[pos+12:pos+24] = data[pos+8:pos+20]
        data[pos+2] = 3
        data[pos+5] = 0x35
        data[pos+8:pos+12] = bytes([0, 0, 0xab, 0xcd])
        row = Functions(ReferenceImage(data)).position(ip, chains=True)
        self.assertEqual(row["unwind_record_length"], 24)
        self.assertEqual(row["unwind_stack_adjustment"], 40)


def linked_function():
    """Independent oracle for a V2 save group with a single allocation and pushes in the parent."""
    image = ReferenceImage(DRIVER)
    addr, size = image.directories[3]
    disk, _ = image.extent(addr, size)
    entries = set(struct.iter_unpack("<III", DRIVER[disk:disk+size]))
    for lo, end, info in sorted(entries):
        pos, _ = image.extent(info, 4)
        tag, prolog, n, fp = DRIVER[pos:pos+4]
        if tag != 34 or prolog or fp or end-lo < 16 or not n or n % 2:
            continue
        saved = DRIVER[pos+4:pos+4+n*2]
        if not all(saved[j] == 0 and saved[j+1] & 15 == 4 for j in range(0, len(saved), 4)):
            continue
        parent = struct.unpack_from("<III", DRIVER, pos+4+n*2)
        if parent not in entries:
            continue
        index, _ = image.extent(parent[2], 4)
        ver, _, count, frame = DRIVER[index:index+4]
        if ver != 2 or frame:
            continue
        tags = list(DRIVER[index+5:index+4+2*count:2])
        while tags and tags[0] & 15 == 4:
            tags = tags[2:]
        if not tags or tags[0] & 15 != 2 or not all(t & 15 == 0 for t in tags[1:]):
            continue
        return lo, 8*((tags[0] >> 4)+len(tags)), index
    raise ValueError("supply a driver containing a chained AMD64 save group")


class Modules(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn multi ")
        self.addCleanup(temp.cleanup)
        self.dump = Path(temp.name) / "saved \u0394.dmp"

    def command(self, b, catalog=False):
        self.dump.write_bytes(b)
        args = [sys.executable, "-E", "-s", "-B", "-X", "utf8", HERE/"compare-crash-image.py",
                "--unwind-modules", "--mode", "fault", "--exe", CONFIG.exe, "--exe-sha256", READER_PIN,
                "--dump", self.dump, "--dump-sha256", digest(b), "--image", CONFIG.image,
                "--image-sha256", digest(KERNEL), "--signer-sha256", CONFIG.signer_sha256]
        if catalog:
            return args+["--caller-catalog-image", CONFIG.driver, digest(DRIVER), CONFIG.catalog_signer_sha256,
                         CONFIG.catalog, CATALOG_PIN]
        return args+["--caller-image", CONFIG.driver, digest(DRIVER), CONFIG.driver_signer_sha256]

    def check(self, args, reason=None):
        data = self.dump.read_bytes()
        proc = subprocess.run(args, capture_output=True, timeout=120)
        self.assertFalse(proc.stderr, proc.stderr[:128])
        d = json.loads(proc.stdout)
        self.assertEqual(d["schema"], "kn.crash_image.v3")
        self.assertEqual(d.get("reason"), reason, d["status"])
        self.assertEqual(d["status"], "unresolved" if reason else "unwind_prefix_agrees")
        self.assertEqual(proc.returncode, int(bool(reason)))
        self.assertEqual(self.dump.read_bytes(), data)
        self.assertNotIn(str(self.dump), proc.stdout.decode())
        self.assertFalse(d["instruction_execution_verified"] or d["loaded_image_identity_verified"])
        self.assertIsNone(d["attributed_cause"])
        for obj in (d["assessment"], d.get("unwind_code_assessment", {})):
            for group in ("support", "contrary", "missing"):
                for pointer in obj.get(group, []):
                    self.assertIsNotNone(WINDOW["follow"](d, pointer))
        return d

    def test_signed_driver_chain(self):
        lo, adjustment, parent = linked_function()
        b = fixture("none")
        struct.pack_into("<Q", b, 0x5000, SECOND+lo)
        struct.pack_into("<Q", b, 0x5008+adjustment, EXTERNAL)
        cmd = self.command(b)
        proc = subprocess.run(cmd, capture_output=True, timeout=120)
        self.assertEqual((proc.returncode, proc.stderr), (1, b""))
        d = json.loads(proc.stdout)
        self.assertEqual(d["status"], "unwind_conflict")
        u = d["reference_unwind"]
        self.assertEqual(u["unwind_stop"], "different_loaded_module")
        first, second = u["unwind_steps"]
        self.assertTrue(first["reader_transition_agrees"])
        self.assertFalse(second["reader_transition_agrees"])
        self.assertEqual(second["unwind_slot_offset"], 8+adjustment)
        self.assertEqual(second["unwind_parents"][0]["unwind_record_offset"], parent)

    def test_cross_and_reenter(self):
        for catalog in (False, True):
            with self.subTest(catalog=catalog):
                d = self.check(self.command(fixture(), catalog))
                receipt, = d["unwind_references"]
                self.assertEqual(receipt["triage_entry_offset"], ENTRY)
                sig = receipt["crash_reference_signature"]
                self.assertEqual(sig["status"], "verified")
                self.assertEqual(sig["reference_sha256"], digest(DRIVER))
                if catalog:
                    self.assertEqual(sig["catalog_sha256"], CATALOG_PIN)
                u = d["reference_unwind"]
                self.assertEqual(u["reader_agreement_prefix"], 3)
                self.assertEqual(u["unwind_stop"], "different_loaded_module")
                self.assertEqual([r["triage_entry_offset"] for r in u["unwind_directories"]], [0x6000, ENTRY])
                for i, row in enumerate(u["unwind_steps"]):
                    self.assertEqual(row["unwind_caller_entry"], (ENTRY, 0x6000, 0x6090)[i])
                    self.assertEqual(row["triage_entry_offset"], (0x6000, ENTRY, 0x6000)[i])
                    self.assertEqual(row["unwind_slot_offset"], 8*i)
                    self.assertTrue(row["reader_transition_agrees"])
                self.assertEqual(len(d["unwind_code_assessment"]["support"]), 3)
                self.assertEqual(len(u["unwind_code_windows"][1]["window_slices"]), 2)

    def test_missing_and_partial_code(self):
        for mode in ("none", "partial"):
            d = self.check(self.command(fixture(mode)))
            code = d["reference_unwind"]["unwind_code_windows"][1]
            self.assertEqual(code["window_covered_bytes"], 0 if mode == "none" else 7)
            self.assertEqual(code["unwind_code_status"], "not_saved" if mode == "none" else "partial")
            self.assertEqual(d["unwind_code_assessment"]["missing"], ["/reference_unwind/unwind_code_windows/1"])

    def test_code_difference_stops_before_next_slot(self):
        for mode, stop in (("different", "projected_code_difference"), ("conflict", "inconsistent_saved_slices")):
            d = self.check(self.command(fixture(mode)), stop)
            self.assertEqual(len(d["reference_unwind"]["unwind_steps"]), 1)
            self.assertEqual(d["unwind_code_assessment"]["contrary"], ["/reference_unwind/unwind_code_windows/1"])
            if mode == "conflict":
                self.assertEqual(len(d["reference_unwind"]["unwind_code_windows"][1]["window_slices"]), 3)

    def test_build_binding(self):
        for offset in (0x70c4, ENTRY+72, ENTRY+128, ENTRY+136):
            b = fixture()
            b[offset] ^= 1
            self.assertNotIn("reference_unwind", self.check(self.command(b), "different_caller_build"))
        b = fixture()
        b[ENTRY+144:ENTRY+288] = b[ENTRY:ENTRY+144]
        struct.pack_into("<Q", b, ENTRY+144+56, SECOND+0x20000000)
        struct.pack_into("<I", b, 0x2034, 4)
        self.check(self.command(b), "ambiguous_caller_build")
        self.check(self.command(fixture(cross=False)), "unvisited_caller_reference")

    def test_invalid_caller_pins(self):
        for catalog, index, reason in ((False, -1, "unverified_reference"), (False, -2, "caller_0_pin_mismatch"),
                                       (True, -1, "caller_0_catalog_pin_mismatch"), (True, -3, "unverified_reference")):
            args = self.command(fixture(), catalog)
            args[index] = ZERO
            self.assertNotIn("crash_reader_exit", self.check(args, reason))

    def test_input_aliases_and_usage(self):
        args = self.command(fixture())
        args[-3] = CONFIG.image
        self.check(args, "aliased_inputs")
        args = self.command(fixture())
        alias = self.dump.with_suffix(".dup")
        os.link(self.dump, alias)
        args[-3] = alias
        self.check(args, "aliased_inputs")
        args = self.command(fixture())
        for bad in (args+["--unwind"], args+args[-4:]*7, args[:-1]+["bad-pin"],
                    [a for a in args if a != "--unwind-modules"]):
            proc = subprocess.run(bad, capture_output=True, timeout=20)
            self.assertEqual((proc.returncode, proc.stdout), (2, b""))
            self.assertNotIn(b"bad-pin", proc.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "image", "driver", "catalog"):
        parser.add_argument("--"+name, type=Path, required=True)
    for name in ("signer", "driver-signer", "catalog-signer"):
        parser.add_argument("--"+name+"-sha256", required=True)
    CONFIG = parser.parse_args()
    KERNEL, DRIVER = CONFIG.image.read_bytes(), CONFIG.driver.read_bytes()
    START, POS = fixed(KERNEL)
    CALLER, RAW = fixed(DRIVER)
    READER_PIN = digest(CONFIG.exe.read_bytes())
    CATALOG_PIN = digest(CONFIG.catalog.read_bytes())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
