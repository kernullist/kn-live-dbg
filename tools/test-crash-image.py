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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "image", "catalog"):
        parser.add_argument("--"+name, required=True, type=Path)
    parser.add_argument("--signer-sha256", required=True)
    parser.add_argument("--catalog-signer-sha256", required=True)
    CONFIG = parser.parse_args()
    PE = CONFIG.image.read_bytes()
    OPT, RVA, POS, MOVED, RELOC = sample(PE)
    READER_HASH = digest(CONFIG.exe.read_bytes())
    IMAGE_HASH = digest(PE)
    CATALOG_HASH = digest(CONFIG.catalog.read_bytes())
    unittest.main(argv=[sys.argv[0]], verbosity=2)
