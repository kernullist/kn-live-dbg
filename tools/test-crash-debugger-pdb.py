"""Exercise local PDB identity checks and fixed-mapping comparisons on generated AMD64 dumps."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

from crash_debugger_pdb import MAGIC, bind_pdbs, codeview, pdb_headers
from crash_image_reference import ReferenceImage, Unavailable
from owned_module_benchmark import sha
from windows_pe_trust import verify_reference


HERE = Path(__file__).resolve().parent
LOGS = runpy.run_path(str(HERE/"test-crash-debugger-log.py"))["fixture"].__globals__
REG = LOGS["REG"]


def artificial(block=512, *, age=1, revision=5, machine=0x8664):
    data = bytearray(block*8)
    struct.pack_into("<32s6I", data, 0, MAGIC, block, 1, 8, 32, 0, 3)
    struct.pack_into("<I", data, block*3, 4)
    # The previous directory is no longer allocated. Active streams are Info and DBI.
    struct.pack_into("<8I", data, block*4, 4, 8, 28, 0xffffffff, 64, 7, 5, 6)
    data[block] = 1 << 7
    struct.pack_into("<III16s", data, block*5, 20000404, 0, revision, bytes(range(16)))
    struct.pack_into("<III46xH4x", data, block*6, 0xffffffff, 19990903, age, machine)
    return data


def read(data):
    return pdb_headers(io.BytesIO(data), len(data))


class Headers(unittest.TestCase):
    def test_public_revision(self):
        for block in (512, 1024, 2048, 4096):
            identity, info = read(artificial(block))
            self.assertEqual(identity, (bytes(range(16)), 1))
            self.assertEqual(info["debugger_info_age"], 5)
            self.assertEqual(info["debugger_dbi_offset"], 6*block)
        for data in (artificial(age=6), artificial(age=0), artificial(machine=0x14c)):
            with self.assertRaisesRegex(Unavailable, "debugger_pdb_build_mismatch"):
                read(data)

    def test_msf_directory(self):
        for offset, value, error in (
                (52, 1, "reserved_page"), (512*3, 3, "page_conflict"), (512*4+24, 7, "page_conflict"),
                (512*4+28, 5, "page_conflict"), (512*4+28, 2, "reserved_page"),
                (512*4+8, 27, "header_missing"), (512*4+16, 63, "header_missing"),
                (512*4, 100, "stream_count"), (512*4+16, 513, "stream_extent"),
                (512*5, 0, "header_version"), (512*6+4, 0, "header_version")):
            with self.subTest(offset=offset, value=value):
                data = artificial()
                struct.pack_into("<I", data, offset, value)
                with self.assertRaisesRegex(Unavailable, error):
                    read(data)
        with self.assertRaisesRegex(Unavailable, "short_read"):
            pdb_headers(io.BytesIO(artificial()[:512]), 8*512)

    def test_ambiguous_bindings(self):
        def sources(count):
            return [(str(i), io.BytesIO(PDB), len(PDB)) for i in range(count)]
        match, refs = bind_pdbs({1: IMAGE, 2: IMAGE}, sources(1))
        self.assertFalse(match)
        self.assertEqual(refs[0]["reason"], "debugger_pdb_ambiguous_image")
        match, refs = bind_pdbs({1: IMAGE}, sources(2))
        self.assertFalse(match)
        self.assertEqual([v["reason"] for v in refs], ["debugger_pdb_ambiguous_reference"]*2)

    def test_codeview_identity(self):
        identity, _, receipt = codeview(IMAGE)
        self.assertEqual(identity, read(PDB)[0])
        pos = receipt["debugger_rsds_offset"]
        altered = bytearray(KERNEL)
        altered[pos+4] ^= 1
        match, refs = bind_pdbs({1: ReferenceImage(altered)}, [("pdb", io.BytesIO(PDB), len(PDB))])
        self.assertFalse(match)
        self.assertEqual(refs[0]["reason"], "debugger_pdb_no_match")
        altered[pos] ^= 1
        with self.assertRaisesRegex(Unavailable, "debugger_codeview_identity"):
            codeview(ReferenceImage(altered))


class RecordedSymbols(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="sdk pdb test-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.dump = cls.root/"input.dmp"
        cls.images, cls.empty = cls.root/"images", cls.root/"empty"
        cls.images.mkdir()
        cls.empty.mkdir()
        for name in ("ntoskrnl.exe", "ntkrnlmp.exe"):
            (cls.images/name).write_bytes(KERNEL)
        _, parts, _ = codeview(IMAGE)
        cls.symbol = cls.root.joinpath("symbol path", *(s.decode("ascii") for s in parts))
        cls.symbol.parent.mkdir(parents=True)
        cls.symbol.write_bytes(PDB)
        cls.simple = LOGS["fixture"](boundary=True)
        cls.bare, cls.named = cls.capture(cls.simple)
        if sha(cls.symbol.read_bytes()) != PDB_PIN:
            raise ValueError("PDB changed during capture")

    @classmethod
    def capture(cls, data, mode="fault"):
        # The SDK is used only with a generated dump and approved local inputs.
        command = LOGS["DebuggerLogs"].image_command()
        try:
            result = []
            for folder in (cls.root/"empty", cls.symbol.parent):
                cls.empty = folder
                result.append(LOGS["DebuggerLogs"].kd.__func__(cls, data, mode, command=command))
            return result
        finally:
            cls.empty = cls.root/"empty"

    def compare(self, data, logs, *, mode="fault", expected="unresolved", pdb=None, legacy=False):
        cmd = LOGS["DebuggerLogs"].command(self, data, mode)+["--compare-debugger-images"]
        for i, blob in enumerate(logs):
            path = self.root/f"log{i}.txt"
            path.write_bytes(blob)
            cmd.extend(["--debugger-log", path, sha(blob)])
        if not legacy:
            pinned = self.symbol if pdb is None else pdb
            cmd.extend(["--debugger-pdb", pinned, sha(pinned.read_bytes())])
        result = subprocess.run(cmd, capture_output=True, timeout=90)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(self.dump.read_bytes(), data)
        self.assertEqual(sha(self.symbol.read_bytes()), PDB_PIN)
        self.assertNotIn(str(self.root).encode(), result.stdout)
        self.assertNotIn(self.symbol.parent.name.lower().encode(), result.stdout.lower())
        self.assertNotIn(self.symbol.name.encode(), result.stdout.lower())
        doc = json.loads(result.stdout)
        self.assertEqual(doc["status"], expected, doc.get("reason"))
        self.assertEqual(doc["schema"], "kn.crash_image.v5" if legacy else "kn.crash_image.v6")
        self.assertEqual(result.returncode, int(expected != "unwind_prefix_agrees"))
        self.assertIsNone(doc["attributed_cause"])
        self.assertFalse(doc["source_authenticated"] or doc["loaded_image_identity_verified"])
        if legacy:
            self.assertNotIn("debugger_pdb_assessment", doc)
        else:
            self.assertFalse(doc["debugger_pdb_use_verified"])
            self.assertEqual(doc["crash_input_pins"]["debugger_pdb_0"], sha(pinned.read_bytes()))
            for assessment in ("debugger_pdb_assessment", "debugger_image_assessment"):
                for bucket in ("support", "contrary", "missing"):
                    for link in doc[assessment][bucket]:
                        node = doc
                        for part in link.split("/")[1:]:
                            node = node[int(part)] if isinstance(node, list) else node[part]
                        self.assertTrue(node)
        return doc

    def test_sdk_control(self):
        logs = [self.bare, self.named]
        for pair in (logs, logs[::-1]):
            doc = self.compare(self.simple, pair, expected="unwind_prefix_agrees")
            ref, = doc["debugger_pdb_references"]
            self.assertTrue(ref["debugger_pdb_observed"])
            self.assertEqual(ref["triage_entry_offset"], 0x6000)
            for name, raw, size in (("info", PDB, 28), ("dbi", PDB, 64), ("rsds", KERNEL, ref["debugger_rsds_bytes"])):
                start = ref["debugger_"+name+"_offset"]
                self.assertEqual(sha(raw[start:start+size]), ref["debugger_"+name+"_sha256"])
            result, = doc["debugger_image_pairs"]
            self.assertEqual(result["debugger_control"], "fixed_mappings")
            self.assertEqual(result["debugger_mapping_changes"], [])
            self.assertEqual(result["debugger_pdb_changes"], [0x6000])
            self.assertEqual(doc["debugger_pdb_assessment"]["support"], ["/debugger_image_pairs/0"])
            self.assertFalse(doc["debugger_image_assessment"]["support"])
        old = self.compare(self.simple, logs, legacy=True)
        self.assertEqual(old["debugger_log_comparisons"][1]["status"], "unavailable")

    def test_exception_and_top_conflict(self):
        for mode in ("exception", "top"):
            data = LOGS["fixture"](mode)
            doc = self.compare(data, self.capture(data, mode), mode=mode, expected="unwind_conflict")
            self.assertEqual(doc["primary_unwind_status"], "unwind_conflict")
            self.assertEqual(doc["debugger_image_pairs"][0]["status"], "agrees_through_zero")
            self.assertEqual(len(doc["debugger_pdb_assessment"]["support"]), 1)

    def test_late_difference(self):
        row = LOGS["line"](self.named, b"01 ")
        changed = self.named.replace(row, row.replace(row.split()[2], b"1"*16))
        doc = self.compare(self.simple, [self.bare, changed])
        self.assertEqual(doc["reason"], "debugger_pdb_requirements_unmet")
        self.assertEqual(doc["debugger_pdb_assessment"]["contrary"], ["/debugger_image_pairs/0"])
        self.assertEqual(doc["debugger_image_pairs"][0]["debugger_differing_row"], 1)

    def test_wrong_file_and_index(self):
        changed = bytearray(PDB)
        start = read(PDB)[1]["debugger_info_offset"]
        changed[start+12] ^= 1
        path = self.root/"wrong.pdb"
        path.write_bytes(changed)
        doc = self.compare(self.simple, [self.bare, self.named], pdb=path)
        self.assertEqual(doc["debugger_pdb_references"][0]["reason"], "debugger_pdb_no_match")
        self.assertEqual(doc["debugger_log_comparisons"][1]["reason"], "debugger_pdb_unbound")
        self.assertFalse(doc["debugger_pdb_assessment"]["support"])
        line, = [l for l in self.named.splitlines() if b"(pdb symbols)" in l]
        folder, key, leaf = line.rsplit(b"\\", 2)
        mutations = [line.replace(key, b"0"*len(key)), folder+b"\\"+leaf, line+b"x"]
        doc = self.compare(self.simple, [self.bare]+[self.named.replace(line, m) for m in mutations])
        self.assertEqual([v.get("reason") for v in doc["debugger_log_comparisons"]],
                         [None]+["debugger_pdb_store_mismatch"]*3)
        self.assertFalse(doc["debugger_pdb_references"][0]["debugger_pdb_observed"])

    def test_unobserved_reference(self):
        second = self.bare.replace(b"Call Site", b"Call  Site")
        doc = self.compare(self.simple, [self.bare, second])
        self.assertEqual(doc["debugger_image_pairs"][0]["debugger_control"], "repeat")
        self.assertEqual(doc["debugger_pdb_assessment"]["missing"],
                         ["/debugger_pdb_references/0", "/debugger_image_pairs"])
        self.assertEqual(doc["reason"], "debugger_pdb_requirements_unmet")

    def test_pins_and_alias(self):
        cmd = LOGS["DebuggerLogs"].command(self, self.simple, "fault")
        path = self.root/"trial.log"
        path.write_bytes(self.named)
        other = self.root/"other.log"
        other.write_bytes(self.bare)
        logs = ["--debugger-log", path, sha(self.named), "--debugger-log", other, sha(self.bare)]
        flag = ["--debugger-pdb", self.symbol, PDB_PIN]
        for options in (logs+flag, ["--compare-debugger-images"]+logs+flag*2,
                        ["--compare-debugger-images"]+logs+flag[:-1]+["unknown"]):
            run = subprocess.run(cmd+options, capture_output=True, timeout=60)
            self.assertEqual((run.returncode, run.stdout), (2, b""))
        for file, reason in ((self.symbol, "debugger_pdb_0_pin_mismatch"), (self.dump, "aliased_inputs")):
            opts = cmd+["--compare-debugger-images"]+logs+["--debugger-pdb", file, "0"*64]
            run = subprocess.run(opts, capture_output=True, timeout=60)
            self.assertEqual(run.returncode, 1)
            self.assertEqual(json.loads(run.stdout)["reason"], reason)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "image", "pdb", "kd"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--signer-sha256", required=True)
    parser.add_argument("--pdb-sha256", required=True)
    CONFIG = parser.parse_args()
    CONFIG.kd = CONFIG.kd.resolve(strict=True)
    KERNEL = CONFIG.image.read_bytes()
    policy = dict(kind="embedded", revocation="cached_chain", signer_certificate_sha256=CONFIG.signer_sha256)
    if verify_reference(CONFIG.image, sha(KERNEL), 128 << 20, None, policy)["status"] != "verified":
        raise ValueError("unverified test kernel")
    IMAGE = ReferenceImage(KERNEL)
    PDB = CONFIG.pdb.read_bytes()
    PDB_PIN = sha(PDB)
    if PDB_PIN != CONFIG.pdb_sha256.lower() or read(PDB)[0] != codeview(IMAGE)[0]:
        raise ValueError("unverified test symbols")
    LOGS.update(CONFIG=CONFIG, KERNEL=KERNEL, KERNEL_PIN=sha(KERNEL), EXE_PIN=sha(CONFIG.exe.read_bytes()))
    REG.update(IMAGE=IMAGE, KERNEL=KERNEL, OPT=struct.unpack_from("<I", KERNEL, 60)[0]+24,
               RVAS=REG["controls"](IMAGE))
    unittest.main(argv=[sys.argv[0]], verbosity=2)
