"""Compare reported IP windows against saved bytes and a separate SDK debugger."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
FAULT = runpy.run_path(str(HERE / "test-crash-fault-site.py"))
EXCEPTION = runpy.run_path(str(HERE / "test-crash-exception-context.py"))
DRIVER = runpy.run_path(str(HERE / "test-whea-driver.py"))
IP = FAULT["SITE"]
DATA = b"0123456789ABCDEF"
TABLE = 0x9000


def digest(b):
    return hashlib.sha256(b).hexdigest()


def blocks(entries, binary=None, fields=0xdff):
    b = FAULT["dump"]() if binary is None else binary
    struct.pack_into("<I", b, 0x1038, fields)
    struct.pack_into("<II", b, 0x2078, TABLE, len(entries))
    for index, (address, offset, data) in enumerate(entries):
        struct.pack_into("<QII", b, TABLE + 16 * index, address, offset, len(data))
        b[offset:offset+len(data)] = data
    return b


def follow(doc, pointer):
    for k in pointer[1:].split("/"):
        doc = doc[int(k) if isinstance(doc, list) else k]
    return doc


class InstructionWindow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="kn-ip-window-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "input \u0394.dmp"

    def check(self, b, status, mode="--fault-site", expected=0, offline=False):
        self.path.write_bytes(b)
        args = ["--sha256", digest(b), mode]
        proc = subprocess.run([EXE, "--crash-diagnose", self.path, *args], capture_output=True, timeout=50)
        self.assertEqual(proc.returncode, expected, (proc.stderr[:120], proc.stdout[-300:]))
        self.assertFalse(proc.stderr)
        doc = json.loads(proc.stdout)
        self.assertEqual(doc["dump_sha256"], digest(b))
        if offline:
            with self.path.open("rb", buffering=0) as source:
                source.seek(149)
                restricted = subprocess.run([EXE, "--mode", "offline", "--crash-diagnose", "-", *args],
                                            stdin=source, cwd=self.root, capture_output=True, timeout=50)
                self.assertEqual(source.tell(), 149)
            self.assertEqual(restricted.returncode, expected)
            self.assertFalse(restricted.stderr)
            self.assertEqual(json.loads(restricted.stdout), doc)
        self.assertEqual(self.path.read_bytes(), b)
        if mode == "--fault-site" and expected == 1 and status == "matched":
            self.assertEqual(doc["fault_site"]["status"], "unknown_operation")
        x = doc["instruction_window"]
        self.assertEqual(x["status"], status)
        self.assertFalse(x["code_bytes_verified"] or x["instruction_execution_verified"])
        self.assertFalse(doc["source_authenticated"])
        self.assertIsNone(doc["assessment"]["attributed_cause"])
        h, = [r for r in doc["assessment"]["hypotheses"] if r["candidate"] == "reported_ip_bytes_in_saved_blocks"]
        conflict = status in ("conflicting_saved_bytes", "debugger_byte_conflict")
        self.assertEqual(h["state"], "two_readings_agree" if status == "matched" else
                         "byte_conflict" if conflict else "unresolved")
        self.assertEqual((bool(h["support"]), bool(h["contrary"])), (status == "matched", conflict))
        for pointer in h["support"] + h["contrary"] + h["missing"]:
            self.assertIsNotNone(follow(doc, pointer))
        if status == "matched":
            self.assertEqual(x["window_read_hr"], "0x0")
            self.assertEqual(x["window_bytes_read"], x["window_requested_bytes"])
            self.assertEqual(x["debugger_window_sha256"], x["saved_window_sha256"])
        elif status != "debugger_read_incomplete":
            self.assertNotIn("window_read_hr", x)
            self.assertIsNone(x["saved_window_sha256"])
        for part in x["instruction_slices"]:
            row = TABLE + 16 * part["window_block_index"]
            addr, off, length = struct.unpack_from("<QII", b, row)
            ip = int(follow(doc, x["window_ip_evidence"]), 16)
            start = max(ip, addr)
            end = min(ip + x["window_requested_bytes"], addr + length)
            source = off + start - addr
            self.assertGreater(end, start)
            self.assertEqual((part["window_file_offset"], part["window_slice_start"], part["window_slice_size"]),
                             (source, start - ip, end - start))
            self.assertEqual(part["window_slice_sha256"], digest(b[source:source+end-start]))
        self.assertNotIn(DATA, proc.stdout)
        return x

    def test_split_range_against_sdk(self):
        b = blocks([(IP + 8, 0xc000, DATA[8:] + b"suffix"), (IP - 3, 0xa000, b"pad" + DATA[:8])])
        x = self.check(b, "matched", offline=True)
        self.assertEqual(x["instruction_window_role"], "reported_fault_ip")
        self.assertEqual(x["window_full_copies"], 0)
        self.assertEqual(x["window_covered_bytes"], 16)
        self.assertEqual(x["saved_window_sha256"], digest(DATA))
        self.assertEqual([r["window_slice_start"] for r in x["instruction_slices"]], [8, 0])
        empty = self.root / "empty"
        empty.mkdir()
        env = dict(os.environ, _NT_SYMBOL_PATH=str(empty), _NT_EXECUTABLE_IMAGE_PATH=str(empty))
        kd = subprocess.run([KD, "-sins", "-noshell", "-y", empty, "-i", empty, "-z", self.path,
                             "-c", f"db {IP:x} L10;q"], cwd=empty, env=env, capture_output=True, timeout=60)
        self.assertEqual(kd.returncode, 0)
        output = (kd.stdout + kd.stderr).decode("latin1").replace(chr(96), "")
        line, = [s for s in output.splitlines() if s.startswith(f"{IP:x} ")]
        values = re.findall(r"\b[0-9a-f]{2}\b", line, flags=re.I)
        self.assertEqual(bytes.fromhex(" ".join(values)), DATA)
        self.assertEqual(self.path.read_bytes(), b)

    def test_duplicate_overlap_requires_all_bytes_to_agree(self):
        for extra, status in ((DATA, "matched"), (DATA[:-1] + b"!", "conflicting_saved_bytes")):
            with self.subTest(status=status):
                b = blocks([(IP, 0xa000, DATA), (IP, 0xb000, extra), (IP + 2, 0xc000, DATA[2:9])])
                x = self.check(b, status)
                self.assertEqual((x["window_full_copies"], x["window_covered_bytes"]), (2, 16))
                self.assertEqual(len(x["instruction_slices"]), 3)
        b = blocks([(IP, 0xa000, DATA), (IP + 15, 0xb000, b"!")])
        self.check(b, "conflicting_saved_bytes", offline=True)

    def test_missing_bytes_and_file_aliases(self):
        self.check(FAULT["dump"](), "no_block_directory")
        self.check(blocks([(IP + 16, 0xa000, DATA)]), "window_not_saved")
        b = blocks([(IP, 0xa000, DATA[:7]), (IP + 8, 0xb000, DATA[8:])])
        x = self.check(b, "incomplete_saved_bytes")
        self.assertEqual(x["window_covered_bytes"], 15)
        b = blocks([(IP, 0xa000, DATA), (IP + 2, 0xa002, DATA[2:])])
        self.check(b, "aliased_block_storage")

    def test_no_upgrade_when_debugger_does_not_read_the_bytes(self):
        x = self.check(blocks([(IP, 0xa000, DATA)], fields=0), "debugger_read_incomplete")
        self.assertEqual(x["saved_window_sha256"], digest(DATA))
        self.assertLess(x["window_bytes_read"], x["window_requested_bytes"])
        self.assertNotIn("debugger_window_sha256", x)

    def test_clip_at_module_boundary(self):
        last = FAULT["IMAGE"] + 0x3fff
        # 0x50 uses 2 for a write on this build. A byte match cannot turn unknown access into success.
        for code, operation, result in ((0xa, 1, 0), (0xd1, 1, 0), (0x50, 2, 0), (0x50, 1, 1)):
            b = blocks([(last, 0xa000, DATA)], FAULT["dump"](code, operation, instruction=last))
            x = self.check(b, "matched", expected=result)
            self.assertEqual(x["window_requested_bytes"], 1)
            self.assertEqual(x["saved_window_sha256"], digest(DATA[:1]))

    def test_exception_and_saved_top_are_separate(self):
        site = EXCEPTION["AT"]
        entries = [(site, 0xa000, DATA), (FAULT["IP"], 0xb000, DATA[::-1])]
        x = self.check(blocks(entries, EXCEPTION["fixture"]()), "matched", "--exception-context", offline=True)
        self.assertEqual((x["instruction_window_role"], x["saved_window_sha256"]), ("exception_ip", digest(DATA)))
        b = blocks(entries, EXCEPTION["fixture"](ip=site + 1))
        self.check(b, "location_unavailable", "--exception-context", expected=1)
        b = blocks(entries, DRIVER["driver"](attrs=0x1008))
        x = self.check(b, "matched", "--whea-driver", offline=True)
        self.assertEqual((x["instruction_window_role"], x["saved_window_sha256"]),
                         ("saved_stack_top", digest(DATA[::-1])))

    def test_unqualified_stop_cannot_supply_a_window(self):
        entries = [(IP, 0xa000, DATA)]
        for b in (FAULT["dump"](0x124), FAULT["dump"](attributes=0x1008),
                  FAULT["dump"](instruction=FAULT["KERNEL"] + 0x4000)):
            self.check(blocks(entries, b), "location_unavailable", expected=1)

    def test_directory_and_range_aliases(self):
        at = FAULT["IP"]
        for offset, fmt, value, reason in (
                (0x6038, "Q", at + 8, "ambiguous_window_range"),  # second module begins inside the window
                (0x2048, "Q", at + 8, "stack_alias"),
                (0x2060, "Q", at, "invalid_block_directory"),
                (TABLE + 8, "I", TABLE, "invalid_block_extent"),
                (TABLE + 8, "I", 0x20000 - 16, "invalid_block_extent")):  # covers the trailer
            with self.subTest(reason=reason, value=value):
                b = blocks([(at, 0xa000, DATA)], FAULT["dump"](instruction=at))
                struct.pack_into("<" + fmt, b, offset, value)
                self.check(b, reason)

    def test_table_limit_includes_unrelated_blocks(self):
        for n, status in ((1024, "matched"), (1025, "block_limit")):
            entries = [(IP, 0xe000, DATA)] + [(IP + 16 + i, 0xe010 + i, b"G") for i in range(n - 1)]
            x = self.check(blocks(entries), status)
            self.assertEqual(x["window_block_count"], n)

    def test_bounds_do_not_select_a_subset(self):
        entries = [(IP, 0xa000 + i * 32, DATA) for i in range(33)]
        x = self.check(blocks(entries[:32]), "matched")
        self.assertEqual(x["window_full_copies"], 32)
        x = self.check(blocks(entries), "slice_limit")
        self.assertEqual(x["instruction_slices"], [])
        b = blocks([(IP, 0xa000, DATA)])
        struct.pack_into("<I", b, 0x203c, TABLE - 0x7000 + 1)
        self.check(b, "invalid_block_directory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--kd", type=Path, required=True)
    args = parser.parse_args()
    EXE, KD = args.exe.resolve(strict=True), args.kd.resolve(strict=True)
    unittest.main(argv=["test-crash-window"], verbosity=2)
