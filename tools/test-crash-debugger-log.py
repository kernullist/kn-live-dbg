"""Exercise pinned SDK debugger logs with generated small dumps and a local signed kernel."""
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

from crash_debugger_log import clock_matches, compare_rows, parse
from crash_image_reference import ReferenceImage, Unavailable
from windows_pe_trust import verify_reference


HERE = Path(__file__).resolve().parent
IMAGE = runpy.run_path(str(HERE/"test-crash-image.py"))
REG = runpy.run_path(str(HERE/"test-crash-registers.py"))["fixture"].__globals__


def digest(b):
    return hashlib.sha256(b).hexdigest()


def fixture(mode="fault", *, boundary=False):
    if boundary:
        rva = IMAGE["fixed_function"](KERNEL, REG["OPT"])[0]
    else:
        rva = REG["RVAS"]["push_v2"]
    b, stack, _, sp = REG["fixture"](rva, mode)
    struct.pack_into("<Q", b, 0xfa8, 133846884127200000)
    struct.pack_into("<Q", b, 0x1030, 2262345612)
    if not boundary:
        struct.pack_into("<Q", b, stack+88, REG["BASE"]+REG["RVAS"]["rbp_v2"])
        struct.pack_into("<Q", b, stack+80, sp+96+32)
    return b


def read_table(data, b):
    sp, = struct.unpack_from("<Q", b, 0x3e0)
    ip, = struct.unpack_from("<Q", b, 0x440)
    return parse(data, b, REG["BASE"], "fault", ip, sp)


def line(data, start):
    value, = [v for v in data.splitlines() if v.startswith(start)]
    return value


class DebuggerLogs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="kn-sdk-log-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.empty, cls.images = cls.root/"empty", cls.root/"images"
        cls.empty.mkdir()
        cls.images.mkdir()
        for name in ("ntoskrnl.exe", "ntkrnlmp.exe"):
            target = cls.images/name
            target.write_bytes(KERNEL)
            if digest(target.read_bytes()) != KERNEL_PIN:
                raise ValueError("wrong image copy")
        cls.dump = cls.root/"fixture.dmp"
        cls.simple = fixture(boundary=True)
        cls.basic = cls.kd(cls.simple)

    @classmethod
    def kd(cls, b, mode="fault", *, images=True, command="k 21", registers=True):
        # Only generated fixtures enter the SDK. No command is taken from the output.
        cls.dump.write_bytes(b)
        cmd = ".bugcheck; "
        if mode == "exception":
            cmd += ".cxr %016x; " % struct.unpack_from("<Q", b, 0x58)[0]
        if registers:
            cmd += "r rip; r rsp; "
        cmd += command+"; q"
        env = {k: v for k, v in os.environ.items() if not k.startswith(("_NT_", "DBGHELP", "_DBG"))}
        result = subprocess.run([CONFIG.kd, "-sins", "-noshell", "-y", cls.empty, "-i",
                                 cls.images if images else cls.empty, "-z", cls.dump, "-c", cmd],
                                cwd=cls.root, env=env, capture_output=True, timeout=60, check=True)
        if cls.dump.read_bytes() != b:
            raise ValueError("dump changed")
        return result.stdout

    def command(self, b, mode="fault"):
        self.dump.write_bytes(b)
        return [sys.executable, "-E", "-s", "-B", "-X", "utf8", HERE/"compare-crash-image.py",
                "--unwind-modules", "--mode", mode, "--exe", CONFIG.exe, "--exe-sha256", EXE_PIN,
                "--dump", self.dump, "--dump-sha256", digest(b), "--image", CONFIG.image,
                "--image-sha256", KERNEL_PIN, "--signer-sha256", CONFIG.signer_sha256]

    def check(self, b, logs, mode="fault", status="unresolved"):
        cmd = self.command(b, mode)
        files = []
        for i, data in enumerate(logs):
            path = self.root/f"private evidence {i}.txt"
            path.write_bytes(data)
            files.append(path)
            cmd.extend(["--debugger-log", path, digest(data)])
        result = subprocess.run(cmd, capture_output=True, timeout=120)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(self.dump.read_bytes(), b)
        self.assertNotIn(str(self.root).encode(), result.stdout)
        self.assertNotIn(b"private evidence", result.stdout)
        self.assertNotIn(b"private_fixture_label", result.stdout)
        d = json.loads(result.stdout)
        self.assertEqual(d["schema"], "kn.crash_image.v4")
        self.assertEqual(d["status"], status)
        self.assertEqual(result.returncode, int(status != "unwind_prefix_agrees"))
        self.assertFalse(d["instruction_execution_verified"] or d["loaded_image_identity_verified"] or
                         d["source_authenticated"] or d["reference_unwind"]["unwind_verified"])
        self.assertIsNone(d["attributed_cause"])
        rows = d["debugger_log_comparisons"]
        self.assertEqual(len(rows), len(logs))
        for i, (row, data, path) in enumerate(zip(rows, logs, files)):
            self.assertEqual(path.read_bytes(), data)
            self.assertEqual(row["debugger_input_role"], f"debugger_log_{i}")
            self.assertEqual(d["crash_input_pins"][row["debugger_input_role"]], digest(data))
            self.assertFalse(row["debugger_provenance_verified"])
            for n, item in enumerate(row.get("debugger_row_receipts", [])):
                pos, size = item["debugger_row_offset"], item["debugger_row_bytes"]
                raw = data[pos:pos+size]
                self.assertEqual(digest(raw), item["debugger_row_sha256"])
                self.assertEqual(int(raw.strip().split()[0], 16), n)
                self.assertTrue(raw.endswith(b"\n"))
        for bucket in ("support", "contrary", "missing"):
            for link in d["debugger_log_assessment"][bucket]:
                value = d
                for key in link.split("/")[1:]:
                    value = value[int(key)] if isinstance(value, list) else value[key]
                self.assertIsNotNone(value)
        return d

    def test_sdk_both_paths(self):
        for mode in ("top", "exception", "fault"):
            with self.subTest(mode=mode):
                b = fixture(mode)
                full = self.kd(b, mode)
                empty = self.kd(b, mode, images=False, command="kv 21")
                d = self.check(b, [full, empty], mode, "unwind_conflict")
                self.assertEqual(d["primary_unwind_status"], "unwind_conflict")
                left, right = d["debugger_log_comparisons"]
                self.assertEqual(left["debugger_vs_projection"]["status"], "agrees_through_zero")
                self.assertEqual(left["debugger_vs_reader"]["status"], "conflict")
                self.assertEqual(right["debugger_vs_reader"]["status"], "agrees_through_zero")
                self.assertEqual(right["debugger_vs_projection"]["status"], "conflict")
                self.assertTrue(left["debugger_registers_checked"] and right["debugger_registers_checked"])
                self.assertEqual([len(d["debugger_log_assessment"][key])
                                  for key in ("support", "contrary", "missing")], [1, 1, 0])

    def test_switched_stack_positions(self):
        # Use a generated log header, with explicit expected rows independent of KD's unwind support.
        for back in (False, True):
            b, _, sp, _, other = REG["switched"]("plain", back=back)
            struct.pack_into("<Q", b, 0xfa8, 133846884127200000)
            struct.pack_into("<Q", b, 0x1030, 2262345612)
            data = self.kd(b)
            start, end = data.index(line(data, b"00 ")), data.index(b"quit:")
            rows = [(sp, REG["BASE"]+REG["RVAS"]["push_v2"]), (other, REG["OTHER"]+128), (other+96, 0)]
            body = b"".join(b"%02x %016x %016x control\r\n" % (i, a, v) for i, (a, v) in enumerate(rows))
            good = data[:start]+body+data[end:]
            bad = data[:start]+body.replace(b"%016x" % other, b"%016x" % (other+8))+data[end:]
            d = self.check(b, [good, bad], status="unwind_conflict")
            a, b = [r["debugger_vs_projection"] for r in d["debugger_log_comparisons"]]
            self.assertEqual((a["status"], a["debugger_matching_transitions"]), ("prefix_agrees", 2))
            self.assertFalse(b["debugger_checked_rows"][0]["debugger_next_sp_equal"])

    def test_boundary_and_no_registers(self):
        d = self.check(self.simple, [self.basic], status="unwind_prefix_agrees")
        item, = d["debugger_log_comparisons"]
        self.assertEqual(item["debugger_vs_projection"]["status"], "prefix_agrees")
        self.assertEqual(item["debugger_vs_projection"]["debugger_matching_transitions"], 1)
        self.assertEqual(item["debugger_vs_reader"]["status"], "agrees_through_zero")
        weak = self.kd(self.simple, registers=False)
        short = self.kd(self.simple, command="k 1")
        d = self.check(self.simple, [self.basic, weak, short])
        self.assertEqual(d["reason"], "debugger_log_requirements_unmet")
        self.assertEqual(d["primary_unwind_status"], "unwind_prefix_agrees")
        _, a, b = d["debugger_log_comparisons"]
        self.assertFalse(a["debugger_registers_checked"])
        self.assertEqual(b["debugger_vs_projection"]["status"], "incomplete")

    def test_conflicts_and_caller_labels(self):
        first, last = line(self.basic, b"00 "), line(self.basic, b"01 ")
        label = self.basic.replace(first, b" ".join(first.split()[:3])+b" private_fixture_label")
        self.check(self.simple, [label], status="unwind_prefix_agrees")
        changed = self.basic.replace(first, first.replace(first.split()[2], b"1"*16))
        moved = self.basic.replace(last, last.replace(last.split()[1], b"2"*16))
        d = self.check(self.simple, [changed, moved])
        a, b = [r["debugger_vs_projection"] for r in d["debugger_log_comparisons"]]
        self.assertFalse(a["debugger_checked_rows"][0]["debugger_return_equal"])
        self.assertFalse(b["debugger_checked_rows"][0]["debugger_next_sp_equal"])
        self.assertEqual((a["debugger_matching_rows"], b["debugger_matching_rows"]), (0, 1))
        self.assertEqual(d["debugger_log_assessment"]["support"], [])

    def test_ambiguous_and_malformed(self):
        data = self.basic
        args, rip, last = (line(data, s) for s in (b"Arguments ", b"rip=", b"01 "))
        cases = [data.replace(args, args+b"\r\nArguments "+b" ".join([b"0"*16]*4)),
                 data.replace(rip, rip+b"\r\n"+rip+b" rip="+b"f"*16),
                 data.replace(b"quit:", b"quit:\r\n"+last),
                 data.replace(last, b"0f "+last[3:])]
        d = self.check(self.simple, cases)
        self.assertEqual([r["reason"] for r in d["debugger_log_comparisons"]],
                         ["ambiguous_debugger_log", "debugger_context_mismatch", "ambiguous_debugger_table",
                          "invalid_debugger_ordinal"])
        for bad in (data+data, data[:-1], b"\0"+data, b"x"*16385+b"\n"+data, data.replace(last, b"01 ?"),
                    data.replace(b"k 21;", b".thread 1; k 21;"), data.replace(b"k 21;", b"k ff;"),
                    data.replace(b"AMD64", b"ARM64"), data.replace(rip, b"rip="+b"f"*16)):
            with self.assertRaises(Unavailable):
                read_table(bad, self.simple)

    def test_mismatched_evidence(self):
        for at, reason in ((0x38, "debugger_stop_mismatch"), (0x48, "debugger_stop_mismatch"),
                           (0xfa8, "debugger_clock_mismatch"), (0x1030, "debugger_clock_mismatch")):
            b = bytearray(self.simple)
            b[at+2] ^= 1
            with self.assertRaisesRegex(Unavailable, reason):
                read_table(self.basic, b)
        b = fixture("exception")
        wrong = self.kd(b)
        valid = self.kd(b, "exception")
        cxr = b".cxr %016x" % struct.unpack_from("<Q", b, 0x58)[0]
        d = self.check(b, [wrong, valid.replace(cxr, b".cxr "+b"f"*16)], "exception", "unwind_conflict")
        self.assertEqual([v.get("reason") for v in d["debugger_log_comparisons"]], ["debugger_context_mismatch"]*2)

    def test_pins_aliases_and_limits(self):
        cmd = self.command(self.simple)
        path = self.root/"private evidence.txt"
        path.write_bytes(self.basic)
        flag = ["--debugger-log", path, digest(self.basic)]
        for args in (cmd+flag*2, cmd+flag[:-1], [v for v in cmd if v != "--unwind-modules"]+flag,
                     cmd+sum((["--debugger-log", path, str(n)*64] for n in range(5)), [])):
            result = subprocess.run(args, capture_output=True, timeout=60)
            self.assertEqual((result.returncode, result.stdout), (2, b""))
            self.assertNotIn(b"private evidence", result.stderr)
        for target, reason in ((path, "debugger_log_0_pin_mismatch"), (self.dump, "aliased_inputs")):
            result = subprocess.run(cmd+["--debugger-log", target, "0"*64], capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(json.loads(result.stdout)["reason"], reason)
        with path.open("ab") as sink:
            result = subprocess.run(cmd+flag, stdout=sink, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(path.read_bytes(), self.basic)

    def test_clock_and_alignment(self):
        span = b"System Uptime: 0 days 0:03:46.234"
        for text in (b"Sat Feb 22 18:00:12.720 2025 (UTC + 9:00)", b"Sat Feb 22  3:30:12.720 2025 (UTC - 5:30)"):
            self.assertTrue(clock_matches(b"Debug session time: "+text, span, 133846884127200000, 2262345612))
        result = compare_rows([(8, 40), (16, 56), (24, 0)], [(8, 32, 16), (16, 56, 24), (24, 0, None)])
        self.assertEqual(result["status"], "conflict")
        self.assertEqual(len(result["debugger_checked_rows"]), 1)
        self.assertEqual(result["debugger_uncompared_rows"], 2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "image", "kd"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--signer-sha256", required=True)
    CONFIG = parser.parse_args()
    CONFIG.kd = CONFIG.kd.resolve(strict=True)
    KERNEL = CONFIG.image.read_bytes()
    KERNEL_PIN, EXE_PIN = digest(KERNEL), digest(CONFIG.exe.read_bytes())
    policy = dict(kind="embedded", revocation="cached_chain", signer_certificate_sha256=CONFIG.signer_sha256)
    if verify_reference(CONFIG.image, KERNEL_PIN, 128 << 20, None, policy)["status"] != "verified":
        raise ValueError("unverified test kernel")
    image = ReferenceImage(KERNEL)
    REG.update(IMAGE=image, KERNEL=KERNEL, OPT=struct.unpack_from("<I", KERNEL, 60)[0]+24,
               RVAS=REG["controls"](image), MACHINES=REG["machine_sites"](image))
    unittest.main(argv=[sys.argv[0]], verbosity=2)
