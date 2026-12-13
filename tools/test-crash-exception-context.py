"""Exercise stop-linked AMD64 exception contexts with known dump bytes and the Windows SDK debugger."""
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
T = runpy.run_path(str(HERE/"test-crash-diagnosis.py"))
BASE = T["SP"]
AT = T["KERNEL"]+0xb00
STACK = BASE+0x80
CTX = BASE+0x200
REC = BASE+0x700
CODE = 0xc0000094


def fixture(stop=0x7e, *, status=CODE, ip=AT, sp=STACK, flags=0x100003, context=CTX, record=REC, frames=3,
            attrs=0, reported=AT, captured=0x800):
    b = T["triage"](code=stop, attributes=attrs)
    args = (status, reported, context, 0) if stop == 0x3b else (status, reported, record, context)
    struct.pack_into("<4Q", b, 0x40, *args)
    struct.pack_into("<I", b, 0x202c, captured)
    # The saved and exception stacks use distinct, known regions of the same captured block.
    for i in range(frames-1):
        struct.pack_into("<Q", b, 0x5080+8*i, T["DRIVER"]+0x600+i*16)
    c = 0x5200
    struct.pack_into("<I", b, c+0x30, flags)
    struct.pack_into("<HHHHHHI", b, c+0x38, 0x10, 0, 0, 0, 0, 0x18, 0x202)
    struct.pack_into("<Q", b, c+0x98, sp)
    struct.pack_into("<Q", b, c+0xf8, ip)
    struct.pack_into("<IIQQII", b, 0x5700, status & 0xffffffff, 0, 0, reported, 0, 0)
    return b


def digest(data):
    return hashlib.sha256(data).hexdigest()


class ExceptionTrace(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn exception ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root/"generated \u0394.dmp"

    def invoke(self, raw, expected=0, flags=("--exception-context",), pin=None):
        self.path.write_bytes(raw)
        args = [EXE, "--crash-diagnose", self.path, "--sha256", pin or digest(raw), *flags]
        attempt = subprocess.run(args, capture_output=True, timeout=60)
        self.assertEqual(attempt.returncode, expected, (attempt.stderr[:200], attempt.stdout[-1200:]))
        self.assertEqual(self.path.read_bytes(), raw)
        if expected == 2:
            self.assertFalse(attempt.stdout)
            self.assertIn(b"--exception-context", attempt.stderr)
            return None
        self.assertFalse(attempt.stderr)
        doc = json.loads(attempt.stdout)
        self.assertEqual(doc["schema"], "kn.crash_diagnosis.v8")
        if "dump_sha256" not in doc:
            self.assertEqual(expected, 1)
            self.assertNotIn("exception_context", doc)
            return doc
        self.assertEqual(doc["dump_sha256"], digest(raw))
        self.assertFalse(doc["source_authenticated"])
        self.assertNotIn("fault_site", doc)
        site = doc["exception_context"]
        selected = doc["dbgeng"]["selected_context"] or {}
        control = (site["details"] or {}).get("exception_control")
        if control and control["ip"] and control["sp"]:
            comparable = [selected[k] == control[k] for k in ("ip", "sp") if selected.get(k) is not None]
            expected_match = False if False in comparable else True if len(comparable) == 2 else None
            self.assertIs(site["details"]["exception_matches_selected"], expected_match)
        self.assertIs(site["complete"], expected == 0)
        self.assertFalse(site["code_bytes_verified"])
        self.assertIsNone(site["first_writer"])
        self.assertIsNone(site["allocation_history"])
        assessment = doc["assessment"]
        self.assertFalse(assessment["host_crash_verified"])
        self.assertIsNone(assessment["attributed_cause"])
        self.assertEqual(assessment["unwind_quality"], "unverified")
        self.assertEqual(assessment["hypotheses"][-1]["state"], "unresolved")
        self.assertEqual(assessment["hypotheses"][1]["candidate"], "exception_context_at_reported_instruction")
        for item in assessment["hypotheses"]:
            for pointer in item["support"] + item["contrary"]:
                node = doc
                for key in pointer[1:].split("/"):
                    node = node[int(key) if isinstance(node, list) else key]
                self.assertIsNotNone(node)
        return doc

    def receipt(self, raw, row, address, parameter, length, full=True):
        self.assertEqual((row["stop_parameter"], row["address"], row["required_bytes"]), (parameter, hex(address), length))
        captured = row["captured_bytes"]
        self.assertLessEqual(len(row["reads"]), 2)
        prefix = 0
        for call in row["reads"]:
            self.assertEqual(call["exception_read_offset"], prefix)
            self.assertLessEqual(call["requested"], 4096 - (address+prefix) % 4096)
            self.assertLessEqual(call["returned"], call["requested"])
            if call["hr"] == "0x0":
                prefix += call["returned"]
        self.assertEqual(prefix, captured)
        self.assertEqual(full, captured == length)
        start = struct.unpack_from("<I", raw, 0x2028)[0] + address - struct.unpack_from("<Q", raw, 0x2048)[0]
        self.assertEqual(row["exception_prefix_sha256"], digest(raw[start:start+captured]) if captured else None)

    def test_three_stop_layouts(self):
        for stop in (0x3b, 0x7e, 0x1000007e):
            with self.subTest(stop=stop):
                data = fixture(stop)
                doc = self.invoke(data)
                self.assertEqual(doc, self.invoke(data, pin=digest(data).upper()))
                site = doc["exception_context"]
                self.assertEqual(site["status"], "located")
                d = site["details"]
                self.assertEqual(d["effective_processor_hr"], "0x0")
                self.assertEqual(d["effective_processor"], "0x8664")
                self.assertEqual(d["instruction"]["stop_parameter"], 2)
                self.assertEqual(d["instruction"]["triage_entry_offset"], 0x6000)
                self.receipt(data, d["context_record_read"], CTX, 3 if stop == 0x3b else 4, 1232)
                if stop == 0x3b:
                    self.assertIsNone(d["exception_record_read"])
                    self.assertIsNone(d["exception_record"])
                else:
                    self.receipt(data, d["exception_record_read"], REC, 3, 152)
                    self.assertTrue(d["exception_record"]["matches_stop_exception"])
                self.assertEqual(d["exception_control"]["ip"], hex(AT))
                self.assertEqual(d["exception_control"]["sp"], hex(STACK))
                self.assertFalse(d["exception_matches_saved"])
                self.assertTrue(d["first_matches_exception"])
                self.assertEqual(doc["dbgeng"]["frames"][0]["ip"], hex(T["IP"]))
                self.assertEqual(doc["assessment"]["hypotheses"][1]["state"], "reported_instruction_matches_exception_top")
                self.assertEqual(len(d["exception_frames"]), 3)
                prefix = 0
                for i, frame in enumerate(d["exception_frames"]):
                    want = AT if not i else struct.unpack_from("<Q", data, 0x5080+8*(i-1))[0]
                    self.assertEqual((frame["ip"], frame["sp"]), (hex(want), hex(STACK+8*i)))
                    self.assertEqual(frame["return"], hex(struct.unpack_from("<Q", data, 0x5080+8*i)[0]))
                    self.assertEqual(frame["saved_frame_indices"], [])
                    self.assertIs(frame["previous_return_matches"], True if i else None)
                    self.assertIs(frame["stack_pointer_advanced"], True if i else None)
                    self.assertFalse(frame["unwind_verified"])
                    location = frame["frame_location"]
                    self.assertEqual(location["triage_entry_offset"], 0x6090 if i else 0x6000)
                    self.assertEqual(location["address"], hex(want))
                    self.assertIsNone(location["stop_parameter"])
                    if frame["reconstructed_control_matches"] and prefix == i:
                        prefix += 1
                self.assertEqual(d["consistent_frame_prefix"], prefix)

    def test_context_agrees_with_saved_or_shares_only_ip(self):
        for sp in (BASE, STACK):
            d = self.invoke(fixture(ip=T["IP"], reported=T["IP"], sp=sp))["exception_context"]["details"]
            self.assertIs(d["exception_matches_saved"], sp == BASE)
            self.assertEqual(d["exception_frames"][0]["saved_frame_indices"], [0] if sp == BASE else [])
        missing = fixture()
        struct.pack_into("<I", missing, 0x348+0x30, 0)
        d = self.invoke(missing)["exception_context"]["details"]
        self.assertIsNone(d["exception_matches_saved"])
        self.assertEqual(d["exception_control"]["ip"], hex(AT))

    def test_conflicts_and_chained_pointers(self):
        for offset, fmt, value, key in ((0x5700, "I", 0x80000003, "exception_record"),
                                        (0x5710, "Q", AT+1, "exception_record"),
                                        (0x5718, "I", 16, "exception_record"),
                                        (0x52f8, "Q", AT+1, "exception_control")):
            with self.subTest(field=key, offset=offset):
                b = fixture()
                struct.pack_into("<"+fmt, b, offset, value)
                d = self.invoke(b, 1)
                site = d["exception_context"]
                self.assertEqual(site["status"], "conflicting_exception_evidence")
                self.assertIsNone(site["details"]["context_stack_hr"])
                self.assertIsNone(site["details"]["exception_frames"])
                self.assertIn("/exception_context/details/"+key, d["assessment"]["hypotheses"][1]["contrary"])
        b = fixture(status=0xffffffff00000000 | CODE)
        struct.pack_into("<Q", b, 0x5708, REC)
        struct.pack_into("<I", b, 0x5718, 1)
        struct.pack_into("<Q", b, 0x5720, BASE+0x40)
        report = self.invoke(b)
        details = report["exception_context"]["details"]
        self.receipt(b, details["exception_record_read"], REC, 3, 152)
        self.assertNotIn(hex(BASE+0x40), json.dumps(report))
        self.assertEqual(details["exception_record"]["record_exception_code"], hex(CODE))

    def test_partial_control_and_short_record(self):
        for size, missing in ((0x2b0, "context_incomplete"), (0x6cf, "context_incomplete"),
                              (0x700, "exception_record_incomplete"), (0x797, "exception_record_incomplete")):
            with self.subTest(captured=size):
                b = fixture(captured=size)
                site = self.invoke(b, 1)["exception_context"]
                self.assertEqual(site["status"], missing)
                d = site["details"]
                self.receipt(b, d["context_record_read"], CTX, 4, 1232, size >= 0x6d0)
                self.receipt(b, d["exception_record_read"], REC, 3, 152, False)
                self.assertIsNone(d["exception_record"])
                self.assertIsNone(d["exception_frames"])
                if size < 0x6d0:
                    self.assertIsNone(d["exception_control"])
                else:
                    self.assertTrue(d["exception_control"]["matches_stop_instruction"])
        self.invoke(fixture(captured=0x798))

    def test_page_split_and_ambiguous_modules(self):
        # Move the complete captured block to put the context across a page boundary.
        delta = 0x500
        b = fixture(context=CTX+delta, record=REC+delta, sp=STACK+delta)
        for offset in (0x2048, 0x348+0x98):
            struct.pack_into("<Q", b, offset, BASE+delta)
        d = self.invoke(b)["exception_context"]["details"]
        self.assertEqual(len(d["context_record_read"]["reads"]), 2)
        self.receipt(b, d["context_record_read"], CTX+delta, 4, 1232)
        self.receipt(b, d["exception_record_read"], REC+delta, 3, 152)
        # Simultaneous image hits with a distinct recorded context must not select the first image.
        b = fixture(ip=T["IP"], reported=T["IP"])
        struct.pack_into("<Q", b, 0x6038, T["DRIVER"]+0x100)
        d = self.invoke(b, 1)["exception_context"]["details"]
        self.assertTrue(d["first_matches_exception"])
        self.assertEqual(d["instruction"]["range_state"], "ambiguous_ranges")
        self.assertEqual(d["consistent_frame_prefix"], 0)
        self.assertIsNone(d["exception_frames"][0]["frame_location"]["module_query"])
        b = fixture()
        struct.pack_into("<Q", b, 0x6038, T["DRIVER"])
        self.assertEqual(self.invoke(b, 1)["exception_context"]["status"], "incomplete_module_list")

    def test_missing_middle_frame_location(self):
        b = fixture()
        struct.pack_into("<Q", b, 0x5080, T["DRIVER"]-8)
        d = self.invoke(b)["exception_context"]["details"]
        frames = d["exception_frames"]
        self.assertEqual([f["frame_location"]["range_state"] for f in frames],
                         ["located", "outside_reported_ranges", "located"])
        self.assertIsNone(frames[1]["frame_location"]["module_query"])
        self.assertEqual(d["consistent_frame_prefix"], int(frames[0]["reconstructed_control_matches"] is True))

    def test_short_second_page(self):
        for delta, size, key, length, at, param in ((0x500, 0x6cf, "context", 1232, CTX, 4),
                                                  (0xf0, 0x797, "exception", 152, REC, 3)):
            with self.subTest(record=key):
                b = fixture(context=CTX+delta, record=REC+delta, sp=STACK+delta, captured=size)
                for offset in (0x2048, 0x348+0x98):
                    struct.pack_into("<Q", b, offset, BASE+delta)
                d = self.invoke(b, 1)["exception_context"]["details"]
                receipt = d[key+"_record_read"]
                self.assertEqual(len(receipt["reads"]), 2)
                self.assertEqual(receipt["captured_bytes"], length-1)
                self.receipt(b, receipt, at+delta, param, length, False)
                self.assertIsNone(d["exception_control" if key == "context" else "exception_record"])
                self.assertIsNone(d["context_stack_hr"])
                self.assertIsNone(d["consistent_frame_prefix"])

    def test_excluded_and_unusable_inputs(self):
        for b in (fixture(stop=0x124), fixture(stop=0xd1), fixture(stop=0)):
            site = self.invoke(b, 1)["exception_context"]
            self.assertEqual(site["status"], "different_stop_code")
            self.assertIsNone(site["details"])
        for flag in (0x10, 0x20, 0x80000000):
            site = self.invoke(fixture(attrs=flag), 1)["exception_context"]
            self.assertEqual(site["status"], "unqualified_dump_attributes")
            self.assertIsNone(site["details"])
        for b in (fixture(flags=0), fixture(flags=0x100001), fixture(flags=0x200003), fixture(sp=0)):
            site = self.invoke(b, 1)["exception_context"]
            self.assertEqual(site["status"], "unqualified_context")
            self.assertIsNone(site["details"]["context_stack_hr"])
        reserved = fixture(stop=0x3b)
        struct.pack_into("<Q", reserved, 0x58, 1)
        for b, reason in ((fixture(status=0), "unqualified_exception_parameters"),
                          (fixture(status=0x100000000 | CODE), "unqualified_exception_parameters"),
                          (fixture(reported=0), "unqualified_exception_parameters"),
                          (reserved, "unqualified_exception_parameters"),
                          (fixture(record=CTX+16), "overlapping_records"),
                          (fixture(context=REC+16), "overlapping_records"),
                          (fixture(record=0), "record_address_unavailable"),
                          (fixture(context=0x10000), "record_address_unavailable"),
                          (fixture(context=(1 << 64)-512), "record_address_unavailable")):
            site = self.invoke(b, 1)["exception_context"]
            self.assertEqual(site["status"], reason)
            for key in ("exception_data_hr", "effective_processor_hr", "effective_processor",
                        "exception_record_read", "context_record_read", "context_stack_hr"):
                self.assertIsNone(site["details"][key])
        self.assertEqual(self.invoke(fixture(), 1, pin="0"*64)["status"], "digest_mismatch")
        self.assertEqual(self.invoke(bytes(8192), 1)["status"], "unsupported_header")

    def test_limit_and_optional_channels(self):
        d = self.invoke(fixture(frames=40))["exception_context"]["details"]
        self.assertTrue(d["exception_limit_reached"])
        self.assertEqual(len(d["exception_frames"]), 32)
        flags = ["--exception-context", "--reboot-log", self.root/"absent.evtx", "--log-sha256", "0"*64, "--record-id", "5"]
        for key, more in (("reboot_event", []), ("reboot_timeline", ["--compare-time"]),
                          ("clock_history", ["--clock-history-from", "1"]), ("boot_window", ["--boot-window"])):
            flags.extend(more)
            doc = self.invoke(fixture(), flags=flags)
            self.assertIn(key, doc)
            self.assertEqual(doc["exception_context"]["status"], "located")
        for other in ("--fault-site", "--exception-context", "--whea", "--compare-time"):
            self.invoke(fixture(), 2, ["--exception-context", other])
            self.invoke(fixture(), 2, [other, "--exception-context"])
        self.assertIn(b"--exception-context", subprocess.run([EXE, "--help"], capture_output=True, timeout=30).stdout)

    def test_independent_context_and_frames(self):
        empty = self.root/"empty"
        empty.mkdir()
        env = dict(os.environ, _NT_SYMBOL_PATH=str(empty), _NT_EXECUTABLE_IMAGE_PATH=str(empty))
        for stop in (0x3b, 0x7e, 0x1000007e):
            with self.subTest(stop=stop):
                raw = fixture(stop)
                details = self.invoke(raw)["exception_context"]["details"]
                cmd = f".bugcheck;.writemem context-{stop}.bin {CTX:x} L4d0;"
                if stop != 0x3b:
                    cmd += f".writemem exception-{stop}.bin {REC:x} L98;"
                cmd += f".cxr {CTX:x};k 4;q"
                c = subprocess.run([KD, "-sins", "-noshell", "-y", empty, "-i", empty, "-z", self.path,
                                    "-c", cmd], cwd=self.root, env=env, capture_output=True, timeout=60)
                self.assertEqual(c.returncode, 0)
                out = (c.stdout+c.stderr).decode(errors="replace").replace(chr(96), "")
                self.assertEqual(int(re.search(r"(?im)^Bugcheck code ([0-9a-f]+)", out).group(1), 16), stop)
                self.assertRegex(out, rf"(?i)rip={AT:x}\s+rsp={STACK:x}")
                for key, at, size in (("context", 0x5200, 1232), ("exception", 0x5700, 152)):
                    if key == "exception" and stop == 0x3b:
                        continue
                    data = (self.root/f"{key}-{stop}.bin").read_bytes()
                    self.assertEqual(data, raw[at:at+size])
                    self.assertEqual(digest(data), details[key+"_record_read"]["exception_prefix_sha256"])
                lines = re.findall(r"(?im)^([0-9a-f]{2})\s+([0-9a-f]{16})\s+([0-9a-f]{16})\b", out)
                actual = [(i, int(row["sp"], 16), int(row["return"], 16)) for i, row in enumerate(details["exception_frames"])]
                self.assertEqual(actual, [(int(i, 16), int(sp, 16), int(ret, 16)) for i, sp, ret in lines])
                self.assertEqual(raw, self.path.read_bytes())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--kd", type=Path, required=True, help="Windows SDK x64 kd.exe")
    args = parser.parse_args()
    EXE, KD = args.exe.resolve(strict=True), args.kd.resolve(strict=True)
    unittest.main(argv=["test-crash-exception-context"], verbosity=2)
