"""Compare AMD64 fault-site evidence with known triage bytes and a separate Windows SDK session."""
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
DATA = runpy.run_path(str(HERE/"test-crash-diagnosis.py"))
IP, IMAGE, KERNEL = (DATA[k] for k in ("IP", "DRIVER", "KERNEL"))
SITE = KERNEL + 0x1200
RANGES = ((IMAGE, 0x4000, "FixtureProvider"), (KERNEL, 0x4000, "nt"))


def dump(code=0xd1, operation=1, instruction=SITE, reference=IMAGE+8, extra=2, **kwargs):
    data = DATA["triage"](code=code, **kwargs)
    args = (reference, operation, instruction, extra) if code == 0x50 else (reference, extra, operation, instruction)
    struct.pack_into("<4Q", data, 0x40, *args)
    return data


class Site(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn site ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root/"owned \u0394.dmp"

    def invoke(self, data, expected=0, flags=("--fault-site",), digest=None):
        self.path.write_bytes(data)
        pin = hashlib.sha256(data).hexdigest()
        attempt = subprocess.run([EXE, "--crash-diagnose", self.path, "--sha256", digest or pin, *flags],
                                 capture_output=True, timeout=45)
        self.assertEqual(attempt.returncode, expected, (attempt.stderr[:160], attempt.stdout[-900:]))
        self.assertEqual(self.path.read_bytes(), data)
        if expected == 2:
            self.assertFalse(attempt.stdout)
            self.assertIn(b"--fault-site", attempt.stderr)
            return None
        self.assertFalse(attempt.stderr)
        doc = json.loads(attempt.stdout)
        self.assertEqual(doc["schema"], "kn.crash_diagnosis.v7")
        if "dump_sha256" not in doc:
            self.assertEqual(expected, 1)
            self.assertNotIn("fault_site", doc)
            return doc
        self.assertEqual(doc["dump_sha256"], pin)
        self.assertFalse(doc["source_authenticated"])
        evidence = doc["fault_site"]
        self.assertIs(evidence["complete"], expected == 0)
        self.assertIsNone(evidence["first_writer"])
        self.assertIsNone(evidence["allocation_history"])
        self.assertFalse(evidence["code_bytes_verified"])
        assessment = doc["assessment"]
        self.assertIsNone(assessment["attributed_cause"])
        self.assertFalse(assessment["host_crash_verified"])
        self.assertEqual(assessment["unwind_quality"], "unverified")
        self.assertEqual(assessment["hypotheses"][-1]["state"], "unresolved")
        for h in assessment["hypotheses"]:
            for pointer in h["support"] + h["contrary"]:
                node = doc
                for part in pointer[1:].split("/"):
                    node = node[int(part) if isinstance(node, list) else part]
                self.assertIsNotNone(node)
        return doc

    def check_address(self, item, address, position):
        self.assertEqual(item["stop_parameter"], position)
        self.assertEqual(item["address"], hex(address))
        modules = [(base, size, name) for base, size, name in RANGES if base <= address < base+size]
        self.assertEqual(item["matching_loaded_ranges"], len(modules))
        if modules:
            base, size, name = modules[0]
            self.assertEqual(item["range_state"], "located")
            self.assertEqual(item["module_offset"], hex(address-base))
            query = item["module_query"]
            self.assertEqual(query["lookup_hr"], "0x0")
            self.assertEqual(query["parameters_hr"], "0x0")
            m = query["range"]
            self.assertEqual((m["base"], m["size"], m["name"]), (hex(base), size, name))
            entry = item["triage_entry_offset"]
            self.assertEqual(entry, 0x6000 if base == KERNEL else 0x6090)
            raw = self.path.read_bytes()
            self.assertEqual(struct.unpack_from("<Q8xI", raw, entry+0x38), (base, size))
        else:
            self.assertEqual(item["range_state"], "outside_reported_ranges")
            self.assertIsNone(item["module_offset"])
            self.assertIsNone(item["module_query"])
            self.assertIsNone(item["triage_entry_offset"])

    def test_instruction_and_reference_in_separate_images(self):
        for stop, encodings in ((0xa, {0: "read", 1: "write", 8: "execute"}),
                                (0xd1, {0: "read", 1: "write", 2: "execute", 8: "execute"}),
                                (0x50, {0: "read", 2: "write", 16: "execute"})):
            for op, access in encodings.items():
                with self.subTest(code=stop, operation=op):
                    data = dump(stop, op)
                    doc = self.invoke(data)
                    site = doc["fault_site"]
                    self.assertEqual(site["status"], "located")
                    d = site["details"]
                    self.assertTrue(d["loaded_list_complete"])
                    self.assertTrue(d["top_range_confirmed"])
                    self.assertEqual(d["triage_directory"], dict(status="matched", table_offset=0x6000,
                                                                 declared_entries=2, entry_stride=0x90))
                    self.assertEqual(d["loaded_count"], 2)
                    self.assertEqual(d["operation_parameter"], 2 if stop == 0x50 else 3)
                    self.assertEqual((d["operation_value"], d["access_kind"]), (hex(op), access))
                    self.assertEqual(d["stop_irql"], None if stop == 0x50 else "0x2")
                    self.assertEqual(d["page_fault_type"], "0x2" if stop == 0x50 else None)
                    if stop == 0x50:
                        self.assertEqual((d["header_build"], d["debugger_build"]), (26100, 26100))
                    self.check_address(d["instruction"], SITE, 3 if stop == 0x50 else 4)
                    self.check_address(d["reference"], IMAGE+8, 1)
                    self.assertFalse(d["same_loaded_range"])
                    self.assertFalse(d["matches_saved_ip"])
                    self.assertEqual(d["matching_frame_indices"], [1])
                    h = doc["assessment"]["hypotheses"][1]
                    self.assertEqual(h["state"], "different_saved_instruction")
                    self.assertTrue(h["contrary"])
                    self.assertFalse(h["support"])

    def test_edges_and_context(self):
        for address in (0, IMAGE-1, IMAGE, IMAGE+0x3fff, IMAGE+0x4000, KERNEL, KERNEL+0x4000, (1 << 64)-1):
            with self.subTest(address=address):
                doc = self.invoke(dump(reference=address, instruction=IP))
                d = doc["fault_site"]["details"]
                self.check_address(d["reference"], address, 1)
                self.assertIs(d["same_loaded_range"], True if IMAGE <= address < IMAGE+0x4000 else
                              False if address == KERNEL else None)
                self.assertEqual(d["matching_frame_indices"], [0])
                self.assertTrue(d["matches_saved_ip"])
                self.assertEqual(doc["assessment"]["hypotheses"][1]["state"], "saved_and_top_agree")
        for addr in (IMAGE, IMAGE+0x3fff, KERNEL, KERNEL+0x3fff):
            d = self.invoke(dump(instruction=addr))["fault_site"]["details"]
            self.check_address(d["instruction"], addr, 4)
            self.assertEqual(d["matching_frame_indices"], [])
        for addr in (0, IMAGE-1, IMAGE+0x4000, KERNEL+0x4000):
            site = self.invoke(dump(instruction=addr), 1)["fault_site"]
            self.assertEqual(site["status"], "instruction_unresolved" if addr else "instruction_unavailable")
            if addr:
                self.check_address(site["details"]["instruction"], addr, 4)
            else:
                self.assertIsNone(site["details"]["instruction"]["address"])
                self.assertIsNone(site["details"]["matching_frame_indices"])
                self.assertIsNone(site["details"]["matches_saved_ip"])

    def test_overlapping_modules_and_filtered_directory(self):
        for reference, instruction, role in ((IMAGE, IP, "instruction"), (IP, IMAGE, "reference")):
            data = dump(reference=reference, instruction=instruction)
            struct.pack_into("<Q", data, 0x6038, IMAGE+0x100)
            doc = self.invoke(data, 1)
            self.assertEqual(doc["fault_site"]["status"], role+"_unresolved")
            self.assertIs(doc["fault_site"]["details"]["top_range_confirmed"], False)
            self.assertEqual(doc["assessment"]["hypotheses"][-2]["state"], "unresolved")
            self.assertTrue(doc["assessment"]["hypotheses"][-2]["contrary"])
            item = doc["fault_site"]["details"][role]
            self.assertEqual((item["range_state"], item["matching_loaded_ranges"]), ("ambiguous_ranges", 2))
            self.assertIsNone(item["module_query"])
            self.assertIsNone(item["triage_entry_offset"])
        for offset, fmt, value in ((0x6038, "<Q", IMAGE), (0x6048, "<I", 0)):
            data = dump(instruction=IP)
            struct.pack_into(fmt, data, offset, value)
            doc = self.invoke(data, 1)
            site = doc["fault_site"]
            self.assertIn(site["status"], ("incomplete_module_list", "instruction_unresolved"))
            self.assertFalse(site["details"]["top_range_confirmed"])
            self.assertEqual(doc["assessment"]["hypotheses"][-2]["state"], "unresolved")
            self.assertIsNone(site["details"]["instruction"]["module_query"])
            self.assertIsNone(site["details"]["same_loaded_range"])
            if site["details"]["loaded_count"] != 2:
                self.assertEqual(site["details"]["triage_directory"]["status"], "loaded_count_mismatch")

    def test_undocumented_operations(self):
        for stop, value in ((0xa, 2), (0xa, 9), (0xd1, 16), (0xd1, 0x100000001), (0x50, 1), (0x50, 10)):
            with self.subTest(code=stop, value=value):
                doc = self.invoke(dump(stop, value), 1)
                self.assertEqual(doc["status"], "matched_stop_data")
                self.assertEqual(doc["fault_site"]["status"], "unknown_operation")
                self.assertIsNone(doc["fault_site"]["details"]["access_kind"])
                self.check_address(doc["fault_site"]["details"]["instruction"], SITE, 3 if stop == 0x50 else 4)

    def test_stop_qualification(self):
        for code in (0, 0x124, 0x9f):
            self.assertEqual(self.invoke(dump(code), 1)["fault_site"]["status"], "different_stop_code")
        for mask in (0x10, 0x20, 0x80000000):
            d = self.invoke(dump(attributes=mask), 1)
            self.assertEqual(d["fault_site"]["status"], "unqualified_dump_attributes")
            self.assertIsNone(d["fault_site"]["details"])
            self.assertNotIn("module_counts", d["dbgeng"]["calls"])
        page = dump()[:8192] + bytes(4096)
        struct.pack_into("<Q", page, 0x10, 4096)
        struct.pack_into("<I4xQQQ", page, 0x88, 1, 1, 1, 1)
        struct.pack_into("<I", page, 0xf98, 1)
        struct.pack_into("<Q", page, 0xfa0, len(page))
        d = self.invoke(page, 1)
        self.assertEqual(d["fault_site"]["status"], "initial_stop_unavailable")
        self.assertIsNone(d["fault_site"]["details"])
        header = dump()
        struct.pack_into("<I", header, 0xf98, 1)
        self.assertEqual(self.invoke(header, 1)["fault_site"]["status"], "stop_data_unavailable")
        self.assertEqual(self.invoke(dump(), 1, digest="0"*64)["status"], "digest_mismatch")
        self.assertEqual(self.invoke(bytes(8192), 1)["status"], "unsupported_header")

    def test_command_and_optional_channels(self):
        help_text = subprocess.run([EXE, "--help"], capture_output=True, timeout=25)
        self.assertIn(b"--fault-site", help_text.stdout)
        for flags in (("--fault-site", "--whea"), ("--whea", "--fault-site"), ("--fault-site", "--fault-site"),
                      ("--fault-site", "--event-xml", "a", "--event-sha256", "0"*64), ("--fault-site", "--compare-time")):
            self.invoke(dump(), 2, flags)
        flags = ["--fault-site", "--reboot-log", self.root/"missing.evtx", "--log-sha256", "0"*64, "--record-id", "5"]
        for key, more in (("reboot_event", []), ("reboot_timeline", ["--compare-time"]),
                          ("clock_history", ["--clock-history-from", "1"]), ("boot_window", ["--boot-window"])):
            flags.extend(more)
            d = self.invoke(dump(), flags=flags)
            self.assertIn(key, d)
            self.assertEqual(d["fault_site"]["status"], "located")
            self.assertIsNone(d["assessment"]["attributed_cause"])

    def test_saved_instruction_outside_observed_stack(self):
        data = dump(instruction=IP+3, frames=48)
        d = self.invoke(data)
        self.assertTrue(d["dbgeng"]["frame_limit_reached"])
        self.assertEqual(d["fault_site"]["details"]["matching_frame_indices"], [])
        data = dump(instruction=IP, ret=IP, frames=4)
        d = self.invoke(data)
        self.assertEqual(d["fault_site"]["details"]["matching_frame_indices"],
                         [i for i, f in enumerate(d["dbgeng"]["frames"]) if int(f["ip"], 16) == IP])
        struct.pack_into("<I", data, 0x348+0x30, 0)
        d = self.invoke(data)
        self.assertIsNone(d["fault_site"]["details"]["matches_saved_ip"])
        self.assertEqual(d["assessment"]["hypotheses"][1]["state"], "unresolved")

    def test_sdk_dump_parameters_and_module_extents(self):
        folder = self.root/"empty"
        folder.mkdir()
        env = dict(os.environ, _NT_SYMBOL_PATH=str(folder), _NT_EXECUTABLE_IMAGE_PATH=str(folder))
        for code, op in ((0xa, 1), (0xd1, 2), (0x50, 16)):
            with self.subTest(code=code):
                data = dump(code, op)
                report = self.invoke(data)
                result = subprocess.run([KD, "-sins", "-noshell", "-y", str(folder), "-i", str(folder),
                                         "-z", self.path, "-c", ".bugcheck;lm;k 4;q"], cwd=folder, env=env,
                                        capture_output=True, timeout=45)
                self.assertEqual(result.returncode, 0)
                output = (result.stdout+result.stderr).decode("utf-8", "replace").replace(chr(96), "")
                arg = re.search(r"(?im)^Arguments((?:[ \t]+[0-9a-f]+){4})", output).group(1).split()
                params = [int(p, 16) for p in arg]
                self.assertEqual(params, list(struct.unpack_from("<4Q", data, 0x40)))
                self.assertEqual(int(re.search(r"(?im)^Bugcheck code ([0-9a-f]+)", output).group(1), 16), code)
                self.assertEqual(report["dbgeng"]["bugcheck"]["parameters"], list(map(hex, params)))
                modules = [(int(a, 16), int(b, 16), name) for a, b, name in
                           re.findall(r"(?im)^([a-f0-9]{16})\s+([a-f0-9]{16})\s+(\w+)\b", output)]
                for key, address in (("reference", params[0]), ("instruction", params[2 if code == 0x50 else 3])):
                    ranges = [(a, b-a, name) for a, b, name in modules if a <= address < b]
                    observed = report["fault_site"]["details"][key]["module_query"]["range"]
                    self.assertEqual(ranges, [(int(observed["base"], 16), observed["size"], observed["name"])])
                self.assertEqual(data, self.path.read_bytes())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--kd", type=Path, required=True, help="Windows SDK x64 kd.exe")
    args = parser.parse_args()
    EXE, KD = args.exe.resolve(strict=True), args.kd.resolve(strict=True)
    unittest.main(argv=["test-crash-fault-site"], verbosity=2)
