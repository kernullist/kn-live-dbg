"""Exercise the scoped DbgEng capability through the controller on owned dumps."""
import argparse
import hashlib
import json
import os
from pathlib import Path
from runpy import run_path
import struct
import subprocess
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
TRIAGE = run_path(str(HERE / "test-crash-diagnosis.py"))["triage"]
ROUTE = ("--capabilities", "--probe-crash")
KEY = ("diagnostics", "crash_diagnosis", "dbgeng_dump")


def run(*args, stdout=subprocess.PIPE, stderr=subprocess.PIPE):
    return subprocess.run([EXE, *args], stdout=stdout, stderr=stderr, timeout=40)


def dump_without_initial_break():
    data = TRIAGE()[:8192] + bytes(4096)
    struct.pack_into("<Q", data, 0x10, 4096)
    struct.pack_into("<I4xQQQ", data, 0x88, 1, 1, 1, 1)
    struct.pack_into("<I", data, 0xf98, 1)
    struct.pack_into("<Q", data, 0xfa0, len(data))
    return data


def rows(doc):
    return {(r["domain"], r["operation"], r["backend"]): r for r in doc["capabilities"]}


class CrashProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.static = json.loads(run("--capabilities").stdout)
        cls.audit = staticmethod(run_path(str(HERE / "validate-public-content.py"))["inspect"])

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn-debugger-probe-")
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "saved \u0394.dmp"
        self.path.write_bytes(TRIAGE())

    def args(self, pin=None):
        return (*ROUTE, self.path, "--sha256", pin or hashlib.sha256(self.path.read_bytes()).hexdigest())

    def probe(self, status, availability, stages, pin=None):
        data = self.path.read_bytes() if self.path.exists() else None
        result = run(*self.args(pin))
        self.assertFalse(result.stderr)
        self.assertEqual(result.returncode, 0 if availability == "available" else 1, result.stdout[:500])
        doc = json.loads(result.stdout)
        self.assertEqual(doc["schema"], "kn.capabilities.v1")
        self.assertEqual(doc["scope"], "saved_crash_probe")
        self.assertNotIn("probe_contracts", doc)
        self.assertEqual(doc["target"], self.static["target"])
        self.assertFalse(doc["target_probed"])
        self.assertEqual(rows(doc).keys(), rows(self.static).keys())
        for key, row in rows(doc).items():
            self.assertNotIn("probe_contract", row)
            self.assertEqual(row["validation"], "not_performed_for_target_environment")
            if key != KEY:
                self.assertEqual(row["probe_stages"], rows(self.static)[key]["probe_stages"])
                self.assertEqual(row["availability_scope"], "not_probed")
                self.assertNotIn("crash_probe_status", row)
        row = rows(doc)[KEY]
        self.assertEqual(row["availability_scope"], "supplied_dump_stop_and_stack_top")
        self.assertEqual(row["availability"], availability)
        self.assertEqual(row["crash_probe_status"], status)
        names = ("source_opened", "layout_qualified", "sample_read", "semantic_validation")
        self.assertEqual(row["probe_stages"], dict(zip(names, stages.split(), strict=True),
                                                   environment_regression="not_performed"))
        p = doc["probe"]
        self.assertEqual(p["schema"], "kn.crash_capability_probe.v1")
        self.assertEqual(p["status"], status)
        self.assertFalse(p["source_authenticated"])
        if data is not None:
            self.assertEqual(data, self.path.read_bytes())
        if status not in ("source_unavailable", "digest_mismatch"):
            self.assertEqual(p["dump_sha256"], hashlib.sha256(data).hexdigest())
        for forbidden in (b"kn-debugger-probe-", b".dmp\"", b"fixtureprovider", b"fffff80000004200", b"ffff8000a1b2c3d4"):
            self.assertNotIn(forbidden, json.dumps(p).lower().encode())
        return p, row

    def test_qualified_stop_and_first_frame(self):
        pin = hashlib.sha256(self.path.read_bytes()).hexdigest()
        p, row = self.probe("compared", "available", "passed passed passed passed", pin.upper())
        self.assertTrue(p["debugger_input_opened"] and p["debugger_session_ended"] and p["crash_input_revalidated"])
        sample = p["crash_sample"]
        self.assertEqual(sample["header_build"], 26100)
        self.assertTrue(sample["initial_stop"] and sample["stop_tuple_match"] and sample["header_control_present"])
        self.assertTrue(sample["ordinary_dump_attributes"] and sample["header_context_matches_stack_top"])
        self.assertEqual(sample["frames_returned"], 2)
        self.assertFalse(sample["unwind_verified"] or sample["host_crash_verified"] or sample["frame_limit_reached"])
        for name in ("open_handle", "wait_event", "execution_status", "bugcheck", "stack", "end_session"):
            self.assertEqual(p["debugger_calls"][name], "0x0")
        normal = json.loads(run("--crash-diagnose", self.path, "--sha256", pin).stdout)
        self.assertEqual(p["debugger_calls"], normal["dbgeng"]["calls"])
        self.assertEqual(sample["debugger_target"], normal["dbgeng"]["target"])
        self.assertEqual(sample["execution_status"], normal["dbgeng"]["execution_status"])
        regs = normal["dbgeng"]["selected_context"]
        if not regs or (regs["ip"] is None and regs["sp"] is None):
            self.assertIsNone(sample["selected_registers_match"])
        for part in (p, row, sample):
            for encoding in ("utf8", "utf-16-le", "utf-16-be"):
                clipped = "report\n" + json.dumps({"result": part}, indent=2)[:-3]
                hits = self.audit("export.txt", clipped.encode(encoding))
                self.assertIn("private-evidence-bundle", {r["rule"] for r in hits})
        self.path.rename(self.path.with_suffix(".closed"))

    def test_stack_limit_is_reported_separately(self):
        self.path.write_bytes(TRIAGE(frames=40))
        p, _ = self.probe("compared", "available", "passed passed passed passed")
        sample = p["crash_sample"]
        self.assertEqual(sample["frames_returned"], 32)
        self.assertTrue(sample["frame_limit_reached"])
        self.assertFalse(sample["unwind_verified"])

    def test_unqualified_and_missing_stop_code(self):
        for attrs in (0x10, 0x20, 0x21008, 0x80000000):
            with self.subTest(attrs=attrs):
                self.path.write_bytes(TRIAGE(attributes=attrs))
                p, _ = self.probe("unqualified_dump_attributes", "partial", "passed passed passed inconclusive")
                sample = p["crash_sample"]
                self.assertEqual(sample["attribute_bits"], hex(attrs))
                self.assertTrue(sample["stop_tuple_match"] and sample["header_context_matches_stack_top"])
                self.assertFalse(sample["ordinary_dump_attributes"])
        self.path.write_bytes(TRIAGE(code=0))
        self.probe("missing_stop_code", "partial", "passed passed passed inconclusive")

    def test_missing_header_control_is_not_a_match(self):
        data = TRIAGE()
        struct.pack_into("<I", data, 0x378, 0)
        self.path.write_bytes(data)
        p, _ = self.probe("control_context_unavailable", "partial", "passed passed passed inconclusive")
        self.assertFalse(p["crash_sample"]["header_control_present"])
        self.assertIsNone(p["crash_sample"]["header_context_matches_stack_top"])

    def test_readable_tuple_without_initial_break(self):
        data = dump_without_initial_break()
        self.path.write_bytes(data)
        p, _ = self.probe("initial_stop_unavailable", "partial", "passed passed failed not_probed")
        self.assertNotEqual(p["debugger_calls"]["wait_event"], "0x0")
        self.assertTrue(p["crash_sample"]["stop_tuple_match"])
        self.assertIsNone(p["crash_sample"]["frames_returned"])
        self.assertNotIn("stack", p["debugger_calls"])

    def test_source_and_header_failures(self):
        for data in (b"truncated", bytes(8192), TRIAGE()[:48] + bytes(4) + TRIAGE()[52:]):
            self.path.write_bytes(data)
            p, _ = self.probe("unsupported_header", "unavailable", "passed failed not_probed not_probed")
            self.assertIsNone(p["crash_input_revalidated"])
            self.assertIsNone(p["crash_sample"])
            self.assertEqual(p["debugger_calls"], {})
        p, _ = self.probe("digest_mismatch", "unavailable", "passed not_probed not_probed not_probed", "a" * 64)
        self.assertIsNone(p["dump_sha256"])
        self.assertEqual(p["debugger_calls"], {})
        self.path.unlink()
        p, _ = self.probe("source_unavailable", "unavailable", "failed not_probed not_probed not_probed", "b" * 64)
        self.assertIsNone(p["debugger_input_opened"])
        self.assertIsNone(p["crash_sample"])
        self.assertFalse(self.path.exists())

    def test_open_writer_prevents_comparison(self):
        with self.path.open("ab", buffering=0):
            p, _ = self.probe("source_unavailable", "unavailable", "failed not_probed not_probed not_probed")
            self.assertIsNone(p["dump_sha256"])
            self.assertFalse(p["debugger_calls"])
        self.probe("compared", "available", "passed passed passed passed")

    def test_aliases_invalid_grammar_and_restricted_mode(self):
        path = self.path
        alias = path.with_suffix(".alias")
        os.link(path, alias)
        original = path.read_bytes()
        args = self.args()
        mixed = [(*args, "--probe-etl", path), ("--capabilities", "--probe-dump", path, *args[1:]),
                 ("--capabilities", "--probe-trace-cpu", *args[1:]), (*args, *args[1:])]
        for cmd in [*mixed, args[:-1], (*args, "--whea"), (*args[:-1], "a" * 63),
                    (*args[:-2], "--header-sha256", args[-1]), (*ROUTE, "--probe", *args[3:])]:
            result = run(*cmd)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertIn(b"--probe-crash", result.stderr)
            with alias.open("ab") as sink:
                self.assertEqual(run(*cmd, stderr=sink).returncode, 2)
        for target in (path, alias):
            with target.open("ab") as sink:
                self.assertEqual(run(*args, stdout=sink).returncode, 2)
        self.assertEqual(path.read_bytes(), original)
        for mode in ("offline", "observe", "collect", "lab"):
            result = run("--mode", mode, *args)
            self.assertEqual(result.returncode, 5)
            self.assertNotIn(b"crash_sample", result.stdout)

    def test_output_failure_and_renamed_report(self):
        sink = self.path.with_suffix(".output")
        with sink.open("wb") as f:
            self.assertEqual(run(*self.args(), stdout=f).returncode, 0)
        saved = sink.read_bytes()
        self.assertEqual(json.loads(saved)["scope"], "saved_crash_probe")
        self.assertIn("private-runtime-probe", {r["rule"] for r in self.audit("other.txt", saved)})
        with sink.open("rb") as f:
            self.assertEqual(run(*self.args(), stdout=f).returncode, 2)
        self.assertEqual(sink.read_bytes(), saved)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve(strict=True)
    unittest.main(argv=["test-crash-capabilities"], verbosity=2)
