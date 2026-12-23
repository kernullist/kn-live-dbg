"""Exercise the offline launch policy with resident, inherited AMD64 kernel dumps."""
import argparse
import ctypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import runpy
import socket
import struct
import subprocess
import tempfile
import unittest


def fixture(name):
    return runpy.run_path(str(Path(__file__).with_name("test-" + name + ".py")))


DIAG = ["--crash-diagnose"]
PROBE = ["--capabilities", "--probe-crash"]
OFFLINE = ["--mode", "offline"]
TRIAGE = fixture("crash-diagnosis")["triage"]
WHEA = fixture("whea-record")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def open_file(path, access):
    create = ctypes.windll.kernel32.CreateFileW
    create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    create.restype = ctypes.c_void_p
    handle = create(str(path), access, 7, None, 3, 0, None)
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError()
    return os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb", buffering=0)


class OfflineDump(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn-offline-crash-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.path = self.root / "saved kernel \u0394.dmp"
        self.data = TRIAGE()
        self.path.write_bytes(self.data)
        # A path fallback would read a different, otherwise usable dump.
        self.decoy = self.root / "-"
        self.decoy.write_bytes(TRIAGE(code=0x9f))

    def execute(self, args, expected, source=subprocess.DEVNULL, sink=subprocess.PIPE, env=None):
        r = subprocess.run([EXE, *args], stdin=source, stdout=sink, stderr=subprocess.PIPE,
                           cwd=self.root, env=env, timeout=45)
        self.assertEqual(r.returncode, expected, (args[:5], (r.stdout or b"")[:180], r.stderr[:120]))
        self.assertFalse(r.stderr)
        return r.stdout

    def command(self, kind, *extras, pin=None):
        return [*OFFLINE, *kind, "-", "--sha256", pin or digest(self.data), *extras]

    def test_saved_diagnoses_against_header_and_named_reader(self):
        samples = [([], self.data, 1, None, None),
                   (["--fault-site"], fixture("crash-fault-site")["dump"](), 7, "fault_site", "located"),
                   (["--exception-context"], fixture("crash-exception-context")["fixture"](),
                    8, "exception_context", "located"),
                   (["--whea"], WHEA["small_dump"](WHEA["record"](WHEA["sample"]())), 2, "whea_record", "linked"),
                   (["--whea-driver"], fixture("whea-driver")["driver"](), 11, "whea_driver", "compared")]
        for flags, data, version, evidence, status in samples:
            with self.subTest(flags=flags):
                self.path.write_bytes(data)
                pin = digest(data)
                baseline = self.execute([*DIAG, self.path, "--sha256", pin, *flags], 0)
                with self.path.open("rb", buffering=0) as source:
                    source.seek(133)
                    raw = self.execute(self.command(DIAG, *flags, pin=pin.upper()), 0, source)
                    self.assertEqual(source.tell(), 133)
                doc = json.loads(raw)
                self.assertEqual(doc, json.loads(baseline))
                self.assertEqual(doc["schema"], f"kn.crash_diagnosis.v{version}")
                self.assertEqual(doc["dump_sha256"], pin)
                self.assertFalse(doc["assessment"]["host_crash_verified"])
                self.assertIsNone(doc["assessment"]["attributed_cause"])
                stop = dict(code=hex(struct.unpack_from("<I", data, 0x38)[0]),
                            parameters=[hex(v) for v in struct.unpack_from("<4Q", data, 0x40)])
                self.assertEqual(doc["header"]["bugcheck"], stop)
                self.assertEqual(doc["dbgeng"]["bugcheck"], stop)
                self.assertTrue(doc["dbgeng"]["initial_stop"])
                self.assertEqual(doc["dbgeng"]["calls"]["end_session"], "0x0")
                if evidence:
                    self.assertEqual(doc[evidence]["status"], status)
                self.assertEqual(self.path.read_bytes(), data)
        self.path.rename(self.root / "retired.dmp")
        self.assertEqual(self.decoy.read_bytes(), TRIAGE(code=0x9f))

    def test_probe_and_partial_stop(self):
        for mask, code, availability in ((0, 0, "available"), (0x1008, 1, "partial")):
            with self.subTest(mask=mask):
                data = TRIAGE(attributes=mask)
                self.path.write_bytes(data)
                pin = digest(data)
                named = self.execute([*PROBE, self.path, "--sha256", pin], code)
                with self.path.open("rb", buffering=0) as source:
                    source.seek(24)
                    raw = self.execute(self.command(PROBE, pin=pin), code, source)
                    self.assertEqual(source.tell(), 24)
                doc = json.loads(raw)
                self.assertEqual(doc, json.loads(named))
                row, = (r for r in doc["capabilities"] if r["operation"] == "crash_diagnosis")
                self.assertEqual(row["availability"], availability)
                self.assertTrue(doc["probe"]["crash_input_revalidated"])
                self.assertTrue(doc["probe"]["crash_sample"]["header_context_matches_stack_top"])
                self.assertFalse(doc["target_probed"])

    def test_incomplete_debugger_session_releases_input(self):
        data = fixture("crash-capabilities")["dump_without_initial_break"]()
        self.path.write_bytes(data)
        with self.path.open("rb", buffering=0) as source:
            source.seek(37)
            raw = self.execute(self.command(PROBE, pin=digest(data)), 1, source)
            self.assertEqual(source.tell(), 37)
        probe = json.loads(raw)["probe"]
        self.assertEqual(probe["status"], "initial_stop_unavailable")
        self.assertTrue(probe["crash_input_revalidated"])
        self.assertTrue(probe["crash_sample"]["stop_tuple_match"])
        self.assertIsNone(probe["crash_sample"]["frames_returned"])
        self.assertNotEqual(probe["debugger_calls"]["wait_event"], "0x0")
        self.assertNotIn("stack", probe["debugger_calls"])
        self.assertEqual(self.path.read_bytes(), data)
        # The parent can replace the contents after the partial report.
        self.path.write_bytes(self.data)
        with self.path.open("rb") as source:
            self.execute(self.command(PROBE), 0, source)

    def test_inherited_identity_and_cursor_after_rename(self):
        with open_file(self.path, 0x80000000) as original:
            original.seek(17)
            self.path.rename(self.root / "input.dmp")
            replacement = TRIAGE(code=0x9f)
            self.path.write_bytes(replacement)
            for kind in (DIAG, PROBE):
                doc = json.loads(self.execute(self.command(kind), 0, original))
                self.assertEqual(doc.get("probe", doc)["dump_sha256"], digest(self.data))
                self.assertEqual(original.tell(), 17)
                wrong = json.loads(self.execute(self.command(kind, pin=digest(replacement)), 1, original))
                self.assertEqual(wrong.get("probe", wrong)["status"], "digest_mismatch")
                self.assertNotIn(digest(self.data), json.dumps(wrong))
                self.assertEqual(original.tell(), 17)

    def check_unavailable(self, source, pin=None):
        for kind in (DIAG, PROBE):
            raw = self.execute(self.command(kind, pin=pin), 1, source)
            doc = json.loads(raw)
            self.assertEqual(doc.get("probe", doc)["status"], "source_unavailable")
            self.assertFalse(doc.get("probe", {}).get("debugger_calls"))
            self.assertNotIn("dbgeng", doc)

    def test_read_access_and_residency(self):
        with open_file(self.path, 0x80) as metadata:
            self.check_unavailable(metadata)
        with self.path.open("ab") as writer, self.path.open("rb") as source:
            self.check_unavailable(source)
            self.assertEqual(writer.tell(), len(self.data))
        alt = Path(str(self.path) + ":other")
        alt.write_bytes(self.data)
        with alt.open("rb") as source:
            self.check_unavailable(source)
        set_attributes = ctypes.windll.kernel32.SetFileAttributesW
        set_attributes.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        set_attributes.restype = ctypes.c_int
        self.assertTrue(set_attributes(str(self.path), 0x1000))
        try:
            self.assertTrue(self.path.stat().st_file_attributes & 0x1000)
            with self.path.open("rb") as source:
                self.check_unavailable(source)
        finally:
            self.assertTrue(set_attributes(str(self.path), 0x80))
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_missing_input_and_silent_pipe(self):
        self.check_unavailable(subprocess.DEVNULL, digest(self.decoy.read_bytes()))
        read_fd, write_fd = os.pipe()
        # Neither end is closed by subprocess.run. A reader would block.
        with os.fdopen(read_fd, "rb") as source, os.fdopen(write_fd, "wb"):
            self.check_unavailable(source)

    def test_unsupported_header_and_failed_digest(self):
        for data, status in ((b"partial", "unsupported_header"), (self.data, "digest_mismatch")):
            self.path.write_bytes(data)
            pin = digest(data) if status == "unsupported_header" else "f" * 64
            for kind in (DIAG, PROBE):
                with self.path.open("rb") as f:
                    doc = json.loads(self.execute(self.command(kind, pin=pin), 1, f))
                self.assertEqual(doc.get("probe", doc)["status"], status)
                self.assertFalse(doc.get("probe", {}).get("debugger_calls"))
                self.assertNotIn("dbgeng", doc)
        self.path.write_bytes(b"")
        with self.path.open("rb") as source:
            self.check_unavailable(source)

    def test_policy_and_output_separation(self):
        pin = digest(self.data)
        alias = self.root / "alias"
        os.link(self.path, alias)
        saved = self.root / "report.json"
        extra = ["--reboot-log", self.path, "--log-sha256", pin, "--record-id", "1"]
        requests = [self.command(DIAG, *extra), self.command(PROBE, "--whea"),
                    self.command(DIAG, "--whea", "--event-xml", self.path, "--event-sha256", pin),
                    self.command(DIAG, "--whea", "--event-log", self.path, "--event-sha256", pin, "--event-record-id", "1"),
                    self.command(DIAG, "--whea-driver", "--fault-site"), self.command(PROBE, pin="short"),
                    self.command(DIAG, "--unknown"), [*OFFLINE, *DIAG, "-"]]
        for kind, blocked in ((DIAG, 2), (PROBE, 3)):
            cmd = self.command(kind)
            requests.append([*OFFLINE, *kind, self.path, "--sha256", pin])
            requests.extend([["--mode", mode, *cmd[2:]] for mode in ("observe", "collect", "lab")])
            with self.path.open("rb") as source, alias.open("ab") as sink:
                self.execute(cmd, blocked, source, sink)
            with self.path.open("rb") as source, saved.open("wb") as sink:
                self.execute(cmd, 0, source, sink)
            doc = json.loads(saved.read_bytes())
            self.assertEqual(doc.get("probe", doc)["status"], "matched_stop_data" if kind == DIAG else "compared")
            alternate = Path(str(saved) + ":alternate")
            with self.path.open("rb") as source, alternate.open("wb") as sink:
                self.execute(cmd, blocked, source, sink)
            self.assertEqual(alternate.read_bytes(), b"")
        for command in requests:
            with self.path.open("rb") as source:
                denied = self.execute(command, 5, source)
                self.assertEqual(json.loads(denied)["status"], "blocked_by_policy")
                self.assertNotIn(b"saved kernel", denied)
            with alias.open("ab") as sink:
                self.execute(command, 5, sink=sink)
        self.assertEqual(self.path.read_bytes(), self.data)

    def test_no_ambient_symbol_request(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            listener.setblocking(False)
            url = "srv*http://127.0.0.1:" + str(listener.getsockname()[1])
            env = dict(os.environ, _NT_SYMBOL_PATH=url, _NT_ALT_SYMBOL_PATH=url, _NT_EXECUTABLE_IMAGE_PATH=url)
            with self.path.open("rb") as f:
                for kind in (DIAG, PROBE):
                    self.execute(self.command(kind), 0, f, env=env)
            with self.assertRaises(BlockingIOError):
                listener.accept()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve(strict=True)
    unittest.main(argv=["test-offline-crash"], verbosity=2)
