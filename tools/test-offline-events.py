"""Verify inherited XML and EVTX evidence at the restricted controller boundary."""
import argparse
from contextlib import ExitStack, contextmanager
import ctypes
from hashlib import sha256
import json
import msvcrt
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree as ET

from whea_archive_fixture import RECORD_ID, boot_records, sample, single_record, storage_records


def fixture(name):
    return runpy.run_path(str(Path(__file__).with_name("test-" + name + ".py")))


OPEN = fixture("offline-crash")["open_file"]
TIMED = fixture("whea-window")["timed_dump"]
STORAGE = fixture("storage-window")["dump"]
EVENT = fixture("whea-event")["event"]
FIRST, LAST = str(RECORD_ID - 3), str(RECORD_ID + 3)
WINDOW = ["--compare-time", "--clock-history-from", FIRST, "--boot-window"]


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def number(stream):
    return msvcrt.get_osfhandle(stream.fileno())


@contextmanager
def inherit(streams):
    handles = list(dict.fromkeys(number(f) for f in streams))
    previous = [os.get_handle_inheritable(h) for h in handles]
    try:
        for h in handles:
            os.set_handle_inheritable(h, True)
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {"handle_list": handles}
        yield startup
    finally:
        for h, old in zip(handles, previous):
            os.set_handle_inheritable(h, old)


class OfflineEvents(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn-event-handles-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dump = self.root / "saved kernel.dmp"
        self.xml = self.root / "saved \u0394.xml"
        self.whea = self.root / "saved \u0394.evtx"
        self.reboot = self.root / "history.evtx"
        self.dump.write_bytes(TIMED())
        self.xml.write_bytes(ET.tostring(EVENT(sample()), encoding="utf-8", xml_declaration=True))
        self.whea.write_bytes(single_record())
        self.reboot.write_bytes(boot_records())

    def xml_args(self):
        return ["--whea", "--event-xml", self.xml, "--event-sha256", digest(self.xml)]

    def whea_args(self):
        return ["--whea", "--event-log", self.whea, "--event-sha256", digest(self.whea),
                "--event-record-id", str(RECORD_ID)]

    def reboot_args(self, *tail):
        return ["--reboot-log", self.reboot, "--log-sha256", digest(self.reboot), "--record-id", LAST, *tail]

    def request(self, args, expected=0, *, override=None, sink=subprocess.PIPE, mode="offline",
                probe=False, omit=False, literal=False, pin=None, source=None):
        with ExitStack() as stack:
            def opened(p):
                f = stack.enter_context(p.open("rb", buffering=0))
                f.seek(17)
                return f

            dump = opened(self.dump) if source is None else source
            targets = []
            tail = []
            for arg in args:
                if isinstance(arg, Path) and not literal:
                    f = (override or {}).get(arg)
                    if f is None:
                        f = opened(arg)
                    targets.append(f)
                    tail[-1] += "-handle"
                    tail.append(str(number(f)))
                else:
                    tail.append(arg)
            cmd = ["--capabilities", "--probe-crash"] if probe else ["--crash-diagnose"]
            positions = [(f, f.tell()) for f in targets if f.seekable()]
            with inherit([] if omit else targets) as startup:
                c = subprocess.run([EXE, "--mode", mode, *cmd, "-", "--sha256", pin or digest(self.dump), *tail],
                                   startupinfo=startup, close_fds=True, stdin=dump, stdout=sink,
                                   stderr=subprocess.PIPE, timeout=40, cwd=self.root)
            self.assertEqual((c.returncode, c.stderr), (expected, b""),
                             (tail[:1], c.returncode, (c.stdout or b"")[:180], c.stderr[:100]))
            if source is None:
                self.assertEqual(dump.tell(), 17)
            for f, position in positions:
                self.assertEqual(f.tell(), position)
            if sink != subprocess.PIPE:
                return None
            self.assertNotIn(b"kn-event-handles-", c.stdout.lower())
            return json.loads(c.stdout)

    def compare(self, args, expected=0):
        old = {p: digest(p) for p in [self.dump, *args] if isinstance(p, Path)}
        p = subprocess.run([EXE, "--crash-diagnose", self.dump, "--sha256", digest(self.dump), *args],
                           cwd=self.root, capture_output=True, timeout=40)
        self.assertEqual((p.returncode, p.stderr), (expected, b""))
        doc = self.request(args, expected)
        self.assertEqual(doc, json.loads(p.stdout))
        self.assertFalse(doc["assessment"]["host_crash_verified"])
        self.assertIsNone(doc["assessment"]["attributed_cause"])
        self.assertEqual(old, {p: digest(p) for p in old})
        return doc

    def test_xml_archive_and_separate_history(self):
        for event in (self.xml_args(), self.whea_args()):
            for extra in ([], self.reboot_args(*WINDOW)):
                with self.subTest(option=event[1], reboot=bool(extra)):
                    doc = self.compare(event + extra)
                    row = doc["whea_event"]
                    self.assertIs(row["same_payload_bytes"], True)
                    self.assertEqual(row["payload_sha256"], sha256(sample()).hexdigest())
                    if extra:
                        self.assertEqual(doc["reboot_event"]["log_sha256"], digest(self.reboot))
                        self.assertIn("boot_window", doc)
                    self.assertEqual("reboot_event" in doc, bool(extra))
        self.xml.write_bytes(ET.tostring(EVENT(sample() + b"x"), encoding="utf-8"))
        row = self.compare(self.xml_args())["whea_event"]
        self.assertIs(row["same_payload_bytes"], False)

    def test_reboot_versions_and_both_windows(self):
        for version, count in enumerate((0, 1, 3, 4), 3):
            doc = self.compare(self.reboot_args(*WINDOW[:count]))
            self.assertEqual(doc["schema"], f"kn.crash_diagnosis.v{version}")
        doc = self.compare(["--whea", *self.reboot_args(*WINDOW, "--whea-record-id", str(RECORD_ID))])
        self.assertEqual(doc["whea_window"]["status"], "compared")
        self.assertIs(doc["whea_event"]["same_payload_bytes"], True)
        self.dump.write_bytes(STORAGE())
        self.reboot.write_bytes(storage_records())
        for offset, order in ((0, "before_dump_second"), (2, "after_dump_second")):
            doc = self.compare(self.reboot_args(*WINDOW, "--storage-record-id", str(RECORD_ID + offset)))
            self.assertEqual(doc["storage_window"]["storage_publication_order"], order)
            self.assertFalse(doc["storage_window"]["reset_cause_verified"])

    def test_dump_failure_precedes_event_validation(self):
        read_fd, write_fd = os.pipe()
        with os.fdopen(read_fd, "rb") as pipe, os.fdopen(write_fd, "wb"):
            for args in ([], self.xml_args(), self.reboot_args(), self.whea_args() + self.reboot_args()):
                doc = self.request(args, 1, source=pipe)
                self.assertEqual(doc["status"], "source_unavailable")
                self.assertNotIn("dbgeng", doc)
        self.reboot.write_bytes(b"invalid archive")
        doc = self.request(self.reboot_args(), 1, pin="0" * 64)
        self.assertEqual(doc["status"], "digest_mismatch")
        self.assertNotIn("reboot_event", doc)

    def test_fault_and_exception_with_restart(self):
        for option, maker in (("fault-site", "dump"), ("exception-context", "fixture")):
            self.dump.write_bytes(fixture("crash-" + option)[maker]())
            doc = self.compare(["--" + option, *self.reboot_args()])
            self.assertIs(doc["reboot_event"]["same_stop_tuple"], False)
            self.assertEqual(doc["reboot_event"]["status"], "different_stop_tuple")

    def test_unresolved_event_evidence_and_recovery(self):
        before = self.whea.read_bytes()
        self.whea.write_bytes(b"ElfFile\0" + bytes(512))
        issue = self.compare(self.whea_args(), 1)["whea_event"]
        self.assertEqual(issue["status"], "event_query_failed")
        self.assertIsNone(issue["same_payload_bytes"])
        self.whea.write_bytes(before)
        self.assertTrue(self.compare(self.whea_args())["whea_event"]["same_payload_bytes"])
        self.xml.write_bytes(ET.tostring(EVENT(sample(), length=1), encoding="utf-8"))
        issue = self.compare(self.xml_args())["whea_event"]
        self.assertEqual(issue["status"], "event_length_mismatch")
        self.assertIsNone(issue["same_payload_bytes"])
        args = self.reboot_args()
        args[-1] = "1"
        issue = self.compare(args)["reboot_event"]
        self.assertEqual(issue["status"], "record_not_found")
        self.assertIsNone(issue["same_stop_tuple"])

    def test_renamed_inputs_and_no_path_fallback(self):
        args = self.xml_args() + self.reboot_args()
        with OPEN(self.xml, 0x80000000) as xml, OPEN(self.reboot, 0x80000000) as log:
            for p, f in ((self.xml, xml), (self.reboot, log)):
                f.seek(37)
                p.rename(p.with_suffix(".moved"))
                p.write_bytes(b"replacement")
                (self.root / str(number(f))).write_bytes(b"numeric decoy")
            doc = self.request(args, override={self.xml: xml, self.reboot: log})
            self.assertEqual(doc["whea_event"]["xml_sha256"], args[4])
            self.assertEqual(doc["reboot_event"]["log_sha256"], args[8])

    def test_admission_errors_withhold_both_sources(self):
        for event in (self.xml_args(), self.whea_args(), self.reboot_args()):
            flag = "--event-sha256" if "--whea" in event else "--log-sha256"
            event[event.index(flag) + 1] = "0" * 64
            if flag == "--log-sha256":
                event = self.xml_args() + event
            doc = self.request(event, 1)
            self.assertEqual(doc["status"], "event_digest_mismatch")
            self.assertEqual(set(doc), {"schema", "status", "attributed_cause"})
        self.whea.write_bytes(b"not an archive")
        self.assertEqual(self.request(self.whea_args(), 1)["status"], "unsupported_event_archive")
        self.xml.write_bytes(b"")
        self.assertEqual(self.request(self.xml_args(), 1)["status"], "event_source_unavailable")
        with self.xml.open("wb") as f:
            f.truncate((8 << 20) + 1)
        self.assertEqual(self.request(self.xml_args(), 1)["status"], "event_source_unavailable")
        self.assertEqual(self.request(self.reboot_args(), 1, pin="f" * 64)["status"], "digest_mismatch")

    def test_file_access_writer_and_idle_pipe(self):
        args = self.xml_args()
        alt = Path(str(self.xml) + ":event")
        alt.write_bytes(self.xml.read_bytes())
        r, w = os.pipe()
        with OPEN(self.xml, 0x80) as metadata, alt.open("rb") as stream, os.fdopen(r, "rb") as pipe, os.fdopen(w, "wb"):
            for f in (metadata, stream, pipe):
                self.assertEqual(self.request(args, 1, override={self.xml: f})["status"], "event_source_unavailable")
        with self.xml.open("ab"):
            self.assertEqual(self.request(args, 1)["status"], "event_source_unavailable")
        self.assertTrue(self.request(args)["whea_event"]["same_payload_bytes"])
        set_attr = ctypes.windll.kernel32.SetFileAttributesW
        set_attr.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        self.assertTrue(set_attr(str(self.reboot), 0x1000))
        try:
            self.assertEqual(self.request(self.reboot_args(), 1)["status"], "event_source_unavailable")
        finally:
            self.assertTrue(set_attr(str(self.reboot), 0x80))

    def test_duplicate_input_identities(self):
        args = self.xml_args() + self.reboot_args()
        alias = self.root / "same"
        os.link(self.reboot, alias)
        with self.dump.open("rb") as same_dump, alias.open("rb") as same_log:
            for f in (same_dump, same_log):
                doc = self.request(args, 1, override={self.xml: f})
                self.assertEqual(doc["status"], "event_source_unavailable")
                self.assertNotIn("dbgeng", doc)

    def test_disk_aliases_and_persisted_report(self):
        args = self.whea_args() + self.reboot_args()
        for source in (self.dump, self.whea, self.reboot):
            alias = self.root / ("alias-" + source.name)
            os.link(source, alias)
            original = digest(source)
            with alias.open("ab") as sink:
                self.request(args, 2, sink=sink)
                self.request(args + ["--extra"], 5, sink=sink)
            self.assertEqual(digest(source), original)
        saved = self.root / "report.json"
        with saved.open("wb") as sink:
            self.request(args, sink=sink)
        self.assertEqual(json.loads(saved.read_bytes()), self.request(args))

    def test_closed_grammar_and_noninherited_handles(self):
        for args in (self.xml_args(), self.whea_args(), self.reboot_args()):
            for mode in ("observe", "collect", "lab"):
                self.assertEqual(self.request(args, 5, mode=mode)["status"], "blocked_by_policy")
            for opts in (dict(probe=True), dict(literal=True), dict(omit=True)):
                self.assertEqual(self.request(args, 5, **opts)["status"], "blocked_by_policy")
        for value in ("0", "04", "-4", "4x", "13", "0x14", "4294967296", "18446744073709551616"):
            args = ["--whea", "--event-xml-handle", value, "--event-sha256", digest(self.xml)]
            self.assertEqual(self.request(args, 5)["status"], "blocked_by_policy")
        for args in (self.xml_args()[:-1], self.reboot_args("--unknown"), self.whea_args()[:-2],
                     self.xml_args() + self.reboot_args(*WINDOW, "--whea-record-id", str(RECORD_ID)),
                     ["--whea-driver", *self.reboot_args()], self.reboot_args() + ["--boot-window"]):
            self.assertEqual(self.request(args, 5)["status"], "blocked_by_policy")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve(strict=True)
    unittest.main(argv=["test-offline-events"], verbosity=2)
