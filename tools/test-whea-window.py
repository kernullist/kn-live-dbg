"""Check how two identical WHEA publications relate to a saved reboot and a dump second."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest

from evtx_record_fixture import MAX_RECORD_ID, export_records, numbered_copy
from whea_archive_fixture import FILETIME, RECORD_ID, SECOND, WHEA, WINDOW_SHA256, boot_records, sample


FIRST, LAST = RECORD_ID - 3, RECORD_ID + 3


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def timed_dump(seconds=7, uptime=127, payload=None, **kwargs):
    data = WHEA["small_dump"](sample() if payload is None else payload, **kwargs)
    struct.pack_into("<q", data, 0xfa8, FILETIME + seconds * SECOND)
    struct.pack_into("<q", data, 0x1030, uptime * SECOND)
    return data


class PublicationWindow(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn-whea-window-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dump = self.root / "saved \u0394.dmp"
        self.dump.write_bytes(timed_dump())
        self.log = self.root / "system \u0394.evtx"
        self.log.write_bytes(boot_records())

    def args(self, record=RECORD_ID, first=FIRST, last=LAST, pin=None):
        return [EXE, "--crash-diagnose", self.dump, "--sha256", sha(self.dump), "--whea",
                "--reboot-log", self.log, "--log-sha256", pin or sha(self.log), "--record-id", str(last),
                "--compare-time", "--clock-history-from", str(first), "--boot-window", "--whea-record-id", str(record)]

    def observe(self, status, state="unresolved", **kwargs):
        args = self.args(**kwargs)
        original = sha(self.log) if self.log.exists() else None
        result = subprocess.run(args, capture_output=True, timeout=45)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.returncode, 0 if status == "compared" else 1)
        self.assertEqual(sha(self.dump), args[4])
        self.assertEqual(sha(self.log) if self.log.exists() else None, original)
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "kn.crash_diagnosis.v10")
        window = report["whea_window"]
        self.assertEqual(window["schema"], "kn.whea_boot_window.v1")
        self.assertEqual(window["status"], status)
        self.assertIs(window["fault_occurrence_time_verified"], False)
        self.assertIs(window["same_host_boot_verified"], False)
        self.assertIsNone(report["assessment"]["attributed_cause"])
        self.assertIs(report["assessment"]["host_crash_verified"], False)
        restart, hardware = report["reboot_event"], report["whea_event"]["whea_archive"]
        for key in ("log_bytes", "log_sha256"):
            self.assertEqual(hardware[key], restart[key])
        self.assertEqual((hardware["requested_record_id"], restart["requested_record_id"]), (args[-1], args[11]))
        hypothesis, = (h for h in report["assessment"]["hypotheses"]
                       if h["candidate"] == "whea_publication_between_saved_starts")
        self.assertEqual(hypothesis["state"], state)
        for key, expected in (("support", "between_saved_starts"), ("contrary", "during_receiving_startup"),
                              ("missing", "unresolved")):
            self.assertEqual(bool(hypothesis[key]), expected == state)
            for pointer in hypothesis[key]:
                value = report
                for part in pointer[1:].split("/"):
                    value = value[part]
                self.assertIsNotNone(value)
        if status != "compared":
            self.assertEqual(window["whea_publication_order"], "unresolved")
            self.assertIsNone(window["whea_minus_dump_100ns"])
        for forbidden in (sample().hex(), "knlivedbg-owned-fixture", "kn-whea-window-", ".evtx", ".dmp"):
            self.assertNotIn(forbidden.encode(), result.stdout.lower())
        return report

    def test_same_bytes_across_a_restart(self):
        for record, state, period, order, delta in (
                (RECORD_ID, "between_saved_starts", "previous", "before_dump_second", -68_765_433),
                (RECORD_ID + 2, "during_receiving_startup", "receiving", "after_dump_second", 251_234_567)):
            report = self.observe("compared", state, record=record, pin=WINDOW_SHA256.upper())
            self.assertEqual(report, self.observe("compared", state, record=record))
            self.assertEqual(report["reboot_event"]["log_sha256"], WINDOW_SHA256)
            self.assertIs(report["whea_event"]["same_payload_bytes"], True)
            self.assertIs(report["reboot_event"]["same_stop_tuple"], True)
            self.assertEqual(report["clock_history"]["records_read"], 7)
            self.assertIs(report["clock_history"]["saved_window_complete"], True)
            self.assertIs(report["boot_window"]["previous_start_in_estimated_boot"], True)
            window = report["whea_window"]
            self.assertEqual((window["whea_record_window"], window["whea_timestamp_window"]), (period, period))
            self.assertEqual(window["whea_publication_order"], order)
            self.assertEqual(window["whea_minus_dump_100ns"], dict(minimum=str(delta - SECOND + 1), maximum=str(delta)))
        self.dump.write_bytes(timed_dump(0, 120))
        window = self.observe("compared", "between_saved_starts")["whea_window"]
        self.assertEqual(window["whea_publication_order"], "within_dump_second")
        self.assertEqual(window["whea_minus_dump_100ns"], dict(minimum="-8765432", maximum="1234567"))

    def test_dump_evidence_independent_of_publication(self):
        different = bytearray(sample())
        different[-1] ^= 1
        for status, args in (
                ("dump_record_unavailable", dict(captured=80)), ("whea_payload_conflict", dict(payload=different)),
                ("restart_tuple_conflict", dict(source=4)), ("dump_uptime_unavailable", dict(uptime=0)),
                ("dump_uptime_conflict", dict(uptime=17)), ("dump_placement_unresolved", dict(seconds=30)),
                ("dump_outside_previous_window", dict(seconds=31))):
            with self.subTest(status=status):
                self.dump.write_bytes(timed_dump(**args))
                self.observe(status, "between_saved_starts")

    def test_partial_log_and_missing_anchors(self):
        report = self.observe("boot_window_unavailable", first=RECORD_ID)
        self.assertIs(report["clock_history"]["saved_window_complete"], True)
        self.assertIsNone(report["boot_window"]["previous_start"])
        report = self.observe("saved_window_incomplete", first=FIRST - 1)
        self.assertIs(report["boot_window"]["boot_suffix_complete"], True)
        report = self.observe("saved_window_incomplete", last=LAST - 1)
        self.assertIs(report["whea_event"]["same_payload_bytes"], True)
        self.assertEqual(report["reboot_event"]["status"], "different_event_source")
        report = self.observe("whea_event_unavailable", record=RECORD_ID - 1)
        self.assertEqual(report["whea_event"]["status"], "different_event_source")
        self.assertIs(report["reboot_event"]["same_stop_tuple"], True)
        source = self.log
        self.log = self.root / "gap.evtx"
        export_records(source, self.log, [n for n in range(FIRST, LAST + 1) if n != RECORD_ID - 1])
        report = self.observe("saved_window_incomplete")
        self.assertEqual(report["clock_history"]["records_read"], 6)
        self.assertEqual(self.observe("whea_event_unavailable", record=RECORD_ID - 1)["whea_event"]["status"],
                         "record_not_found")
        self.assertEqual(sha(source), WINDOW_SHA256)

    def test_duplicate_and_full_width_ids(self):
        original = self.log
        self.log = self.root / "duplicate.evtx"
        numbered_copy(original, self.log,
                      [(n, RECORD_ID if n == RECORD_ID + 2 else n) for n in range(FIRST, LAST + 1)])
        report = self.observe("whea_event_unavailable")
        self.assertEqual(report["whea_event"]["status"], "ambiguous_record_id")
        self.log = self.root / "maximum.evtx"
        numbered_copy(original, self.log, [(n, MAX_RECORD_ID - (LAST - n)) for n in range(FIRST, LAST + 1)])
        self.observe("compared", "between_saved_starts", record=MAX_RECORD_ID - 3,
                     first=MAX_RECORD_ID - 6, last=MAX_RECORD_ID)
        self.assertEqual(sha(original), WINDOW_SHA256)

    def test_shared_input_failures(self):
        def failure(reason, pin=WINDOW_SHA256):
            report = self.observe("whea_event_unavailable", pin=pin)
            for key in ("whea_event", "reboot_event"):
                self.assertEqual(report[key]["status"], reason)
                self.assertIsNone(report[key]["event"])
            self.assertIsNone(report["whea_event"]["whea_archive"]["typed_whea_fields"])
            self.assertEqual(report["clock_history"]["records_read"], 0)
        failure("event_digest_mismatch", "0" * 64)
        with self.log.open("ab"):
            failure("event_source_unavailable")
        self.log.write_bytes(b"unrecognized")
        failure("unsupported_event_archive", sha(self.log))
        self.log.unlink()
        failure("event_source_unavailable")

    def test_option_boundaries_and_output_alias(self):
        full = self.args()
        other = ["--event-log", self.log, "--event-sha256", WINDOW_SHA256, "--event-record-id", str(RECORD_ID)]
        xml = ["--event-xml", self.log, "--event-sha256", WINDOW_SHA256]
        for command in [self.args(n) for n in ("0", "-1", "+1", " 1", "0x1", FIRST - 1, LAST, 2**64)] + [
                full[:-1], full[:-3] + full[-2:], full[:5] + full[6:], full + full[-2:],
                full[:6] + other + full[6:], full[:6] + xml + full[6:], self.args(first=LAST - 8192)]:
            with self.subTest(args=command[5:]):
                result = subprocess.run(command, capture_output=True, timeout=20)
                self.assertEqual((result.returncode, result.stdout), (2, b""))
                self.assertIn(b"--whea-record-id", result.stderr)
        for path in (self.log, self.dump):
            before = sha(path)
            alias = self.root / "alias"
            os.link(path, alias)
            for stream, cmd in (("stdout", full), ("stderr", full[:-1])):
                with alias.open("ab") as sink:
                    result = subprocess.run(cmd, **{stream: sink}, timeout=20)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(sha(path), before)
            alias.unlink()
        full[4] = "0" * 64
        result = subprocess.run(full, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout), dict(schema="kn.crash_diagnosis.v10", status="digest_mismatch",
                                                         attributed_cause=None))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve(strict=True)
    unittest.main(argv=["test-whea-window"], verbosity=2)
