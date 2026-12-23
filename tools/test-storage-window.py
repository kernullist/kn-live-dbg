"""Compare a pinned event 129 with boot starts, a restart tuple and an owned driver record."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from xml.etree import ElementTree as ET

from evtx_record_fixture import MAX_RECORD_ID, export_records, numbered_copy
from whea_archive_fixture import FILETIME, RECORD_ID, SECOND, WHEA, storage_records


FIRST, LAST = RECORD_ID - 3, RECORD_ID + 3
PIN = "0a51cf11f748c7b3e341115ce1dd5e65e2183b4be12330bbc6005515814c8ab4"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dump(seconds=7, uptime=127, attrs=8, source=16, label="stornvme", other=0, captured=None):
    text = label.encode("utf-16-le") + b"\0\0"
    packet = WHEA["record"]([(WHEA["OPAQUE"], b"\x01\x08" + text, 1)], flags=8)
    b = WHEA["small_dump"](packet, source=source, attrs=attrs, halves=(other, 0), captured=captured)
    name = "stornvme.sys"
    struct.pack_into("<I", b, 0x7060, len(name))
    b[0x7064:0x70c0] = name.encode("utf-16-le").ljust(92, b"\0")
    struct.pack_into("<Q", b, 0xfa8, FILETIME + seconds * SECOND)
    struct.pack_into("<Q", b, 0x1030, uptime * SECOND)
    return b


class StorageWindow(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn-storage-window-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.dump = self.root / "saved \u0394.dmp"
        self.dump.write_bytes(dump())
        self.log = self.root / "system \u0394.evtx"
        self.log.write_bytes(storage_records())
        self.assertEqual(sha(self.log), PIN)

    def args(self, selected=RECORD_ID, first=FIRST, last=LAST, pin=None):
        return [EXE, "--crash-diagnose", self.dump, "--sha256", sha(self.dump),
                "--reboot-log", self.log, "--log-sha256", pin or sha(self.log), "--record-id", str(last),
                "--compare-time", "--clock-history-from", str(first), "--boot-window", "--storage-record-id", str(selected)]

    def check_window(self, status, state="unresolved", **kwargs):
        pins = (sha(self.dump), sha(self.log))
        c = subprocess.run(self.args(**kwargs), capture_output=True, timeout=30)
        self.assertEqual(c.returncode, int(status != "compared"), (c.stderr[:100], c.stdout[-260:]))
        self.assertFalse(c.stderr)
        self.assertEqual((sha(self.dump), sha(self.log)), pins)
        doc = json.loads(c.stdout)
        self.assertEqual(doc["schema"], "kn.crash_diagnosis.v12")
        self.assertEqual(doc["dump_sha256"], pins[0])
        x = doc["storage_window"]
        self.assertEqual(x["schema"], "kn.storage_reset_window.v1")
        self.assertEqual(x["status"], status)
        self.assertEqual(x["storage_record_id"], str(kwargs.get("selected", RECORD_ID)))
        self.assertFalse(x["same_device_verified"] or x["same_host_boot_verified"] or x["reset_cause_verified"])
        self.assertFalse(doc["source_authenticated"] or doc["assessment"]["host_crash_verified"])
        self.assertIsNone(doc["assessment"]["attributed_cause"])
        if status != "compared":
            self.assertEqual(x["storage_publication_order"], "unresolved")
            self.assertIsNone(x["storage_minus_dump_100ns"])
        h, = [item for item in doc["assessment"]["hypotheses"]
              if item["candidate"] == "storage_reset_between_saved_starts"]
        self.assertEqual(h["state"], state)
        for key, applies in (("support", "between_saved_starts"), ("contrary", "during_receiving_startup"),
                             ("missing", "unresolved")):
            self.assertEqual(bool(h[key]), applies == state)
            for path in h[key]:
                value = doc
                for field in path[1:].split("/"):
                    value = value[field]
                self.assertIsNotNone(value)
        for forbidden in (b"knlivedbg-owned-fixture", bytes(range(64)).hex().encode(),
                          b"kn-storage-window-", b".evtx", b".dmp", b"raidport1"):
            self.assertNotIn(forbidden, c.stdout.lower())
        return doc

    def test_two_warnings_on_opposite_sides_of_boot(self):
        raw = subprocess.check_output(["wevtutil.exe", "qe", self.log, "/lf:true", "/q:*", "/f:xml", "/uni:true"],
                                      timeout=30).decode("utf-16le").lstrip("\ufeff")
        events = ET.fromstring("<events>" + raw + "</events>")
        self.assertEqual(len(events), 7)
        for offset, seconds, state, period, order in (
                (0, 0, "between_saved_starts", "previous", "before_dump_second"),
                (2, 32, "during_receiving_startup", "receiving", "after_dump_second")):
            row = events[3 + offset]
            self.assertEqual(row.find("{*}System/{*}Provider").attrib, {"Name": "stornvme"})
            self.assertEqual(row.findtext("{*}System/{*}EventID"), "129")
            self.assertEqual(row.findtext("{*}EventData/{*}Data"), r"\Device\RaidPort1")
            event_id = int(row.findtext("{*}System/{*}EventRecordID"))
            self.assertEqual(event_id, RECORD_ID + offset)
            doc = self.check_window("compared", state, selected=event_id, pin=PIN.upper())
            self.assertEqual(doc["reboot_event"]["log_sha256"], PIN)
            self.assertTrue(doc["clock_history"]["saved_window_complete"])
            self.assertTrue(doc["boot_window"]["previous_start_in_estimated_boot"])
            x = doc["storage_window"]
            self.assertIs(x["recorded_tuple_equal"], True)
            self.assertIs(x["storage_provider_in_driver_text"], True)
            self.assertEqual((x["storage_record_window"], x["storage_timestamp_window"]), (period, period))
            event = x["storage_event"]
            self.assertEqual(event["raid_port_number"], 1)
            binary = bytes.fromhex(row.findtext("{*}EventData/{*}Binary"))
            self.assertEqual(binary, bytes(range(64)))
            self.assertEqual(event["storage_binary_sha256"], hashlib.sha256(binary).hexdigest())
            self.assertEqual(event["storage_typed_filetime"], str(FILETIME + seconds * SECOND))
            self.assertEqual(event["storage_xml_filetime"], event["storage_typed_filetime"])
            self.assertEqual(x["storage_publication_order"], order)
            start = FILETIME - FILETIME % SECOND + 7 * SECOND
            gap = FILETIME + seconds * SECOND - start
            self.assertEqual(x["storage_minus_dump_100ns"], dict(minimum=str(gap - SECOND + 1), maximum=str(gap)))

    def test_same_second_and_no_matching_text(self):
        self.dump.write_bytes(dump(0, 120, label="Other"))
        x = self.check_window("compared", "between_saved_starts")["storage_window"]
        self.assertIs(x["storage_provider_in_driver_text"], False)
        self.assertEqual(x["storage_publication_order"], "within_dump_second")
        self.assertEqual(x["storage_minus_dump_100ns"], dict(minimum="-8765432", maximum="1234567"))

    def test_unqualified_flags_preserve_observations_only(self):
        binary = dump(attrs=0x1008)
        ip, = struct.unpack_from("<Q", binary, 0x348 + 0xf8)
        struct.pack_into("<I", binary, 0x1038, 0xdff)
        struct.pack_into("<II", binary, 0x2078, 0x9000, 1)
        struct.pack_into("<QII", binary, 0x9000, ip, 0xa000, 16)
        binary[0xa000:0xa010] = bytes(range(16))
        self.dump.write_bytes(binary)
        doc = self.check_window("dump_stop_unqualified", "between_saved_starts")
        x = doc["storage_window"]
        self.assertIs(x["recorded_tuple_equal"], True)
        self.assertIs(x["storage_provider_in_driver_text"], True)
        comparison = doc["whea_driver"]["driver_frame_comparison"]
        self.assertEqual(comparison["driver_frame_rows"][0]["driver_text_indices"], [0])
        self.assertEqual(comparison["overlap_frame_count"], 1)
        window = doc["instruction_window"]
        self.assertEqual((window["status"], window["instruction_window_role"]), ("matched", "saved_stack_top"))
        self.assertEqual(window["saved_window_sha256"], hashlib.sha256(bytes(range(16))).hexdigest())
        words = doc["whea_driver"]["driver_stack_words"]
        self.assertEqual((words["status"], words["matching_stack_words"]), ("compared", 0))
        self.assertEqual((words["matching_return_slots"], words["driver_return_word_hits"]), (1, 0))
        self.assertIsNone(doc["reboot_event"]["same_stop_tuple"])
        self.assertEqual(doc["reboot_timeline"]["status"], "dump_stop_unqualified")
        self.assertIsNone(doc["boot_window"]["previous_start_in_estimated_boot"])
        self.assertIsNotNone(x["stored_dump_second"])

    def test_inconsistent_stop_and_invalid_clock(self):
        for fields, reason in ((dict(other=1), "restart_tuple_conflict"), (dict(source=5), "restart_tuple_conflict"),
                               (dict(captured=31), "driver_text_unavailable"), (dict(attrs=0x18), "driver_text_unavailable"),
                               (dict(seconds=32), "dump_placement_unresolved"), (dict(uptime=0), "dump_uptime_unavailable"),
                               (dict(uptime=12), "dump_uptime_conflict")):
            with self.subTest(fields=fields):
                self.dump.write_bytes(dump(**fields))
                x = self.check_window(reason, "between_saved_starts")["storage_window"]
                self.assertIs(x["recorded_tuple_equal"], reason != "restart_tuple_conflict")
                if reason == "driver_text_unavailable":
                    self.assertIsNone(x["storage_provider_in_driver_text"])

    def test_history_and_order_counterexamples(self):
        for cfg, reason in ((dict(seconds=32), "storage_sequence_time_conflict"),
                            (dict(seconds=-130), "storage_timestamp_outside_boot_pair"),
                            (dict(step=True), "boot_window_unavailable"),
                            (dict(shutdown=True), "shutdown_marker_observed"),
                            (dict(computer="other-host"), "saved_window_incomplete")):
            with self.subTest(cfg=cfg):
                self.log.write_bytes(storage_records(**cfg))
                d = self.check_window(reason)
                x = d["storage_window"]
                if cfg.get("step"):
                    self.assertEqual(d["boot_window"]["status"], "boot_clock_step_observed")
                if reason == "storage_sequence_time_conflict":
                    self.assertEqual((x["storage_record_window"], x["storage_timestamp_window"]),
                                     ("previous", "receiving"))
                if reason == "saved_window_incomplete":
                    self.assertIsNone(x["storage_event"])

    def test_wrong_source_or_fields(self):
        self.check_window("storage_event_unavailable", selected=RECORD_ID - 1)
        self.check_window("boot_window_unavailable", first=RECORD_ID)
        for number in (0, 2**32 - 1):
            with self.subTest(port=number):
                self.log.write_bytes(storage_records(port=rf"\Device\RaidPort{number}"))
                row = self.check_window("compared", "between_saved_starts")["storage_window"]["storage_event"]
                self.assertEqual(row["raid_port_number"], number)
        for cfg, why in ((dict(provider="not-storage"), "different_event_source"),
                         (dict(qualifier=12), "unsupported_storage_template"),
                         (dict(body=bytes(63)), "unsupported_storage_fields"),
                         (dict(port=r"\Device\RaidPort01"), "unsupported_port_name"),
                         (dict(port=r"\Device\RaidPort4294967296"), "unsupported_port_name"),
                         (dict(port=r"\Device\RaidPort1 "), "unsupported_port_name")):
            with self.subTest(cfg=cfg):
                self.log.write_bytes(storage_records(**cfg))
                x = self.check_window("storage_event_unavailable")["storage_window"]
                self.assertEqual(x["storage_record_status"], why)
                self.assertIsNone(x["storage_provider_in_driver_text"])
                self.assertIsNone(x["storage_event"])

    def test_missing_duplicate_and_maximum_ids(self):
        source = self.log
        self.log = self.root / "gap.evtx"
        export_records(source, self.log, [i for i in range(FIRST, LAST + 1) if i != RECORD_ID + 2])
        report = self.check_window("saved_window_incomplete")
        self.assertIsNone(report["storage_window"]["storage_event"])
        self.log = self.root / "duplicate.evtx"
        numbered_copy(source, self.log, [(i, RECORD_ID if i == RECORD_ID + 2 else i) for i in range(FIRST, LAST + 1)])
        report = self.check_window("saved_window_incomplete")
        self.assertIsNone(report["storage_window"]["storage_event"])
        self.log = self.root / "maximum.evtx"
        numbered_copy(source, self.log, [(i, MAX_RECORD_ID - (LAST - i)) for i in range(FIRST, LAST + 1)])
        self.check_window("compared", "between_saved_starts", first=MAX_RECORD_ID - 6, last=MAX_RECORD_ID,
                          selected=MAX_RECORD_ID - 3)
        self.assertEqual(sha(source), PIN)

    def test_pin_and_protected_outputs(self):
        report = self.check_window("saved_window_incomplete", pin="a" * 64)
        self.assertEqual(report["reboot_event"]["status"], "event_digest_mismatch")
        self.assertIsNone(report["storage_window"]["storage_event"])
        for path in [self.log, self.dump]:
            original = sha(path)
            alias = path.with_suffix(".alias")
            os.link(path, alias)
            for target in (path, alias):
                with target.open("ab") as sink:
                    valid = subprocess.run(self.args(), stdout=sink, stderr=subprocess.PIPE, timeout=30)
                    invalid = subprocess.run(self.args() + ["extra"], stderr=sink, stdout=subprocess.PIPE, timeout=30)
                self.assertEqual((valid.returncode, invalid.returncode), (2, 2))
                self.assertEqual(sha(path), original)
            alias.unlink()

    def test_cli_limits_and_exclusive_mode(self):
        args = self.args()
        for invalid in [self.args(selected=n) for n in (0, FIRST - 1, LAST, LAST + 1, 2**64)] + [
                args[:-1], args + args[-2:], args[:-3] + args[-2:], args[:5] + args[-2:],
                args[:5] + ["--whea-driver"] + args[5:], args[:5] + ["--whea"] + args[5:],
                args[:5] + ["--fault-site"] + args[5:], args[:5] + ["--exception-context"] + args[5:],
                self.args(first=1, last=RECORD_ID + 8192)]:
            result = subprocess.run(invalid, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 2)
            self.assertFalse(result.stdout)
            self.assertIn(b"--storage-record-id", result.stderr)
        help_text = subprocess.check_output([EXE, "--help"], timeout=15)
        self.assertIn(b"--storage-record-id", help_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve(strict=True)
    unittest.main(argv=["test-storage-window"], verbosity=2)
