"""Compare a controlled System export and owned AMD64 dumps through the saved crash CLI."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

from evtx_record_fixture import MAX_RECORD_ID, numbered_copy
from whea_archive_fixture import FILETIME, FIXTURE_SHA256, RECORD_ID, WHEA, sample, single_record


def sha(data):
    return hashlib.sha256(data).hexdigest()


class ArchiveComparison(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="kn-whea-archive-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.dump = self.root / "saved \u0394.dmp"
        self.log = self.root / "system \u0394.evtx"
        self.payload = sample()
        self.dump.write_bytes(WHEA["small_dump"](self.payload))
        self.log.write_bytes(single_record())

    def args(self, number=RECORD_ID, pin=None):
        return [EXE, "--crash-diagnose", self.dump, "--sha256", sha(self.dump.read_bytes()), "--whea",
                "--event-log", self.log, "--event-sha256", pin or sha(self.log.read_bytes()),
                "--event-record-id", str(number)]

    def observe(self, status, same=None, number=RECORD_ID, pin=None, extra=()):
        before = self.dump.read_bytes()
        c = subprocess.run([*self.args(number, pin), *extra], capture_output=True, timeout=30)
        self.assertEqual(c.stderr, b"")
        self.assertEqual(before, self.dump.read_bytes())
        data = json.loads(c.stdout)
        self.assertEqual(data["schema"], "kn.crash_diagnosis.v9")
        self.assertEqual(data["dump_sha256"], sha(before))
        event = data["whea_event"]
        self.assertEqual(event["schema"], "kn.whea_event_comparison.v2")
        self.assertEqual(event["status"], status)
        self.assertIs(event["same_payload_bytes"], same)
        self.assertEqual(c.returncode, 1 if same is None else 0)
        self.assertIs(event["source_authenticated"], False)
        self.assertIs(data["assessment"]["host_crash_verified"], False)
        self.assertIsNone(data["assessment"]["attributed_cause"])
        source = event["whea_archive"]
        self.assertEqual(source["requested_record_id"], str(number))
        if source["log_sha256"] is not None:
            raw = self.log.read_bytes()
            self.assertEqual((source["log_sha256"], source["log_bytes"]), (sha(raw), len(raw)))
        h, = (x for x in data["assessment"]["hypotheses"] if x["candidate"] == "same_whea_record_bytes_in_saved_log")
        self.assertEqual(h["state"], "unresolved" if same is None else "supported_by_payloads" if same else "different_payloads")
        self.assertEqual((bool(h["support"]), bool(h["contrary"]), bool(h["missing"])),
                         (same is True, same is False, same is None))
        for pointer in h["support"] + h["contrary"] + h["missing"]:
            value = data
            for key in pointer[1:].split("/"):
                value = value[key]
            self.assertIsNotNone(value)
        if same is not None:
            self.assertIn("/whea_event/whea_archive/typed_whea_fields", h["support"] + h["contrary"])
            self.assertEqual(event["event"]["event_record_id"], str(number))
        for token in (self.payload.hex(), "knlivedbg-owned-fixture", "kn-whea-archive-", ".evtx", ".dmp"):
            self.assertNotIn(token.encode(), c.stdout.lower())
        return data, c.stdout

    def test_original_fields_and_replay(self):
        # Use the Windows XML export and the generated CPER bytes as separate references.
        output = subprocess.check_output(["wevtutil.exe", "qe", self.log, "/lf:true", "/f:xml", "/uni:true"], timeout=30)
        xml = ET.fromstring(output.decode("utf-16le").lstrip("\ufeff"))
        self.assertEqual(xml.findtext("{*}System/{*}EventRecordID"), str(RECORD_ID))
        self.assertEqual(xml.findtext("{*}System/{*}Computer"), "KnLiveDbg-Owned-Fixture")
        self.assertEqual(bytes.fromhex(xml.find(".//{*}Data[@Name='RawData']").text), self.payload)
        data, original = self.observe("matching_payload_bytes", True, pin=FIXTURE_SHA256.upper())
        self.assertEqual(original, self.observe("matching_payload_bytes", True)[1])
        self.assertEqual(data["whea_record"]["status"], "linked")
        event = data["whea_event"]
        self.assertEqual(event["event"]["system_time_utc"], xml.find("{*}System/{*}TimeCreated").get("SystemTime"))
        self.assertEqual(event["event"]["provider"], "Microsoft-Windows-WHEA-Logger")
        self.assertEqual(event["event"]["channel"], "System")
        self.assertEqual(event["payload_sha256"], event["dump_record_sha256"])
        self.assertEqual(event["payload_sha256"], sha(self.payload))
        self.assertEqual((event["payload_bytes"], event["declared_payload_bytes"]), (len(self.payload),) * 2)
        self.assertEqual(event["whea_archive"]["typed_whea_fields"], dict(event_id=1, version=0, property_count=2,
                         filetime_100ns=str(FILETIME), payload_bytes=len(self.payload), payload_sha256=sha(self.payload)))
        self.assertEqual(event["whea_archive"]["log_sha256"], FIXTURE_SHA256)
        self.assertNotEqual(event["xml_sha256"], FIXTURE_SHA256)
        self.assertEqual(sha(self.log.read_bytes()), FIXTURE_SHA256)
        self.observe("record_not_found", number=1)

    def test_disagreement_and_short_dump(self):
        changed = bytearray(self.payload)
        changed[-1] ^= 1
        self.dump.write_bytes(WHEA["small_dump"](changed))
        data, _ = self.observe("different_payload_bytes", False)
        self.assertEqual(data["whea_event"]["dump_record_sha256"], sha(changed))
        self.assertEqual(data["whea_event"]["payload_sha256"], sha(self.payload))
        self.dump.write_bytes(WHEA["small_dump"](self.payload, captured=80))
        data, _ = self.observe("dump_record_unavailable")
        self.assertIsNone(data["whea_event"]["dump_record_sha256"])
        self.assertEqual(data["whea_event"]["payload_sha256"], sha(self.payload))
        self.assertNotEqual(data["whea_record"]["status"], "linked")

    def test_unsigned_record_ids(self):
        source = self.log
        for number in (2**53 + 1, 2**63 + 15, MAX_RECORD_ID):
            with self.subTest(record=number):
                self.log = self.root / f"{number}.evtx"
                numbered_copy(source, self.log, [(RECORD_ID, number)])
                self.observe("matching_payload_bytes", True, number=number)
                self.observe("record_not_found")

    def test_reboot_selection_stays_separate(self):
        other = ["--reboot-log", self.log, "--log-sha256", FIXTURE_SHA256, "--record-id", "1"]
        data, _ = self.observe("matching_payload_bytes", True, extra=other)
        self.assertEqual(data["reboot_event"]["status"], "record_not_found")
        other[-1] = str(RECORD_ID)
        data, _ = self.observe("matching_payload_bytes", True, extra=other + ["--compare-time", "--clock-history-from",
                                                                          str(RECORD_ID), "--boot-window"])
        self.assertEqual(data["reboot_event"]["status"], "different_event_source")
        self.assertIsNone(data["reboot_event"]["same_stop_tuple"])
        self.assertIn("boot_window", data)
        self.assertEqual(sha(self.log.read_bytes()), FIXTURE_SHA256)

    def test_archive_failures(self):
        bad = "0" * 64
        data, _ = self.observe("event_digest_mismatch", pin=bad)
        self.assertEqual(data["whea_event"]["whea_archive"]["log_sha256"], FIXTURE_SHA256)
        self.assertIsNone(data["whea_event"]["xml_sha256"])
        for blob, status in ((b"text", "unsupported_event_archive"), (b"ElfFile\0" + bytes(512), "event_query_failed")):
            self.log.write_bytes(blob)
            data, _ = self.observe(status)
            self.assertIsNone(data["whea_event"]["payload_sha256"])
            self.assertIsNone(data["whea_event"]["whea_archive"]["typed_whea_fields"])
        with self.log.open("wb") as sink:
            sink.truncate((256 << 20) + 1)
        self.observe("event_source_unavailable", pin=bad)
        self.log.unlink()
        self.observe("event_source_unavailable", pin=bad)

    def test_writers_junction_and_output_aliases(self):
        import _winapi
        with self.log.open("ab"):
            self.observe("event_source_unavailable", pin=FIXTURE_SHA256)
        for path in (self.log, self.dump):
            alias = self.root / "alias"
            original = path.read_bytes()
            os.link(path, alias)
            for stream, cmd in (("stdout", self.args()), ("stderr", self.args(0)),
                                ("stderr", self.args() + ["--event-log", self.log])):
                with alias.open("ab") as sink:
                    result = subprocess.run(cmd, **{stream: sink}, timeout=30)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(path.read_bytes(), original)
            alias.unlink()
        parent = self.root / "original"
        parent.mkdir()
        self.log.rename(parent / self.log.name)
        junction = self.root / "junction"
        _winapi.CreateJunction(str(parent), str(junction))
        try:
            self.log = junction / self.log.name
            self.observe("event_source_unavailable", pin=FIXTURE_SHA256)
        finally:
            junction.rmdir()

    def test_syntax_and_dump_pin(self):
        full = self.args()
        for cmd in [self.args(n) for n in ("0", "-1", " 1", "1e3", "0x1", 2**64)] + [
                full[:-2], full[:-1], full[:-2] + ["--record-id", str(RECORD_ID)],
                full[:5] + full[6:], full + full[6:], self.args(pin="abc"),
                full + ["--event-xml", self.log, "--event-sha256", FIXTURE_SHA256]]:
            with self.subTest(args=cmd[5:]):
                process = subprocess.run(cmd, capture_output=True, timeout=20)
                self.assertEqual((process.returncode, process.stdout), (2, b""))
                self.assertIn(b"--event-record-id", process.stderr)
        full[4] = "f" * 64
        process = subprocess.run(full, capture_output=True, timeout=20)
        self.assertNotEqual(process.returncode, 0)
        result = json.loads(process.stdout)
        self.assertEqual(result["schema"], "kn.crash_diagnosis.v9")
        self.assertEqual(result["status"], "digest_mismatch")
        self.assertNotIn("whea_event", result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    EXE = parser.parse_args().exe.resolve(strict=True)
    unittest.main(argv=["test-whea-archive"], verbosity=2)
