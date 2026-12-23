"""Compare pinned AMD64 dump fields with two retained WER archives and native Windows event properties."""
import argparse
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import unittest


def script(name):
    return runpy.run_path(str(Path(__file__).with_name(name + ".py")))


WER = script("test-wer-reports")
OFFLINE = script("test-offline-events")
EVTX = WER["numbers"]
TRIAGE = script("test-crash-diagnosis")["triage"]
AUDIT = script("validate-public-content")["inspect"]
digest = WER["digest"]


def synthetic(stop, attrs=0):
    data = TRIAGE(int(stop[0]), attributes=attrs)
    struct.pack_into("<4Q", data, 0x40, *map(int, stop[1:]))
    return data


def selection(system, application, report, app, restart=None):
    args = ["--wer-system-log", system, "--system-sha256", digest(system), "--system-record", str(report),
            "--application-log", application, "--application-sha256", digest(application), "--application-record", str(app)]
    if restart is not None:
        args.extend(["--restart-record", str(restart)])
    return args


def hypothesis(doc):
    item, = (x for x in doc["assessment"]["hypotheses"] if x["candidate"] == "wer_reports_describe_dump_stop")
    return item


class WerDump(unittest.TestCase):
    # Use the same inheritance and independent cursor checks as the other event modes.
    request = OFFLINE["OfflineEvents"].request

    @classmethod
    def setUpClass(cls):
        cls.request.__globals__["EXE"] = EXE
        cls.pins = digest(SYSTEM), digest(APPLICATION)
        rows = WER["oracle"](SYSTEM, APPLICATION)
        cls.system, cls.restart, matching = WER["select"](rows)
        cls.app, cls.repeated = matching[:2]
        cls.other = next(r for r in rows["application"] if r["guid"] != cls.system["guid"] and r["stop"] != cls.system["stop"])
        temp = tempfile.TemporaryDirectory(prefix="kn-wer-selected-")
        cls.addClassCleanup(temp.cleanup)
        cls.sys_log = Path(temp.name) / "system \u0394.evtx"
        cls.app_log = Path(temp.name) / "application \u0394.evtx"
        first, last = int(cls.restart["id"]), int(cls.system["id"])
        query = f"*[System[EventRecordID >= {first} and EventRecordID <= {last}]]"
        subprocess.run(["wevtutil.exe", "epl", SYSTEM, cls.sys_log, "/lf:true", "/q:" + query],
                       capture_output=True, check=True, timeout=45)
        EVTX["export_records"](APPLICATION, cls.app_log, [int(r["id"]) for r in (cls.app, cls.repeated, cls.other)])

    @classmethod
    def tearDownClass(cls):
        if cls.pins != (digest(SYSTEM), digest(APPLICATION)):
            raise AssertionError("retained archives changed")

    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn-wer-dump-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.dump = self.root / "saved \u0394.dmp"
        self.dump.write_bytes(synthetic(self.system["stop"]))

    def args(self, restart=True, app=None):
        return selection(self.sys_log, self.app_log, self.system["id"], (app or self.app)["id"],
                         self.restart["id"] if restart else None)

    def command(self, args):
        return [EXE, "--crash-diagnose", self.dump, "--sha256", digest(self.dump), *args]

    def both(self, args, code):
        files = {p: digest(p) for p in (self.dump, args[1], args[7])}
        trial = subprocess.run(self.command(args), capture_output=True, cwd=self.root, timeout=45)
        self.assertEqual((trial.returncode, trial.stderr), (code, b""))
        self.assertTrue(AUDIT("private.txt", trial.stdout))
        doc = json.loads(trial.stdout)
        self.assertEqual(doc["schema"], "kn.crash_diagnosis.v13")
        self.assertEqual(doc, self.request(args, code))
        self.assertEqual(files, {p: digest(p) for p in files})
        for private in (b"kn-wer-selected-", b"kn-wer-dump-", b".evtx", b".dmp"):
            self.assertNotIn(private, trial.stdout.lower())
        return doc

    def observe(self, args, status, state="unresolved"):
        success = status == "matching_recorded_fields"
        doc = self.both(args, 0 if success else 1)
        row = doc["wer_evidence"]
        self.assertEqual((row["schema"], row["status"]), ("kn.wer_dump_comparison.v1", status))
        self.assertFalse(row["same_host_boot_verified"])
        self.assertFalse(doc["source_authenticated"] or doc["assessment"]["host_crash_verified"])
        self.assertIsNone(row["attributed_cause"])
        self.assertIsNone(doc["assessment"]["attributed_cause"])
        self.assertEqual(row["system_log"]["wer_log_sha256"], args[3])
        self.assertEqual(row["application_log"]["wer_log_sha256"], args[9])
        self.assertEqual(doc["dump_sha256"], digest(self.dump))
        h = hypothesis(doc)
        self.assertEqual(h["state"], state)
        self.assertEqual(bool(h["contrary"]), state == "conflicting_recorded_fields")
        self.assertTrue(h["next"])
        self.assertIn("/wer_evidence/same_host_boot_verified", h["missing"])
        for kind in ("support", "contrary", "missing"):
            for pointer in h[kind]:
                value = doc
                for part in pointer.removeprefix("/").split("/"):
                    value = value[part]
                if kind != "missing":
                    self.assertIsNotNone(value)
        return doc

    def test_pair_and_repeated_publication(self):
        for restart, app in ((False, self.app), (True, self.app), (True, self.repeated)):
            args = self.args(restart, app)
            doc = self.observe(args, "matching_recorded_fields", "supported_by_recorded_fields")
            row = doc["wer_evidence"]
            native = self.system["stop"]
            raw = self.dump.read_bytes()
            self.assertEqual([str(struct.unpack_from("<I", raw, 0x38)[0]),
                              *map(str, struct.unpack_from("<4Q", raw, 0x40))], native)
            self.assertEqual(doc["header"]["bugcheck"], doc["dbgeng"]["bugcheck"])
            self.assertTrue(row["wer_dump_stop_qualified"])
            for log, source in (("system_log", self.system), ("application_log", app)):
                record = row[log]["report"]
                self.assertEqual(record["wer_report_guid"], source["guid"])
                self.assertEqual(record["wer_record_id"], source["id"])
                self.assertEqual(record["wer_event_filetime"], source["time"])
                self.assertEqual([record["wer_bugcheck_code"], *record["wer_bugcheck_parameters"]], native)
            for field in ("wer_system_vs_header", "wer_application_vs_header", "wer_restart_vs_header"):
                expected = None if not restart and field == "wer_restart_vs_header" else dict(
                    wer_header_code_match=True, wer_header_parameter_matches=[True] * 4, wer_header_tuple_match=True)
                self.assertEqual(row[field], expected)
            standalone = WER["arguments"](EXE, self.sys_log, args[3], args[5], self.app_log, args[9], args[11],
                                          args[13] if restart else None)
            prior = json.loads(subprocess.check_output(standalone, timeout=45))
            for key in ("system_log", "application_log", "report_pair", "restart_interval"):
                self.assertEqual(row[key], prior[key])

    def test_each_header_field_can_disagree(self):
        for i in range(5):
            with self.subTest(index=i):
                values = list(map(int, self.system["stop"]))
                values[i] ^= 0x8000 if not i else 1 << 63
                self.dump.write_bytes(synthetic(values))
                doc = self.observe(self.args(), "conflicting_recorded_fields", "conflicting_recorded_fields")
                row = doc["wer_evidence"]
                self.assertEqual(row["report_pair"]["status"], "matching_recorded_report")
                for field in ("wer_system_vs_header", "wer_application_vs_header", "wer_restart_vs_header"):
                    item = row[field]
                    self.assertFalse(item["wer_header_tuple_match"])
                    self.assertEqual([item["wer_header_code_match"], *item["wer_header_parameter_matches"]],
                                     [j != i for j in range(5)])
                    self.assertIn("/wer_evidence/" + field, hypothesis(doc)["contrary"])

    def test_reports_disagree_or_one_is_absent(self):
        doc = self.observe(self.args(app=self.other), "conflicting_recorded_fields", "conflicting_recorded_fields")
        row = doc["wer_evidence"]
        self.assertTrue(row["wer_system_vs_header"]["wer_header_tuple_match"])
        self.assertFalse(row["wer_application_vs_header"]["wer_header_tuple_match"])
        self.assertFalse(row["report_pair"]["same_wer_report_id"])
        missing = self.args()
        missing[11] = str(EVTX["MAX_RECORD_ID"])
        doc = self.observe(missing, "report_pair_unresolved")
        self.assertIsNone(doc["wer_evidence"]["wer_application_vs_header"])
        self.assertIn("/wer_evidence/wer_application_vs_header", hypothesis(doc)["missing"])

    def test_incomplete_restart_interval(self):
        gap = self.root / "gap.evtx"
        EVTX["export_records"](self.sys_log, gap, [int(self.restart["id"]), int(self.system["id"])])
        args = selection(gap, self.app_log, self.system["id"], self.app["id"], self.restart["id"])
        doc = self.observe(args, "restart_interval_unresolved")
        row = doc["wer_evidence"]
        self.assertTrue(row["wer_restart_vs_header"]["wer_header_tuple_match"])
        self.assertEqual(row["restart_interval"]["coverage"], "incomplete_record_coverage")
        self.assertIn("/wer_evidence/restart_interval/coverage", hypothesis(doc)["missing"])

    def test_unqualified_attributes_and_missing_stop(self):
        for flags in (0x1008, 0x10, 0x20):
            self.dump.write_bytes(synthetic(self.system["stop"], flags))
            row = self.observe(self.args(), "dump_stop_unqualified")["wer_evidence"]
            self.assertFalse(row["wer_dump_stop_qualified"])
            self.assertTrue(row["wer_system_vs_header"]["wer_header_tuple_match"])
        self.dump.write_bytes(synthetic([0] * 5))
        row = self.observe(self.args(), "dump_stop_unqualified")["wer_evidence"]
        self.assertIsNone(row["wer_system_vs_header"])

    def test_hash_mismatch_and_duplicate_archives(self):
        for pos in (3, 9):
            args = self.args()
            args[pos] = "f" * 64
            doc = self.both(args, 1)
            self.assertEqual(doc["status"], "event_digest_mismatch")
            self.assertEqual(set(doc), {"schema", "status", "attributed_cause"})
        args = self.args()
        args[7], args[9] = args[1], args[3]
        self.assertEqual(self.both(args, 1)["status"], "event_source_unavailable")
        copy = self.root / "copy.evtx"
        copy.write_bytes(self.sys_log.read_bytes())
        args[7] = copy
        self.assertEqual(self.both(args, 1)["status"], "shared_archive_input")

    def test_policy_and_redirected_aliases(self):
        args = self.args()
        for kind in (dict(literal=True), dict(omit=True), dict(mode="observe"), dict(probe=True)):
            self.assertEqual(self.request(args, 5, **kind)["status"], "blocked_by_policy")
        for original in (self.dump, self.sys_log, self.app_log):
            alias = self.root / ("alias-" + original.name)
            os.link(original, alias)
            pin = digest(original)
            with alias.open("ab") as sink:
                self.request(args, 2, sink=sink)
                trial = subprocess.run(self.command(args), stdout=sink, stderr=subprocess.PIPE, timeout=40)
                self.assertEqual((trial.returncode, trial.stderr), (2, b""))
                trial = subprocess.run(self.command(args + ["--extra"]), stdout=subprocess.PIPE, stderr=sink, timeout=40)
                self.assertEqual((trial.returncode, trial.stdout), (2, b""))
            self.assertEqual(digest(original), pin)
        for bad in (args[:-1], args + ["--whea"], args + ["--restart-record", "2"], [*args[:-1], "0"],
                    [*args[:-1], str(1 << 64)], [*args[:11], "bad"]):
            self.assertEqual(self.request(bad, 5)["status"], "blocked_by_policy")
            trial = subprocess.run(self.command(bad), capture_output=True, timeout=40)
            self.assertEqual(trial.returncode, 2)
            self.assertFalse(trial.stdout)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--system", type=Path, required=True)
    parser.add_argument("--application", type=Path, required=True)
    opts = parser.parse_args()
    EXE, SYSTEM, APPLICATION = (p.resolve(strict=True) for p in (opts.exe, opts.system, opts.application))
    unittest.main(argv=["test-wer-crash"], verbosity=2)
