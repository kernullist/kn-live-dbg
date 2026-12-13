"""Cross-check file lifetime and name evidence in scheduler waits against typed TraceEvent and TDH."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_file_lifetimes as engine
import scheduler_lifetime_reader as native

FILES = runpy.run_path(str(HERE/"test-scheduler-files.py"))
NAMES = runpy.run_path(str(HERE/"test-etl-file-names.py"))
LIFE = runpy.run_path(str(HERE/"test-etl-file-lifetime.py"))
pin, TASKBAR = FILES["pin"], FILES["TASKBAR"]


def invoke(*args, code):
    proc = subprocess.run([sys.executable, "-I", "-B", HERE/"measure-scheduler-waits.py", *map(str, args)],
                          capture_output=True, timeout=300)
    if proc.returncode != code or (proc.stdout if code == 2 else proc.stderr):
        raise AssertionError((proc.returncode, code, proc.stderr[-320:]))
    return json.loads(proc.stdout) if code != 2 else None


def verify(case, d, traceevent, etl):
    """Independently read the selected events and the later rundown. No path is inferred at I/O."""
    z = d["scheduler_file_lifetimes"]
    files, disk = d["scheduler_files"], d["scheduler_disk"]
    contexts = files["contexts"]
    case.assertEqual(z["scope_gaps"], ["file_lifetime_unconfirmed"] if contexts else [])
    case.assertEqual(z["observed_opens"], [])
    case.assertIsNone(z["path_at_io"])
    case.assertFalse(z["persistent_file_identity_established"] or z["causal_wait_established"])
    if contexts:
        page = z["name_query"]["page"]
        NAMES["independent"](traceevent, etl, page, include_issuer=True)
        case.assertEqual(page["name_history"]["name_records_seen"], 158749)
    else:
        case.assertIsNone(z["name_query"])
    case.assertEqual(len(z["lifetime_queries"]), len(contexts))
    case.assertEqual(len(z["context_bindings"]), len(contexts))
    for i, c in enumerate(contexts):
        link = z["context_bindings"][i]
        case.assertEqual((link["file_context"], link["key_relation"]), (i, "equal"))
        query = z["lifetime_queries"][link["lifetime_index"]]
        case.assertIsNone(query["file_generation"])
        original = query["page"]
        rows = LIFE["independent"](traceevent, etl, original, include_issuer=True)
        case.assertEqual([r["lifetime_witness"] for r in rows], ["io", "io_end"])
        case.assertEqual(original["lifetime_status"], "boundaries_unobserved")
        case.assertEqual(original["file_start"]["record_ordinal"], c["file_start_record"])
        case.assertEqual(original["io_completion"]["candidate_end"]["record_ordinal"], c["file_end_record"])
        sighting, = link["sightings"]
        name, = [r for r in page["name_history"]["records"] if r["record_ordinal"] == sighting["name_record"]]
        case.assertEqual((sighting["kind"], sighting["position"], name["opcode"]), ("rundown", "after", 36))
        case.assertTrue(sighting["matches_file_key"] and sighting["matches_disk_object"])
        case.assertGreater(name["record_ordinal"], c["file_end_record"])
        case.assertGreater(int(name["raw_timestamp"]), int(rows[-1]["raw_timestamp"]))
    matches = files["fault_comparison"]
    if matches is not None:
        case.assertEqual(len(z["fault_key_links"]), len(matches["pairs"]))
        for link in z["fault_key_links"]:
            pair = matches["pairs"][link["fault_read_pair"]]
            case.assertEqual(link["fault_file_key_value"], pair["disk_fields"]["fault_disk_object_value"])
            case.assertEqual(link["fault_file_object_value"], "different")
            case.assertEqual(link["file_context"], pair["file_reads"][0]["file_context"])
    totals = z["totals"]
    case.assertEqual(totals["shared_request_ticks"]["unresolved"], disk["totals"]["by_side_ticks"]["both"])
    for i, actor in enumerate(totals["actors"]):
        case.assertEqual(actor["lifetime_coverage_ticks"]["none_bracketed"], disk["totals"]["actors"][i]["disk_union_ticks"])
    case.assertIsNone(totals["attributed_delay_ticks"])
    for i, fragment in enumerate(z["fragments"]):
        case.assertEqual(fragment["file_fragment"], i)
        side = disk["fragments"][i]["overlap_side"]
        case.assertEqual(fragment["open_comparison"], "unresolved" if side == "both" else None)

class SharedIntervals(unittest.TestCase):
    def test_inverse_relations_are_unknown(self):
        for disk in ("different", "equal", "unreported", "different_pointer_width"):
            for key in ("different", "equal", "unreported"):
                pair = dict(disk_fields=dict(fault_disk_object_value=disk),
                            file_reads=[dict(file_context=0, fault_file_object_value="different")])
                link, = engine.fault_links(dict(fault_comparison=dict(pairs=[pair])), [dict(key_relation=key)])
                wanted = {("equal", "equal"):"equal", ("equal", "different"):"different",
                          ("different", "equal"):"different"}.get((disk, key), "unknown")
                self.assertEqual(link["fault_file_key_value"], wanted)


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        cls.out = cls.folder/"private result.json"
        cls.receipt = invoke(*cls.full, "--output", cls.out, code=1)
        cls.d = json.loads(cls.out.read_bytes())
        cls.z = cls.d["scheduler_file_lifetimes"]

    def replay(self, d, limit=32):
        z = d["scheduler_file_lifetimes"]
        calls = iter([z["name_query"], *z["lifetime_queries"]])

        def read(exe, image, args, directory, files, query):
            expected = next(calls)
            if args[-1] == "--file-names":
                self.assertEqual(args[2], ",".join(map(str, expected["name_selectors"])))
            else:
                self.assertEqual(args[-1], expected["lifetime_selector"])
            query.update(reader=expected["reader"], page=expected["page"])

        with patch.object(native, "read", read):
            return engine.measure(d, (None,)*5, (None, None), limit)

    def test_recorded_overlap(self):
        verify(self, self.d, self.traceevent, self.etl)
        self.assertEqual(self.z, self.replay(self.d))
        self.assertEqual(self.z["point"]["lifetime_bindings"], [0, 2])
        self.assertEqual(self.z["point"]["fault_file_spans"], [0, 1])
        self.assertEqual(self.z["totals"]["shared_request_ticks"]["unresolved"], "2756")
        self.assertEqual([s["sightings"][0]["name_record"] for s in self.z["context_bindings"]], [936133]*3)
        self.assertEqual({link["fault_file_key_value"] for link in self.z["fault_key_links"]}, {"equal"})

    def test_receipt(self):
        self.assertEqual(self.d["schema"], "kn.scheduler_wait_overlap.v10")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v10")
        self.assertEqual(self.receipt["observed_file_opens"], 0)
        self.assertEqual(self.receipt["status"], "partial")
        self.assertEqual(self.receipt["report_sha256"], pin(self.out))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.out), code=1), dict(self.receipt, matched=True))
        self.assertFalse(invoke(*self.full, "--check-report", "0"*64, code=1)["matched"])

    def test_options(self):
        for extra in (("--lifetime-limit", 0), ("--lifetime-limit", 65),
                      ("--lifetime-limit", 1, "--lifetime-limit", 1), ("--output", self.out)):
            invoke(*self.full, *extra, code=2)
        invoke(*self.selection, "--phases", "--file-lifetimes", code=2)
        invoke(*self.selection, *self.disk, "--lifetime-limit", 1, code=2)
        self.assertEqual(pin(self.out), self.receipt["report_sha256"])
        d = invoke(*self.selection, *self.disk, "--file-lifetimes", "--lifetime-limit", 2, code=1)
        self.assertNotIn("scheduler_faults", d)
        z = d["scheduler_file_lifetimes"]
        self.assertEqual(z, self.replay(self.d, 2))
        self.assertEqual(z["scope_gaps"], ["file_lifetime_budget"])
        self.assertIsNone(z["totals"])
        self.assertIsNone(z["point"])
        self.assertIsNone(z["name_query"])
        self.assertEqual(z["lifetime_queries"], [])
        self.assertEqual(d["scheduler_files"]["totals"], self.d["scheduler_files"]["totals"])

    def test_unavailable(self):
        d = deepcopy(self.d)
        d["scheduler_files"]["totals"] = None
        self.assertEqual(self.replay(d)["scope_gaps"], ["enclosing_operations_unavailable"])
        for split in (False, True):
            d = self.bracketed(split=split)
            d["scheduler_file_lifetimes"]["name_query"]["reader"]["exit_code"] = 1
            z = self.replay(d)
            self.assertEqual(z["scope_gaps"], ["name_records_unavailable"])
            self.assertEqual(z["status"], "partial")
            self.assertTrue(all(c["sightings"] is c["key_relation"] is None for c in z["context_bindings"]))
            self.assertTrue(all(f["fault_file_key_value"] == "unknown" for f in z["fault_key_links"]))
            verdict = "separate_opens" if split else "shared_open"
            self.assertEqual(z["totals"]["shared_request_ticks"][verdict], "2756")
        d = deepcopy(self.d)
        d["scheduler_file_lifetimes"]["lifetime_queries"][1]["page"]["source_status"] = "partial"
        z = self.replay(d)
        self.assertEqual(z["scope_gaps"], ["file_lifetime_source_incomplete"])
        self.assertEqual(len(z["lifetime_queries"]), 2)
        self.assertIsNone(z["context_bindings"])
        self.assertIsNone(z["observed_opens"])
        self.assertIsNone(z["totals"])

    def test_changed_records(self):
        for change in (lambda p:p.update(source_sha256="1"*64), lambda p:p.update(lifetime_status="bracketed"),
                       lambda p:p["lifetime_passes"][1]["coverage"].update(loss_marker_records=1),
                       lambda p:p["file_start"].update(issuing_tid=33228),
                       lambda p:p["io_completion"]["candidate_end"].update(record_ordinal=123970),
                       lambda p:p.update(create_record=4), lambda p:p.update(path_at_io="unverified"),
                       lambda p:p.update(open_path_status="observed", open_path_utf16le="0000")):
            d = deepcopy(self.d)
            change(d["scheduler_file_lifetimes"]["lifetime_queries"][0]["page"])
            with self.assertRaises(ValueError):
                self.replay(d)
        for change in (lambda p:p["name_history"].update(unresolved_spellings=1),
                       lambda p:p["operation_records"][1].update(issuing_tid=8932),
                       lambda p:p["name_history"]["records"][0].update(record_ordinal=123969)):
            d = deepcopy(self.d)
            change(d["scheduler_file_lifetimes"]["name_query"]["page"])
            with self.assertRaises(ValueError):
                self.replay(d)

    def bracketed(self, *, split):
        # A controlled extra open and close around the actual transfers. Keep original inputs immutable.
        d = deepcopy(self.d)
        z = d["scheduler_file_lifetimes"]
        base = z["lifetime_queries"][0]["page"]["file_start"]
        ordinal, at = base["record_ordinal"], int(base["raw_timestamp"])

        def event(n, t, op):
            return dict(base, record_ordinal=ordinal+n, raw_timestamp=str(at+t), opcode=op,
                        requested_bytes=None, file_offset=None, issuing_tid=None if op == 76 else 8932,
                        ntstatus=0 if op == 76 else None)

        if split:
            row = z["name_query"]["page"]["operation_records"][1]
            row["file_object_label"] = row["record_ordinal"]
        for query in z["lifetime_queries"]:
            p = query["page"]
            delta = 4 if split and p["file_start"]["issuing_tid"] == 33228 else 0
            opened = event(-20+delta, -200+delta, 64)
            end = event(-19+delta, -190+delta, 76)
            close = event(300+delta, 6000+delta, 66)
            p.update(lifetime_status="bracketed", boundary_status="candidate_interval",
                     matching_boundaries=2, boundary_records=[opened, close], create_record=opened["record_ordinal"],
                     close_record=close["record_ordinal"], open_path_status="unavailable")
            p["open_completion"].update(packet_status="completed", start_record=p["create_record"], candidate_end=end)
            query["reader"]["exit_code"] = 0
        return d

    def test_shared_open_control(self):
        for split, verdict in ((True, "separate_opens"), (False, "shared_open")):
            z = self.replay(self.bracketed(split=split))
            self.assertEqual(z["status"], "evaluated")
            self.assertEqual(len(z["observed_opens"]), 2 if split else 1)
            self.assertEqual(z["totals"]["shared_request_ticks"][verdict], "2756")
            self.assertFalse(z["persistent_file_identity_established"] or z["causal_wait_established"])
            self.assertEqual(z["totals"]["actors"][0]["lifetime_coverage_ticks"]["all_bracketed"], "2758")
        d = self.bracketed(split=False)
        d["scheduler_file_lifetimes"]["name_query"]["page"]["operation_records"][1]["file_object_label"] = 123904
        with self.assertRaisesRegex(ValueError, "reused file boundary"):
            self.replay(d)
        d = self.bracketed(split=False)
        p = d["scheduler_file_lifetimes"]["lifetime_queries"][1]["page"]
        p["boundary_records"][1]["raw_timestamp"] = p["file_start"]["raw_timestamp"]
        with self.assertRaises(ValueError):
            self.replay(d)

    def test_other_generations(self):
        root = self.folder/"adapter"
        (root/"wpt"/"Catalog").mkdir(parents=True)
        NAMES["unpack"](self.adapter, root, disk=True)
        program = root/NAMES["FILE_RECORD_PROGRAM"]
        for n, status in ((127317, "bracketed"), (239923, "bracketed"), (321728, "bracketed"),
                          (176104, "conflicting_boundaries"), (590633, "boundary_limit"), (86029, "close_not_observed")):
            code = int(status != "bracketed")
            page = json.loads(LIFE["run"]([self.exe, "--etl-file-lifetime", self.etl, "--sha256", TASKBAR, "--record", str(n)], code))
            LIFE["independent"](self.traceevent, self.etl, page, include_issuer=True)
            self.assertEqual(page["lifetime_status"], status)
            b = page["io_completion"]["candidate_end"]["record_ordinal"]
            raw = LIFE["run"]([program, self.etl, TASKBAR, f"{n},{b}"], 0)
            rows = json.loads(raw)["operation_records"]
            query = dict(page=page, reader=dict(exit_code=code))
            native.validate(query, self.d["scheduler_disk"]["source"], *rows, {n, b})
            if status == "bracketed":
                other = next(r for r in page["boundary_records"] if r["opcode"] == 64 and r["record_ordinal"] != page["create_record"])
                page["create_record"] = other["record_ordinal"]
                with self.assertRaises(ValueError):
                    native.validate(query, self.d["scheduler_disk"]["source"], *rows, {n, b})

    def test_same_tick(self):
        selector = "67@6024545150083"
        for flag in ("--file-lifetime", "--file-names"):
            for suffix, code in (("", 1), ("@1001", 1), ("@0", 2)):
                self.assertFalse(LIFE["run"]([self.traceevent, self.etl, flag, selector+suffix], code))
        for tid, n, code, start, end, close in ((10252, 561133, 0, 558328, 561135, 574655),
                                                (7988, 561134, 1, None, 562548, None)):
            p = json.loads(LIFE["run"]([self.exe, "--etl-file-lifetime", self.etl, "--sha256", TASKBAR, "--record", str(n)], code))
            self.assertEqual(p["file_start"]["issuing_tid"], tid)
            self.assertEqual(p["file_start"]["raw_timestamp"], selector.split("@")[1])
            self.assertEqual((p["create_record"], p["io_completion"]["candidate_end"]["record_ordinal"], p["close_record"]),
                             (start, end, close))
            self.assertEqual(p["lifetime_status"], "bracketed" if start else "boundaries_unobserved")
            LIFE["independent"](self.traceevent, self.etl, p, include_issuer=True)
            selected = LIFE["run"]([self.traceevent, self.etl, "--file-names", selector+"@"+str(tid)], 0)
            self.assertEqual(json.loads(selected.splitlines()[0])["name_key_index"], 1)

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        t = z["totals"]
        for item in (self.receipt, z, z["name_query"], z["lifetime_queries"][0], z["context_bindings"][0], z["point"],
                     z["fault_key_links"][0], z["fragments"][0], z["fragments"][0]["active_lifetimes"][0],
                     t, t["shared_request_ticks"], t["actors"][0], t["actors"][0]["lifetime_coverage_ticks"]):
            self.assertTrue(inspect("private.txt", json.dumps(item).encode()), list(item))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "disk", "traceevent"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args()
    if pin(args.etl) != TASKBAR:
        p.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.exe = args.etl.resolve(), args.exe.resolve()
    Trace.traceevent, Trace.adapter = args.traceevent.resolve(), args.disk.resolve()
    Trace.selection = ["--exe", Trace.exe, "--exe-sha256", pin(Trace.exe), "--etl", Trace.etl, "--etl-sha256", TASKBAR,
                       "--left", 88, 8932, "--right", 88, 33228]
    Trace.disk = ["--phases", "--disk-requests", Trace.adapter, pin(Trace.adapter)]
    Trace.full = [*Trace.selection, *Trace.disk, "--file-lifetimes", "--fault-io", "--at-qpc", "6024508055852"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (SharedIntervals, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
