"""Check shared-window file contexts and fault comparisons using independent Windows TDH windows."""
import argparse
from collections import Counter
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
import scheduler_file_reader as reader
import scheduler_files as files

DISK = runpy.run_path(str(HERE/"test-scheduler-disk.py"))
invoke, pin, TASKBAR = (DISK[k] for k in ("invoke", "pin", "TASKBAR"))


def original(oracle, etl, start, finish):
    proc = subprocess.run([oracle, etl, "--fault-file-window", str(start), str(finish)],
                          check=True, capture_output=True, timeout=120)
    *events, footer = [json.loads(line) for line in proc.stdout.splitlines()]
    if footer["records_seen"] != 1093447 or footer["frequency"] != 10000000:
        raise ValueError("wrong TDH window")
    pending, pairs = {}, []
    for e in events:
        if e["op"] == 67:
            if e["packet"] in pending:
                raise ValueError("overlapping raw file packets")
            pending[e["packet"]] = e
        elif e["op"] == 76 and e["packet"] in pending:
            pairs.append((pending.pop(e["packet"]), e))
    return {r["record"]:r for r in events}, pairs


def verify(case, d, oracle, etl, observations):
    """Cut around confirmed disk endpoints, without taking the proposed file ordinals as inputs."""
    DISK["verify"](case, d, observations)
    z, disks, faults = d["scheduler_files"], d["scheduler_disk"], d["scheduler_faults"]
    case.assertEqual(z["status"], "evaluated")
    case.assertFalse(z["same_file_identity_established"] or z["causal_wait_established"])
    by_disk, comparisons = {}, {}
    for i, request in enumerate(disks["requests"]):
        lo, hi = request["init_record"], request["complete_record"]
        raw, pairs = original(oracle, etl, lo-100, hi+200)
        init, done = raw[lo], raw[hi]
        case.assertEqual((init["op"], done["op"]), (12, 10))
        case.assertEqual(init["packet"], done["packet"])
        case.assertEqual(init["tid"], d["actors"][request["actor"]]["tid"])
        enclosed = [(a, b) for a, b in pairs if a["tid"] == init["tid"] and a["record"] < lo < hi < b["record"]
                    and a["tick"] <= init["tick"] < done["tick"] <= b["tick"]]
        case.assertEqual(len(enclosed), 1)
        a, b = enclosed[0]
        index, = [k for k, c in enumerate(z["contexts"]) if c["disk_index"] == i]
        c = z["contexts"][index]
        by_disk[i] = index
        case.assertEqual((c["file_start_record"], c["file_end_record"]), (a["record"], b["record"]))
        case.assertEqual([int(c[name]) for name in ("file_offset", "requested_bytes", "actual_bytes", "io_flags", "ntstatus")],
                         [a["offset"], a["size"], b["extra"], a["flags"], b["status"]])
        case.assertEqual((c["file_elapsed_ticks"], c["disk_elapsed_ticks"]),
                         (str(b["tick"]-a["tick"]), str(done["tick"]-init["tick"])))
        case.assertEqual(c["packet_value"], "equal" if a["packet"] == init["packet"] else "different")
        case.assertEqual(c["file_object_value"], "equal" if a["object"] == done["object"] else "different")
        case.assertEqual(c["synchronous_paging_flags"], a["flags"] & 0x42 == 0x42)
        q = z["file_queries"][c["file_query"]]
        case.assertEqual(q["file_disk_query"], request["disk_query"])
        case.assertEqual(q["issuer_binding"], request["issuer_binding"])
        sdk, = [x for x in q["page"]["files"] if x["table_row"] == c["file_table_row"]]
        case.assertEqual((sdk["begin_record"], sdk["end_record"]), (a["record"], b["record"]))
        expected = {a["record"], lo, hi, b["record"]}
        case.assertTrue(expected <= set(z["operation_pages"][c["operation_page"]]["operation_selectors"]))
        for j, item in enumerate(faults["selected"]):
            f = item["fault"]
            if item["actor"] != request["actor"]:
                continue
            start = max(int(f["initial_time_raw"])+1, init["tick"])
            stop = min(int(f["raw_timestamp"])-1, done["tick"])
            if not any(max(start, int(w["qpc"][0])) < min(stop, int(w["qpc"][1])) for w in d["scheduler_phases"]["windows"]):
                continue
            obs = raw[f["record_ordinal"]]
            case.assertEqual((obs["op"], obs["tid"], obs["offset"], obs["size"]),
                             (32, init["tid"], int(f["read_offset"]), f["byte_count"]))
            case.assertTrue(obs["object"] and a["object"] and done["object"])
            inside = obs["initial"] <= init["tick"] < done["tick"] <= obs["tick"] and hi < obs["record"]
            same_disk = obs["object"] == done["object"]
            disk_match = inside and same_disk and done["size"] == obs["size"] != 0
            file_inside = obs["initial"] <= a["tick"] < b["tick"] <= obs["tick"] and b["record"] < obs["record"]
            same_file = obs["object"] == a["object"]
            exact = (obs["offset"], obs["size"]) == (a["offset"], b["extra"])
            if not exact:
                case.assertTrue(obs["offset"]+obs["size"] <= a["offset"] or a["offset"]+b["extra"] <= obs["offset"])
            file_match = file_inside and same_file and exact and b["status"] == 0 and a["flags"] & 0x42 == 0x42
            comparisons[j, i] = (index, disk_match, file_match, same_disk, same_file, exact, expected | {obs["record"]})
    case.assertEqual(len(by_disk), len(z["contexts"]))
    for n, links in enumerate(z["fragments"]):
        part = disks["fragments"][n]
        case.assertEqual(links["disk_fragment"], n)
        case.assertEqual(sorted(k for v in links["file_links"] for k in v["context_indices"]),
                         sorted(by_disk[k] for k in part["disk_indices"]))
    comparison = z["fault_comparison"]
    case.assertEqual(len(comparisons), len(comparison["pairs"]))
    outcomes = Counter()
    for pair in comparison["pairs"]:
        index, disk_match, file_match, same_disk, same_file, exact, records = comparisons[pair["fault_index"], pair["disk_index"]]
        context, = pair["file_reads"]
        case.assertTrue(records <= set(z["operation_pages"][context["operation_page"]]["operation_selectors"]))
        case.assertEqual(pair["disk_fields"]["disk_read_fields_match"], disk_match)
        case.assertEqual(pair["disk_fields"]["fault_disk_object_value"], "equal" if same_disk else "different")
        case.assertEqual(context["file_context"], index)
        case.assertEqual(context["file_read_fields_match"], file_match)
        case.assertEqual(context["fault_file_object_value"], "equal" if same_file else "different")
        case.assertEqual(context["file_byte_range"], "equal" if exact else "disjoint")
        outcomes[disk_match, file_match, same_file, exact] += 1
    ticks = Counter()
    expected = []
    for n, overlap in enumerate(disks["fault_overlaps"]):
        for side in overlap["shared_actors"]:
            a, b = map(int, overlap["qpc"])
            matches = [i for (f, i) in comparisons if i in disks["fragments"][overlap["disk_fragment"]]["disk_indices"]
                       and f in faults["fragments"][overlap["fault_fragment"]]["fault_indices"]
                       and disks["requests"][i]["actor"] == side]
            case.assertEqual(len(matches), 1)
            j, = [j for j, p in enumerate(comparison["pairs"]) if p["disk_index"] == matches[0]]
            p = comparison["pairs"][j]
            for layer, match in zip(("disk", "file"), comparisons[p["fault_index"], p["disk_index"]][1:3]):
                ticks[side, layer, "one_match" if match else "different"] += b-a
            expected.append((side, n, [j]))
    case.assertEqual([(s["actor"], s["disk_fault_overlap"], s["read_pairs"]) for s in comparison["spans"]], expected)
    for side, actor in enumerate(comparison["actors"]):
        for layer in ("disk", "file"):
            for verdict, amount in actor[layer+"_verdict_ticks"].items():
                case.assertEqual(ticks[side, layer, verdict], int(amount))
        case.assertEqual(z["totals"]["actors"][side]["file_coverage_ticks"]["all_enclosed"],
                         disks["totals"]["actors"][side]["disk_union_ticks"])
        case.assertIsNone(actor["attributed_delay_ticks"])
    return outcomes


class Evidence(unittest.TestCase):
    def test_competing_reads(self):
        for values, expected in (([], "no_read"), ([True, False], "one_match"), ([True, True], "several_matches"),
                                 ([False, False], "different"), ([None, True], "incomplete"), ([None], "incomplete")):
            self.assertEqual(files.verdict(values), expected)

    def test_no_double_counting(self):
        d = dict(requests=[dict(actor=i) for i in (0, 0, 1)],
                 totals=dict(actors=[dict(disk_union_ticks="5"), dict(disk_union_ticks="5")]),
                 fragments=[dict(qpc=["2", "7"], disk_indices=[0, 1, 2])])
        c = [dict(disk_index=0), dict(disk_index=0)]
        parts, totals = files.file_coverage(d, c)
        self.assertEqual(parts[0]["file_links"][0]["context_indices"], [0, 1])
        self.assertEqual(totals["actors"][0]["file_coverage_ticks"]["some_enclosed"], "5")
        self.assertEqual(totals["actors"][1]["file_coverage_ticks"]["none_enclosed"], "5")
        self.assertEqual(totals["requests_without_file_context"], [1, 2])
        with patch.object(files, "MAX_REFERENCES", 2), self.assertRaisesRegex(files.Unavailable, "file_link_budget"):
            files.file_coverage(d, c)


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name)/"comparison.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path)
        cls.d = json.loads(cls.path.read_bytes())
        cls.z = cls.d["scheduler_files"]

    def replay(self, d, limit=32):
        z = d["scheduler_files"]
        sdk = iter(z["file_queries"])
        original = iter(z["operation_pages"])

        def read(program, image, args, folder, files, query):
            q = next(sdk if args[1] == "--file-operations" else original)
            query.update(reader=q["reader"], page=deepcopy(q["page"]))
            return query

        with patch.object(reader.disk, "read", read):
            return files.measure(d, (None, None, {}), ((None, None), z["file_record_reader_sha256"]),
                                 None, None, None, True, limit)

    def test_original_records(self):
        outcome = verify(self, self.d, self.oracle, self.etl, DISK["observations"](self.oracle, self.etl))
        self.assertEqual(outcome, {(True, False, False, True):3})
        self.assertEqual(self.z["point"]["file_fragment"], 0)
        self.assertEqual(self.z["point"]["fault_file_spans"], [0, 1])
        self.assertEqual(self.replay(self.d), self.z)
        for i, duration in enumerate(("2758", "2913")):
            actor = self.z["fault_comparison"]["actors"][i]
            self.assertEqual(actor["disk_verdict_ticks"]["one_match"], duration)
            self.assertEqual(actor["file_verdict_ticks"]["different"], duration)
            self.assertTrue(actor["contrary_file_spans"])
            self.assertFalse(actor["supporting_file_spans"])

    def test_matching_file_control(self):
        # Change only the reported file-object relationships. Each page has its own first ordinal.
        d = deepcopy(self.d)
        z = d["scheduler_files"]
        for query in z["file_queries"]:
            for f in query["page"]["files"]:
                for link in f["enclosed"]:
                    link["file_object_value"] = "equal"
        for page in z["operation_pages"]:
            rows = [r for r in page["page"]["operation_records"] if r["file_object_label"] is not None]
            for row in rows:
                row["file_object_label"] = rows[0]["record_ordinal"]
        result = self.replay(d)
        self.assertFalse(result["same_file_identity_established"] or result["causal_wait_established"])
        for actor, duration in zip(result["fault_comparison"]["actors"], ("2758", "2913"), strict=True):
            self.assertEqual(actor["file_verdict_ticks"]["one_match"], duration)
            self.assertFalse(actor["contrary_file_spans"])
            self.assertTrue(actor["supporting_file_spans"])
            self.assertIsNone(actor["attributed_delay_ticks"])

    def test_missing_file_object(self):
        d = deepcopy(self.d)
        for row in d["scheduler_files"]["operation_pages"][-1]["page"]["operation_records"]:
            if row["layer"] == "hard_fault":
                row["file_object_label"] = None
        result = self.replay(d)
        for actor, duration in zip(result["fault_comparison"]["actors"], ("2758", "2913"), strict=True):
            for layer in ("file", "disk"):
                self.assertEqual(actor[layer+"_verdict_ticks"]["incomplete"], duration)
            self.assertTrue(actor["unresolved_file_spans"])
            self.assertFalse(actor["supporting_file_spans"] or actor["contrary_file_spans"])

    def test_overlap_budget(self):
        with patch.object(files, "MAX_REFERENCES", 10):
            result = self.replay(self.d)
        self.assertEqual(result["scope_gaps"], ["fault_file_link_budget"])
        self.assertIsNone(result["fault_comparison"])
        self.assertEqual(result["totals"], self.z["totals"])

    def test_only_file_operations(self):
        d = invoke(*self.selection, *self.options, "--file-operations")
        self.assertNotIn("scheduler_faults", d)
        z = d["scheduler_files"]
        self.assertIsNone(z["fault_comparison"])
        self.assertFalse(z["compare_faults"])
        self.assertEqual(len(z["operation_pages"]), 2)
        for k in ("fragments", "totals", "contexts"):
            self.assertEqual(z[k], self.z[k])

    def test_partial(self):
        d = invoke(*self.full, "--file-pages", 2, code=1)
        self.assertEqual(d["scheduler_files"], self.replay(self.d, 2))
        z = d["scheduler_files"]
        self.assertEqual(z["scope_gaps"], ["file_page_budget"])
        self.assertIsNone(z["fault_comparison"])
        self.assertEqual(z["totals"], self.z["totals"])
        self.assertIsNone(z["point"]["fault_file_spans"])
        z = self.replay(self.d, 1)
        self.assertIsNone(z["totals"])
        self.assertIsNone(z["point"])
        self.assertEqual(z["contexts"], [])
        d = deepcopy(self.d)
        d["scheduler_disk"]["totals"] = None
        self.assertEqual(self.replay(d)["scope_gaps"], ["file_disk_comparison_unavailable"])
        d = deepcopy(self.d)
        d["scheduler_disk"]["fault_overlaps"] = None
        self.assertEqual(self.replay(d)["scope_gaps"], ["file_fault_overlap_unavailable"])

    def test_cli(self):
        self.assertEqual((self.d["schema"], self.receipt["schema"]), ("kn.scheduler_wait_overlap.v9", "kn.scheduler_wait_receipt.v9"))
        self.assertEqual((self.receipt["file_contexts"], self.receipt["fault_disk_pairs"]), (3, 3))
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        for bad in (("--file-pages", 0), ("--file-pages", 65), ("--file-pages", 1, "--file-pages", 1), ("--output", self.path)):
            invoke(*self.full, *bad, code=2)
        for bad in (("--phases", "--file-operations"), ("--phases", "--fault-io"), (*self.options, "--file-pages", 1)):
            invoke(*self.selection, *bad, code=2)
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])

    def test_unsupported_file_history(self):
        for change, gap in ((dict(unplaced=1), "file_rows_unplaced"), (dict(matched_links=129), "file_context_limit"),
                            (dict(operation_ends=0), "file_operations_unobserved")):
            d = deepcopy(self.d)
            d["scheduler_files"]["file_queries"][0]["page"].update(change)
            z = self.replay(d)
            self.assertEqual(z["scope_gaps"], [gap])
            self.assertIsNone(z["totals"])
        d = deepcopy(self.d)
        d["scheduler_files"]["file_queries"][0]["page"]["files"][0]["packet_conflict"] = True
        self.assertEqual(self.replay(d)["scope_gaps"], ["file_packet_history_unconfirmed"])

    def test_conflicts(self):
        for change in (lambda q:q["file_queries"][1]["page"]["query_filter"].update(pid=10),
                       lambda q:q["file_queries"][1]["page"]["table_counts"].update(read=1),
                       lambda q:q["file_queries"][0]["page"]["files"][0].update(begin_record=2),
                       lambda q:q["operation_pages"][0]["page"].update(source_sha256="0"*64),
                       lambda q:q["operation_pages"][0]["page"]["operation_records"][0].update(issuing_tid=4),
                       lambda q:q["operation_pages"][-1]["page"].update(decoded_hard_faults=1),
                       lambda q:q["operation_pages"][-1]["page"]["operation_records"][0].update(file_offset="0"),
                       lambda q:q["operation_pages"][-1]["page"]["operation_records"][0].update(logger_id=3)):
            d = deepcopy(self.d)
            change(d["scheduler_files"])
            with self.assertRaises((ValueError, KeyError)):
                self.replay(d)

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        f = z["fault_comparison"]
        for item in (self.receipt, z, z["file_queries"][0], z["operation_pages"][0], z["contexts"][0], z["point"],
                     z["fragments"][0], z["fragments"][0]["file_links"][0], z["totals"], z["totals"]["actors"][0],
                     z["totals"]["actors"][0]["file_coverage_ticks"], f, f["pairs"][0], f["pairs"][0]["disk_fields"],
                     f["pairs"][0]["file_reads"][0], f["spans"][0], f["actors"][0], f["actors"][0]["disk_verdict_ticks"]):
            self.assertTrue(inspect("private.txt", json.dumps(item).encode()), list(item))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "disk"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args()
    if pin(args.etl) != TASKBAR:
        p.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.oracle = args.etl.resolve(), args.oracle.resolve()
    Trace.selection = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256", TASKBAR,
                       "--left", 88, 8932, "--right", 88, 33228]
    Trace.options = ["--phases", "--disk-requests", args.disk.resolve(), pin(args.disk)]
    Trace.full = [*Trace.selection, *Trace.options, "--fault-io", "--at-qpc", "6024508055852"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Evidence, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
