"""Compare saved transfer timing with Windows TDH, TraceEvent and observed process brackets."""
import argparse
from collections import Counter, defaultdict
from copy import deepcopy
from hashlib import sha256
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
import etl_network_activity as net
import etl_transfer_records as records

TRACES = {
    "containers": "ba4c4df533ae100de8b26a5a02bd24500a4e9c97366bc9eb49fa835c7334cca1",
    "allocator": "5876415dbc49e6b86bd96906e77a2237deced01a8841684644f3bd303a1cf812",
    "taskbar": "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5",
    "krabs": "da682ce23ce8afe3d81e5a773d2f77ddfd3525e23a3a09178be02f4b29c48051",
}


def pin(f):
    return sha256(f.read_bytes()).hexdigest()


def run(args, code=0):
    p = subprocess.run(list(map(str, args)), capture_output=True, timeout=240)
    if p.returncode != code or (p.stdout if code == 2 else p.stderr):
        raise AssertionError((p.returncode, p.stderr[-240:]))
    return p.stdout


def invoke(*args, code=0, scheduler=False):
    name = "measure-scheduler-waits.py" if scheduler else "measure-network-activity.py"
    raw = run([sys.executable, "-I", "-B", HERE/name, *args], code)
    return json.loads(raw) if raw else None


def observe(program, etl, mode):
    return list(map(json.loads, run([program, etl, mode]).splitlines()))


def verify(case, doc, f, reader, tdh, traceevent):
    """Recover every original record and clock independently before testing the process join."""
    z = doc["network_activity"]
    original = observe(tdh, f, "--transfer-rows")
    life = observe(tdh, f, "--process-boundaries")
    typed = observe(traceevent, f, "--transfer-rows")
    header = z["source"]
    for footer in (original.pop(), life.pop()):
        case.assertEqual((footer["records_seen"], footer["clock_type"], footer["frequency"]),
                         (header["records_seen"], 1, int(header["frequency"])))
    case.assertEqual(len(original), len(typed))
    for row, evidence in zip(original, typed, strict=True):
        case.assertEqual({k:row[k] for k in evidence}, evidence)
    raw_marks = []
    for n, query in enumerate(z["queries"]):
        raw = run([reader, f, pin(f), n*1024], 1 if header["status"] == "partial" else 0)
        case.assertEqual(sha256(raw).hexdigest(), query["reader"]["stdout_sha256"])
        case.assertEqual(json.loads(raw), query["page"])
        raw_marks.extend(query["page"]["activity_marks"])
    case.assertEqual([r for r in raw_marks if r["stream"] != "process"], original)
    boundaries = [r for r in raw_marks if r["stream"] == "process"]
    case.assertEqual(len(life), len(boundaries))
    groups = defaultdict(list)
    for mark, e in zip(boundaries, life, strict=True):
        case.assertEqual(e, {k:mark["pid" if k == "payload_pid" else k] for k in e})
        groups[e["logger_id"], e["payload_pid"]].append(e)
    case.assertFalse(z["thread_attribution_established"] or z["network_inactivity_established"])
    case.assertIsNone(z["attributed_delay_ticks"])
    if not original:
        case.assertIsNone(z["totals"])
        return
    interval = z["interval_qpc"]
    points = [r for r in original if not interval or int(interval[0]) <= int(r["raw_timestamp"]) < int(interval[1])]
    observed, unresolved, streams = Counter(), [], Counter()
    case.assertEqual(len(z["transfer_links"]), len(points))
    for row, link in zip(points, z["transfer_links"], strict=True):
        case.assertEqual(row, raw_marks[link["activity_mark"]])
        case.assertEqual(link["transfer_record"], row["record_ordinal"])
        matches = []
        events = groups[row["logger_id"], row["pid"]]
        for a, b in zip(events, events[1:]):
            if (a["opcode"] in (1, 3) and b["opcode"] in (2, 4)
                    and a["record_ordinal"] < row["record_ordinal"] < b["record_ordinal"]
                    and int(a["raw_timestamp"]) < int(row["raw_timestamp"]) < int(b["raw_timestamp"])
                    and a["key_record"] == a["record_ordinal"] == b["key_record"]):
                matches.append([a["record_ordinal"], b["record_ordinal"]])
        case.assertEqual(matches, [link["process_records"]] if link["process_records"] else [])
        name = row["stream"]+("_send" if row["opcode"] == 10 else "_receive")
        streams[name, "transfer_events"] += 1
        streams[name, "recorded_bytes"] += row["transfer_bytes"]
        if matches:
            observed[tuple(matches[0]), "transfer_events"] += 1
            observed[tuple(matches[0]), "recorded_bytes"] += row["transfer_bytes"]
        else:
            unresolved.append(row["transfer_bytes"])
    case.assertEqual(z["unplaced_totals"]["transfer_events"], len(unresolved))
    case.assertEqual(z["unplaced_totals"]["recorded_bytes"], sum(unresolved))
    case.assertEqual(z["totals"]["recorded_bytes"], sum(r["transfer_bytes"] for r in points))
    for name, values in z["totals"]["by_transfer"].items():
        for key, v in values.items():
            case.assertEqual(streams[name, key], v)
    case.assertEqual(observed, {(tuple(g["process_records"]), k):g[k] for g in z["transfer_groups"]
                                 for k in ("transfer_events", "recorded_bytes")})


class Geometry(unittest.TestCase):
    def setUp(self):
        def mark(n, at, op, key):
            return dict(stream="process", pid=16, logger_id=0, record_ordinal=n, raw_timestamp=str(at),
                        opcode=op, key_record=key, pointer_bytes=8, version=4)

        def transfer(n, at):
            return dict(stream="udp", pid=16, logger_id=0, record_ordinal=n, raw_timestamp=str(at), opcode=10,
                        transfer_bytes=41)

        self.rows = [mark(1, 10, 3, 1), transfer(5, 15), transfer(6, 16), mark(10, 20, 2, 1),
                     transfer(11, 21), mark(12, 22, 1, 12), transfer(13, 23), mark(15, 25, 4, 12)]
        self.d = dict(actors=[dict(pid=16, tid=n) for n in (31, 32)], scheduler_phases=dict(
            windows=[dict(qpc=["12", "16"]), dict(qpc=["16", "18"])], point=dict(qpc="16", phase_window=1)),
            scheduler_processes=dict(totals={}, generations=[dict(pid=16, logger_id=0, process_records=[1, 10],
                observed_process_qpc=["10", "20"])], bindings=[dict(process_generation=0, actor=i, tid=31+i,
                thread_records=[2+i, 7+i]) for i in range(2)],
                phase_links=[dict(phase_window=i, actor_bindings=[0, 1]) for i in range(2)]),
            scheduler_delay=dict(parts=[dict(phase_window=0, qpc=["12", "15"]), dict(phase_window=0, qpc=["15", "16"]),
                                        dict(phase_window=1, qpc=["16", "18"])]))

    def test_reuse_and_order(self):
        links = net.account(self.rows, None)["transfer_links"]
        self.assertEqual([r["process_records"] for r in links], [[1, 10], [1, 10], None, [12, 15]])
        for i, field, value in ((1, "raw_timestamp", "10"), (1, "logger_id", 1), (3, "key_record", 10),
                                (3, "pointer_bytes", 4), (3, "opcode", 1), (3, "version", 3)):
            rows = deepcopy(self.rows)
            rows[i][field] = value
            self.assertIsNone(net.account(rows, None)["transfer_links"][0]["process_records"])

    def test_same_process(self):
        links = net.account(self.rows, None)["transfer_links"]
        overlay = net.windows(self.d, self.rows, links)
        self.assertEqual(overlay["window_transfers"], [
            dict(transfer_link=i, phase_window=i, process_sides=[0, 1], delay_part=i+1) for i in range(2)])
        self.assertEqual(overlay["window_totals"]["recorded_bytes"], 82)
        self.assertEqual(overlay["point"]["window_transfer_indices"], [1])
        self.d["scheduler_processes"]["generations"][0]["logger_id"] = 3
        with self.assertRaises(ValueError):
            net.windows(self.d, self.rows, links)

    def test_all_cuts(self):
        for a in range(10, 26):
            for b in range(a+1, 27):
                z = net.account(self.rows, [str(a), str(b)])
                expected = [n for n, t in ((5, 15), (6, 16), (11, 21), (13, 23)) if a <= t < b]
                self.assertEqual([r["transfer_record"] for r in z["transfer_links"]], expected)

    def test_nonempty_point_tie(self):
        self.rows[1]["raw_timestamp"] = "16"
        result = net.windows(self.d, self.rows, net.account(self.rows, None)["transfer_links"])
        self.assertEqual(result["point"]["window_transfer_indices"], [0, 1])
        self.assertEqual(result["window_totals"]["transfer_events"], 2)


class Traces(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.out = Path(folder.name)/"private activity.json"
        cls.source = {k:["--etl", f, "--etl-sha256", pin(f), "--reader", cls.reader, "--reader-sha256", pin(cls.reader)]
                      for k, f in cls.traces.items()}
        cls.receipt = invoke(*cls.source["containers"], "--output", cls.out, code=1)
        cls.d = json.loads(cls.out.read_bytes())

    def test_clocks_and_totals(self):
        for k, code, gap in (("containers", 1, "transfer_generation_unconfirmed"), ("allocator", 0, None),
                             ("taskbar", 1, "transfer_rows_unobserved"), ("krabs", 1, "transfer_trace_incomplete")):
            doc = self.d if k == "containers" else invoke(*self.source[k], code=code)
            verify(self, doc, self.traces[k], self.reader, self.tdh, self.traceevent)
            self.assertEqual(doc["network_activity"]["scope_gaps"], [gap] if gap else [])
        z = self.d["network_activity"]
        self.assertEqual([r["transfer_record"] for r in z["transfer_links"] if not r["process_records"]],
                         [1710, 3724, 118110, 153801])
        self.assertEqual(z["totals"]["recorded_bytes"], 1360452)
        self.assertEqual(z["unplaced_totals"]["recorded_bytes"], 111)

    def test_reports(self):
        args = self.source["containers"]
        self.assertEqual(self.receipt["schema"], "kn.network_activity_receipt.v1")
        self.assertEqual((self.receipt["transfer_events"], self.receipt["unplaced_transfers"]), (1555, 4))
        self.assertEqual(invoke(*args, "--check-report", pin(self.out), code=1), dict(self.receipt, matched=True))
        invoke(*args, "--output", self.out, code=2)
        self.assertEqual(pin(self.out), self.receipt["report_sha256"])
        window = [*args, "--between-qpc", "912059672936", "912193329489"]
        result = invoke(*window)
        self.assertEqual(result["network_activity"]["totals"]["recorded_bytes"], 1360341)
        self.assertEqual(result["network_activity"]["totals"]["transfer_events"], 1551)
        self.assertFalse(invoke(*window, "--check-report", pin(self.out), code=1)["matched"])

    def test_bounds(self):
        args = self.source["containers"]
        for opts in (("--max-pages", 0), ("--max-pages", 33), ("--between-qpc", 2, 2),
                     ("--reader", self.reader), ("--between-qpc", 0, 1), ("--between-qpc", "01", 2)):
            invoke(*args, *opts, code=2)
        invoke(*args[:-1], "0"*64, code=2)
        invoke(*args[:3], "0"*64, *args[4:], code=2)
        for opts, reason in ((("--max-pages", 1), "transfer_page_budget"),
                             (("--between-qpc", 1, 2), "transfer_interval_unobserved")):
            result = invoke(*args, *opts, code=1)["network_activity"]
            self.assertEqual(result["scope_gaps"], [reason])
            self.assertIsNone(result["transfer_links"])
            self.assertIsNone(result["totals"])
        for cursor in ("01", "1", "-1", "2048", "2000001"):
            run([self.reader, self.traces["containers"], TRACES["containers"], cursor], 2)
        self.assertFalse(run([self.reader, self.traces["containers"], "0"*64, "0"], 1))

    def test_conflicts(self):
        queries = self.d["network_activity"]["queries"]

        def replay(program, binary, args, folder, files, item, **kwargs):
            item.update(selected[item["after"]//1024])

        with patch.object(records, "read", replay):
            for keys, value in ((("after",), 0), (("process_marks",), 0), (("next_after",), 2048),
                                (("source_sha256",), "0"*64), (("activity_marks", -1, "raw_timestamp"), str(1 << 63)),
                                (("activity_marks", 0, "record_ordinal"), 1), (("activity_marks", 0, "payload_bytes"), 1)):
                selected = deepcopy(queries)
                node = selected[1]["page"]
                for k in keys[:-1]:
                    node = node[k]
                node[keys[-1]] = value
                with self.assertRaises(ValueError, msg=keys):
                    net.measure(self.d, (None,)*5, pin(self.reader), 8)
            selected = deepcopy(queries)
            selected[0]["page"]["activity_marks"][0]["payload_bytes"] = 1
            with self.assertRaises(ValueError):
                net.measure(self.d, (None,)*5, pin(self.reader), 8)

    def test_scheduler(self):
        for k, pair in (("taskbar", (88, 8932, 88, 33228)), ("containers", (1136, 1140, 2112, 2164))):
            args = [*self.source[k][:4], "--exe", self.exe, "--exe-sha256", pin(self.exe),
                    "--left", *pair[:2], "--right", *pair[2:]]
            opt = ["--network-io", self.reader, pin(self.reader)]
            invoke(*args, *opt, scheduler=True, code=2)
            invoke(*args, "--phases", "--network-pages", 1, scheduler=True, code=2)
            file = self.out.with_name(k+".json")
            receipt = invoke(*args, "--phases", *opt, "--output", file, scheduler=True, code=1)
            doc = json.loads(file.read_bytes())
            self.assertEqual(doc["schema"], "kn.scheduler_wait_overlap.v14")
            self.assertEqual(receipt["schema"], "kn.scheduler_wait_receipt.v14")
            self.assertIsNone(receipt["window_transfer_events"])
            self.assertEqual(receipt["report_sha256"], pin(file))
            if k == "containers":
                self.assertEqual(receipt["transfer_events"], 1555)
                self.assertIn("transfer_windows_unavailable", doc["network_activity"]["scope_gaps"])
            else:
                self.assertIsNone(receipt["transfer_events"])
                self.assertEqual(len(doc["scheduler_phases"]["windows"]), 115)

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.d["network_activity"]
        t = z["totals"]
        p = z["queries"][0]["page"]
        for item in (self.receipt, z, t, t["by_transfer"], t["by_transfer"]["udp_send"], p, p["activity_marks"][0],
                     p["activity_marks"][9], z["transfer_links"][0], z["transfer_groups"][0]):
            self.assertTrue(inspect("private.txt", json.dumps(item).encode()), list(item))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for k in (*TRACES, "reader", "tdh", "traceevent", "exe"):
        parser.add_argument("--"+k, required=True, type=Path)
    args = parser.parse_args()
    Traces.traces = {k:getattr(args, k).resolve() for k in TRACES}
    for k, path in Traces.traces.items():
        if pin(path) != TRACES[k]:
            parser.error("different original trace for "+k)
    for k in ("reader", "tdh", "traceevent", "exe"):
        setattr(Traces, k, getattr(args, k).resolve())
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Geometry, Traces))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
