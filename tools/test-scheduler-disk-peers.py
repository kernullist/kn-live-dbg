"""Compare same-disk overlap with original TDH packet, completion and scheduler records."""
import argparse
from copy import deepcopy
from itertools import pairwise, product
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_disk_peers as peers

BASE = runpy.run_path(str(HERE/"test-scheduler-disk.py"))
invoke, pin = BASE["invoke"], BASE["pin"]


def verify(case, report, witness):
    """Cut each original selected fragment independently at same-disk TDH endpoints."""
    BASE["verify"](case, report, witness)
    events, requests, _ = witness
    z = report["scheduler_disk_peers"]
    selected = report["scheduler_disk"]
    doc = z["peer_query"]["page"]
    case.assertEqual(doc["schema"], "kn.traceprocessor_disk_peers.v1")
    windows = report["scheduler_phases"]["windows"]
    first, last = windows[0]["qpc"][0], windows[-1]["qpc"][1]
    case.assertEqual(doc["query_filter"], dict(pid=None, tid=None, start_qpc=first, stop_qpc=last))
    case.assertEqual(len(doc["events"]), len(events))
    for e, raw in zip(doc["events"], events):
        for k in e.keys()-{"relative_ns"}:
            case.assertEqual(e[k], raw[k])
    case.assertEqual(z["later_unpaired_disk_ordinals"], [241])
    case.assertGreaterEqual(int(events[-1]["raw_timestamp"]), int(last))
    scoped = {a["record_ordinal"]: (a, b) for seq in requests.values() for a, b in seq
              if max(int(a["raw_timestamp"]), int(first)) < min(int(b["raw_timestamp"]), int(last))}
    queried = {r["init_record"]: i for i, r in enumerate(selected["requests"])}
    case.assertEqual(len(scoped), len(z["peer_requests"]))
    case.assertEqual(len(scoped), len(doc["activities"]))
    table = {r["table_row"]: r for r in doc["activities"]}
    clock = doc["clock"]
    def relative(e):
        return str((int(e["raw_timestamp"])-int(clock["reference_qpc"]))*100+int(clock["reference_ns"]))

    spans = []
    for row in z["peer_requests"]:
        key = row["init_record"]
        a, b = scoped.pop(key)
        sdk = table.pop(row["table_row"])
        case.assertEqual((row["selected_disk_index"], row["complete_record"], row["disk_number"]),
                         (queried.get(key), b["record_ordinal"], b["disk"]))
        case.assertEqual((row["start_qpc"], row["stop_qpc"]), (a["raw_timestamp"], b["raw_timestamp"]))
        case.assertEqual((row["init_disk_ordinal"], row["complete_disk_ordinal"]), (a["disk_ordinal"], b["disk_ordinal"]))
        case.assertEqual((sdk["disk"], sdk["packet_first_ordinal"], sdk["start_ns"], sdk["stop_ns"]),
                         (b["disk"], a["packet_first_ordinal"], relative(a), relative(b)))
        case.assertEqual(sdk["operation"], BASE["TDH"]["COMPLETIONS"][b["opcode"]][1])
        if b["opcode"] != 14:
            case.assertEqual(int(sdk["size_bytes"]), b["bytes"])
        spans.append((int(a["raw_timestamp"]), int(b["raw_timestamp"]), b["disk"], queried.get(key), row["table_row"]))
    case.assertFalse(scoped or table)
    expected = []
    outside = set()
    peak = 0
    amounts = dict(no_observed_peer=0, selected_only=0, outside_only=0, both=0)
    for i, f in enumerate(selected["fragments"]):
        lo, hi = map(int, f["qpc"])
        disks = sorted({d for a, b, d, j, _ in spans if j in f["disk_indices"]})
        relevant = [row for row in spans if row[2] in disks]
        cuts = {lo, hi} | {t for s in relevant for t in s[:2] if lo < t < hi}
        for x, y in pairwise(sorted(cuts)):
            groups = []
            for disk in disks:
                active = [(j, n) for a, b, d, j, n in relevant if d == disk and a <= x < y <= b]
                users = sorted(j for j, _ in active if j is not None)
                rest = sorted(n for j, n in active if j is None)
                groups.append(dict(disk_number=disk, selected_disk_indices=users, outside_table_rows=rest))
                outside.update(rest)
                peak = max(peak, len(active))
            own = any(len(g["selected_disk_indices"]) > 1 for g in groups)
            extra = any(g["outside_table_rows"] for g in groups)
            name = ("no_observed_peer", "selected_only", "outside_only", "both")[own + 2*extra]
            expected.append(dict(disk_fragment=i, qpc=[str(x), str(y)], same_disk_groups=groups, peer_class=name))
            amounts[name] += y-x
    case.assertEqual(z["peer_parts"], expected)
    case.assertEqual(z["totals"], dict(selected_union_ticks=str(sum(amounts.values())), distinct_outside_requests=len(outside),
                                      peak_same_disk_requests=peak or None, peer_class_ticks={k:str(v) for k,v in amounts.items()}))
    case.assertIsNone(z["device_queue_depth"])
    case.assertFalse(z["wait_cause_established"])
    case.assertIsNone(z["hypothesis"]["attributed_delay_ticks"])
    for field, present in (("supporting_peer_parts", True), ("contrary_peer_parts", False)):
        case.assertEqual(z["hypothesis"][field],
                         [i for i, p in enumerate(expected) if (p["peer_class"] in ("outside_only", "both")) == present])
    return amounts


class Timeline(unittest.TestCase):
    def test_distinct_disks_ties_and_concurrent_requests(self):
        fragments = [dict(qpc=["2", "8"], disk_indices=[0, 1])]
        selected = dict(fragments=fragments, point=dict(qpc="5", disk_fragment=0), totals=dict(disk_union_ticks="6"))

        def request(i, disk, lo, hi):
            return dict(start_qpc=str(lo), stop_qpc=str(hi), selected_disk_index=i if i < 2 else None,
                        table_row=i+1, disk_number=disk)

        for d, e, begin, end in product((0, 1), (0, 1, 2), range(1, 9), range(2, 10)):
            if begin >= end:
                continue
            rows = [request(0, 0, 2, 8), request(1, d, 2, 8), request(2, e, begin, end), request(3, 0, 5, 6)]
            result = peers.account(selected, rows)
            times = {}
            for n, part in enumerate(result["peer_parts"]):
                a, b = map(int, part["qpc"])
                for t in range(a, b):
                    self.assertNotIn(t, times)
                    times[t] = (n, part["peer_class"])
            self.assertEqual(set(times), set(range(2, 8)))
            self.assertEqual(times[5][0], result["point"]["peer_part"])
            for t in times:
                extra = t == 5 or (begin <= t < end and e in (0, d))
                self.assertEqual(times[t][1], ("no_observed_peer", "outside_only", "selected_only", "both")[2*(d == 0)+extra])

    def test_resource_and_coverage_controls(self):
        selected = dict(fragments=[dict(qpc=["1", "3"], disk_indices=[0])], point=None, totals=dict(disk_union_ticks="2"))
        rows = [dict(start_qpc="0", stop_qpc="4", disk_number=1, selected_disk_index=i, table_row=k)
                for k, i in enumerate((0, None), 1)]
        with patch.object(peers, "LINK_LIMIT", 1), self.assertRaises(peers.disk.Unavailable):
            peers.account(selected, rows)
        with self.assertRaises(ValueError):
            peers.account(selected, rows[1:])
        selected["totals"]["disk_union_ticks"] = "3"
        with self.assertRaises(ValueError):
            peers.account(selected, rows)

    def test_reuse_and_missing_completion(self):
        def event(op, t):
            return dict(opcode=op, disk_ordinal=t, issuing_tid=7, raw_timestamp=str(t), relative_ns=str(t*100))
        seq = [event(12, 2), event(10, 3), event(12, 4)]
        self.assertEqual(peers.histories({1: seq}, {}, {}, 3, 4), ([], [4]))
        for history, reason in ((seq, "completion_missing"), (seq[1:], "history_ambiguous"),
                                ([seq[0], seq[-1], seq[1]], "history_ambiguous"),
                                ([seq[-1], event(10, 5)], "table_pair_unconfirmed"),
                                ([seq[-1], event(11, 6)], "history_ambiguous"),
                                ([seq[-1], dict(event(10, 6), issuing_tid=8)], "history_ambiguous")):
            with self.assertRaisesRegex(peers.disk.Unavailable, reason):
                peers.histories({1: history}, {}, {}, 3, 7)

    def test_relative_time_crosses_the_sdk_origin(self):
        a = dict(issuing_tid=12, disk_ordinal=1, opcode=12, raw_timestamp="1", relative_ns="-100", packet_first_ordinal=1)
        b = dict(a, disk_ordinal=2, opcode=10, raw_timestamp="3", relative_ns="100")
        first = dict(record_ordinal=3, cpu_field="processor_number", raw_timestamp="1")
        last = dict(first, record_ordinal=4, raw_timestamp="3", disk_number=0, transfer_bytes=10,
                    operation="read", high_res_response_ticks="2")
        activities = {(1, "read", -100, 100): dict(table_row=1, disk=0, size_bytes="10")}
        rows, suffix = peers.histories({1: [a, b]}, activities, {1: first, 2: last}, 1, 3)
        self.assertEqual((rows[0]["init_record"], rows[0]["complete_record"], suffix), (3, 4, []))


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name)/"peers.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path)
        cls.report = json.loads(cls.path.read_bytes())
        cls.z = cls.report["scheduler_disk_peers"]
        cls.witness = BASE["observations"](cls.oracle, cls.etl)

    def test_outside_requests_and_stop_point(self):
        amounts = verify(self, self.report, self.witness)
        self.assertEqual((amounts["outside_only"], amounts["no_observed_peer"]), (26511, 563))
        self.assertEqual(self.z["totals"]["distinct_outside_requests"], 2)
        self.assertEqual(self.z["point"]["peer_part"], 1)
        first, second = self.z["peer_parts"][:2]
        self.assertEqual(first["qpc"][1], second["qpc"][0])
        self.assertEqual(first["same_disk_groups"][0]["outside_table_rows"], [63])
        self.assertEqual(second["same_disk_groups"][0]["outside_table_rows"], [])

    def test_all_selected_and_empty(self):
        for left, right, total in (((88, 8932), (88, 33228), 2756), ((10784, 8828), (39424, 34248), 0)):
            result = invoke(*self.common, "--left", *left, "--right", *right)
            amounts = verify(self, result, self.witness)
            self.assertEqual((amounts["selected_only"], amounts["outside_only"]), (total, 0))
            self.assertEqual(result["scheduler_disk_peers"]["totals"]["peak_same_disk_requests"], 2 if total else None)

    def test_receipt_and_replay(self):
        self.assertEqual(self.report["schema"], "kn.scheduler_wait_overlap.v17")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v17")
        self.assertEqual((self.receipt["disk_peer_parts"], self.receipt["distinct_outside_requests"]), (3, 2))
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        invoke(*self.full, "--output", self.path, code=2)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        invoke("--disk-peers", *self.base, "--phases", *self.selection, code=2)
        z = invoke(*self.full, "--disk-limit", 1, code=1)["scheduler_disk_peers"]
        self.assertEqual(z["status"], "partial")
        self.assertIn("selected_disk_requests_unavailable", z["scope_gaps"])
        self.assertIsNone(z["peer_query"])
        self.assertEqual(peers.counts(z), dict(disk_peer_parts=None, distinct_outside_requests=None))

    def test_unavailable_and_mismatched_inputs(self):
        def replay(report):
            def saved(*args):
                q = args[-1]
                q.update(deepcopy(report["scheduler_disk_peers"]["peer_query"]))
                return q
            with patch.object(peers.source, "read", saved):
                return peers.measure(report, (None, None), None, None, None)

        self.assertEqual(replay(self.report), self.z)
        with patch.object(peers, "LINK_LIMIT", 1):
            limited = replay(self.report)
            self.assertIn("disk_peer_link_budget", limited["scope_gaps"])
            self.assertIsNone(limited["totals"])
        for change in (lambda doc: doc["query_filter"].update(tid=123), lambda doc: doc["query_filter"].update(pid=1),
                       lambda doc: doc["query_filter"].update(start_qpc="1"), lambda doc: doc["events"].pop()):
            report = deepcopy(self.report)
            change(report["scheduler_disk"]["disk_queries"][0]["page"])
            with self.assertRaises(ValueError):
                replay(report)
        for change in (lambda doc: doc.update(source_sha256="f"*64), lambda doc: doc["query_filter"].update(tid=1),
                       lambda doc: doc["events"][-1].update(cpu=12345),
                       lambda doc: doc["activities"][0].update(disk=12345),
                       lambda doc: doc.update(events=doc["events"][:-1], matched_events=doc["matched_events"]-1)):
            report = deepcopy(self.report)
            change(report["scheduler_disk_peers"]["peer_query"]["page"])
            with self.assertRaises(ValueError):
                replay(report)
        for change in (lambda doc: doc.update(packet_limit_hit=True), lambda doc: doc["clock"].update(lost_events=1),
                       lambda doc: doc.update(unplaced_activities=1)):
            report = deepcopy(self.report)
            change(report["scheduler_disk_peers"]["peer_query"]["page"])
            section = replay(report)
            self.assertEqual(section["status"], "partial")
            self.assertIsNone(section["totals"])

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        for obj in (self.receipt, z, z["peer_query"], z["peer_query"]["page"], z["peer_requests"][0], z["peer_parts"][0],
                    z["peer_parts"][0]["same_disk_groups"][0], z["totals"], z["totals"]["peer_class_ticks"],
                    z["point"], z["hypothesis"]):
            self.assertTrue(inspect("private.txt", json.dumps(obj).encode()), list(obj))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "disk"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != BASE["TASKBAR"]:
        parser.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.oracle = args.etl.resolve(), args.oracle.resolve()
    Trace.base = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256", BASE["TASKBAR"]]
    Trace.common = [*Trace.base, "--phases", "--disk-requests", args.disk.resolve(), pin(args.disk), "--disk-peers"]
    Trace.selection = ["--left", 4556, 7988, "--right", 10784, 8828]
    Trace.full = [*Trace.common, *Trace.selection, "--at-qpc", "6024545157410"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Timeline, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
