"""Reconstruct per-thread disk and scheduler overlap from the original TDH stream."""
import argparse
from collections import Counter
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
import scheduler_disk as disk
import scheduler_disk_reader as source

FAULT = runpy.run_path(str(HERE/"test-scheduler-faults.py"))
TDH = runpy.run_path(str(HERE/"test-etl-disk-waits.py"))
invoke, pin, TASKBAR = (FAULT[k] for k in ("invoke", "pin", "TASKBAR"))


def observations(oracle, etl):
    return (*TDH["disk_records"](oracle, etl), FAULT["TDH"]["tdh"](oracle, etl))


def reference(windows, rows):
    """Cut each window separately at all original request endpoints, including coincident ones."""
    result = []
    for i, w in enumerate(windows):
        a, b = map(int, w["qpc"])
        cuts = {a, b} | {t for x, y, _ in rows for t in (x, y) if a < t < b}
        for lo, hi in pairwise(sorted(cuts)):
            indices = [j for j, (start, stop, _) in enumerate(rows) if start <= lo < hi <= stop]
            if indices:
                sides = {rows[j][2] for j in indices}
                status = "both" if len(sides) == 2 else "left_only" if sides == {0} else "right_only"
                result.append(dict(phase_window=i, disk_indices=indices, overlap_side=status, qpc=[str(lo), str(hi)]))
    return result


def verify(case, report, witness):
    events, requests, schedule = witness
    if "scheduler_faults" in report:
        FAULT["verify_records"](case, report, schedule)
    z, processes = report["scheduler_disk"], report["scheduler_processes"]
    windows = report["scheduler_phases"]["windows"]
    case.assertEqual(z["source"]["records_seen"], schedule[0]["records_seen"])
    case.assertEqual([len(q["page"]["disk_events"]) for q in z["native_pages"]], [128, 113])
    TDH["check_native"](z["native_pages"], events)
    matched = {}
    case.assertEqual(len(z["disk_queries"]), 2)
    for n, q in enumerate(z["disk_queries"]):
        actor = report["actors"][n]
        case.assertEqual(q["actor"], n)
        doc = q["page"]
        case.assertEqual(doc["query_filter"], dict(pid=actor["pid"], tid=actor["tid"],
            start_qpc=windows[0]["qpc"][0], stop_qpc=windows[-1]["qpc"][1]))
        for key, pair in TDH["check_sdk"](doc, events, requests).items():
            case.assertNotIn(key, matched)
            matched[key] = (n, *pair)
    case.assertEqual(len(matched), len(z["requests"]))
    expected = []
    for row in z["requests"]:
        side, start, end = matched.pop(row["table_row"])
        case.assertEqual((row["actor"], row["disk_query"]), (side, side))
        case.assertEqual((row["init_record"], row["complete_record"]), (start["record_ordinal"], end["record_ordinal"]))
        case.assertEqual((row["init_disk_ordinal"], row["complete_disk_ordinal"]), (start["disk_ordinal"], end["disk_ordinal"]))
        case.assertEqual(row["packet_first_ordinal"], start["packet_first_ordinal"])
        case.assertEqual(row["reported_response_ticks"], end["response_ticks"])
        case.assertEqual(row["operation"], TDH["COMPLETIONS"][end["opcode"]][1])
        raw = start["raw_timestamp"], end["raw_timestamp"]
        case.assertEqual((row["start_qpc"], row["stop_qpc"]), raw)
        case.assertEqual(int(row["elapsed_ticks"]), int(raw[1])-int(raw[0]))
        actor = report["actors"][side]
        binding = processes["bindings"][row["issuer_binding"]]
        case.assertEqual((binding["actor"], binding["tid"]), (side, start["issuing_tid"]))
        left, right = schedule[3][actor["tid"]]
        case.assertEqual(binding["thread_records"], [left["record_ordinal"], right["record_ordinal"]])
        case.assertTrue(left["record_ordinal"] < start["record_ordinal"] < end["record_ordinal"] < right["record_ordinal"])
        case.assertTrue(int(left["raw_timestamp"]) < int(raw[0]) < int(raw[1]) < int(right["raw_timestamp"]))
        expected.append((*map(int, raw), side))
    case.assertFalse(matched)
    fragments = reference(windows, expected)
    case.assertEqual(z["fragments"], fragments)
    modes, states, phases, concurrent = Counter(), Counter(), Counter(), Counter()
    matches = []
    for i, part in enumerate(fragments):
        w = windows[part["phase_window"]]
        lo, hi = map(int, part["qpc"])
        modes[part["overlap_side"]] += hi-lo
        phases[w["phase"]] += hi-lo
        actors = {expected[n][2] for n in part["disk_indices"]}
        for side in actors:
            states[side, w["states"][side]] += hi-lo
        if "scheduler_faults" in report:
            faults = report["scheduler_faults"]
            for j, fault in enumerate(faults["fragments"]):
                common = actors & {faults["selected"][k]["actor"] for k in fault["fault_indices"]}
                x, y = map(int, fault["qpc"])
                a, b = max(lo, x), min(hi, y)
                if common and a < b:
                    matches.append(dict(disk_fragment=i, fault_fragment=j, shared_actors=sorted(common), qpc=[str(a), str(b)]))
                    for side in common:
                        concurrent[side] += b-a
    t = z["totals"]
    case.assertEqual(z["fault_overlaps"], matches if "scheduler_faults" in report else None)
    for k, v in t["by_side_ticks"].items():
        case.assertEqual(int(v), modes[k])
    for k, v in t["by_phase_ticks"].items():
        case.assertEqual(int(v), phases[k])
    case.assertEqual(int(t["disk_union_ticks"]), sum(modes.values()))
    case.assertEqual(sum(modes.values())+int(t["outside_observed_disk_ticks"]), sum(int(w["ticks"]) for w in windows))
    for side, actor in enumerate(t["actors"]):
        for k, v in actor["disk_state_ticks"].items():
            case.assertEqual(int(v), states[side, k])
        case.assertEqual(actor["concurrent_fault_ticks"], str(concurrent[side]) if "scheduler_faults" in report else None)
        case.assertIsNone(actor["attributed_delay_ticks"])
    case.assertFalse(z["wait_cause_established"] or z["absence_of_disk_io_established"])
    case.assertIsNone(z["device_service_ticks"])
    return modes

class Timeline(unittest.TestCase):
    def test_nested_concurrent_and_reused(self):
        windows = [dict(qpc=[str(a), str(b)], states=["waiting", "ready"], phase="waiting_ready")
                   for a, b in ((1, 3), (3, 5), (6, 8))]
        phases = dict(windows=windows, point=dict(qpc="3", phase_window=1), totals=dict(guarded_overlap_ticks="6"))
        links = [dict(actor_bindings=[0, 1]) for _ in windows]
        report = dict(scheduler_phases=phases, scheduler_processes=dict(phase_links=links))
        options = [(a, b) for a in range(1, 8) for b in range(a+1, 9)]
        for (a, b), (x, y), side in product(options, options, (0, 1)):
            rows = [(a, b, 0), (x, y, side)]
            selected = [dict(start_qpc=str(l), stop_qpc=str(r), actor=s, issuer_binding=s, operation="write") for l, r, s in rows]
            parts = list(disk.partition(report, selected))
            self.assertEqual(parts, reference(windows, rows))
            summary, point = disk.account(phases, selected, parts, [None, None])
            counted = {t for t in (1, 2, 3, 4, 6, 7) if a <= t < b or x <= t < y}
            self.assertEqual((int(summary["disk_union_ticks"]), point["disk_fragment"] is not None), (len(counted), 3 in counted))
            for i in (0, 1):
                active = {t for t in counted if any(l <= t < r and s == i for l, r, s in rows)}
                actor = summary["actors"][i]
                self.assertEqual(actor["operation_union_ticks"]["write"], str(len(active)))
                self.assertEqual(actor["disk_state_ticks"][("waiting", "ready")[i]], str(len(active)))
                self.assertEqual(bool(actor["contrary_ready_fragments"]), i == 1 and bool(active))

    def test_partial_packet_history(self):
        scope = dict(start=dict(header_thread_id=3, raw_timestamp="10", logger_id=1), stop=dict(raw_timestamp="20"),
                     thread_evidence=dict(before=dict(raw_timestamp="1"), after=dict(raw_timestamp="30")))
        def event(op, t):
            return dict(issuing_tid=3, disk_ordinal=t, opcode=op, raw_timestamp=str(t),
                        relative_ns=str(t*100), logger_id=1, pointer_bytes=8)
        a, b = event(12, 9), event(10, 17)
        for history, reason in (([a], "disk_completion_missing"), ([b], "disk_initiation_missing"),
                                ([a, event(11, 17)], "ambiguous_disk_packet_history"),
                                ([a, dict(b, issuing_tid=4)], "disk_issuer_lifetime_unconfirmed"),
                                ([a, event(12, 12), b, event(10, 18)], "ambiguous_disk_packet_history"),
                                ([a, b], "disk_table_pair_unconfirmed")):
            with self.assertRaisesRegex(disk.Unavailable, reason):
                source.disk.pairs(scope, {1:history}, {})
        earlier = [event(13, 2), event(11, 5)]
        self.assertEqual(source.disk.pairs(scope, {1:earlier+[a, b]}, {(1, "read", 900, 1700):7}), [(a, b, 7)])


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.path = Path(directory.name)/"requests.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path)
        cls.d = json.loads(cls.path.read_bytes())
        cls.z = cls.d["scheduler_disk"]

    def test_real_requests(self):
        modes = verify(self, self.d, observations(self.oracle, self.etl))
        self.assertEqual(modes, dict(left_only=2, right_only=157, both=2756))
        self.assertEqual(self.z["totals"]["disk_union_ticks"], "2915")
        self.assertEqual([r["table_row"] for r in self.z["requests"]], [17, 18, 19])
        self.assertEqual([r["concurrent_fault_ticks"] for r in self.z["totals"]["actors"]], ["2758", "2913"])
        self.assertEqual(self.z["point"]["disk_fragment"], 1)
        self.assertEqual(self.z["fragments"][1]["disk_indices"], [1])
        self.assertEqual(self.z["fragments"][0]["qpc"][1], self.z["point"]["qpc"])

    def test_zero_and_unobserved(self):
        d = invoke(*self.common, "--left", 10784, 8828, "--right", 39424, 34248, *self.options)
        z = d["scheduler_disk"]
        self.assertEqual((z["status"], z["totals"]["disk_union_ticks"], z["requests"]), ("evaluated", "0", []))
        self.assertIsNone(z["fault_overlaps"])
        self.assertFalse(z["absence_of_disk_io_established"])
        for flags, reason in ((["--disk-limit", 1], "disk_query_budget"),
                              (["--max-pages", 1, "--page-size", 1], "no_guarded_phase_window")):
            z = invoke(*self.selection, *self.options, *flags, code=1)["scheduler_disk"]
            self.assertEqual(z["status"], "partial")
            self.assertIn(reason, z["scope_gaps"])
            self.assertIsNone(z["totals"])
            self.assertFalse(z["disk_queries"])

    def test_digest_and_inputs(self):
        self.assertEqual((self.d["schema"], self.receipt["schema"]), ("kn.scheduler_wait_overlap.v8", "kn.scheduler_wait_receipt.v8"))
        self.assertEqual(self.receipt["disk_fragments"], 6)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        for bad in (("--disk-limit", 0), ("--disk-limit", 33), ("--disk-limit", 1, "--disk-limit", 2),
                    ("--output", self.path), self.options[1:]):
            invoke(*self.full, *bad, code=2)
        invoke(*self.selection, *self.options[1:], code=2)
        invoke(*self.selection, "--phases", "--disk-limit", 1, code=2)
        invoke(*self.selection, *self.options[:-1], "0"*64, code=2)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))

    def replay(self, d):
        data = d["scheduler_disk"]
        def saved(program, image, args, folder, files, entry):
            if args[0] == "--etl-disk-io":
                q = data["native_pages"][args[5]//128]
            else:
                q = data["disk_queries"][entry["actor"]]
            entry.update(page=deepcopy(q["page"]), reader=q["reader"])
            return entry

        with patch.object(source, "read", saved):
            return disk.measure(d, (None,)*5, (None, None, data["adapter"]), data["source"], 2)

    def test_rejected_and_incomplete(self):
        self.assertEqual(self.replay(self.d), self.z)
        for change in (lambda z: z["native_pages"][1]["page"].update(after=1),
                       lambda z: z["native_pages"][0]["page"].update(records_seen=1),
                       lambda z: z["disk_queries"][0]["page"].update(source_sha256="a"*64),
                       lambda z: z["disk_queries"][1]["page"]["query_filter"].update(tid=1),
                       lambda z: z["disk_queries"][0]["page"]["events"][0].update(cpu=5000),
                       lambda z: z["disk_queries"][0]["page"]["activities"][0].update(disk=5000),
                       lambda z: z["disk_queries"][0]["page"]["activities"][0].update(size_bytes="10000000")):
            d = deepcopy(self.d)
            change(d["scheduler_disk"])
            with self.assertRaises(ValueError):
                self.replay(d)
        for change, gap in ((lambda d:d["scheduler_processes"]["phase_links"][0].update(actor_bindings=[None, 1]),
                             "disk_issuer_process_unconfirmed"),
                            (lambda d:d["scheduler_disk"]["disk_queries"][0]["page"]["clock"].update(lost_events=1),
                             "disk_clock_or_loss_unqualified"),
                            (lambda d:d["scheduler_disk"]["disk_queries"][0]["page"].update(unplaced_activities=1),
                             "disk_events_unqualified")):
            d = deepcopy(self.d)
            change(d)
            z = self.replay(d)
            self.assertEqual(z["scope_gaps"], [gap])
            self.assertIsNone(z["totals"])
            self.assertFalse(z["requests"])

    def test_identity_and_limits(self):
        d = deepcopy(self.d)
        d["scheduler_faults"]["selected"][2]["thread_evidence"]["before"]["record_ordinal"] += 1
        with self.assertRaises(ValueError):
            self.replay(d)
        with patch.object(disk, "LINK_LIMIT", 1):
            z = self.replay(self.d)
        self.assertEqual(z["scope_gaps"], ["disk_fragment_budget"])
        self.assertIsNone(z["point"])
        self.assertIsNone(z["totals"])

    def test_unobserved_completion(self):
        binding, side, scope = next(source.scopes(self.d))
        row = self.z["requests"][0]
        self.assertEqual((row["issuer_binding"], row["actor"]), (binding, side))
        q = self.z["disk_queries"][row["disk_query"]]
        histories, activities = source.disk.projection(q["page"], self.z["source"], scope)
        key = row["packet_first_ordinal"]
        cut = [v for v in histories[key] if v["disk_ordinal"] < row["complete_disk_ordinal"]]
        self.assertEqual(cut[-1]["disk_ordinal"], row["init_disk_ordinal"])
        with self.assertRaisesRegex(disk.Unavailable, "disk_completion_missing"):
            source.disk.pairs(scope, {key:cut}, activities)
        d = deepcopy(self.d)
        doc = d["scheduler_disk"]["disk_queries"][row["disk_query"]]["page"]
        doc["events"] = [v for v in doc["events"] if v["disk_ordinal"] != row["complete_disk_ordinal"]]
        doc["matched_events"] -= 1
        with self.assertRaisesRegex(ValueError, "SDK omitted an endpoint"):
            self.replay(d)

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        t = z["totals"]
        for v in (self.receipt, z, z["source"], z["adapter"], z["native_pages"][0], z["disk_queries"][0],
                  z["requests"][0], z["fragments"][0], z["fault_overlaps"][0], z["point"], t, t["by_side_ticks"],
                  t["by_phase_ticks"], t["actors"][0], t["actors"][0]["disk_state_ticks"], t["actors"][0]["operation_union_ticks"]):
            self.assertTrue(inspect("private.txt", json.dumps(v).encode()), list(v))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "disk"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != TASKBAR:
        parser.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.oracle = args.etl.resolve(), args.oracle.resolve()
    Trace.common = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256", TASKBAR]
    Trace.selection = [*Trace.common, "--left", 88, 8932, "--right", 88, 33228]
    Trace.options = ["--phases", "--disk-requests", args.disk.resolve(), pin(args.disk)]
    Trace.full = [*Trace.selection, *Trace.options, "--hard-faults", "--at-qpc", "6024508056211"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Timeline, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
