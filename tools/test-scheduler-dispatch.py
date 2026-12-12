"""Check Ready residency against independent TDH, TraceEvent switches and CPU table rows."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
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
import scheduler_dispatch as dispatch
import scheduler_dispatch_reader as source

IRQ = runpy.run_path(str(HERE/"test-scheduler-interrupts.py"))
FAULT, pin, TASKBAR, invoke = (IRQ[k] for k in ("FAULT", "pin", "TASKBAR", "invoke"))


def observations(oracle, traceevent, etl):
    records, exclusive, native = IRQ["witnesses"](oracle, etl)
    typed = FAULT["TDH"]["tdh"](oracle, etl, typed_switches=traceevent)
    rows = typed[2]
    if len(native[2]) != len(rows) or len(rows) != 62025:
        raise ValueError("original switch count mismatch")
    by_cpu = defaultdict(list)
    for s, r in zip(native[2], rows, strict=True):
        for k in ("cpu", "record_ordinal", "raw_timestamp", "version", "new_thread_id", "old_thread_id", "logger_id"):
            if s[k] != r[k]:
                raise ValueError("TDH and TraceEvent switches differ")
        by_cpu[r["cpu"]].append(r)
    clocks = {k: [int(s["raw_timestamp"]) for s in v] for k, v in by_cpu.items()}
    lives = sorted((r for group in typed[3].values() for r in group), key=lambda r: r["record_ordinal"])
    cpu_positions = {s["switch_ordinal"]:i for group in by_cpu.values() for i, s in enumerate(group, 1)}
    sequence = sorted([r["record_ordinal"] for r in lives]+[s["record_ordinal"] for s in rows])
    return (records, exclusive, native), by_cpu, clocks, lives, cpu_positions, sequence, rows


def verify_source(case, section, witness):
    _, _, _, lives, positions, sequence, rows = witness
    for q in section["queries"]:
        doc, receipt = q["projection"], q["correspondence"]
        case.assertEqual(doc["switch_rows"], len(rows))
        case.assertEqual(doc["boundary_rows"], len(lives))
        table = {s["dispatch_slice_row"]:s for s in doc["slices"]}
        for pair, link in zip(doc["pairs"], receipt["links"], strict=True):
            for edge in pair.values():
                raw = rows[edge["switch_row"]-1]
                case.assertEqual(edge["processor_row"], positions[edge["switch_row"]])
                case.assertEqual(edge["sequence"], bisect_right(sequence, raw["record_ordinal"]))
                case.assertEqual(edge["qpc"], int(raw["raw_timestamp"]))
                for k, name in (("cpu", "cpu"), ("version", "version"), ("logger_id", "logger_id"),
                                ("incoming_tid", "new_thread_id"), ("outgoing_tid", "old_thread_id"),
                                ("incoming_priority", "new_priority"), ("outgoing_priority", "old_priority")):
                    case.assertEqual(edge[k], raw[name])
            s = table.pop(link["dispatch_slice_row"])
            first, last = pair["dispatch_begin"], pair["dispatch_end"]
            case.assertEqual([s["cpu"], s["start_qpc"], s["stop_qpc"], s["incoming_tid"], s["outgoing_tid"]],
                             [first["cpu"], first["qpc"], last["qpc"], first["incoming_tid"], last["outgoing_tid"]])
        case.assertFalse(table)
        for boundary in doc["boundaries"]:
            r = lives[boundary["boundary_row"]-1]
            case.assertEqual(boundary["sequence"], bisect_right(sequence, r["record_ordinal"]))
            case.assertEqual([boundary[k] for k in ("pid", "tid", "logger_id", "opcode", "qpc")],
                             [r["payload_pid"], r["payload_tid"], r["logger_id"], r["opcode"], int(r["raw_timestamp"])])


def verify(case, d, witness):
    observed, schedule, clocks, lifetime_rows, _, _, _ = witness
    _, _, _, lives, ready, switches = observed[2]
    z = d["scheduler_dispatch"]
    if "scheduler_interrupts" in d:
        IRQ["verify"](case, d, observed)
    verify_source(case, z, witness)
    rank = {r["record_ordinal"]:i for i, r in enumerate(lifetime_rows, 1)}
    episodes = [FAULT["PHASE"]["from_tdh"](a["pid"], a["tid"], lives[a["tid"]], switches[a["tid"]], ready[a["tid"]])
                for a in d["actors"]]
    windows = d["scheduler_phases"]["windows"]
    expected, charges, union = [], Counter(), 0
    for wi, window in enumerate(windows):
        x, y = map(int, window["qpc"])
        active = False
        for side, index in enumerate(window["episode_indices"]):
            (_, pivot, stop), _, (_, event, sw) = episodes[side][index]
            case.assertEqual(window["states"][side] == "ready", x > pivot)
            if x <= pivot:
                continue
            active = True
            cpu = sw["cpu"]
            case.assertTrue(y < stop)
            times = clocks[cpu]
            first, last = bisect_right(times, x)-1, bisect_left(times, y)
            case.assertTrue(0 <= first < last < len(times))
            for offset in range(first, last):
                a, b = schedule[cpu][offset:offset+2]
                tid = a["new_thread_id"]
                case.assertEqual(tid, b["old_thread_id"])
                lo, hi = max(x, times[offset]), min(y, times[offset+1])
                category, pid, refs = "idle", None, None
                if tid:
                    bounds = lives[tid]
                    pair = next(((l, r) for l, r in zip(bounds, bounds[1:]) if
                                 l["record_ordinal"] < a["record_ordinal"] < b["record_ordinal"] < r["record_ordinal"]), None)
                    if pair is None:
                        category = "unresolved"
                    else:
                        l, r = pair
                        case.assertIn(l["opcode"], (1, 3))
                        case.assertIn(r["opcode"], (2, 4))
                        case.assertEqual(l["payload_pid"], r["payload_pid"])
                        pid = l["payload_pid"]
                        category = "matching_pid" if d["actors"][side]["pid"] == pid else "other_pid"
                        refs = [rank[l["record_ordinal"]], rank[r["record_ordinal"]]]
                charges[side, category] += hi-lo
                expected.append((wi, side, index, lo, hi, category, a["switch_ordinal"], b["switch_ordinal"], refs, pid))
        if active:
            union += y-x
    actual = []
    for p in z["parts"]:
        q, k = z["queries"][p["dispatch_batch"]], p["dispatch_pair"]
        row = q["projection"]["pairs"][k]
        link = q["correspondence"]["links"][k]
        actual.append((p["phase_window"], p["actor"], p["episode"], *map(int, p["qpc"]), p["scheduled_context"],
                       row["dispatch_begin"]["switch_row"], row["dispatch_end"]["switch_row"],
                       link["generation_rows"], link["observed_pid"]))
    case.assertEqual(expected, actual)
    case.assertEqual(union, int(z["totals"]["any_ready_wall_ticks"]))
    case.assertFalse(z["processor_eligibility_established"] or z["competing_thread_cause_established"])
    for i, actor in enumerate(z["totals"]["actors"]):
        for name, n in actor["by_context_ticks"].items():
            case.assertEqual(charges[i, name], int(n))
        case.assertIsNone(actor["attributed_delay_ticks"])
        case.assertEqual(sorted(actor["supporting_dispatch_parts"]+actor["contrary_idle_parts"]+actor["unresolved_dispatch_parts"]),
                         [k for k, p in enumerate(expected) if p[1] == i])
    if "scheduler_interrupts" in d:
        groups = defaultdict(list)
        for i, span in enumerate(d["scheduler_interrupts"]["spans"]):
            groups[span["phase_window"]].append((i, span))
        intersections = []
        for i, part in enumerate(expected):
            wi, side, _, a, b = part[:5]
            for j, span in groups[wi]:
                v = span["dispatch_interrupts"][side]
                x, y = map(int, span["qpc"])
                if v and max(a, x) < min(b, y):
                    intersections.append(dict(dispatch_part=i, interrupt_span=j, kind="dpc" if v["kind"] == IRQ["DPC"] else "isr",
                                              qpc=[str(max(a, x)), str(min(b, y))]))
        case.assertEqual(z["interrupt_intersections"], intersections)
    return union, len(expected), charges

class Geometry(unittest.TestCase):
    def test_short_partitions(self):
        trials = 0
        for cut in range(2, 10):
            pairs = [dict(dispatch_begin=dict(cpu=2, incoming_tid=0, qpc=1), dispatch_end=dict(qpc=cut)),
                     dict(dispatch_begin=dict(cpu=2, incoming_tid=3, qpc=cut), dispatch_end=dict(qpc=10))]
            links = [dict(residency="idle"), dict(residency="thread", observed_pid=6)]
            section = dict(queries=[dict(projection=dict(pairs=pairs), correspondence=dict(links=links))])
            window = dict(qpc=["2", "9"], ticks="7", states=["ready", "ready"], episode_indices=[0, 0])
            phases = dict(windows=[window], point=None)
            d = dict(actors=[dict(pid=6, tid=1), dict(pid=7, tid=2)], scheduler_phases=phases)
            paths = {(0, 0):(0, [0, 1]), (1, 0):(0, [0, 1])}
            for a in range(2, 9):
                for b in range(a+1, 10):
                    ref = dict(cpu=2, kind=IRQ["DPC"])
                    span = dict(phase_window=0, qpc=[str(a), str(b)], dispatch_interrupts=[ref, ref])
                    actor = dict(by_state_ticks=dict(ready=dict(isr="0", dpc=str(b-a), outside=str(7-b+a))))
                    d["scheduler_interrupts"] = dict(totals=dict(actors=[actor, actor]), spans=[span])
                    parts, hits = dispatch.pieces(d, section, paths)
                    for at in range(2, 9):
                        phases["point"] = dict(phase_window=0, qpc=str(at))
                        totals, point = dispatch.account(d, parts, hits)
                        self.assertEqual(totals["any_ready_wall_ticks"], "7")
                        for side, part in enumerate(point["dispatch_parts"]):
                            category = "other_pid" if side else "matching_pid"
                            self.assertEqual(parts[part]["scheduled_context"], "idle" if at < cut else category)
                            self.assertEqual(parts[part]["actor"], side)
                            summary = totals["actors"][side]["interrupt_ticks_by_context"]
                            self.assertEqual(int(summary["idle"]["dpc"]), len(set(range(a, b)) & set(range(2, cut))))
                            self.assertEqual(int(summary[category]["dpc"]), len(set(range(a, b)) & set(range(cut, 9))))
                        trials += 1
        self.assertEqual(trials, 1568)

    def test_no_ready_windows(self):
        d = dict(scheduler_phases=dict(scope_gaps=[], windows=[]))
        result = dispatch.measure(d, None, None, None, None, 1)
        self.assertEqual(result["scope_gaps"], ["no_guarded_ready_window"])
        self.assertIsNone(result["totals"])
        self.assertFalse(result["queries"])


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.file = Path(tmp.name)/"dispatch.json"
        cls.receipt = invoke(*cls.full, "--output", cls.file)
        cls.d = json.loads(cls.file.read_bytes())
        cls.z = cls.d["scheduler_dispatch"]
        cls.query = cls.z["queries"][0]
        cls.doc = cls.query["projection"]
        cls.work = source.targets(cls.d)

    def test_tables_and_point(self):
        witness = observations(self.oracle, self.traceevent, self.etl)
        wall, n, charges = verify(self, self.d, witness)
        self.assertEqual((wall, n), (7410, 55))
        self.assertEqual(charges[1, "matching_pid"], 65)
        point = self.z["point"]
        self.assertEqual(point["phase_window"], 100)
        p = self.z["parts"][point["dispatch_parts"][1]]
        self.assertEqual(p["qpc"], ["6024526461123", "6024526461188"])
        self.assertEqual(p["scheduled_context"], "matching_pid")
        self.assertIsNone(self.z["interrupt_intersections"])
        self.assertTrue(all(a["interrupt_ticks_by_context"] is None for a in self.z["totals"]["actors"]))

    def test_digest_and_errors(self):
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v6")
        self.assertEqual(self.receipt["dispatch_parts"], 55)
        self.assertEqual(self.receipt["report_sha256"], pin(self.file))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.file)), dict(self.receipt, matched=True))
        for bad in (("--dispatch-batches", 0), ("--dispatch-batches", 513),
                    ("--dispatch-batches", 1, "--dispatch-batches", 2), ("--output", self.file)):
            invoke(*self.full, *bad, code=2)
        invoke(*self.selection, "--dispatch-activity", code=2)
        invoke(*self.selection, "--phases", "--dispatch-activity", code=2)
        invoke(*self.selection, "--phases", "--dispatch-batches", 3, code=2)
        self.assertEqual(pin(self.file), self.receipt["report_sha256"])

    def test_interrupt_adjustment(self):
        d = invoke(*self.common, "--left", 10784, 8828, "--right", 39424, 34248, *self.options, "--interrupts")
        z = d["scheduler_dispatch"]
        self.assertEqual(z["status"], "evaluated")
        self.assertEqual(z["totals"]["any_ready_wall_ticks"], "3495")
        self.assertEqual(len(z["interrupt_intersections"]), 6)
        row = z["totals"]["actors"][0]
        self.assertEqual(row["observed_residency"], "idle_only")
        self.assertEqual(row["interrupt_ticks_by_context"]["idle"], dict(dpc="1152", isr="0", outside="2270"))

    def test_source_conflicts(self):
        for k, v in (("lost_events", 1), ("qpc_hz", 2), ("source_sha256", "0"*64), ("requested_ranges", []),
                     ("provider", "other"), ("slice_rows", 12), ("unsupported_count", 1)):
            with self.subTest(k=k), self.assertRaises(ValueError):
                source.compare(dict(self.doc, **{k:v}), self.d, self.work)
        for change in (lambda p: p["slices"].pop(), lambda p: p["pairs"].pop(),
                       lambda p: p["slices"][1].update(dispatch_slice_row=p["slices"][0]["dispatch_slice_row"]),
                       lambda p: p["pairs"][0]["dispatch_end"].update(outgoing_tid=1),
                       lambda p: p["pairs"][0]["dispatch_begin"].update(processor_row=1),
                       lambda p: p["pairs"][0]["dispatch_begin"].update(logger_id=1),
                       lambda p: p["pairs"][0]["dispatch_end"].update(version=77),
                       lambda p: p["slices"][0].update(stop_qpc=2), lambda p: p["slices"][0].update(pid=3),
                       lambda p: p["boundaries"][0].update(logger_id=1)):
            original = deepcopy(self.doc)
            change(original)
            with self.assertRaises((ValueError, KeyError)):
                source.compare(original, self.d, self.work)

    def test_missing_lifetime_and_reuse(self):
        q = deepcopy(self.query)
        doc = q["projection"]
        path = self.z["parts"][self.z["point"]["dispatch_parts"][1]]
        pair = doc["pairs"][path["dispatch_pair"]]
        tid = pair["dispatch_begin"]["incoming_tid"]
        bounds = [r for r in doc["boundaries"] if r["tid"] == tid]
        self.assertEqual(len(bounds), 2)
        before, after = bounds
        after["pid"] += 1
        with self.assertRaises(ValueError):
            source.compare(doc, self.d, self.work)
        doc["boundaries"].remove(after)
        q["correspondence"] = source.compare(doc, self.d, self.work)
        with patch.object(source.sdk, "read_query", return_value=q):
            result = dispatch.measure(self.d, (None, None, {}), self.etl, None, None, 1)
        self.assertEqual(result["scope_gaps"], ["dispatch_owner_unresolved"])
        self.assertGreaterEqual(int(result["totals"]["actors"][1]["by_context_ticks"]["unresolved"]), 65)
        self.assertIsNone(q["correspondence"]["links"][path["dispatch_pair"]]["observed_pid"])

    def test_budgets(self):
        with patch.object(source.sdk, "read_query", return_value=self.query):
            for limit in (0, 1):
                with patch.object(dispatch, "MAX_PARTS", 1):
                    z = dispatch.measure(self.d, (None, None, {}), self.etl, None, None, limit)
                self.assertIsNone(z["totals"])
                self.assertEqual(z["scope_gaps"], ["dispatch_part_budget" if limit else "dispatch_query_budget"])
                self.assertFalse(z["parts"])

    def test_private_output(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        for part in (self.receipt, self.z["point"], self.z["parts"][0], self.z["totals"]["actors"][0]["by_context_ticks"],
                     self.doc["pairs"][0], self.doc["pairs"][0]["dispatch_begin"], self.doc["slices"][0],
                     self.doc["boundaries"][0], self.query["correspondence"]["links"][0],
                     self.query["correspondence"]["ranges"][0]):
            self.assertTrue(inspect("private.txt", json.dumps(part).encode()), list(part))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "traceevent", "cpu"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != TASKBAR:
        parser.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.oracle, Trace.traceevent = args.etl.resolve(), args.oracle.resolve(), args.traceevent.resolve()
    Trace.common = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256", TASKBAR]
    Trace.selection = [*Trace.common, "--left", 88, 8932, "--right", 88, 33228]
    Trace.options = ["--phases", "--traceprocessor", args.cpu.resolve(), pin(args.cpu), "--dispatch-activity"]
    Trace.full = [*Trace.selection, *Trace.options, "--at-qpc", "6024526461123"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(case) for case in (Geometry, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
