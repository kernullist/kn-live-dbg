"""Rebuild issuer Ready periods tick by tick from TDH, TraceEvent and the saved CPU table."""
import argparse
from bisect import bisect_right
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_wake_cpu as cpu
import scheduler_wake_path as path

DISPATCH = runpy.run_path(str(HERE/"test-scheduler-dispatch.py"))
DISK = runpy.run_path(str(HERE/"test-etl-disk-waits.py"))
BASE = runpy.run_path(str(HERE/"test-scheduler-file-lifetimes.py"))
pin, invoke, TASKBAR = (BASE[k] for k in ("pin", "invoke", "TASKBAR"))


def witnesses(tdh, traceevent, etl):
    return DISPATCH["observations"](tdh, traceevent, etl), DISK["disk_records"](tdh, etl)


def verify(case, report, witness):
    observed, (disk_rows, requests) = witness
    (original, exclusive, schedule), switches, clocks, *_ = observed
    tables = DISPATCH["IRQ"]["verify_tables"](case, report["scheduler_interrupts"], original, exclusive)
    disk, wake, result = (report[k] for k in ("scheduler_disk", "scheduler_io_wake", "scheduler_wake_path"))
    DISK["check_native"](disk["native_pages"], disk_rows)
    case.assertEqual(result["scope_gaps"], [])
    case.assertIsNone(result["critical_path"])
    case.assertFalse(result["delay_cause_established"] or result["processor_eligibility_established"])
    case.assertIsNone(result["totals"]["attributed_delay_ticks"])
    for section in (result, report.get("scheduler_dispatch")):
        if section:
            DISPATCH["verify_source"](case, section, observed)

    def irq_at(processor, stamp):
        hit = [ref for a, b, ref in tables.get(processor, ()) if a <= stamp < b]
        case.assertLessEqual(len(hit), 1)
        return hit[0] if hit else None

    expected = {}
    _, _, _, bounds, ready, transitions = schedule
    for side, actor in enumerate(report["actors"]):
        tid = actor["tid"]
        episodes = DISPATCH["FAULT"]["PHASE"]["from_tdh"](actor["pid"], tid, bounds[tid], transitions[tid], ready[tid])
        for (start, trigger, end), _, (_, event, incoming) in episodes:
            for init, done in requests[tid]:
                lo, hi = int(init["raw_timestamp"]), int(done["raw_timestamp"])
                if not any(max(lo, start+1, int(w["qpc"][0])) < min(hi, end-1, int(w["qpc"][1]))
                           for w in report["scheduler_phases"]["windows"]):
                    continue
                case.assertTrue(lo < start < hi < trigger < end)
                case.assertNotIn(event["record_ordinal"], expected)
                expected[event["record_ordinal"]] = (side, trigger, end, done, event["cpu"], incoming["cpu"])
    case.assertCountEqual(expected, [p["ready_record"] for p in result["paths"]])
    union, covered = set(), []
    totals = [Counter(), Counter()]
    for i, row in enumerate(result["paths"]):
        side, a, b, done, source, target = expected[row["ready_record"]]
        case.assertEqual((source, target, b-a), (row["ready_cpu"], row["dispatch_cpu"], int(row["ready_ticks"])))
        episode = wake["episodes"][row["wake_episode"]]
        case.assertEqual((episode["actor"], episode["ready_record"]), (side, row["ready_record"]))
        link, = row["completion_contexts"]
        native = disk["native_pages"][link["disk_native_page"]]["page"]["disk_events"][link["disk_event_index"]]
        case.assertEqual(native["record_ordinal"], done["record_ordinal"])
        case.assertEqual(link["completion_record"], done["record_ordinal"])
        case.assertEqual(link["completion_cpu"], done["cpu"])
        ref = irq_at(source, a)
        case.assertEqual(ref, row["ready_context"]["interrupt"])
        case.assertEqual(ref["kind"], path.DPC)
        case.assertEqual(link["interrupt"], irq_at(done["cpu"], int(done["raw_timestamp"])))
        case.assertEqual(link["interrupt"]["interrupt_record"], ref["interrupt_record"])
        case.assertEqual(link["completion_dpc_order"], "supporting")
        parent = original[ref["interrupt_record"]-1]
        case.assertTrue(done["record_ordinal"] < row["ready_record"] < parent["record_ordinal"])
        case.assertEqual(row["ready_dpc_stop_qpc"], parent["stop_qpc"])
        case.assertEqual(row["ready_dpc_end"], "before_dispatch" if int(parent["stop_qpc"]) < b else "after_dispatch")
        counts = Counter()
        first = row["first_path_part"]
        actual, overlapped = [], 0
        for n in range(first, first+row["path_part_count"]):
            part = result["parts"][n]
            case.assertEqual(part["wake_path"], i)
            covered.append(n)
            q = report[part["schedule_section"]]["queries"][part["dispatch_batch"]]
            pair = q["projection"]["pairs"][part["dispatch_pair"]]
            state = q["correspondence"]["links"][part["dispatch_pair"]]
            case.assertEqual(part["dispatch_slice_row"], state["dispatch_slice_row"])
            for t in range(*map(int, part["qpc"])):
                actual.append(t)
                union.add(t)
                sw = switches[target][bisect_right(clocks[target], t)-1]
                case.assertEqual(pair["dispatch_begin"]["switch_row"], sw["switch_ordinal"])
                owner = "thread" if sw["new_thread_id"] else "idle"
                case.assertEqual(part["residency"], owner)
                left, right = irq_at(source, t), irq_at(target, t)
                if left and left["interrupt_record"] != ref["interrupt_record"]:
                    left = None
                overlapped += left is not None
                case.assertEqual((left, right), (part["ready_dpc_fragment"], part["dispatch_interrupt"]))
                if right:
                    owner = "isr" if right["kind"] == path.ISR else ("ready_dpc" if right == left else "other_dpc")
                case.assertEqual(part["dispatch_observation"], owner)
                totals[side][owner] += 1
                counts[owner] += 1
        case.assertEqual(actual, list(range(a, b)))
        case.assertEqual(int(row["ready_dpc_exclusive_ticks"]), overlapped)
        case.assertEqual(counts, Counter({k:int(v) for k, v in row["dispatch_ticks"].items()}))
    case.assertEqual(covered, list(range(len(result["parts"]))))
    case.assertEqual(len(union), int(result["totals"]["ready_wall_ticks"]))
    for counts, actual in zip(totals, result["totals"]["dispatch_ticks_by_actor"], strict=True):
        case.assertEqual(counts, Counter({k:int(v) for k, v in actual.items()}))
    return totals


class Partition(unittest.TestCase):
    def setUp(self):
        # An ISR interrupts the original DPC. A second CPU runs a separate DPC.
        self.irq = cpu.Interrupts.__new__(cpu.Interrupts)
        self.irq.index = {0:[(10, 14, 7, 1, 1, path.DPC), (14, 16, 8, 1, 2, path.ISR), (16, 20, 7, 2, 1, path.DPC)],
                          1:[(12, 17, 9, 1, 3, path.DPC)]}
        self.irq.ends = {0:[14, 16, 20], 1:[17]}

    def test_order(self):
        item = dict(completion_phase="waiting")
        for n in (10, 14, 16, 20):
            self.assertTrue(self.irq.locate(0, n)["boundary"])
            self.assertEqual(path.comparison(item, self.irq.locate(0, n), 1), "unresolved")
            self.assertIsNone(path.ready_dpc(self.irq.locate(0, n), dict(ready_flags=1)))
        self.assertEqual(path.comparison(item, self.irq.locate(0, 18), 1), "supporting")
        self.assertEqual(path.comparison(item, self.irq.locate(0, 15), 1), "contrary")
        self.assertEqual(path.comparison(item, self.irq.locate(1, 13), 1), "contrary")
        self.assertEqual(path.comparison(item, self.irq.locate(0, 22), 1), "unresolved")
        self.assertEqual(path.comparison(dict(completion_phase="ready"), self.irq.locate(0, 12), 1), "contrary")
        self.assertIsNone(path.ready_dpc(self.irq.locate(0, 13), dict(ready_flags=0)))

    def test_nested(self):
        for target in (0, 1):
            for start in range(11, 14):
                for cut in range(start+1, 22):
                    slots = [(start, cut, dict(residency="thread")), (cut, 22, dict(residency="idle"))]
                    actual = []
                    for p in path.partition(self.irq, dict(cpu=target), 0, 1, slots):
                        a, b = map(int, p["qpc"])
                        self.assertLess(a, b)
                        actual += [(p["dispatch_observation"], bool(p["ready_dpc_fragment"]))]*(b-a)
                    expected = []
                    for t in range(start, 22):
                        state = "thread" if t < cut else "idle"
                        inside = t < 14 or 16 <= t < 20
                        if target == 0 and t < 20:
                            state = "ready_dpc" if inside else "isr"
                        if target == 1 and 12 <= t < 17:
                            state = "other_dpc"
                        expected.append((state, inside))
                    self.assertEqual(actual, expected)


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name)/"private wake path.json"
        cls.receipt = invoke(*cls.full, "--output", cls.out, code=0)
        cls.d = json.loads(cls.out.read_bytes())
        cls.z = cls.d["scheduler_wake_path"]

    def test_source(self):
        verify(self, self.d, witnesses(self.tdh, self.traceevent, self.etl))
        self.assertNotIn("scheduler_dispatch", self.d)
        self.assertEqual(self.z["requested_episodes"], 3)
        self.assertEqual(self.z["totals"]["ready_wall_ticks"], "473")
        self.assertEqual(self.z["point"]["ready_path_parts"], [1])
        self.assertEqual(self.z["paths"][0]["ready_dpc_exclusive_ticks"], "116")
        self.assertEqual(self.z["paths"][0]["dispatch_ticks"]["ready_dpc"], "0")
        self.assertEqual([p["dispatch_observation"] for p in self.z["parts"][:3]], ["thread", "idle", "idle"])

    def test_replay(self):
        self.assertEqual(self.d["schema"], "kn.scheduler_wait_overlap.v12")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v12")
        self.assertEqual((self.receipt["wake_paths"], self.receipt["wake_path_parts"]), (3, 7))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.out), code=0), dict(self.receipt, matched=True))
        self.assertFalse(invoke(*self.full, "--check-report", "0"*64, code=1)["matched"])
        invoke(*self.full, "--output", self.out, code=2)
        self.assertEqual(self.receipt["report_sha256"], pin(self.out))

    def test_limits(self):
        invoke(*self.selection, *self.disk, "--wake-path", code=2)
        invoke(*self.selection, *self.cpu, "--wake-path", code=2)
        invoke(*self.full, "--wake-limit", 65, code=2)
        short = invoke(*self.full, "--wake-limit", 1, code=1)["scheduler_wake_path"]
        self.assertEqual(short["scope_gaps"], ["wake_query_budget"])
        self.assertEqual(len(short["paths"]), 1)
        self.assertEqual(short["totals"]["ready_wall_ticks"], "133")
        missing = invoke(*self.full, "--interrupt-pages", 1, code=1)
        self.assertEqual(missing["scheduler_io_wake"], self.d["scheduler_io_wake"])
        result = missing["scheduler_wake_path"]
        self.assertEqual(result["scope_gaps"], ["wake_interrupts_unavailable"])
        self.assertIsNone(result["parts"])
        self.assertIsNone(result["totals"])

    def prior(self):
        doc = deepcopy(self.d)
        doc["scheduler_dispatch"] = dict(queries=doc["scheduler_wake_path"]["queries"], totals={})
        return doc

    def test_reuse(self):
        doc = self.prior()
        result = path.measure(doc, None, None, None, None)
        self.assertEqual(result["paths"], self.z["paths"])
        self.assertEqual(result["queries"], [])
        self.assertEqual(result["parts"], [dict(p, schedule_section="scheduler_dispatch") for p in self.z["parts"]])
        with patch.object(path, "MAX_PARTS", 1):
            limited = path.measure(doc, None, None, None, None)
            self.assertEqual(limited["scope_gaps"], ["wake_path_part_budget"])
            self.assertIsNone(limited["parts"])
            self.assertIsNone(limited["totals"])

    def test_mixed_queries(self):
        # Recut the original three requested ranges into a retained batch and a supplement.
        doc = self.prior()
        source = self.z["queries"][0]
        work = [cpu.dispatch.target(doc, e["actor"], e["actor_episode"]) for e in doc["scheduler_io_wake"]["episodes"]]

        def subset(indices):
            projection = deepcopy(source["projection"])
            wanted = [work[i] for i in indices]
            rows = sorted({j for i in indices for j in source["correspondence"]["ranges"][i]["dispatch_pairs"]})
            slices = {source["correspondence"]["links"][j]["dispatch_slice_row"] for j in rows}
            projection["pairs"] = [projection["pairs"][j] for j in rows]
            tids = {p["dispatch_begin"]["incoming_tid"] for p in projection["pairs"]}
            projection["boundaries"] = [r for r in projection["boundaries"] if r["tid"] in tids]
            projection["slices"] = [s for s in projection["slices"] if s["dispatch_slice_row"] in slices]
            projection.update(requested_ranges=[r["key"] for r in wanted], selected_pairs=len(rows), selected_slices=len(slices))
            links = cpu.dispatch.compare(projection, doc, wanted)
            return dict(source, projection=projection, correspondence=links)

        doc["scheduler_dispatch"]["queries"] = [subset([0])]
        supplement = subset([1, 2])
        with patch.object(cpu.dispatch.sdk, "read_query", return_value=supplement):
            z = path.measure(doc, (None, None, {}), None, None, None)
            self.assertEqual(z["paths"], self.z["paths"])
            self.assertEqual(z["requested_episodes"], 2)
            self.assertEqual(z["parts"][0]["schedule_section"], "scheduler_dispatch")
            self.assertEqual(z["parts"][-1]["schedule_section"], "scheduler_wake_path")
            supplement["projection"]["switch_rows"] += 1
            z = path.measure(doc, (None, None, {}), None, None, None)
            self.assertEqual(z["scope_gaps"], ["inconsistent_dispatch_batches"])
            self.assertIsNone(z["totals"])

    def test_reader_failure(self):
        failure = dict(reader=dict(stderr_bytes=0), status="reader_unavailable")
        with patch.object(cpu.dispatch.sdk, "read_query", return_value=failure):
            z = path.measure(self.d, (None, None, {}), None, None, None)
        self.assertEqual(z["queries"], [failure])
        self.assertEqual(z["scope_gaps"], ["dispatch_query_unconfirmed"])
        self.assertIsNone(z["paths"])
        self.assertIsNone(z["totals"])

    def test_changed_coordinates(self):
        for keys in (("scheduler_interrupts", "source", "source_bytes"), ("scheduler_interrupts", "activity_to_record", 0),
                     ("scheduler_interrupts", "ready_contexts", 0, "ready_record"),
                     ("scheduler_io_wake", "episodes", 0, "ready_to_dispatch_ticks"),
                     ("scheduler_disk", "requests", 0, "complete_disk_ordinal"),
                     ("scheduler_dispatch", "queries", 0, "projection", "switch_rows"),
                     ("scheduler_dispatch", "queries", 0, "projection", "boundary_rows"),
                     ("scheduler_io_wake", "wake_queries", 0, "page", "target_dispatch", "switch_in", "switch_ordinal")):
            doc = self.prior()
            item = doc
            for key in keys[:-1]:
                item = item[key]
            value = item[keys[-1]]
            item[keys[-1]] = type(value)(int(value)+1)
            with self.assertRaises(ValueError, msg=keys):
                path.measure(doc, None, None, None, None)

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        p = z["paths"][0]
        for item in (self.receipt, z, z["point"], z["queries"][0], z["parts"][0], p, p["ready_context"],
                     p["completion_contexts"][0], p["dispatch_ticks"], z["totals"], z["totals"]["dispatch_ticks_by_actor"][0]):
            self.assertTrue(inspect("private.txt", json.dumps(item).encode()), list(item))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "disk", "cpu", "traceevent", "tdh"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != TASKBAR:
        parser.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.traceevent, Trace.tdh = args.etl.resolve(), args.traceevent.resolve(), args.tdh.resolve()
    Trace.selection = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256",
                       TASKBAR, "--left", 88, 8932, "--right", 88, 33228, "--phases"]
    Trace.disk = ["--disk-requests", args.disk.resolve(), pin(args.disk)]
    Trace.cpu = ["--traceprocessor", args.cpu.resolve(), pin(args.cpu)]
    Trace.full = [*Trace.selection, *Trace.disk, *Trace.cpu, "--wake-path", "--at-qpc", "6024508056268"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Partition, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
