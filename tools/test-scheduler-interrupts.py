"""Replay saved scheduler windows and check dispatch processors against Windows TDH."""
import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import itertools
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
import scheduler_interrupt_reader as reader
import scheduler_interrupts as measure

FAULT = runpy.run_path(str(HERE/"test-scheduler-faults.py"))
IRQ = runpy.run_path(str(HERE/"test-etl-interrupt-overlap.py"))
pin, invoke, TASKBAR = (FAULT[k] for k in ("pin", "invoke", "TASKBAR"))
DPC, ISR = IRQ["DPC"], IRQ["ISR"]


def witnesses(oracle, etl):
    raw = subprocess.check_output([oracle, etl, "--interrupts"], timeout=240)
    records = [json.loads(line) for line in raw.splitlines()[:-1]]
    return ([r for r in records if r["opcode"] != 66], IRQ["interrupt_records"](oracle, etl),
            FAULT["TDH"]["tdh"](oracle, etl))


def verify_tables(case, section, records, exclusive):
    queries = section["queries"]
    case.assertEqual([p["projection"]["after"] for p in queries], [0, 2048, 4096, 6144])
    case.assertEqual(section["source"]["threaded_dpc_records"], 72)
    origin = section["source"]["reference_qpc"]
    def ns(t):
        return section["source"]["reference_ns"] + (t-origin)*100
    raw = [v for p in queries for v in p["projection"]["records"]]
    typed = [v for p in queries for v in p["projection"]["rows"]]
    mapping = section["activity_to_record"]
    case.assertEqual(sorted(mapping), list(range(1, 6696)))
    for i, (a, r) in enumerate(zip(raw, records, strict=True), 1):
        case.assertEqual((a["interrupt_record"], a["cpu"], a["code"], a["initial_qpc"], a["stop_qpc"]),
                         (i, r["cpu"], r["opcode"], int(r["initial_qpc"]), int(r["stop_qpc"])))
    by_cpu = defaultdict(list)
    for i, (row, rank) in enumerate(zip(typed, mapping, strict=True), 1):
        original = records[rank-1]
        cpu = original["cpu"]
        name = DPC if original["opcode"] in (68, 69) else ISR
        a, b = int(original["initial_qpc"]), int(original["stop_qpc"])
        case.assertEqual((row["interrupt_activity_row"], row["cpu"], row["kind"], row["start_ns"], row["stop_ns"]),
                         (i, cpu, name, ns(a), ns(b)))
        parts = exclusive[cpu, a, b, name]
        case.assertEqual(row["exclusive_ns"], [[ns(x), ns(y)] for x, y in parts])
        for j, (x, y) in enumerate(parts, 1):
            by_cpu[cpu].append((x, y, dict(interrupt_activity_row=i, fragment=j, interrupt_record=rank, cpu=cpu, kind=name)))
    case.assertEqual(sum(map(len, by_cpu.values())), 6804)
    return by_cpu


def verify(case, report, witness):
    records, exclusive, schedule = witness
    _, _, _, lives, ready, switches = schedule
    section = report["scheduler_interrupts"]
    spans = verify_tables(case, section, records, exclusive)
    triples = []
    for actor in report["actors"]:
        tid = actor["tid"]
        observed = FAULT["PHASE"]["from_tdh"](actor["pid"], tid, lives[tid], switches[tid], ready[tid])
        case.assertEqual(len(observed), len(actor["episodes"]))
        triples.append(observed)
    windows = report["scheduler_phases"]["windows"]
    contexts = {}
    expected = []
    charges = Counter()
    coverage = Counter()
    by_phase = Counter()
    outside = [Counter(), Counter()]
    for wi, window in enumerate(windows):
        x, y = map(int, window["qpc"])
        relevant = [[], []]
        for side, index in enumerate(window["episode_indices"]):
            (out, pivot, dispatch), _, (_, e, sw) = triples[side][index]
            case.assertTrue(out < x < y < dispatch)
            state = "waiting" if y <= pivot-1 else "ready" if x > pivot else "transition"
            case.assertEqual(window["states"][side], state)
            if state == "transition":
                case.assertTrue(pivot-1 <= x < y <= pivot+1)
            if (side, index) not in contexts:
                match = [entry for a, b, entry in spans[e["cpu"]] if a <= pivot < b]
                case.assertLessEqual(len(match), 1)
                contexts[side, index] = dict(actor=side, episode=index, ready_record=e["record_ordinal"], ready_cpu=e["cpu"],
                                             dispatch_cpu=sw["cpu"], dpc_flag=bool(e["ready_flags"]),
                                             interrupt_at_ready=match[0] if match else None)
            uncovered = y-x
            for start, stop, ref in spans[sw["cpu"]]:
                a, b = max(x, start), min(y, stop)
                if a < b:
                    relevant[side].append((a, b, ref))
                    charges[side, state, "dpc" if ref["kind"] == DPC else "isr"] += b-a
                    uncovered -= b-a
            charges[side, state, "outside"] += uncovered
            if state == "ready" and uncovered:
                outside[side][wi] = uncovered
        cuts = sorted({k for rows in relevant for a, b, ref in rows for k in (a, b)})
        for a, b in itertools.pairwise(cuts):
            refs = [next((ref for start, stop, ref in items if start <= a < b <= stop), None) for items in relevant]
            if any(refs):
                key = "right_only" if refs[0] is None else "left_only" if refs[1] is None else (
                    "same_cpu" if refs[0] == refs[1] else "distinct_cpus")
                coverage[key] += b-a
                by_phase[window["phase"]] += b-a
                expected.append(dict(phase_window=wi, qpc=[str(a), str(b)], dispatch_interrupts=refs))
    case.assertEqual(list(contexts.values()), section["ready_contexts"])
    case.assertEqual(expected, section["spans"])
    totals = section["totals"]
    case.assertEqual(int(totals["interrupt_union_ticks"]), sum(coverage.values()))
    case.assertEqual(sum(coverage.values())+int(totals["outside_observed_interrupts_ticks"]),
                     int(report["scheduler_phases"]["totals"]["guarded_overlap_ticks"]))
    for key, n in totals["by_coverage_ticks"].items():
        case.assertEqual(coverage[key], int(n))
    for key, n in totals["by_phase_ticks"].items():
        case.assertEqual(by_phase[key], int(n))
    for i, actor in enumerate(totals["actors"]):
        for state, kinds in actor["by_state_ticks"].items():
            for kind, n in kinds.items():
                case.assertEqual(charges[i, state, kind], int(n))
        support = [j for j, p in enumerate(expected)
                   if p["dispatch_interrupts"][i] and windows[p["phase_window"]]["states"][i] == "ready"]
        case.assertEqual(actor["supporting_interrupt_spans"], support)
        case.assertEqual(actor["contrary_ready_windows"], [dict(phase_window=k, ready_outside_interrupt_ticks=str(v))
                                                           for k, v in outside[i].items()])
        case.assertIsNone(actor["attributed_delay_ticks"])
    case.assertFalse(section["processor_eligibility_established"] or section["dispatch_delay_cause_established"])
    if "scheduler_faults" in report:
        hits = []
        for i, part in enumerate(expected):
            a, b = map(int, part["qpc"])
            for j, fault in enumerate(report["scheduler_faults"]["fragments"]):
                x, y = map(int, fault["qpc"])
                if max(a, x) < min(b, y):
                    hits.append(dict(interrupt_span=i, fault_fragment=j, qpc=[str(max(a, x)), str(min(b, y))]))
        case.assertEqual(section["fault_intersections"], hits)
    return len(expected), sum(coverage.values())

class Geometry(unittest.TestCase):
    def test_every_short_interval_pair(self):
        windows = [dict(qpc=["2", "5"], ticks="3", states=["waiting", "ready"], episode_indices=[0, 0], phase="waiting_ready"),
                   dict(qpc=["5", "9"], ticks="4", states=["ready", "ready"], episode_indices=[0, 0], phase="ready_ready")]
        phases = dict(windows=windows, totals=dict(guarded_overlap_ticks="7"))
        def actor(cpu):
            ready = dict(cpu=1, cpu_field="processor_index", record_ordinal=7, logger_id=0, raw_timestamp="4", ready_flags=0)
            enter = dict(cpu=cpu, cpu_field="processor_index", logger_id=0)
            return dict(episodes=[dict(sdk_status="matched", ready_event=ready, switch_in=enter)])
        for (a, b), (x, y), cpu in itertools.product(itertools.combinations(range(1, 11), 2),
                                                       itertools.combinations(range(1, 11), 2), (1, 2)):
            report = dict(scheduler_phases=phases, actors=[actor(1), actor(cpu)])
            by_cpu = {1: [(a, b, 1, 1, 1, DPC)], 2: [(x, y, 2, 1, 2, ISR)]}
            parts, _ = measure.partition(report, by_cpu)
            value = measure.account(phases, parts)
            covered = {}
            for part in parts:
                for t in range(*map(int, part["qpc"])):
                    self.assertNotIn(t, covered)
                    covered[t] = tuple(bool(r) for r in part["dispatch_interrupts"])
            for t in range(2, 9):
                self.assertEqual(covered.get(t, (False, False)), (a <= t < b, a <= t < b if cpu == 1 else x <= t < y))
            self.assertEqual(len(covered), int(value["interrupt_union_ticks"]))

    def test_clock_and_context_edges(self):
        clock = dict(reference_ns=0, reference_qpc=100, qpc_hz=10**7)
        self.assertEqual(reader.counter(100, clock), 101)
        with self.assertRaises(ValueError):
            reader.counter(101, clock)
        fast = dict(clock, qpc_hz=700000000)
        self.assertEqual(reader.counter(1, fast), 101)  # The preceding tick is exactly 1 ns away.
        with self.assertRaises(ValueError):
            reader.counter(2, fast)  # Both ticks 101 and 102 fall strictly within 1 ns.
        windows = [dict(qpc=["3", "7"], phase_window=0), dict(qpc=["7", "9"], phase_window=0)]
        samples = [dict(phase_window=0, observed_qpc=[str(a), str(b)]) for a, b in ((3, 6), (6, 7), (7, 8), (8, 9))]
        point = dict(qpc="7", phase_window=0)
        d = dict(scheduler_phases=dict(point=point), scheduler_memory=dict(unsampled_windows=0,
                 memory_query=dict(correspondence=dict(samples=samples))),
                 scheduler_faults=dict(totals={}, fragments=[dict(qpc=["5", "8"], phase_window=0)]))
        at, links, hits = measure.context(d, windows)
        self.assertEqual(at["interrupt_span"], 1)
        self.assertEqual(links, [dict(memory_sample=0, interrupt_span=0), dict(memory_sample=2, interrupt_span=1)])
        self.assertEqual([h["qpc"] for h in hits], [["5", "7"], ["7", "8"]])
        point["qpc"] = "9"
        d["scheduler_faults"]["totals"] = None
        d["scheduler_memory"]["unsampled_windows"] = None
        self.assertEqual(measure.context(d, windows), (dict(point, interrupt_span=None), None, None))


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.path = Path(temp.name)/"interrupts.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path)
        cls.report = json.loads(cls.path.read_bytes())
        cls.section = cls.report["scheduler_interrupts"]
        cls.pages = [q["projection"] for q in cls.section["queries"]]

    def test_tdh_and_replay(self):
        self.assertEqual(self.section["status"], "evaluated")
        self.assertEqual(verify(self, self.report, witnesses(self.oracle, self.etl)), (969, 134373))
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v5")
        self.assertEqual(self.receipt["interrupt_spans"], 969)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        point = self.section["point"]
        self.assertEqual(point["phase_window"], 9)
        self.assertEqual(self.section["spans"][point["interrupt_span"]]["dispatch_interrupts"][0],
                         dict(cpu=6, interrupt_record=1657, interrupt_activity_row=5630, fragment=1, kind=DPC))

    def test_empty_and_limited(self):
        empty = invoke(*self.base, "--left", 8384, 41796, "--right", 10784, 8828, *self.options)["scheduler_interrupts"]
        self.assertEqual(empty["totals"]["interrupt_union_ticks"], "0")
        self.assertFalse(empty["spans"])
        self.assertTrue(any(v["interrupt_at_ready"] for v in empty["ready_contexts"]))
        partial = invoke(*self.full, "--interrupt-pages", 3, code=1)["scheduler_interrupts"]
        self.assertEqual(partial["scope_gaps"], ["interrupt_page_budget"])
        self.assertEqual(len(partial["queries"]), 3)
        self.assertIsNone(partial["totals"])
        self.assertIsNone(partial["activity_to_record"])
        self.assertFalse(partial["spans"])

    def test_source_and_cursor(self):
        header = self.pages[0]
        for k, v in (("lost_events", 1), ("lost_buffers", 1), ("source_sha256", "0"*64), ("cpu_field", "processor_number"),
                     ("qpc_hz", 0), ("after", 1), ("limit", 2049), ("activity_count", 0), ("dpc_rows", 12),
                     ("unsupported_count", 1), ("rows", header["rows"][:-1])):
            with self.subTest(k=k), self.assertRaises(ValueError):
                reader.validate(dict(header, **{k:v}), self.report, 0)
        for k in ("rows", "records"):
            with self.assertRaises(ValueError):
                reader.validate(dict(header, **{k:list(reversed(header[k]))}), self.report, 0)

    def test_interrupt_conflicts(self):
        for k, value in (("code", 68), ("version", 1), ("cpu", 2), ("payload_bytes", 20), ("logger_id", 2),
                         ("initial_qpc", 1), ("stop_qpc", 123), ("stop_ns", 7)):
            head = self.pages[0]
            altered = [dict(head["records"][0], **{k:value}), *head["records"][1:]]
            with self.subTest(k=k), self.assertRaises((KeyError, ValueError)):
                reader.reconcile([dict(head, records=altered), *self.pages[1:]], head, 0)
        pages = deepcopy(self.pages)
        row = next(r for page in pages for r in page["rows"] if len(r["exclusive_ns"]) > 1)
        row["exclusive_ns"] = [[row["start_ns"], row["stop_ns"]]]
        with self.assertRaises(ValueError):
            reader.reconcile(pages, pages[0], 0)
        with patch.object(measure, "MAX_SPANS", 1):
            indexed, _ = reader.reconcile(self.pages, self.pages[0], 0)
            with self.assertRaisesRegex(reader.Unavailable, "interrupt_span_budget"):
                measure.partition(self.report, indexed)

    def test_reject_arguments(self):
        for options in (("--interrupt-pages", 0), ("--interrupt-pages", 33), ("--interrupt-pages", 1, "--interrupt-pages", 2),
                        ("--output", self.path)):
            invoke(*self.full, *options, code=2)
        invoke(*self.selection, "--interrupts", code=2)
        invoke(*self.selection, "--phases", "--interrupts", code=2)
        invoke(*self.selection, "--phases", "--interrupt-pages", 2, code=2)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))

    def test_private_rows(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        s = self.section
        for piece in (self.receipt, self.pages[0]["records"][0], self.pages[0]["rows"][0], s["point"],
                      s["queries"][0]["correspondence"], s["totals"], s["totals"]["actors"][0],
                      s["totals"]["by_coverage_ticks"], s["ready_contexts"][0], s["spans"][0]):
            self.assertTrue(inspect("private.txt", json.dumps(piece).encode()), list(piece))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "cpu"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args()
    if pin(args.etl) != TASKBAR:
        p.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.oracle = args.etl.resolve(), args.oracle.resolve()
    Trace.base = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256", TASKBAR]
    Trace.selection = [*Trace.base, "--left", 10784, 8828, "--right", 39424, 34248]
    Trace.options = ["--phases", "--traceprocessor", args.cpu.resolve(), pin(args.cpu), "--interrupts"]
    Trace.full = [*Trace.selection, *Trace.options, "--at-qpc", "6024515309953"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Geometry, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
