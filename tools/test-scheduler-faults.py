"""Replay hard-fault overlap on TaskbarLatency with independent TDH records and scheduler boundaries."""
import argparse
from collections import defaultdict
from copy import deepcopy
import itertools
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_fault_reader as source
import scheduler_faults as faults

PHASE = runpy.run_path(str(HERE/"test-scheduler-phases.py"))
TDH = runpy.run_path(str(HERE/"test-etl-fault-schedule.py"))
pin, invoke = PHASE["pin"], PHASE["invoke"]
TASKBAR = "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5"


def verify_records(case, report, tdh):
    """Reconstruct lifetime-qualified episodes and clip every original fault to both actors."""
    footer, original, _, lives, ready, switches = tdh
    section = report["scheduler_faults"]
    phases = report["scheduler_phases"]
    case.assertEqual(footer["frequency"], int(report["qpc_hz"]))
    case.assertEqual(footer["records_seen"], section["source"]["records_seen"])
    case.assertEqual(len(original), section["source"]["decoded_hard_faults"])
    actors = report["actors"]
    sides = {a["tid"]: i for i, a in enumerate(actors)}
    witnesses = [(j, f) for j, f in enumerate(original, 1) if f["faulting_thread_id"] in sides]
    for actor in actors:
        tid = actor["tid"]
        recovered = PHASE["from_tdh"](actor["pid"], tid, lives[tid], switches[tid], ready[tid])
        for item, (clocks, boundaries, raw) in zip(actor["episodes"], recovered, strict=True):
            case.assertEqual(item["thread_records"], boundaries)
            for key, tick, r in zip(("switch_out", "ready_event", "switch_in"), clocks, raw, strict=True):
                case.assertEqual(int(item[key]["raw_timestamp"]), tick)
                case.assertEqual(item[key]["record_ordinal"], r["record_ordinal"])
    if section["sdk_query"] is not None:
        doc = section["sdk_query"]["projection"]
        links = section["sdk_query"]["correspondence"]["links"]
        case.assertEqual(len(links), len(witnesses))
        case.assertEqual(len(doc["selected_faults"]), len(witnesses))
    for i, ((ordinal, raw), entry) in enumerate(zip(witnesses, section["selected"], strict=True)):
        f = entry["fault"]
        for k in ("raw_timestamp", "initial_time_raw", "faulting_thread_id", "read_offset", "byte_count",
                  "cpu", "record_ordinal", "pointer_bytes"):
            case.assertEqual(f[k], raw[k])
        case.assertEqual((ordinal, sides[raw["faulting_thread_id"]]), (f["fault_ordinal"], entry["actor"]))
        page = section["pages"][entry["fault_page"]]
        case.assertTrue(page["after"] < ordinal <= page["after"]+page["limit"])
        case.assertEqual(entry["schedule_query"]["fault_ordinal"], ordinal)
        view = actors[entry["actor"]]
        lifetime = entry["thread_evidence"]
        lo, hi = int(raw["initial_time_raw"]), int(raw["raw_timestamp"])
        bounds = lives[view["tid"]]
        before = max(r["record_ordinal"] for r in bounds if r["record_ordinal"] < raw["record_ordinal"])
        after = min(r["record_ordinal"] for r in bounds if r["record_ordinal"] > raw["record_ordinal"])
        case.assertEqual([lifetime[k]["record_ordinal"] for k in ("before", "after")], [before, after])
        case.assertEqual(lifetime["paired_record_pid"], view["pid"])
        _, _, cuts = TDH["intervals"](view["tid"], raw["record_ordinal"], lo, hi, bounds, switches[view["tid"]])
        expected = []
        for j, ep in enumerate(view["episodes"]):
            if int(ep["switch_out"]["raw_timestamp"]) < hi and lo < int(ep["switch_in"]["raw_timestamp"]):
                interval, = [n for n, (running, a, b, x, y) in enumerate(cuts)
                             if not running and a["record_ordinal"] == ep["switch_out"]["record_ordinal"] and
                             b["record_ordinal"] == ep["switch_in"]["record_ordinal"]]
                expected.append(dict(episode=j, fault_interval=interval))
        case.assertEqual(expected, entry["episode_intervals"])
        if section["sdk_query"] is not None:
            link = links[i]
            case.assertEqual(link["fault_record"], raw["record_ordinal"])
            row, = [r for r in doc["selected_faults"] if r["fault_table_row"] == link["fault_table_row"]]
            case.assertEqual((row["tid"], row["pid"]), (view["tid"], view["pid"]))
            case.assertEqual((row["read_offset"], row["read_bytes"]), (int(raw["read_offset"]), raw["byte_count"]))
            case.assertEqual(row["relative_ns"], doc["reference_ns"]+(hi-doc["reference_qpc"])*100)
            case.assertEqual(row["io_100ns"], hi-lo)

    spans = [(int(f["initial_time_raw"])+1, int(f["raw_timestamp"])-1, sides[f["faulting_thread_id"]]) for n, f in witnesses]
    expected = []
    counts = defaultdict(int)
    by_state = defaultdict(int)
    for i, window in enumerate(phases["windows"]):
        x, y = map(int, window["qpc"])
        cuts = sorted({x, y} | {p for a, b, side in spans if a < b for p in (a, b) if x < p < y})
        for lo, hi in itertools.pairwise(cuts):
            indices = [j for j, (a, b, side) in enumerate(spans) if a <= lo < hi <= b]
            if not indices:
                continue
            present = {spans[j][2] for j in indices}
            mode = "both" if len(present) == 2 else "left_only" if 0 in present else "right_only"
            counts[mode] += hi-lo
            by_state[window["phase"]] += hi-lo
            expected.append(dict(phase_window=i, fault_indices=indices, overlap_side=mode, qpc=[str(lo), str(hi)]))
    case.assertEqual(section["fragments"], expected)
    totals = section["totals"]
    case.assertEqual(sum(counts.values()), int(totals["fault_union_ticks"]))
    for key, ticks in totals["by_side_ticks"].items():
        case.assertEqual(counts[key], int(ticks))
    for key, ticks in totals["by_phase_ticks"].items():
        case.assertEqual(by_state[key], int(ticks))
    case.assertEqual(sum(counts.values())+int(totals["outside_fault_interiors_ticks"]),
                     int(phases["totals"]["guarded_overlap_ticks"]))
    case.assertFalse(section["wait_cause_established"] or section["absence_of_faults_established"])
    return [i for i, _ in witnesses]


class Geometry(unittest.TestCase):
    def test_enumerated_intersections(self):
        windows = [dict(qpc=["2", "5"], episode_indices=[0, 0]), dict(qpc=["5", "8"], episode_indices=[0, 0])]
        def item(side, a, b):
            return dict(actor=side, episode_intervals=[dict(episode=0)],
                        fault=dict(initial_time_raw=str(a), raw_timestamp=str(b)))
        for (a, b), (c, d), side in itertools.product(itertools.combinations(range(1, 10), 2),
                                                       itertools.combinations(range(1, 10), 2), (0, 1)):
            selected = [item(0, a, b), item(side, c, d)]
            parts = list(faults.partition(windows, selected))
            expected = {t: [i for i, (x, y) in enumerate(((a, b), (c, d))) if x < t and t+1 < y] for t in range(2, 8)}
            observed = {}
            for part in parts:
                for t in range(*map(int, part["qpc"])):
                    self.assertNotIn(t, observed)
                    self.assertEqual(part["phase_window"], int(t >= 5))
                    observed[t] = part["fault_indices"]
            self.assertEqual(observed, {t: v for t, v in expected.items() if v})

    def test_whole_memory_bracket(self):
        parts = [dict(qpc=["20", "30"], phase_window=3), dict(qpc=["30", "40"], phase_window=3)]
        samples = [dict(phase_window=3, observed_qpc=pair) for pair in
                   (["21", "29"], ["29", "30"], ["30", "31"], ["38", "40"])]
        memory = dict(unsampled_windows=0, memory_query=dict(correspondence=dict(samples=samples)))
        report = dict(scheduler_phases=dict(point=dict(qpc="30", phase_window=3)), scheduler_memory=memory)
        at, links = faults.context(report, parts)
        self.assertEqual(at["fault_fragment"], 1)
        self.assertEqual(links, [dict(memory_sample=0, fault_fragment=0), dict(memory_sample=2, fault_fragment=1)])
        memory["unsampled_windows"] = None
        self.assertIsNone(faults.context(report, parts)[1])

class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.path = Path(tmp.name)/"faults.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path)
        cls.report = json.loads(cls.path.read_bytes())
        cls.section = cls.report["scheduler_faults"]
        cls.doc = cls.section["sdk_query"]["projection"]

    def test_tdh_coverage(self):
        tdh = TDH["tdh"](self.oracle, self.etl)
        self.assertEqual(verify_records(self, self.report, tdh), [2, 3, 4, 5, 6])
        self.assertEqual(self.section["totals"]["by_side_ticks"], dict(left_only="0", right_only="0", both="3256"))
        self.assertEqual(self.receipt["fault_fragments"], 8)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        self.assertFalse(invoke(*self.native, "--check-report", pin(self.path), code=1)["matched"])

    def test_partial_and_empty(self):
        for opts, reason in ((("--fault-limit", 4), "fault_schedule_budget"),
                             (("--page-size", 1, "--max-pages", 1), "scheduler_page_budget")):
            limited = invoke(*self.native, *opts, code=1)["scheduler_faults"]
            self.assertIn(reason, limited["scope_gaps"])
            self.assertFalse(limited["fragments"])
            self.assertIsNone(limited["totals"])
            self.assertIsNone(limited["explanations"])
        empty = invoke(*self.common, "--left", 10784, 8828, "--right", 39424, 34248, "--phases", "--hard-faults")
        self.assertEqual(empty["scheduler_faults"]["totals"]["fault_union_ticks"], "0")
        self.assertFalse(empty["scheduler_faults"]["absence_of_faults_established"])

    def test_contrasting_phases_and_point(self):
        windows = self.report["scheduler_phases"]["windows"]
        parts = self.section["fragments"]
        for side, summary in enumerate(self.section["explanations"]):
            self.assertIsNone(summary["attributed_cause"])
            for label, hypothesis in zip(("waiting", "ready"), summary["hypotheses"], strict=True):
                indices = [j for j, part in enumerate(parts) if windows[part["phase_window"]]["states"][side] == label]
                self.assertEqual(hypothesis["supporting_fragments"], indices)
                self.assertTrue(hypothesis["next_observation"])
                self.assertFalse(set(indices) & set(hypothesis["contrary_fragments"]))
                self.assertEqual(sorted(indices + hypothesis["contrary_fragments"] + summary["transition_fragments"]),
                                 list(range(len(parts))))
        selected = invoke(*self.native, "--at-qpc", parts[2]["qpc"][0], "--page-size", 8)
        f = selected["scheduler_faults"]
        self.assertEqual(f["point"]["fault_fragment"], 2)
        self.assertEqual(f["fragments"], parts)
        self.assertEqual(len(f["pages"]), 3)
        self.assertIsNone(f["sdk_query"])
        self.assertEqual(f["totals"], self.section["totals"])

    def test_reject_arguments(self):
        for flags in (("--fault-limit", 0), ("--fault-limit", 257), ("--fault-limit", 3, "--fault-limit", 4),
                      ("--output", self.path)):
            invoke(*self.native, *flags, code=2)
        invoke(*self.basic, "--hard-faults", code=2)
        invoke(*self.basic, "--phases", "--fault-limit", "1", code=2)
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])

    def test_foreign_sdk_row(self):
        for name in self.doc["selected_faults"][0]:
            d = deepcopy(self.doc)
            r = d["selected_faults"][0]
            r[name] = 0 if name == "fault_table_row" else 1 if r[name] is None else r[name]+1
            try:
                matched = source.compare(d, self.report, self.section)["status"] == "matched"
            except ValueError:
                matched = False
            self.assertFalse(matched, name)
        for name, value in (("source_sha256", "0"*64), ("lost_events", 1), ("fault_table_count", 18),
                            ("requested_tids", self.doc["requested_tids"][::-1]), ("reference_qpc", 0)):
            with self.subTest(name=name):
                try:
                    result = source.compare(dict(self.doc, **{name:value}), self.report, self.section)
                except ValueError:
                    continue
                self.assertNotEqual(result["status"], "matched")
        d = deepcopy(self.doc)
        d["selected_faults"][1]["fault_table_row"] = d["selected_faults"][0]["fault_table_row"]
        with self.assertRaises(ValueError):
            source.compare(d, self.report, self.section)

    def test_native_witness_conflict(self):
        item = self.section["selected"][2]
        actor = self.report["actors"][item["actor"]]
        page = json.loads(subprocess.check_output([self.exe, "--etl-hard-faults", self.etl, "--sha256", TASKBAR,
                                                   "--schedule-of", str(item["fault"]["fault_ordinal"])], timeout=60))
        start = [int(ep["switch_out"]["raw_timestamp"]) for ep in actor["episodes"]]
        end = [int(ep["switch_in"]["raw_timestamp"]) for ep in actor["episodes"]]
        i = item["episode_intervals"][0]["fault_interval"]
        for change in (lambda t: t["thread_evidence"].update(relation="start_end"),
                       lambda t: t["thread_evidence"].update(paired_record_pid=4),
                       lambda t: t["intervals"][0]["end"].update(cpu=65535),
                       lambda t: t["intervals"][i]["readiness"].update(before_ready_ticks="0"),
                       lambda t: t["intervals"][i]["end"].update(version=254),
                       lambda t: t.update(ready_records=0),
                       lambda t: t["intervals"][i]["end"].update(raw_timestamp="5")):
            s = deepcopy(page["fault_schedule"])
            change(s)
            with self.assertRaises((ValueError, source.Unavailable)):
                source.bind(actor, dict(item, episode_intervals=[]), s, start, end)

    def test_private_fragments(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        f = self.section
        item = f["selected"][0]
        explanation = f["explanations"][0]
        for part in (self.report, self.receipt, f, f["fragments"][0], f["totals"], f["totals"]["by_side_ticks"],
                     item, item["episode_intervals"][0], item["fault"], item["schedule_query"], f["sdk_query"],
                     self.doc, self.doc["selected_faults"][0], f["sdk_query"]["correspondence"]["links"][0],
                     explanation, explanation["hypotheses"][0], dict(memory_sample=0, fault_fragment=0)):
            self.assertTrue(inspect("piece.txt", json.dumps(part).encode()), list(part))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "memory", "cpu"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args()
    if pin(args.etl) != TASKBAR:
        p.error("use the original TaskbarLatency trace")
    Trace.exe, Trace.etl, Trace.oracle = args.exe.resolve(), args.etl.resolve(), args.oracle.resolve()
    Trace.common = ["--exe", Trace.exe, "--exe-sha256", pin(Trace.exe), "--etl", Trace.etl, "--etl-sha256", TASKBAR]
    Trace.basic = [*Trace.common, "--left", 88, 8932, "--right", 88, 33228]
    Trace.native = [*Trace.basic, "--phases", "--hard-faults"]
    Trace.full = [*Trace.native, "--memory", args.memory.resolve(), pin(args.memory),
                  "--traceprocessor", args.cpu.resolve(), pin(args.cpu)]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Geometry, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
