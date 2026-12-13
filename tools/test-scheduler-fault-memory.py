"""Check memory changes across hard faults against independent Windows TDH records."""

import argparse
from collections import Counter
from copy import deepcopy
from fractions import Fraction
from itertools import combinations
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_fault_memory as context

MEMORY = runpy.run_path(str(HERE / "test-scheduler-memory.py"))
FAULTS = runpy.run_path(str(HERE / "test-scheduler-faults.py"))
pin = MEMORY["pin"]
THRESHOLD = MEMORY["BELOW"]
PAIRS = [(8384, 41796, 10784, 8828), (88, 8932, 88, 33228), (4556, 7988, 10784, 8828),
         (14980, 14984, 5800, 6656), (10784, 8828, 39424, 34248), (4556, 7992, 10784, 8828),
         (8940, 9056, 10784, 8828), (880, 17544, 10784, 8828), (20068, 39452, 10784, 8828),
         (29208, 32900, 10784, 8828)]


def sample(a, b, value):
    return dict(observed_qpc=[str(a), str(b)], available_bytes=str(value),
                commit_bytes="4", modified_bytes="10")


def fault(a, b):
    return dict(fault=dict(initial_time_raw=str(a), raw_timestamp=str(b)))


class Boundaries(unittest.TestCase):
    def test_closed_observations(self):
        # Enumerate individual integer ticks without using the product's searches.
        intervals = [(x, y) for x in range(1, 11) for y in (x, x+1)]
        for a, b in combinations(range(1, 12), 2):
            for x, y in intervals:
                ticks = set(range(x, y+1))
                row = context.surrounding([x], [y], a, b, 1500, 2)
                self.assertEqual(row["before_fault"] is not None, max(ticks) < a)
                self.assertEqual(row["after_fault"] is not None, min(ticks) > b)
                self.assertEqual(bool(row["interior_samples"]), ticks < set(range(a, b+1)) and
                                 not ticks.intersection((a, b)))
                self.assertEqual(bool(row["boundary_samples"]), bool(ticks.intersection((a, b))))
                entry = row["before_fault"] or row["after_fault"]
                if entry:
                    distances = [min(abs(t-a), abs(t-b)) for t in ticks]
                    self.assertEqual(entry["within_limit"], Fraction(max(distances), 1500) <= Fraction(2, 1000))
                    self.assertEqual((int(entry["nearest_ticks"]), int(entry["farthest_ticks"])),
                                     (min(distances), max(distances)))

    def test_observation_sets_and_union(self):
        samples = [sample(3, 4, 4), sample(10, 11, 5), sample(14, 15, 3),
                   sample(20, 20, 5), sample(22, 22, 2)]
        rows = dict(selected=[fault(10, 20), fault(12, 17)],
                    fragments=[dict(qpc=["11", "13"], fault_indices=[0]),
                               dict(qpc=["13", "16"], fault_indices=[0, 1])],
                    totals=dict(fault_union_ticks="5"))
        doc = context.analyze(rows, samples, 1000, 5, 7)
        first, second = doc["fault_contexts"]
        self.assertEqual(first["boundary_samples"], [1, 3])
        self.assertEqual(second["boundary_samples"], [])
        self.assertEqual(first["interior_samples"], [2])
        self.assertEqual(doc["memory_pairs"][0]["below_samples"], [0, 2, 4])
        self.assertEqual(doc["memory_pairs"][0]["at_or_above_samples"], [1, 3])
        self.assertEqual(doc["totals"]["distinct_bracket_samples"], 5)
        self.assertEqual(doc["totals"]["guarded_fault_ticks_by_sample_class"]["mixed"], "5")
        # At 6 ms the near edge would qualify the first start, but the far edge does not.
        limited = context.analyze(rows, samples, 1000, 5, 6)
        self.assertEqual(limited["hypothesis"]["unbracketed_fault_indices"], [0])
        self.assertEqual(limited["totals"]["guarded_fault_ticks_by_sample_class"]["unresolved"], "5")
        with self.assertRaises(ValueError):
            context.analyze(rows, samples[::-1], 1000, 5, 7)
        with self.assertRaises(ValueError):
            context.analyze(rows, samples + samples[-1:], 1000, 5, 7)

    def test_large_delta_and_different_groups(self):
        top = (1 << 64) - 1
        samples = [sample(1, 1, top), sample(3, 3, 1), sample(20, 20, 0)]
        rows = dict(selected=[fault(2, 17), fault(6, 14)],
                    fragments=[dict(qpc=["8", "13"], fault_indices=[0, 1])],
                    totals=dict(fault_union_ticks="5"))
        doc = context.analyze(rows, samples, 1000, top, 6)
        self.assertEqual(doc["memory_pairs"][0]["change_bytes"]["available_bytes"], str(-top))
        self.assertEqual(doc["hypothesis"]["supporting_memory_pairs"], [1])
        self.assertEqual(doc["hypothesis"]["mixed_memory_pairs"], [0])
        self.assertEqual(doc["totals"]["guarded_fault_ticks_by_sample_class"]["mixed"], "5")
        for span, indices in ((["6", "11"], [0, 1]), (["9", "14"], [1]), (["8", "13"], [0, 0])):
            with self.assertRaises(ValueError):
                context.analyze(dict(rows, fragments=[dict(qpc=span, fault_indices=indices)]), samples, 1000, top, 6)


def invoke(options, code=0):
    cmd = [sys.executable, "-I", "-B", HERE / "measure-scheduler-waits.py", *map(str, options)]
    p = subprocess.run(cmd, capture_output=True, timeout=360)
    if p.returncode != code or (code == 2 and p.stdout) or (code != 2 and p.stderr):
        raise AssertionError((p.returncode, p.stderr[-320:]))
    return None if code == 2 else json.loads(p.stdout)


def selection(i):
    left, a, right, b = PAIRS[i]
    return ["--left", left, a, "--right", right, b]


def counters(row):
    pages = row["pages"]
    return dict(available_bytes=(pages[0]+pages[1]+sum(pages[5:13]))*4096,
                modified_bytes=pages[2]*4096, commit_bytes=pages[25]*4096)

class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tdh = FAULTS["TDH"]["tdh"](cls.fault_reader, cls.etl)
        raw = subprocess.check_output([cls.memory_reader, cls.etl], timeout=90).splitlines()
        footer = json.loads(raw.pop())
        if footer["frequency"] != cls.tdh[0]["frequency"] or footer["records_seen"] != cls.tdh[0]["records_seen"]:
            raise AssertionError("independent ETL clocks or record counts differ")
        cls.rows = list(map(json.loads, raw))
        cls.pairs = [(x["raw_qpc"], y["raw_qpc"], counters(x))
                     for x, y in zip(cls.rows[::2], cls.rows[1::2], strict=True)]
        cls.standard = [*cls.options, *selection(1), "--fault-memory-ms", 600]

    def verify(self, data, ordinals):
        section = data["scheduler_fault_memory"]
        items = section["fault_contexts"]
        groups = section["memory_pairs"]
        self.assertIs(section["wait_cause_established"], False)
        self.assertIs(section["sustained_pressure_established"], False)
        self.assertIsNone(section["hypothesis"]["attributed_cause"])
        self.assertEqual(len(items), len(ordinals))
        expected = {}
        unpaired = []
        classes = {}
        labels = Counter()
        for j, ordinal in enumerate(ordinals):
            row = self.tdh[1][ordinal-1]
            start, end = int(row["initial_time_raw"]), int(row["raw_timestamp"])
            before = [i for i, (_, b, _) in enumerate(self.pairs) if b < start]
            after = [i for i, (a, _, _) in enumerate(self.pairs) if a > end]
            left, right = (max(before) if before else None), (min(after) if after else None)
            self.assertEqual(items[j]["interior_samples"], [])
            self.assertEqual(items[j]["boundary_samples"], [])
            for side, index, edge in (("before_fault", left, start), ("after_fault", right, end)):
                entry = items[j][side]
                if index is None:
                    self.assertIsNone(entry)
                    continue
                a, b, _ = self.pairs[index]
                distances = sorted((abs(edge-a), abs(edge-b)))
                self.assertLessEqual(Fraction(distances[1], self.tdh[0]["frequency"]), Fraction(3, 5))
                self.assertEqual(entry, dict(memory_sample=index, nearest_ticks=str(distances[0]),
                                             farthest_ticks=str(distances[1]), within_limit=True))
            if None in (left, right):
                unpaired.append(j)
                classes[j] = "unresolved"
                self.assertIsNone(items[j]["memory_pair"])
                continue
            # No interior sample in this trace. Count each distinct adjacent pair only once.
            self.assertEqual(right, left+1)
            expected.setdefault((left, right), []).append(j)
            one, two = self.pairs[left][2], self.pairs[right][2]
            lows = [i for i in (left, right) if self.pairs[i][2]["available_bytes"] < THRESHOLD]
            classes[j] = ("none_below", "mixed", "all_below")[len(lows)]
            group = groups[items[j]["memory_pair"]]
            self.assertEqual((group["first_sample"], group["last_sample"]), (left, right))
            self.assertEqual(group["change_bytes"], {k: str(two[k]-one[k]) for k in one})
            self.assertEqual(group["largest_sample_gap_ticks"], str(self.pairs[right][0]-self.pairs[left][1]))
            self.assertEqual(group["below_samples"], lows)
            self.assertEqual(group["at_or_above_samples"], [i for i in (left, right) if i not in lows])
            self.assertEqual(group["sample_class"], classes[j])
        self.assertEqual(len(groups), len(expected))
        self.assertEqual({(g["first_sample"], g["last_sample"]): g["fault_indices"] for g in groups}, expected)
        self.assertEqual(section["hypothesis"]["unbracketed_fault_indices"], unpaired)
        self.assertEqual(section["status"], "partial" if unpaired else "evaluated")
        self.assertEqual(context.counts(section), dict(bracketed_faults=len(items)-len(unpaired),
                         unbracketed_faults=len(unpaired), distinct_memory_pairs=len(expected)))
        fragments = data["scheduler_faults"]["fragments"]
        for j, item in enumerate(items):
            self.assertEqual(item["fault_fragments"], [i for i, f in enumerate(fragments) if j in f["fault_indices"]])
        # The scheduler intersections themselves have already been checked against TDH.
        for part in fragments:
            start, stop = map(int, part["qpc"])
            states = {classes[j] for j in part["fault_indices"]}
            self.assertEqual(len(states), 1)
            labels[states.pop()] += stop-start
        totals = section["totals"]
        self.assertEqual(totals["distinct_bracket_samples"], len({i for key in expected for i in key}))
        self.assertEqual(totals["guarded_fault_ticks_by_sample_class"],
                         {k: str(labels[k]) for k in ("all_below", "none_below", "mixed", "unresolved")})

    def test_all_selections(self):
        for i in range(len(PAIRS)):
            with self.subTest(pair=i):
                data = invoke([*self.options, *selection(i), "--fault-memory-ms", 600], code=int(i in (0, 7)))
                self.assertEqual(data["schema"], "kn.scheduler_wait_overlap.v16")
                ordinals = FAULTS["verify_records"](self, data, self.tdh)
                MEMORY["compare_tdh"](self, data["scheduler_memory"], self.rows, data["scheduler_phases"]["windows"])
                self.verify(data, ordinals)
                section = data["scheduler_fault_memory"]
                if i == 0:
                    self.assertIn("no_memory_sample_in_window", data["scheduler_memory"]["scope_gaps"])
                    self.assertEqual(data["status"], "partial")
                    self.assertEqual(section["status"], "evaluated")
                if i == 7:
                    self.assertEqual(section["scope_gaps"], ["after_fault_sample_missing"])
                print("Selection", i, section["status"], context.counts(section),
                      section["totals"]["guarded_fault_ticks_by_sample_class"], flush=True)

    def test_limits(self):
        for args, gap in ((["--fault-limit", 4], "fault_schedule_budget"),
                          (["--page-size", 1, "--max-pages", 1], "scheduler_page_budget")):
            s = invoke([*self.standard, *args], code=1)["scheduler_fault_memory"]
            self.assertIn(gap, s["scope_gaps"])
            self.assertIsNone(s["totals"])
            self.assertIsNone(s["fault_contexts"])
            self.assertTrue(all(x is None for x in context.counts(s).values()))
        short = invoke([*self.standard[:-1], "1"], code=1)["scheduler_fault_memory"]
        self.assertEqual(short["totals"]["unbracketed_faults"], 5)
        self.assertEqual(short["totals"]["guarded_fault_ticks_by_sample_class"]["unresolved"], "3256")
        self.assertEqual(short["memory_pairs"], [])
        self.assertFalse(short["fault_contexts"][0]["before_fault"]["within_limit"])

    def test_publish_replay_and_conflicts(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"memory \u0394.json"
            receipt = invoke([*self.standard, "--output", path])
            self.assertEqual(receipt["schema"], "kn.scheduler_wait_receipt.v16")
            self.assertEqual(receipt["report_sha256"], pin(path))
            self.assertEqual((receipt["bracketed_faults"], receipt["distinct_memory_pairs"]), (5, 1))
            self.assertEqual(invoke([*self.standard, "--check-report", pin(path)]), dict(receipt, matched=True))
            self.assertFalse(invoke([*self.standard[:-1], 601, "--check-report", pin(path)], code=1)["matched"])
            invoke([*self.standard, "--output", path], code=2)
            self.assertEqual(pin(path), receipt["report_sha256"])
            data = json.loads(path.read_bytes())
            for change in (lambda m, f: m["memory_query"]["projection"]["records"][0].update(logger_id=65535),
                           lambda m, f: m["adapter"].update(package_sha256="f"*64),
                           lambda m, f: f["sdk_query"]["projection"].update(reference_qpc=0),
                           lambda m, f: f["sdk_query"]["projection"].update(lost_buffers=1),
                           lambda m, f: f["sdk_query"]["correspondence"]["links"][0].update(fault_record=1),
                           lambda m, f: f["selected"][0]["thread_evidence"].update(paired_record_pid=4),
                           lambda m, f: f["selected"][0]["fault"].update(logger_id=65535)):
                trial = deepcopy(data)
                change(trial["scheduler_memory"], trial["scheduler_faults"])
                result = context.measure(trial, "600")
                self.assertEqual(result["scope_gaps"], ["fault_memory_source_conflict"])
                self.assertIsNone(result["totals"])

    def test_syntax(self):
        for bad in ("0", "-1", "+1", "1.5", "0005", str(2**64)):
            invoke([*self.standard[:-1], bad], code=2)
        invoke([*self.standard, "--fault-memory-ms", 600], code=2)
        invoke([*self.options[:-2], *selection(1), "--fault-memory-ms", 600], code=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "memory", "fault-reader", "memory-reader"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != FAULTS["TASKBAR"]:
        parser.error("the TaskbarLatency original is required")
    Trace.etl = args.etl.resolve()
    Trace.memory_reader, Trace.fault_reader = args.memory_reader.resolve(), args.fault_reader.resolve()
    Trace.options = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl,
                     "--etl-sha256", pin(Trace.etl), "--phases", "--memory", args.memory.resolve(), pin(args.memory),
                     "--available-below-bytes", THRESHOLD]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Boundaries, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
