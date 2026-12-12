"""Replay TaskbarLatency memory counters against Windows TDH and two scheduler selections."""
import argparse
import base64
from contextlib import ExitStack
from copy import deepcopy
from fractions import Fraction
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_memory as memory
from etl_reader_process import WindowsFiles

BASE = runpy.run_path(str(HERE/"test-scheduler-waits.py"))
pin = BASE["pin"]
TASKBAR = "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5"
ALLOCATOR = "5876415dbc49e6b86bd96906e77a2237deced01a8841684644f3bd303a1cf812"
BELOW = 23996000000


def invoke(*args, code=0):
    proc = BASE["python"]("measure-scheduler-waits.py", *args, codes=(code,))
    if code == 2:
        if proc.stdout:
            raise AssertionError("unexpected output on rejected input")
        return None
    return json.loads(proc.stdout)


def compare_tdh(case, measurements, rows, windows):
    raw = measurements["memory_query"]["projection"]["records"]
    link = measurements["memory_query"]["correspondence"]
    case.assertEqual(len(rows), 32)
    for source, item in zip(rows, raw, strict=True):
        for name in ("raw_qpc", "logger_id", "code", "memory_record"):
            case.assertEqual(source[name], item[name])
        case.assertEqual(struct.pack("<26Q", *source["pages"]), base64.b64decode(item["page_counts"])[-208:])
    included = []
    for i, sample in enumerate(link["samples"]):
        a, b = rows[2*i:2*i+2]
        case.assertEqual((a["code"], b["code"]), (1, 112))
        case.assertLess(a["record_ordinal"], b["record_ordinal"])
        case.assertEqual(a["pages"], b["pages"])
        case.assertEqual(sample["memory_records"], [2*i+1, 2*i+2])
        case.assertEqual(sample["snapshot_rows"], [2*i+1, 2*i+2])
        case.assertEqual(list(map(int, sample["observed_qpc"])), [a["raw_qpc"], b["raw_qpc"]])
        candidates = [k for k, w in enumerate(windows)
                      if int(w["qpc"][0]) <= a["raw_qpc"] < b["raw_qpc"] < int(w["qpc"][1])]
        case.assertEqual(candidates, [] if sample["phase_window"] is None else [sample["phase_window"]])
        pages = a["pages"]
        available = (pages[0]+pages[1]+sum(pages[5:13])) << 12
        case.assertEqual(int(sample["available_bytes"]), available)
        case.assertEqual(int(sample["modified_bytes"]), pages[2] << 12)
        case.assertEqual(int(sample["commit_bytes"]), pages[-1] << 12)
        if candidates:
            included.append((candidates[0], available))
    case.assertEqual(len(link["samples"]), 16)
    groups = measurements["window_samples"]
    case.assertEqual([g["phase_window"] for g in groups], sorted(set(k for k, v in included)))
    case.assertEqual(measurements["unsampled_windows"], len(windows)-len(groups))
    if not included:
        case.assertIsNone(measurements["sampled_totals"])
        return
    for summary in [*groups, measurements["sampled_totals"]]:
        nums = [v for k, v in included if "phase_window" not in summary or k == summary["phase_window"]]
        case.assertEqual(summary["sample_count"], len(nums))
        case.assertEqual(summary["below_threshold"], sum(v < BELOW for v in nums))
        case.assertEqual(summary["available_bytes"], dict(minimum=str(min(nums)), maximum=str(max(nums)),
                                                         first=str(nums[0]), last=str(nums[-1])))


class MemoryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        cls.path = cls.folder/"report.json"
        cls.receipt = invoke(*cls.both, "--output", cls.path)
        cls.report = json.loads(cls.path.read_bytes())
        cls.data = cls.report["scheduler_memory"]
        cls.doc = cls.data["memory_query"]["projection"]
        cls.windows = cls.report["scheduler_phases"]["windows"]

    def test_source_and_digest(self):
        lines = subprocess.check_output([self.oracle, self.etl], timeout=60).splitlines()
        footer = json.loads(lines.pop())
        self.assertEqual((footer["clock_type"], footer["frequency"]), (1, int(self.report["qpc_hz"])))
        compare_tdh(self, self.data, list(map(json.loads, lines)), self.windows)
        self.assertEqual(self.data["status"], "evaluated")
        self.assertEqual(self.data["sampled_totals"]["below_threshold"], 8)
        self.assertEqual(self.receipt["sampled_windows"], 5)
        self.assertFalse(self.data["wait_cause_established"] or self.data["sustained_pressure_established"])
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        self.assertEqual(invoke(*self.both, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        self.assertFalse(invoke(*self.native, "--check-report", pin(self.path), code=1)["matched"])

    def test_window_distinctions(self):
        first = self.data["window_samples"][0]["phase_window"]
        t = self.windows[first]["qpc"][0]
        at = invoke(*self.native, "--at-qpc", t, "--page-size", 7)
        self.assertEqual(at["scheduler_memory"], self.data)
        t = self.windows[0]["qpc"][0]
        gap = invoke(*self.native, "--at-qpc", t, code=1)
        self.assertEqual(gap["scheduler_memory"]["scope_gaps"], ["point_window_without_sample"])
        outside = invoke(*self.native, "--at-qpc", "1", code=1)
        self.assertEqual(outside["scheduler_memory"]["scope_gaps"], ["point_outside_guarded_overlap"])
        other = invoke(*self.common, "--left", 5092, 28072, "--right", 20224, 24960, code=1)
        self.assertEqual(other["scheduler_memory"]["scope_gaps"], ["no_memory_sample_in_window"])
        self.assertIsNone(other["scheduler_memory"]["sampled_totals"])
        self.assertEqual(other["scheduler_memory"]["unsampled_windows"], len(other["scheduler_phases"]["windows"]))
        target = self.folder/"truncated.json"
        receipt = invoke(*self.native, "--page-size", 1, "--max-pages", 1, "--output", target, code=1)
        self.assertIsNone(receipt["sampled_windows"])
        bad = json.loads(target.read_bytes())["scheduler_memory"]
        self.assertIn("scheduler_page_budget", bad["scope_gaps"])
        self.assertIsNone(bad["memory_query"])
        self.assertIsNone(bad["sampled_totals"])
        self.assertIsNone(bad["unsampled_windows"])

    def test_limits_and_output(self):
        for args in (("--available-below-bytes", "01"), ("--available-below-bytes", "0"),
                     ("--available-below-bytes", 1 << 64), ("--available-below-bytes", 2, "--available-below-bytes", 3),
                     ("--memory", self.adapter, pin(self.adapter)), ("--output", self.path)):
            invoke(*self.selection, *args, code=2)
        invoke(*self.basic, "--available-below-bytes", 2, "--phases", code=2)
        invoke(*self.basic, "--memory", self.adapter, pin(self.adapter), code=2)
        invoke(*self.basic, "--phases", "--memory", self.adapter, "0"*64, code=2)
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])

    def test_no_samples(self):
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            exe, _, _ = memory.sdk.admit((self.adapter, pin(self.adapter)), Path(temp), WindowsFiles(), stack, set(), pool=True)
            data = json.loads(subprocess.check_output([exe, self.empty, pin(self.empty), "--system-memory"], timeout=90))
        self.assertEqual(data["reason"], "memory_samples_unavailable")
        self.assertEqual(data["snapshot_count"], 0)
        self.assertFalse(data["records"] or data["snapshots"])

    def test_clock_precision(self):
        for hz in (3579545, 10000000, 500000000, 800000000, 1000000000):
            for tick in range(3, 48):
                ns = tick*10**9//hz
                for relative in range(ns-1, ns+3):
                    choices = [t for t in range(tick-2, tick+3) if abs(Fraction(t*10**9, hz)-relative) < 1]
                    row = dict(relative_ns=relative, counter_qpc=None)
                    self.assertEqual(memory.corresponds(tick, row, 0, 0, hz), choices == [tick])
                    row["counter_qpc"] = tick
                    self.assertEqual(memory.corresponds(tick, row, 0, 0, hz), tick in choices)

    def test_ineligible_metadata_and_rows(self):
        for k in ("source_sha256", "source_bytes", "qpc_hz", "lost_events", "lost_buffers", "reference_qpc",
                  "reference_ns", "unsupported_count", "memory_record_count", "snapshot_count"):
            with self.subTest(k=k), self.assertRaises(ValueError):
                alt = dict(self.doc)
                alt[k] = "0"*64 if k == "source_sha256" else alt[k]+1
                memory.align(alt, self.report, 0)
        for source in ("records", "snapshots"):
            for key, value in self.doc[source][0].items():
                alt = deepcopy(self.doc)
                alt[source][0][key] = value+1 if type(value) is int else 2 if value is None else "X"+value
                with self.subTest(source=source, field=key), self.assertRaises(ValueError):
                    memory.align(alt, self.report, 0)
        alt = deepcopy(self.doc)
        alt["records"].pop()
        with self.assertRaises(ValueError):
            memory.align(alt, self.report, 0)
        with self.assertRaises(ValueError):
            memory.align(self.doc, self.report, 1)

    def test_mirrored_sources(self):
        # A difference in an unreported counter must also prevent grouping.
        alt = deepcopy(self.doc)
        r = alt["records"][1]
        values = bytearray(base64.b64decode(r["page_counts"]))
        values[-12] ^= 1
        r["page_counts"] = base64.b64encode(values).decode()
        self.assertEqual(memory.align(alt, self.report, 0)["reason"], "memory_provider_pair_unresolved")
        for side in (0, 1):
            single = deepcopy(self.doc)
            single.update(memory_record_count=16, snapshot_count=16)
            for key, ordinal in (("records", "memory_record"), ("snapshots", "snapshot_row")):
                single[key] = single[key][side::2]
                for i, row in enumerate(single[key], 1):
                    row[ordinal] = i
            samples = memory.align(single, self.report, 0)["samples"]
            self.assertEqual(len(samples), 16)
            self.assertTrue(all(len(item["memory_records"]) == 1 for item in samples))
        pair = deepcopy(self.doc["records"][:2])
        pair[1]["raw_qpc"] = pair[0]["raw_qpc"]+10001
        self.assertEqual(memory.observations(pair, self.doc["snapshots"][:2], 10000000)["status"], "partial")

    def test_no_interpolation(self):
        source = self.data["memory_query"]["correspondence"]["samples"][0]
        for a in range(1, 10):
            for b in range(a, 10):
                row = dict(source, observed_qpc=[str(a), str(b)])
                groups = memory.attach([row], [dict(qpc=["2", "5"]), dict(qpc=["5", "9"])], source["available_bytes"])
                expected = 0 if 2 <= a and b < 5 else 1 if 5 <= a and b < 9 else None
                self.assertEqual(row["phase_window"], expected)
                self.assertEqual(len(groups), int(expected is not None))
                if groups:
                    self.assertEqual(groups[0]["below_threshold"], 0)

    def test_detached_private_evidence(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        query = self.data["memory_query"]
        for part in (self.report, self.receipt, self.data, self.doc, self.doc["records"][0], self.doc["snapshots"][0],
                     self.data["sampled_totals"], self.data["window_samples"][0], query, query["correspondence"],
                     query["correspondence"]["samples"][0]):
            self.assertTrue(inspect("renamed.txt", json.dumps(part).encode()), list(part))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "empty", "oracle", "memory", "cpu"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != TASKBAR or pin(args.empty) != ALLOCATOR:
        parser.error("the TaskbarLatency and SimpleAllocator originals are required")
    case = MemoryTests
    case.etl, case.empty, case.oracle = args.etl.resolve(), args.empty.resolve(), args.oracle.resolve()
    case.adapter = args.memory.resolve()
    case.basic = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", case.etl, "--etl-sha256", TASKBAR]
    case.common = [*case.basic, "--phases", "--memory", case.adapter, pin(case.adapter)]
    case.selection = [*case.common, "--left", 10784, 8828, "--right", 39424, 34248]
    case.native = [*case.selection, "--available-below-bytes", BELOW]
    case.both = [*case.native, "--traceprocessor", args.cpu.resolve(), pin(args.cpu)]
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(case)
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
