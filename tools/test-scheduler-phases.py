"""Check a recorded pair with Waiting/Ready transitions against Windows TDH and the CPU adapter."""
import argparse
from copy import deepcopy
from fractions import Fraction
from itertools import combinations, product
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
import scheduler_phases as phases

BASE = runpy.run_path(str(HERE/"test-scheduler-waits.py"))
pin = BASE["pin"]


def invoke(*flags, code=0):
    proc = BASE["python"]("measure-scheduler-waits.py", *flags, codes=(code,))
    if code == 2:
        assert not proc.stdout
        return None
    return json.loads(proc.stdout)


def from_tdh(pid, tid, boundaries, switches, ready):
    """Reconstruct triples independently from the complete selected-thread sequence."""
    result = []
    for (role, out), (following, incoming) in zip(switches, switches[1:]):
        if role != "out" or following != "in" or out["old_state"] != 5:
            continue
        start, stop = out["record_ordinal"], incoming["record_ordinal"]
        life = next(((a, b) for a, b in zip(boundaries, boundaries[1:])
                     if a["record_ordinal"] < start < stop < b["record_ordinal"]), None)
        if not life or life[0]["opcode"] not in (1, 3) or life[1]["opcode"] not in (2, 4):
            continue
        if not all(v["payload_pid"] == pid and v["payload_tid"] == tid for v in life):
            continue
        points = [v for v in ready if start < v["record_ordinal"] < stop]
        if len(points) != 1 or points[0]["ready_flags"] not in (0, 1) or points[0]["reserved_field"]:
            continue
        triple = out, points[0], incoming
        ordered = (life[0], *triple, life[1])
        stamps = [int(v["raw_timestamp"]) for v in ordered]
        if any(a >= b for a, b in zip(stamps, stamps[1:])) or len({v["logger_id"] for v in ordered}) != 1:
            continue
        result.append((stamps[1:-1], [v["record_ordinal"] for v in life], triple))
    return result


def expected(times):
    a, b, c = times
    parts = (("waiting", a+1, b-1), ("transition", max(a+1, b-1), min(c-1, b+1)), ("ready", b+1, c-1))
    return [(name, start, end) for name, start, end in parts if start < end]


def episode(clocks):
    return {k: dict(raw_timestamp=str(t), logger_id=1) for k, t in zip(("switch_out", "ready_event", "switch_in"), clocks)}


class Geometry(unittest.TestCase):
    def test_all_small_clock_pairs(self):
        cases = 0
        for left, right in product(combinations(range(1, 10), 3), repeat=2):
            cases += 1
            views = [dict(episodes=[episode(x)]) for x in (left, right)]
            windows = list(phases.partition(views))
            measured = {}
            for segment in windows:
                for t in range(*map(int, segment["qpc"])):
                    self.assertNotIn(t, measured)
                    measured[t] = segment["states"]
            want = {}
            for t in range(1, 10):
                if all(a < t and t+1 < c for a, b, c in (left, right)):
                    want[t] = ["transition" if b in (t, t+1) else "ready" if t > b else "waiting" for a, b, c in (left, right)]
            self.assertEqual(measured, want)
            totals = phases.totals(windows, "7000003")
            self.assertEqual(int(totals["guarded_overlap_ticks"]), len(want))
            self.assertEqual(int(totals["classified_ticks"]), sum("transition" not in v for v in want.values()))
            for name, amount in totals["phase_ticks"].items():
                exact = totals["phase_ns"][name]
                self.assertEqual(Fraction(int(exact["numerator"]), int(exact["denominator"])),
                                 Fraction(int(amount)*10**9, 7000003))
        self.assertEqual(cases, 7056)

    def test_logger_and_zero_duration(self):
        a, b = episode((10, 11, 16)), episode((9, 16, 18))
        views = [dict(episodes=[entry]) for entry in (a, b)]
        windows = list(phases.partition(views))
        self.assertEqual([w["phase"] for w in windows], ["boundary_uncertain", "ready_waiting"])
        b["switch_in"]["logger_id"] = 2
        self.assertFalse(list(phases.partition(views)))
        self.assertFalse(list(phases.partition([dict(episodes=[episode((1, 2, 3))])]*2)))


class RecordedPhases(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = Path(tmp.name)
        cls.out = cls.folder/"phases.json"
        cls.receipt = invoke(*cls.flags, "--output", cls.out)
        cls.report = json.loads(cls.out.read_bytes())
        cls.data = cls.report["scheduler_phases"]

    def test_all_tdh_endpoints(self):
        oracle = runpy.run_path(str(HERE/"test-etl-fault-schedule.py"))["tdh"]
        footer, _, _, lives, ready, switches = oracle(self.oracle, self.etl)
        self.assertEqual(int(self.report["qpc_hz"]), footer["frequency"])
        sides = [from_tdh(p, t, lives[t], switches[t], ready[t]) for p, t in self.roots]
        for source, actor in zip(sides, self.report["actors"], strict=True):
            for (times, bounds, triple), item in zip(source, actor["episodes"], strict=True):
                self.assertEqual(times, list(phases.times(item)))
                self.assertEqual(bounds, item["thread_records"])
                for row, label in zip(triple, ("switch_out", "ready_event", "switch_in"), strict=True):
                    for k in ("record_ordinal", "cpu", "logger_id", "raw_timestamp"):
                        self.assertEqual(row[k], item[label][k])
                self.assertEqual(triple[0]["old_wait_reason"], item["switch_out"]["old_wait_reason"])
                self.assertEqual(triple[1]["ready_flags"], item["ready_event"]["ready_flags"])
                page, = [p for p in actor["pages"] if p["after"] == item["page_after"]]
                self.assertTrue(page["after"] < item["switch_in"]["match_ordinal"] <= page["after"]+page["limit"])
                self.assertEqual(len(page["reader"]["stdout_sha256"]), 64)
        intervals = []
        for i, (left, _, _) in enumerate(sides[0]):
            for j, (right, _, _) in enumerate(sides[1]):
                for (u, x, y), (v, a, b) in product(expected(left), expected(right)):
                    if max(x, a) < min(y, b):
                        intervals.append((max(x, a), min(y, b), [i, j], [u, v]))
        result = [(int(w["qpc"][0]), int(w["qpc"][1]), w["episode_indices"], w["states"]) for w in self.data["windows"]]
        self.assertEqual(result, sorted(intervals))
        counts = self.data["totals"]["phase_ticks"]
        for k in ("waiting_waiting", "waiting_ready", "ready_waiting", "ready_ready", "boundary_uncertain"):
            ticks = sum(b-a for a, b, refs, states in intervals
                        if ("boundary_uncertain" if "transition" in states else "_".join(states)) == k)
            self.assertGreater(ticks, 0, "choose two threads covering all phase combinations")
            self.assertEqual(int(counts[k]), ticks)
        self.assertEqual(int(counts["waiting_waiting"]), sum(int(w["lower_bound_ticks"]) for w in self.report["waiting_overlaps"]))
        print("TDH episodes", [len(s) for s in sides], "phase windows", len(intervals), "ticks", counts)

    def test_all_table_links(self):
        self.assertEqual(self.report["status"], "evaluated")
        self.assertFalse(self.data["wait_cause_established"] or self.data["complete_thread_history_established"])
        used = set()
        for side in self.report["actors"]:
            for ep in side["episodes"]:
                self.assertEqual(ep["sdk_status"], "matched")
                query = self.data["sdk_queries"][ep["sdk_batch"]]
                self.assertEqual(query["status"], "matched")
                match = query["correspondence"]["links"][ep["sdk_index"]]
                ready = ep["ready_event"]
                key = f'{side["tid"]},{ready["cpu"]},{ready["raw_timestamp"]}'
                self.assertEqual(match["ready_record"], ready["record_ordinal"])
                for table, field in (("ready_rows", "ready_table_rows"), ("activity_rows", "activity_table_rows")):
                    index, = match[field]
                    self.assertNotIn((table, index), used)
                    used.add((table, index))
                    row, = [v for v in query["projection"][table] if v["row"] == index]
                    self.assertEqual(row["key"], key)
                    if table == "activity_rows":
                        self.assertEqual((row["target_pid"], row["target_tid"]), (side["pid"], side["tid"]))
                        self.assertEqual((row["previous_out"], row["switch_in"], row["switch_in_cpu"]),
                                         (ep["switch_out"]["raw_timestamp"], ep["switch_in"]["raw_timestamp"], ep["switch_in"]["cpu"]))
                    else:
                        self.assertEqual((row["direct"], row["dpc"]), (False, bool(ready["ready_flags"])))

    def test_paging_and_orientation(self):
        a = invoke(*self.native, "--page-size", 7)
        self.assertEqual(a["scheduler_phases"]["windows"], self.data["windows"])
        self.assertEqual(a["scheduler_phases"]["totals"], self.data["totals"])
        right, left = self.roots[::-1]
        b = invoke(*self.common, "--left", *right, "--right", *left, "--phases")["scheduler_phases"]
        for x, y in zip(self.data["windows"], b["windows"], strict=True):
            phase = "boundary_uncertain" if "transition" in x["states"] else "_".join(x["states"][::-1])
            self.assertEqual(dict(x, phase=phase, states=x["states"][::-1], episode_indices=x["episode_indices"][::-1]), y)

    def test_truncated_and_foreign(self):
        (p, t), other = self.roots
        for flags in ((*self.native, "--page-size", 1, "--max-pages", 1),
                      (*self.common, "--left", 1 if p != 1 else 2, t, "--right", *other, "--phases")):
            report = invoke(*flags, code=1)
            result = report["scheduler_phases"]
            self.assertTrue(report["scope_gaps"])
            self.assertEqual(result["status"], "partial")
            self.assertFalse(result["windows"])
            self.assertIsNone(result["totals"])

    def test_point(self):
        windows = self.data["windows"]
        transition = next(i for i, w in enumerate(windows) if w["phase"] == "boundary_uncertain")
        for i in (0, transition):
            t = windows[i]["qpc"][0]
            selected = invoke(*self.native, "--at-qpc", t)["scheduler_phases"]
            self.assertEqual(selected["point"], dict(qpc=t, phase_window=i))
            self.assertEqual(selected["windows"], windows)
        outside = invoke(*self.native, "--at-qpc", windows[-1]["qpc"][1], code=1)["scheduler_phases"]
        self.assertIsNone(outside["point"]["phase_window"])
        self.assertIn("point_outside_guarded_overlap", outside["scope_gaps"])

    def test_check_and_arguments(self):
        sha = pin(self.out)
        self.assertEqual(sha, self.receipt["report_sha256"])
        self.assertEqual(self.receipt["phase_windows"], len(self.data["windows"]))
        self.assertEqual(invoke(*self.flags, "--check-report", sha), dict(self.receipt, matched=True))
        wrong = "0"*64
        check = invoke(*self.native, "--check-report", sha, code=1)
        self.assertFalse(check["matched"])
        self.assertNotEqual(sha, check["report_sha256"])
        for opt in (("--output", self.out), ("--check-report", sha, "--output", self.folder/"reserved"),
                    ("--traceprocessor", self.adapter, wrong), ("--sdk-batches", 2), ("--at-qpc", "01"),
                    ("--at-qpc", "1", "--at-qpc", "2"), ("--check-report", wrong, "--check-report", sha)):
            invoke(*self.native, *opt, code=2)
        for opt in (("--sdk-batches", 0), ("--sdk-batches", 513), ("--sdk-batches", 1, "--sdk-batches", 2),
                    ("--traceprocessor", self.adapter, pin(self.adapter))):
            invoke(*self.flags, *opt, code=2)
        invoke(*self.native[:-1], "--at-qpc", "1", code=2)
        self.assertFalse((self.folder/"reserved").exists())
        alias = self.folder/"alias"
        alias.hardlink_to(self.out)
        with alias.open("ab") as sink:
            result = subprocess.run([sys.executable, "-I", "-B", HERE/"measure-scheduler-waits.py", *map(str, self.native),
                                     "--traceprocessor", self.out, sha], stdout=sink, stderr=sink, timeout=20)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(sha, pin(self.out))

    def test_inconsistent_inputs(self):
        for kind in ("ordinal", "time", "logger", "empty"):
            report = deepcopy(self.report)
            eps = report["actors"][0]["episodes"]
            if kind in ("ordinal", "time"):
                key = "record_ordinal" if kind == "ordinal" else "raw_timestamp"
                eps[1]["switch_out"][key] = eps[0]["switch_out"][key]
                with self.assertRaises(ValueError):
                    phases.measure(report, None, None, None, None, None, 1)
            else:
                if kind == "logger":
                    eps[0]["switch_in"]["logger_id"] += 1
                else:
                    eps.clear()
                result = phases.measure(report, None, None, None, None, None, 1)
                self.assertIsNone(result["totals"])
                self.assertFalse(result["windows"])

    def replay(self, change, batch=128, limit=32):
        # Reuse the real projection, but selectively withhold or contradict evidence.
        source, = self.data["sdk_queries"]
        report = deepcopy(self.report)
        for view in report["actors"]:
            for ep in view["episodes"]:
                for field in ("sdk_batch", "sdk_index", "sdk_status"):
                    del ep[field]

        def read(args, cursor, runtime, folder, timeout, files, decode, callback):
            result = deepcopy(source)
            doc = result["projection"]
            doc["requested_keys"] = args[2:]
            for name in ("ready_rows", "activity_rows", "cpu_slices"):
                doc[name] = [r for r in doc[name] if r["key"] in args[2:]]
            change(doc)
            result["correspondence"] = callback(doc)
            result["status"] = result["correspondence"]["status"]
            return result

        with patch.object(phases, "read_query", read), patch.object(phases, "BATCH", batch):
            return phases.measure(report, None, (None, None, {}), None, None, None, limit)

    def test_independent_evidence_required(self):
        i = self.data["windows"][0]["episode_indices"][0]
        episode = self.report["actors"][0]["episodes"][i]
        for table, field, value in (("ready_rows", "direct", True), ("activity_rows", "target_pid", None),
                                    ("activity_rows", "previous_out", None), ("activity_rows", "switch_in_cpu", 65535)):
            def change(doc):
                key = doc["requested_keys"][episode["sdk_index"]]
                row, = [r for r in doc[table] if r["key"] == key]
                row[field] = value
            result = self.replay(change)
            self.assertIn("sdk_dispatch_unconfirmed", result["scope_gaps"])
            self.assertTrue(all(w["episode_indices"][0] != i for w in result["windows"]))
        result = self.replay(lambda doc: doc.update(complete=False))
        self.assertIsNone(result["totals"])
        self.assertFalse(result["windows"])

    def test_attempted_and_skipped_queries(self):
        for failed in (True, False):
            report = deepcopy(self.report)
            eps = [ep for actor in report["actors"] for ep in actor["episodes"]]
            for ep in eps:
                for key in ("sdk_status", "sdk_batch", "sdk_index"):
                    del ep[key]
            result = deepcopy(self.data["sdk_queries"][0])
            if failed:
                result.update(correspondence=None, projection=None, status="invalid_projection")
            else:
                result["reader"]["stderr_bytes"] = 1
            with patch.object(phases, "read_query", return_value=result), patch.object(phases, "BATCH", 2):
                measured = phases.measure(report, None, (None, None, {}), None, None, None, 1)
            self.assertIsNone(measured["totals"])
            self.assertEqual(measured["scope_gaps"], ["sdk_query_budget", "sdk_query_unavailable"])
            self.assertTrue(all(ep["sdk_status"] == "not_queried" and "sdk_batch" not in ep for ep in eps[2:]))
            self.assertEqual([ep["sdk_status"] for ep in eps[:2]], ["query_unavailable"]*2)

    def test_sdk_batches(self):
        result = self.replay(lambda doc: None, batch=2)
        self.assertEqual(result["windows"], self.data["windows"])
        limited = self.replay(lambda doc: None, batch=2, limit=1)
        self.assertIn("sdk_query_budget", limited["scope_gaps"])
        self.assertIsNone(limited["totals"])
        used = []

        def reuse(doc):
            row = doc["ready_rows"][0]
            if used:
                row["row"] = used[0]
            used.append(row["row"])

        with self.assertRaisesRegex(ValueError, "SDK row identifies two original events"):
            self.replay(reuse, batch=2)

    def test_detached_private_evidence(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        ep = self.report["actors"][0]["episodes"][0]
        query = self.data["sdk_queries"][0]
        parts = (self.report, self.receipt, self.data, ep, ep["switch_out"], ep["switch_in"], ep["ready_event"],
                 self.data["windows"][0], self.data["totals"], self.data["totals"]["phase_ticks"],
                 self.data["totals"]["phase_ns"], self.data["adapter"], query, query["correspondence"],
                 query["correspondence"]["links"][0], dict(phase_window=2, qpc="3"))
        for part in parts:
            self.assertTrue(inspect("renamed.txt", json.dumps(part).encode()), list(part))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "oracle", "adapter"):
        parser.add_argument("--"+name, type=Path, required=True)
    for name in ("left", "right"):
        parser.add_argument("--"+name, type=int, nargs=2, required=True)
    args = parser.parse_args()
    case = RecordedPhases
    case.roots = args.left, args.right
    case.oracle, case.etl, case.adapter = args.oracle.resolve(), args.etl.resolve(), args.adapter.resolve()
    case.common = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", case.etl, "--etl-sha256", pin(case.etl)]
    case.native = [*case.common, "--left", *args.left, "--right", *args.right, "--phases"]
    case.flags = [*case.native, "--traceprocessor", case.adapter, pin(case.adapter)]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Geometry, case))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
