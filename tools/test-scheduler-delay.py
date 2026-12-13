"""Reconstruct shared elapsed time using the original scheduler, disk, interrupt and fault records."""
import argparse
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import pairwise, product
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
import scheduler_delay as delay

PROCESS = runpy.run_path(str(HERE/"test-scheduler-processes.py"))
FILES = runpy.run_path(str(HERE/"test-scheduler-files.py"))
pin, TASKBAR = (PROCESS[k] for k in ("pin", "TASKBAR"))


def invoke(*args, code=0):
    cmd = [sys.executable, "-I", "-B", HERE/"measure-scheduler-waits.py", *map(str, args)]
    p = subprocess.run(cmd, capture_output=True, timeout=900)
    if p.returncode != code or (p.stdout if code == 2 else p.stderr):
        raise AssertionError((p.returncode, p.stderr[-260:]))
    return json.loads(p.stdout) if code != 2 else None


def observations(tdh, traceevent, etl):
    process = PROCESS["observations"](tdh, traceevent, etl)
    disk = FILES["DISK"]["TDH"]["disk_records"](tdh, etl)
    return process, (*disk, process[1][0][2])


def reference(d):
    """Cut each window at all its boundaries. Independently look up each source by containment."""
    windows = d["scheduler_phases"]["windows"]
    disk, faults = d["scheduler_disk"], d["scheduler_faults"]
    comparison = d["scheduler_files"]["fault_comparison"]
    by_window = defaultdict(list)
    for stream, rows in (("reads", disk["fragments"]), ("faults", faults["fragments"]),
                         ("irq", d["scheduler_interrupts"]["spans"]), ("cpu", d["scheduler_dispatch"]["parts"])):
        for i, item in enumerate(rows):
            key = item["actor"] if stream == "cpu" else stream
            by_window[item["phase_window"]].append((key, i, *map(int, item["qpc"])))
    for wi, w in enumerate(windows):
        edges = set(map(int, w["qpc"]))
        for _, _, a, b in by_window[wi]:
            edges.update((a, b))
        for lo, hi in pairwise(sorted(edges)):
            refs = {key: i for key, i, a, b in by_window[wi] if a <= lo and hi <= b}
            request, fault, irq = (refs.get(key) for key in ("reads", "faults", "irq"))
            issues = disk["fragments"][request]["disk_indices"] if request is not None else []
            hits = faults["fragments"][fault]["fault_indices"] if fault is not None else []
            labels, spans = [], [None, None]
            for side, state in enumerate(w["states"]):
                has_disk = any(disk["requests"][j]["actor"] == side for j in issues)
                has_fault = any(faults["selected"][j]["actor"] == side for j in hits)
                if has_disk and has_fault:
                    n, = [i for i, row in enumerate(disk["fault_overlaps"]) if row["disk_fragment"] == request
                          and row["fault_fragment"] == fault and side in row["shared_actors"]]
                    spans[side], = [i for i, row in enumerate(comparison["spans"])
                                    if row["disk_fault_overlap"] == n and row["actor"] == side]
                if state == "ready":
                    cpu = d["scheduler_processes"]["dispatch_links"][refs[side]]
                    event = d["scheduler_interrupts"]["spans"][irq]["dispatch_interrupts"][side] if irq is not None else None
                    if event:
                        labels.append("isr" if event["kind"] == "InterruptServiceRoutine" else "dpc")
                    else:
                        labels.append(cpu["process_relation"])
                elif state == "transition":
                    labels.append("transition")
                elif spans[side] is not None:
                    # The original TaskbarLatency selections each have one candidate per overlapping actor.
                    i, = comparison["spans"][spans[side]]["read_pairs"]
                    match = comparison["pairs"][i]["disk_fields"]["disk_read_fields_match"]
                    labels.append("one_match" if match else "different")
                else:
                    labels.append("disk_only" if has_disk else "fault_only" if has_fault else "neither_observed")
            yield dict(phase_window=wi, qpc=[str(lo), str(hi)], delay_observations=labels, disk_fragment=request,
                       fault_fragment=fault, interrupt_span=irq, dispatch_parts=[refs.get(0), refs.get(1)], fault_file_spans=spans)


def verify(case, d, oracle, etl, witness):
    PROCESS["verify"](case, d, witness[0])
    FILES["verify"](case, d, oracle, etl, witness[1])
    z = d["scheduler_delay"]
    case.assertFalse(z["critical_path_established"] or z["wait_cause_established"])
    case.assertIsNone(z["attributed_delay_ticks"])
    parts = list(reference(d))
    case.assertEqual(len(parts), len(z["parts"]))
    totals, wall, actors = z["totals"], Counter(), [Counter(), Counter()]
    for i, part in enumerate(parts):
        case.assertEqual(z["parts"][i], part)
        pair = tuple(part["delay_observations"])
        x, y = map(int, part["qpc"])
        wall[pair] += y-x
        for side, code in enumerate(pair):
            actors[side][code] += y-x
    amount = sum(int(w["ticks"]) for w in d["scheduler_phases"]["windows"])
    case.assertEqual(str(amount), totals["guarded_wall_ticks"])
    case.assertEqual(sum(wall.values()), amount)
    case.assertEqual(totals["joint_observations"], [dict(delay_observations=list(k), wall_ticks=str(v))
                                                 for k, v in sorted(wall.items())])
    for side, item in enumerate(totals["actors"]):
        counts = {**item["ready_observation_ticks"], **item["waiting_observation_ticks"], "transition": item["transition_ticks"]}
        case.assertEqual(Counter({k:int(v) for k, v in counts.items()}), actors[side])
        for hyp, state in zip(item["hypotheses"], ("waiting", "ready"), strict=True):
            groups = dict(supporting=[], contrary=[], unresolved=[])
            for i, part in enumerate(parts):
                if d["scheduler_phases"]["windows"][part["phase_window"]]["states"][side] == state:
                    code = part["delay_observations"][side]
                    if code in ("dpc", "isr", "one_match"):
                        groups["supporting"].append(i)
                    elif code in ("same_generation", "different_generation", "idle", "different"):
                        groups["contrary"].append(i)
                    else:
                        groups["unresolved"].append(i)
            case.assertEqual(hyp["delay_part_indices"], groups)
    memory = d.get("scheduler_memory")
    expected = None
    if memory:
        expected = []
        for i, s in enumerate(memory["memory_query"]["correspondence"]["samples"]):
            if s["phase_window"] is not None:
                a, b = map(int, s["observed_qpc"])
                eligible = [n for n, p in enumerate(parts) if int(p["qpc"][0]) <= a <= b < int(p["qpc"][1])]
                expected.append(dict(memory_sample=i, delay_part=eligible[0] if eligible else None))
    case.assertEqual(z["memory_links"], expected)
    return wall


class Boundaries(unittest.TestCase):
    def test_coincidence(self):
        windows = [dict(qpc=["10", "16"])]
        choices = [[]]+[[dict(phase_window=0, qpc=[str(a), str(b)])] for a in range(10, 16) for b in range(a+1, 17)]
        count = 0
        for selection in product(choices, repeat=3):
            sources = dict(zip(("disk", "fault", "interrupt"), selection))
            actual = [(t, live) for _, a, b, live in delay.split(windows, sources) for t in range(a, b)]
            expected = [(t, {k:0 for k, rows in sources.items() if rows and
                             int(rows[0]["qpc"][0]) <= t < int(rows[0]["qpc"][1])}) for t in range(10, 16)]
            self.assertEqual(actual, expected)
            count += 1
        self.assertEqual(count, 10648)

    def test_adjacent_and_overlapping(self):
        w = [dict(qpc=["10", "15"])]
        first, second = [dict(phase_window=0, qpc=q) for q in (["10", "12"], ["12", "15"])]
        self.assertEqual(list(delay.split(w, dict(disk=[second, first]))),
                         [(0, 10, 12, dict(disk=1)), (0, 12, 15, dict(disk=0))])
        for qpc in (["9", "14"], ["11", "14"], ["12", "16"], ["12", "12"]):
            with self.assertRaises(ValueError):
                list(delay.split(w, dict(disk=[first, dict(second, qpc=qpc)])))

    def test_sample_endpoints(self):
        p = [dict(qpc=q, phase_window=0) for q in (["10", "14"], ["14", "16"])]
        rows = [dict(phase_window=0, observed_qpc=q) for q in (["10", "13"], ["13", "14"], ["14", "15"])]
        memory = dict(unsampled_windows=0, memory_query=dict(correspondence=dict(samples=rows)))
        self.assertEqual([r["delay_part"] for r in delay.memory_links(memory, p)], [0, None, 1])
        self.assertIsNone(delay.memory_links(dict(unsampled_windows=None), p))


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name)/"private shared time.json"
        cls.receipt = invoke(*cls.full, "--output", cls.out)
        cls.d = json.loads(cls.out.read_bytes())
        cls.z = cls.d["scheduler_delay"]

    def test_original(self):
        total = verify(self, self.d, self.tdh, self.etl, observations(self.tdh, self.traceevent, self.etl))
        self.assertEqual(sum(total.values()), 50772140)
        self.assertEqual(self.z["point"], dict(qpc="6024508055852", phase_window=0, delay_part=0))
        self.assertIsNone(self.z["memory_links"])
        self.assertNotIn("scheduler_wake_path", self.d)

    def test_replay(self):
        self.assertEqual(self.d["schema"], "kn.scheduler_wait_overlap.v13")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v13")
        self.assertEqual(self.receipt["delay_parts"], 1189)
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.out)), dict(self.receipt, matched=True))
        self.assertFalse(invoke(*self.full, "--check-report", "0"*64, code=1)["matched"])
        invoke(*self.full, "--output", self.out, code=2)
        self.assertEqual(self.receipt["report_sha256"], pin(self.out))

    def test_requirements(self):
        invoke(*self.selection, *self.disk, "--delay-breakdown", code=2)
        invoke(*self.selection, *self.cpu, "--delay-breakdown", code=2)
        invoke(*self.full, "--disk-limit", 0, code=2)
        invoke(*self.full, "--at-qpc", 1, code=2)

    def test_missing(self):
        target = self.out.with_name("short.json")
        receipt = invoke(*self.full, "--page-size", 1, "--max-pages", 1, "--output", target, code=1)
        z = json.loads(target.read_bytes())["scheduler_delay"]
        self.assertIsNone(receipt["delay_parts"])
        self.assertIn("delay_inputs_incomplete", z["scope_gaps"])
        self.assertIsNone(z["parts"])
        self.assertIsNone(z["totals"])

    def test_budget(self):
        with patch.object(delay, "MAX_PARTS", 1189):
            self.assertEqual(delay.measure(self.d), self.z)
        with patch.object(delay, "MAX_PARTS", 1188):
            limited = delay.measure(self.d)
            self.assertEqual(limited["scope_gaps"], ["delay_part_budget"])
            self.assertIsNone(limited["parts"])
            self.assertIsNone(limited["point"])
            self.assertIsNone(limited["totals"])

    def test_sources(self):
        for key in delay.INPUTS:
            d = dict(self.d)
            name = "scheduler_"+key
            d[name] = dict(d[name], totals=None, scope_gaps=["input_unavailable"])
            z = delay.measure(d)
            self.assertEqual(z["scope_gaps"], ["delay_inputs_incomplete", "input_unavailable"])
            self.assertIsNone(z["totals"])
        d = dict(self.d, scheduler_memory=dict(unsampled_windows=None, scope_gaps=["memory_query_unavailable"]))
        z = delay.measure(d)
        self.assertEqual(z["scope_gaps"], ["memory_query_unavailable"])
        self.assertEqual(z["totals"], self.z["totals"])
        self.assertIsNone(z["memory_links"])

    def test_conflicts(self):
        counts = dict(switch_rows=62025, boundary_rows=5086)
        delay.corroborate(self.d, counts)
        for k in counts:
            doc = deepcopy(self.d)
            doc["scheduler_dispatch"]["queries"][-1]["projection"][k] += 1
            with self.assertRaises(ValueError):
                delay.corroborate(doc, counts)
        doc = deepcopy(self.d)
        doc["scheduler_disk"]["source"]["records_seen"] -= 1
        with self.assertRaises(ValueError):
            delay.corroborate(doc, counts)
        for section, key in (("disk", "disk_union_ticks"), ("faults", "fault_union_ticks"),
                             ("interrupts", "interrupt_union_ticks"), ("phases", "guarded_overlap_ticks")):
            doc = deepcopy(self.d)
            doc["scheduler_"+section]["totals"][key] = "0"
            with self.assertRaises(ValueError):
                delay.measure(doc)
        for keys in (("scheduler_dispatch", "parts"), ("scheduler_files", "fault_comparison", "spans")):
            doc = deepcopy(self.d)
            field = doc
            for key in keys:
                field = field[key]
            field.pop(0)
            with self.assertRaises(ValueError):
                delay.measure(doc)

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        t = z["totals"]
        a = t["actors"][0]
        h = a["hypotheses"][0]
        for item in (self.receipt, z, z["point"], z["parts"][0], t, t["joint_observations"][0], a,
                     a["waiting_observation_ticks"], a["ready_observation_ticks"], h, h["delay_part_indices"]):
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
    Trace.full = [*Trace.selection, *Trace.disk, *Trace.cpu, "--delay-breakdown", "--at-qpc", "6024508055852"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Boundaries, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
