"""Replay paired resumptions using independent TDH, TraceEvent and CPU table evidence."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import combinations, product
import json
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_resume as resume

DISPATCH = runpy.run_path(str(HERE/"test-scheduler-dispatch.py"))
IRQ = DISPATCH["IRQ"]
PHASE = DISPATCH["FAULT"]["PHASE"]
pin, TASKBAR = DISPATCH["pin"], DISPATCH["TASKBAR"]
invoke = runpy.run_path(str(HERE/"test-scheduler-delay.py"))["invoke"]


def order(a, b, i):
    x, y = a[0][i], b[0][i]
    distance = abs(x-y)
    earlier = int(y < x)
    reason = None
    if distance < 3:
        reason = "within_guard"
    elif (a[2][i]["record_ordinal"] < b[2][i]["record_ordinal"]) != (x < y):
        reason = "record_order_conflict"
    return dict(last_actor=None if reason else 1-earlier, separation_ticks=str(distance), uncertainty=reason)


def charges(lo, hi, at):
    ranges = ((lo, min(hi, at-1)), (max(lo, at-1), min(hi, at+1)), (max(lo, at+1), hi))
    return dict(zip(("waiting", "transition", "ready"), (str(max(0, y-x)) for x, y in ranges), strict=True))


def verify_pairs(case, d, native):
    z = d["scheduler_resume"]
    _, _, _, lives, ready, switches = native
    episodes = []
    for actor in d["actors"]:
        tid = actor["tid"]
        rows = PHASE["from_tdh"](actor["pid"], tid, lives[tid], switches[tid], ready[tid])
        episodes.append(rows)
        for original, ep in zip(rows, actor["episodes"], strict=True):
            case.assertEqual(original[1], ep["thread_records"])
            for k, item in zip(("switch_out", "ready_event", "switch_in"), original[2], strict=True):
                for key in ("cpu", "raw_timestamp", "record_ordinal", "logger_id"):
                    case.assertEqual(str(ep[k][key]), str(item[key]))
    windows = d["scheduler_phases"]["windows"]
    placements = defaultdict(list)
    evidence = dict(supporting=[], contrary=[], unresolved=[])
    n = 0
    # Search the peer timeline directly, independently of the product's phase partition.
    stops = [item[0][1] for item in episodes[1]]
    for i, left in enumerate(episodes[0]):
        for j in range(bisect_right(stops, left[0][0]+2), len(stops)):
            right = episodes[1][j]
            if right[0][0] >= left[0][1]-2:
                break
            lo, hi = max(left[0][0], right[0][0])+1, min(left[0][1], right[0][1])-1
            if lo >= hi:
                continue
            row = z["pairs"][n]
            phase = windows[row["phase_window"]]
            case.assertEqual(row["episode_indices"], [i, j])
            case.assertEqual(phase["episode_indices"], [i, j])
            case.assertEqual(phase["qpc"], [str(lo), str(hi)])
            ready_rank, rank = order(left, right, 1), order(left, right, 2)
            case.assertEqual((row["ready_order"], row["resume_order"]), (ready_rank, rank))
            side = rank["last_actor"]
            outcome = ("unresolved" if None in (side, ready_rank["last_actor"]) else
                       ("contrary" if side != ready_rank["last_actor"] else "supporting"))
            case.assertEqual(row["order_evidence"], outcome)
            evidence[outcome].append(n)
            if side is None:
                case.assertEqual([row[k] for k in ("remaining_qpc", "remaining_ticks", "resume_group")], [None]*3)
            else:
                last = (left, right)[side][0]
                a, b = (right, left)[side][0][2]+1, last[2]-1
                case.assertEqual(row["remaining_qpc"], [str(a), str(b)])
                case.assertEqual(row["remaining_ticks"], charges(a, b, last[1]))
                placements[side, (i, j)[side]].append((a, b, n))
            n += 1
    case.assertEqual(len(z["pairs"]), n)
    case.assertEqual(z["totals"]["resume_pair_indices"], evidence)
    return episodes, placements


def reference_parts(case, witness, spans, group, ep):
    raw, schedule, clocks = witness[:3]
    lives = raw[2][3]
    ready, stop = ep[0][1:]
    cpu = ep[2][2]["cpu"]
    a, b = map(int, group["remaining_qpc"])
    start = max(a, ready+1)
    if start >= b:
        return
    case.assertEqual(b, stop-1)
    for i in range(bisect_right(clocks[cpu], start)-1, bisect_left(clocks[cpu], b)):
        first, last = schedule[cpu][i:i+2]
        tid = first["new_thread_id"]
        case.assertEqual(tid, last["old_thread_id"])
        where = "idle"
        if tid:
            where = "unresolved"
            for x, y in zip(lives[tid], lives[tid][1:]):
                if x["record_ordinal"] < first["record_ordinal"] < last["record_ordinal"] < y["record_ordinal"]:
                    case.assertEqual(x["payload_pid"], y["payload_pid"])
                    case.assertIn(x["opcode"], (1, 3))
                    case.assertIn(y["opcode"], (2, 4))
                    where = "thread"
        lo, hi = max(start, clocks[cpu][i]), min(b, clocks[cpu][i+1])
        hits = [(x, y, ref) for x, y, ref in spans[cpu] if lo < y and x < hi]
        edges = sorted({lo, hi, *(t for x, y, _ in hits for t in (x, y) if lo < t < hi)})
        for x, y in zip(edges, edges[1:]):
            ref = next((r for l, h, r in hits if l <= x < h), None)
            code = where if ref is None else ("dpc" if ref["kind"] == IRQ["DPC"] else "isr")
            yield [str(x), str(y)], first["switch_ordinal"], last["switch_ordinal"], where, ref, code


def verify(case, d, witness):
    z = d["scheduler_resume"]
    case.assertFalse(z["common_dependency_established"] or z["critical_path_established"])
    case.assertIsNone(z["attributed_delay_ticks"])
    for source in ("scheduler_dispatch", "scheduler_wake_path", "scheduler_resume"):
        if source in d:
            DISPATCH["verify_source"](case, d[source], witness)
    spans = IRQ["verify_tables"](case, d["scheduler_interrupts"], *witness[0][:2])
    episodes, placements = verify_pairs(case, d, witness[0][2])
    # Use a separate sweep across all pairs, including repeated final episodes.
    edges = Counter()
    for rows in placements.values():
        for a, b, _ in rows:
            edges[a] += 1
            edges[b] -= 1
    elapsed = depth = previous = 0
    for at, change in sorted(edges.items()):
        if depth:
            elapsed += at-previous
        previous = at
        depth += change
    case.assertEqual(z["totals"]["remaining_wall_ticks"], str(elapsed))
    states, context = Counter(), Counter()
    parts = []
    for n, g in enumerate(z["groups"]):
        side, j = g["actor"], g["episode"]
        rows = placements.pop((side, j))
        ep = episodes[side][j]
        a, b = min(r[0] for r in rows), max(r[1] for r in rows)
        case.assertEqual(g["resume_pairs"], [r[2] for r in rows])
        case.assertEqual({z["pairs"][r[2]]["resume_group"] for r in rows}, {n})
        case.assertEqual(g["remaining_qpc"], [str(a), str(b)])
        case.assertEqual(g["remaining_ticks"], charges(a, b, ep[0][1]))
        states.update({k:int(v) for k, v in g["remaining_ticks"].items()})
        expected = list(reference_parts(case, witness, spans, g, ep))
        actual = []
        for k in g["ready_parts"]:
            parts.append(k)
            part = z["parts"][k]
            case.assertEqual(part["resume_group"], n)
            query = d[part["schedule_section"]]["queries"][part["dispatch_batch"]]
            pos = part["dispatch_pair"]
            row = query["projection"]["pairs"][pos]
            link = query["correspondence"]["links"][pos]
            case.assertEqual(part["dispatch_slice_row"], link["dispatch_slice_row"])
            actual.append((part["qpc"], row["dispatch_begin"]["switch_row"], row["dispatch_end"]["switch_row"],
                           part["residency"], part["dispatch_interrupt"], part["remaining_context"]))
        case.assertEqual(actual, expected)
        for (x, y), *_, kind in expected:
            context[kind] += int(y)-int(x)
    case.assertFalse(placements)
    case.assertEqual(parts, list(range(len(z["parts"]))))
    case.assertEqual(sum(context.values()), states["ready"])
    case.assertEqual(sum(states.values()), elapsed)
    case.assertEqual(z["totals"]["remaining_state_ticks"], {k:str(states[k]) for k in ("waiting", "transition", "ready")})
    case.assertEqual(z["totals"]["remaining_context_ticks"],
                     {k:str(context[k]) for k in ("thread", "idle", "unresolved", "dpc", "isr")})
    return elapsed, states, context


def fixture(left, right):
    views = []
    for side, seq in enumerate((left, right)):
        episodes = []
        for triple in seq:
            ep = PHASE["episode"](triple)
            for t, event in zip(triple, ep.values(), strict=True):
                event["record_ordinal"] = 2*t+side
            episodes.append(ep)
        views.append(dict(episodes=episodes))
    return dict(actors=views, scheduler_phases=dict(windows=list(resume.phases.partition(views))))


class Geometry(unittest.TestCase):
    def test_integer_timeline(self):
        count = 0
        for a, b in product(combinations(range(1, 12), 3), repeat=2):
            if max(a[0], b[0])+2 >= min(a[1], b[1]):
                continue
            count += 1
            rows, groups = resume.order(fixture([a], [b]))
            self.assertEqual(len(rows), 1)
            item = rows[0]
            for i, field in enumerate(("ready_order", "resume_order"), 1):
                expected = None
                if a[i]+1 < b[i]-1:
                    expected = 1
                if b[i]+1 < a[i]-1:
                    expected = 0
                self.assertEqual(item[field]["last_actor"], expected)
            if abs(a[2]-b[2]) <= 2:
                self.assertFalse(groups)
                self.assertEqual(item["order_evidence"], "unresolved")
                self.assertIsNone(resume.summarize(rows, groups)["remaining_wall_ticks"])
                continue
            want = dict.fromkeys(("waiting", "transition", "ready"), 0)
            ready = max((a, b), key=lambda v:v[2])[1]
            for t in range(min(a[2], b[2])+1, max(a[2], b[2])-1):
                want["transition" if ready in (t, t+1) else "ready" if t > ready else "waiting"] += 1
            self.assertEqual(item["remaining_ticks"], {k:str(v) for k, v in want.items()})
        self.assertGreater(count, 1000)

    def test_repeated_final_episode_and_point(self):
        d = fixture([(1, 10, 14), (16, 23, 30), (33, 48, 51)], [(3, 39, 45)])
        rows, groups = resume.order(d)
        self.assertEqual([g["resume_pairs"] for g in groups], [[0, 1], [2]])
        self.assertEqual(resume.summarize(rows, groups)["remaining_wall_ticks"], str((44-15)+(50-46)))
        for t in range(1, 55):
            result = resume.locate(dict(qpc=str(t)), dict(pairs=rows, parts=None))
            matches = [i for i, (lo, hi) in enumerate(((15, 44), (31, 44), (46, 50))) if lo <= t < hi]
            self.assertEqual(result["remaining_pairs"], matches)

    def test_inversion_and_same_record(self):
        a, b = (dict(raw_timestamp=str(i), logger_id=7, record_ordinal=j) for i, j in ((7, 5), (11, 4)))
        self.assertEqual(resume.compare(a, b)["uncertainty"], "record_order_conflict")
        for other in (a, dict(b, logger_id=8)):
            with self.assertRaises(ValueError):
                resume.compare(a, other)

    def test_no_joint_wait(self):
        self.assertEqual(resume.order(fixture([(1, 5, 23)], [(6, 12, 15)])), ([], []))


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.witness = DISPATCH["observations"](cls.tdh, cls.traceevent, cls.etl)
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder)/"private.json"
            cls.receipt = invoke(*cls.full, "--output", output, code=1)
            cls.digest = pin(output)
            cls.d = json.loads(output.read_bytes())
        cls.z = cls.d["scheduler_resume"]
        cls.native = dict(switch_rows=len(cls.witness[6]), boundary_rows=len(cls.witness[3]))

    def test_table_and_resumption(self):
        self.assertEqual(self.d["schema"], "kn.scheduler_wait_overlap.v15")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v15")
        self.assertEqual(self.receipt["report_sha256"], self.digest)
        self.assertEqual(self.receipt["resume_pairs"], 10)
        self.assertEqual(self.receipt["order_reversals"], 3)
        elapsed, states, context = verify(self, self.d, self.witness)
        self.assertEqual((elapsed, states["ready"], context["unresolved"]), (1095134, 2813, 704))
        self.assertIn("resume_owner_unresolved", self.z["scope_gaps"])
        self.assertEqual(self.z["totals"]["resume_pair_indices"]["contrary"], [5, 7, 9])
        self.assertEqual(self.z["point"]["remaining_pairs"], [5])
        self.assertEqual(self.z["point"]["remaining_part"], 5)
        self.assertTrue(invoke(*self.full, "--check-report", self.digest, code=1)["matched"])

    def test_command_contract(self):
        for flags in (["--resume-batches", "1"], ["--resume-order"], ["--resume-order", "--phases"],
                      [*self.measure, "--resume-batches", 513], [*self.measure, "--resume-batches", 0],
                      [*self.measure, "--resume-batches", 1, "--resume-batches", 1]):
            invoke(*self.selection, *flags, code=2)

    def test_source_binding(self):
        for field, value in (("thread_records", [1, 2]), ("waiting_span", 0), ("sdk_index", 1)):
            d = deepcopy(self.d)
            d["actors"][0]["episodes"][5][field] = value
            with self.assertRaises(ValueError):
                resume.validate(d)
        for name, field in (("switch_in", "cpu"), ("ready_event", "cpu"), ("switch_in", "record_ordinal"),
                            ("switch_out", "payload_tid"), ("switch_out", "raw_timestamp")):
            d = deepcopy(self.d)
            event = d["actors"][0]["episodes"][5][name]
            event[field] = type(event[field])(int(event[field])+1)
            with self.assertRaises(ValueError):
                resume.validate(d)
        for key in self.native:
            with self.assertRaises(ValueError):
                self.rebuild({**self.native, key:self.native[key]+1})

    def rebuild(self, counts):
        def replay(d, result, work, *args, **kwargs):
            result["queries"].extend(self.z["queries"])
            for i, r in enumerate(self.z["queries"][0]["correspondence"]["ranges"]):
                self.assertEqual((work[i]["actor"], work[i]["episode"]), (r["actor"], r["episode"]))
                yield "scheduler_resume", 0, self.z["queries"][0], r["dispatch_pairs"]
        with patch.object(resume.cpu, "schedules", replay):
            return resume.measure(self.d, None, None, None, None, counts, 1)

    def test_part_cap_preserves_order(self):
        with patch.object(resume, "MAX_PARTS", 1):
            z = self.rebuild(self.native)
        self.assertEqual(z["status"], "partial")
        self.assertIn("resume_part_budget", z["scope_gaps"])
        self.assertEqual(z["pairs"], self.z["pairs"])
        self.assertTrue(all(g["ready_parts"] is None for g in z["groups"]))
        self.assertIsNone(z["parts"])
        self.assertIsNone(z["totals"]["remaining_context_ticks"])

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        for item in (self.receipt, z, z["point"], z["parts"][0], z["totals"], z["groups"][0], z["pairs"][0],
                     z["pairs"][0]["resume_order"], z["totals"]["remaining_state_ticks"],
                     z["totals"]["remaining_context_ticks"], z["totals"]["resume_pair_indices"]):
            self.assertTrue(inspect("private.txt", json.dumps(item).encode()), list(item))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "cpu", "traceevent", "tdh"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    if pin(args.etl) != TASKBAR:
        parser.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.traceevent, Trace.tdh = args.etl.resolve(), args.traceevent.resolve(), args.tdh.resolve()
    Trace.selection = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256",
                       TASKBAR, "--left", 10784, 8828, "--right", 39424, 34248]
    Trace.measure = ["--phases", "--traceprocessor", args.cpu.resolve(), pin(args.cpu), "--resume-order"]
    Trace.full = [*Trace.selection, *Trace.measure, "--at-qpc", "6024557800963"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Geometry, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
