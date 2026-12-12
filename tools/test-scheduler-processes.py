"""Check recorded process generations against named TDH properties and original switch ordinals."""
import argparse
from collections import Counter, defaultdict
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import scheduler_processes as processes

DISPATCH = runpy.run_path(str(HERE/"test-scheduler-dispatch.py"))
invoke, pin, TASKBAR = (DISPATCH[k] for k in ("invoke", "pin", "TASKBAR"))


def observations(oracle, traceevent, etl):
    out = subprocess.run([oracle, etl, "--process-boundaries"], check=True, capture_output=True, timeout=240)
    rows = list(map(json.loads, out.stdout.splitlines()))
    footer = rows.pop()
    witness = DISPATCH["observations"](oracle, traceevent, etl)
    if footer["records_seen"] != witness[0][2][0]["records_seen"] or footer["clock_type"] != 1:
        raise ValueError("different original traversal")
    if Counter(r["opcode"] for r in rows) != {1:4, 2:4, 3:219, 4:219, 39:36}:
        raise ValueError("unexpected TaskbarLatency process coverage")
    grouped = defaultdict(list)
    for row in rows:
        grouped[row["payload_pid"]].append(row)
    return grouped, witness


def ordinals(rows):
    return [v["record_ordinal"] for v in rows]


def verify(case, d, observations):
    """Reconstruct brackets from the unfiltered ordinal stream, independently of the report's time join."""
    process, witness = observations
    lives = witness[0][2][3]
    z = d["scheduler_processes"]
    actors, peers = d["actors"], z["peer_queries"]
    for source in [*actors, *peers]:
        native = source["lifetimes"]["boundaries"]
        records = sorted(process[source["pid"]]+lives[source["tid"]], key=lambda r:r["record_ordinal"])
        case.assertEqual(ordinals(native), ordinals(records))
        for raw, actual in zip(records, native, strict=True):
            for k in ("record_ordinal", "raw_timestamp", "payload_pid", "payload_tid", "logger_id", "key_record", "opcode", "version"):
                case.assertEqual(actual[k], raw.get(k))

    used, seen = set(), set()

    def validate(index, source, a, b):
        n, m = a["record_ordinal"], b["record_ordinal"]
        x, y = map(int, (a["raw_timestamp"], b["raw_timestamp"]))
        pid, tid = source["pid"], source["tid"]
        match = []
        for stream in (lives[tid], process[pid]):
            left = max((r for r in stream if r["record_ordinal"] < n), key=lambda r:r["record_ordinal"])
            right = min((r for r in stream if r["record_ordinal"] > n), key=lambda r:r["record_ordinal"])
            case.assertTrue(n < m < right["record_ordinal"])
            case.assertTrue(int(left["raw_timestamp"]) < x < y < int(right["raw_timestamp"]))
            case.assertEqual({a["logger_id"], b["logger_id"], left["logger_id"], right["logger_id"]}, {0})
            case.assertEqual((left["payload_pid"], right["payload_pid"]), (pid, pid))
            # Some threads began or exited inside the trace. Their processes span both rundowns.
            expected = (3, 4)
            if "payload_tid" in left:
                if tid in (19960, 24828, 28432, 24636):
                    expected = (1, 4)
                elif tid in (21968, 19384):
                    expected = (3, 2)
            case.assertEqual((left["opcode"], right["opcode"]), expected)
            match.append([left, right])
        threads, proc = map(ordinals, match)
        case.assertTrue(proc[0] < threads[0] < threads[1] < proc[1])
        case.assertEqual([r["key_record"] for r in match[1]], [proc[0]]*2)
        binding = z["bindings"][index]
        case.assertEqual((binding["tid"], binding["thread_records"]), (tid, threads))
        if binding["actor"] is None:
            case.assertIs(peers[binding["peer_query"]], source)
        else:
            case.assertIsNone(binding["peer_query"])
            case.assertIs(actors[binding["actor"]], source)
        g = binding["process_generation"]
        case.assertEqual(z["generations"][g], dict(pid=pid, logger_id=0, process_records=proc,
            key_record=proc[0], process_opcodes=[3, 4], includes_rundown=True,
            observed_process_qpc=[r["raw_timestamp"] for r in match[1]]))
        used.add(index)
        seen.add(g)
        return proc

    phase = Counter()
    ids = []
    for i, (w, link) in enumerate(zip(d["scheduler_phases"]["windows"], z["phase_links"], strict=True)):
        case.assertEqual(link["phase_window"], i)
        found = []
        for a, ep, index in zip(actors, w["episode_indices"], link["actor_bindings"], strict=True):
            row = a["episodes"][ep]
            found.append(validate(index, a, row["switch_out"], row["switch_in"]))
        ids.append(found)
        status = "same_generation" if found[0] == found[1] else "different_generation"
        case.assertEqual(link["process_relation"], status)
        phase[status] += int(w["ticks"])
    for k, value in z["totals"]["overlap_by_process_ticks"].items():
        case.assertEqual(phase[k], int(value))

    charges = Counter()
    if "scheduler_dispatch" in d:
        DISPATCH["verify"](case, d, witness)
        section = d["scheduler_dispatch"]
        lookup = {(p["pid"], p["tid"]):p for p in peers}
        case.assertEqual(len(peers), len(lookup))
        case.assertEqual(len(peers), z["requested_peers"])
        for i, (p, link) in enumerate(zip(section["parts"], z["dispatch_links"], strict=True)):
            case.assertEqual(link["dispatch_part"], i)
            side = p["actor"]
            q, j = section["queries"][p["dispatch_batch"]], p["dispatch_pair"]
            pair, target = q["projection"]["pairs"][j], q["correspondence"]["links"][j]
            a, b = (witness[-1][pair[key]["switch_row"]-1] for key in ("dispatch_begin", "dispatch_end"))
            status = target["residency"]
            if status == "thread":
                peer = lookup[target["observed_pid"], a["new_thread_id"]]
                observed = validate(link["owner_binding"], peer, a, b)
                status = "same_generation" if ids[p["phase_window"]][side] == observed else "different_generation"
            else:
                case.assertIsNone(link["owner_binding"])
                case.assertEqual(status == "idle", a["new_thread_id"] == 0)
            case.assertEqual(link["process_relation"], status)
            charges[side, status] += int(p["qpc"][1])-int(p["qpc"][0])
        for side, actor in enumerate(z["totals"]["ready_by_process_ticks"]):
            for k, value in actor.items():
                case.assertEqual(charges[side, k], int(value))
    case.assertEqual(len(used), len(z["bindings"]))
    case.assertEqual(len(seen), len(z["generations"]))
    case.assertEqual(len(seen), len({tuple(g["process_records"]) for g in z["generations"]}))
    case.assertFalse(z["launch_identity_established"] or z["competing_process_cause_established"])
    return phase, charges

class History(unittest.TestCase):
    def setUp(self):
        self.life = dict(selected_pid=20, selected_tid=30, omitted_boundaries=0, unsupported_process_boundaries=0,
                         unsupported_thread_boundaries=0, boundaries=[
            dict(record_ordinal=i, raw_timestamp=str(i*10), payload_pid=20, payload_tid=tid, logger_id=0,
                 key_record=key, version=3 if tid else 4, opcode=op) for i, tid, op, key in
            ((1, None, 1, 1), (2, 30, 1, None), (5, 30, 2, None), (6, None, 2, 1),
             (7, None, 1, 7), (8, 30, 1, None), (11, 30, 2, None), (12, None, 2, 7))])
        self.registry = processes.Registry(dict(generations=[], bindings=[]), set())

    def source(self):
        return self.registry.source(20, 30, self.life, 0)

    def test_numeric_reuse(self):
        streams = self.source()
        for i in (0, 6):
            n = self.registry.bind(streams, 20, 30, 30+i*10, 40+i*10, [2+i, 5+i], actor=0, ordinals=(3+i, 4+i))
            self.assertEqual(n, i//6)
        self.assertEqual([g["process_records"] for g in self.registry.result["generations"]], [[1, 6], [7, 12]])
        self.assertFalse(any(g["includes_rundown"] for g in self.registry.result["generations"]))
        with self.assertRaises(ValueError):
            self.registry.relation(0, 1)
        for start, stop, records in ((30, 100, [2, 11]), (90, 100, [2, 5]), (20, 40, [2, 5])):
            with self.assertRaises(ValueError):
                self.registry.bind(streams, 20, 30, start, stop, records)
        with self.assertRaises(ValueError):
            self.registry.bind(streams, 20, 30, 30, 40, [2, 5], actor=0, ordinals=(3, 5))

    def test_missing_or_reused_process_key(self):
        for keys in ((None, None), (7, 1), (1, 1)):
            life = deepcopy(self.life)
            life["boundaries"][4]["key_record"], life["boundaries"][-1]["key_record"] = keys
            registry = processes.Registry({}, set())
            rows = registry.source(20, 30, life, 0)
            self.assertIsNone(registry.bind(rows, 20, 30, 90, 100, [8, 11]))
            self.assertEqual(registry.gaps, {"process_bracket_unavailable"})

    def test_defunct_inside_lifetime(self):
        self.life["boundaries"].insert(2, dict(self.life["boundaries"][0], record_ordinal=3, raw_timestamp="30", opcode=39, version=5))
        self.assertIsNone(self.registry.bind(self.source(), 20, 30, 30, 40, [2, 5]))
        self.assertFalse(self.registry.result["generations"])

    def test_thread_started_or_exited_during_recording(self):
        for row, op in zip(self.life["boundaries"], (3, 1, 4, 4, 3, 3, 2, 4), strict=True):
            row["opcode"] = op
        streams = self.source()
        self.assertEqual(self.registry.bind(streams, 20, 30, 30, 40, [2, 5]), 0)
        self.assertEqual(self.registry.bind(streams, 20, 30, 90, 100, [8, 11]), 1)
        self.assertTrue(all(g["includes_rundown"] for g in self.registry.result["generations"]))

    def test_tied_process_and_thread_start(self):
        self.life["boundaries"][4]["raw_timestamp"] = "80"
        streams = self.source()
        self.assertIsNotNone(streams)
        self.assertIsNone(self.registry.bind(streams, 20, 30, 90, 100, [8, 11]))
        self.assertEqual(self.registry.gaps, {"process_bracket_unavailable"})

    def test_history_conflicts(self):
        for change in (dict(raw_timestamp="59"), dict(logger_id=1), dict(opcode=2)):
            life = deepcopy(self.life)
            life["boundaries"][4].update(change)
            registry = processes.Registry({}, set())
            self.assertIsNone(registry.source(20, 30, life, 0))
            self.assertEqual(registry.gaps, {"process_history_unqualified"})
        self.source()
        self.life["boundaries"].pop()
        with self.assertRaises(ValueError):
            self.source()


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.path = Path(tmp.name)/"generations.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path)
        cls.d = json.loads(cls.path.read_bytes())
        cls.z = cls.d["scheduler_processes"]
        cls.peers = {(v["pid"], v["tid"]):v for v in cls.z["peer_queries"]}

    def read(self, pair):
        return dict(deepcopy(self.peers[pair]), qpc_hz=self.d["qpc_hz"], log_mode=self.d["actors"][0]["log_mode"])

    def test_complete_and_point(self):
        obs = observations(self.oracle, self.traceevent, self.etl)
        phase, ready = verify(self, self.d, obs)
        self.assertEqual(phase, {"same_generation":50772140})
        self.assertEqual((ready[1, "same_generation"], ready[1, "different_generation"], ready[1, "idle"]), (65, 3407, 3700))
        point = self.z["point"]
        self.assertEqual(point["process_phase"], self.z["phase_links"][100])
        selected = point["scheduled_processes"][1]
        self.assertEqual(selected, self.z["dispatch_links"][selected["dispatch_part"]])
        binding = self.z["bindings"][selected["owner_binding"]]
        self.assertEqual(self.z["generations"][binding["process_generation"]]["process_records"], [3382, 852762])
        self.assertEqual(selected["process_relation"], "same_generation")
        self.assertEqual(len(self.peers), 12)
        self.assertEqual(processes.measure(self.d, self.read, 12), self.z)

    def test_actors_only(self):
        d = invoke(*self.common, "--left", 8384, 41796, "--right", 10784, 8828, "--phases", "--process-generations")
        z = d["scheduler_processes"]
        self.assertEqual(z["totals"]["overlap_by_process_ticks"]["different_generation"], "53088")
        self.assertFalse(z["peer_queries"])
        self.assertIsNone(z["dispatch_links"])
        self.assertIsNone(z["totals"]["ready_by_process_ticks"])
        self.assertEqual(d["schema"], "kn.scheduler_wait_overlap.v7")

    def test_cutoff_and_errors(self):
        def unavailable(pair):
            return dict(self.read(pair), gaps=["scheduler_reader_unavailable"], lifetimes=None)
        for fn, budget, reason in ((self.read, 1, "process_query_budget"), (unavailable, 12, "process_query_unavailable")):
            z = processes.measure(self.d, fn, budget)
            self.assertEqual(z["scope_gaps"], [reason])
            self.assertEqual(len(z["peer_queries"]), budget)
            self.assertEqual(z["status"], "partial")
            self.assertTrue(any(int(v["unresolved"]) for v in z["totals"]["ready_by_process_ticks"]))
            self.assertEqual(z["phase_links"], self.z["phase_links"])
        for bad in (dict(qpc_hz="3"), dict(log_mode=9999), dict(tid=7)):
            with self.assertRaises(ValueError):
                processes.measure(self.d, lambda p:dict(self.read(p), **bad), 12)
        for key in ("omitted_boundaries", "unsupported_process_boundaries", "unsupported_thread_boundaries"):
            d = deepcopy(self.d)
            d["actors"][1]["lifetimes"][key] = 1
            z = processes.measure(d, self.read, 12)
            self.assertEqual(z["scope_gaps"], ["process_coverage_unqualified"])
            self.assertEqual(z["totals"]["overlap_by_process_ticks"]["unresolved"], "50772140")
            self.assertEqual(z["point"]["scheduled_processes"][1]["process_relation"], "unresolved")

    def test_unmatched_sdk(self):
        d = deepcopy(self.d)
        point = self.z["point"]["scheduled_processes"][1]
        q = d["scheduler_dispatch"]["queries"][0]
        part = d["scheduler_dispatch"]["parts"][point["dispatch_part"]]
        pair = q["correspondence"]["links"][part["dispatch_pair"]]
        row = next(r for r in q["projection"]["boundaries"] if r["boundary_row"] == pair["generation_rows"][0])
        row["qpc"] += 1
        with self.assertRaises(ValueError):
            processes.measure(d, self.read, 12)
        q["projection"]["boundaries"].remove(row)
        with self.assertRaises(ValueError):
            processes.measure(d, self.read, 12)

    def test_cli(self):
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v7")
        self.assertEqual(self.receipt["observed_process_generations"], 7)
        self.assertEqual(self.receipt["report_sha256"], pin(self.path))
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path)), dict(self.receipt, matched=True))
        for bad in (("--process-limit", 0), ("--process-limit", 257), ("--process-limit", 2, "--process-limit", 1),
                    ("--output", self.path)):
            invoke(*self.full, *bad, code=2)
        invoke(*self.selection, "--process-generations", code=2)
        invoke(*self.selection, "--phases", "--process-generations", "--process-limit", 1, code=2)
        invoke(*self.selection, "--phases", "--process-limit", 1, code=2)
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])

    def test_partial_cli(self):
        d = invoke(*self.full, "--process-limit", 1, code=1)
        self.assertEqual(d["status"], "partial")
        self.assertEqual(d["scheduler_processes"], processes.measure(self.d, self.read, 1))
        d = invoke(*self.selection, "--phases", "--process-generations", "--page-size", 1, "--max-pages", 1, code=1)
        z = d["scheduler_processes"]
        self.assertIn("scheduler_page_budget", z["scope_gaps"])
        self.assertIsNone(z["totals"])
        self.assertEqual(z["generations"], [])

    def test_detached(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        for row in (self.receipt, self.z, self.z["peer_queries"][0], self.z["generations"][0], self.z["bindings"][0],
                    self.z["phase_links"][0], self.z["dispatch_links"][0], self.z["totals"], self.z["point"],
                    self.z["totals"]["ready_by_process_ticks"][1], self.z["totals"]["overlap_by_process_ticks"]):
            self.assertTrue(inspect("private.txt", json.dumps(row).encode()), list(row))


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
    Trace.full = [*Trace.selection, "--phases", "--traceprocessor", args.cpu.resolve(), pin(args.cpu),
                  "--dispatch-activity", "--process-generations", "--at-qpc", "6024526461123"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (History, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
