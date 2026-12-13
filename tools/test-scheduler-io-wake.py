"""Check saved issuer wake timelines with Windows TDH and TraceEvent on TaskbarLatency."""
import argparse
from copy import deepcopy
from itertools import product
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
import scheduler_io_wake as wake
import scheduler_ready_reader as reader

LIFE = runpy.run_path(str(HERE/"test-scheduler-file-lifetimes.py"))
FILES, invoke, pin, TASKBAR = (LIFE[k] for k in ("FILES", "invoke", "pin", "TASKBAR"))
PHASE = runpy.run_path(str(HERE/"test-scheduler-phases.py"))


def traceevent(image, etl, *args):
    result = subprocess.run([image, etl, *map(str, args)], capture_output=True, check=True, timeout=240)
    return [json.loads(line) for line in result.stdout.splitlines()]


def frames(case, image, etl, pages):
    points = [p["selected_ready"]["raw_timestamp"] for p in pages]
    if not points:
        return []
    records = traceevent(image, etl, "--ready-inline-frames", ",".join(points))
    case.assertCountEqual(points, [r["qpc"] for r in records])
    for p, qpc in zip(pages, points, strict=True):
        native, = p["ready_stack"]["stack_records"]
        typed, = [r for r in records if r["qpc"] == qpc]
        case.assertEqual(typed["schema"], "kn.traceevent_ready_inline_frames.v1")
        tid = p["selected_ready"]["payload_tid"]
        original, = traceevent(image, etl, "--directory-ready-stack-records", qpc, tid)
        case.assertEqual((original["same_tick_ready"], original["same_tick_nonstack"]), (1, 1))
        stack, = original["records"]
        case.assertEqual(original["cpu"], p["selected_ready"]["cpu"])
        case.assertEqual(stack["qpc"], native["raw_timestamp"])
        case.assertEqual(stack["stack_payload_bytes"], native["stack_payload_bytes"])
        for field, key in (("cpu", "cpu"), ("width", "pointer_bytes"), ("tid", "stack_tid"), ("pid", "stack_pid"),
                           ("stack_payload_sha256", "stack_payload_sha256")):
            case.assertEqual(stack[field], typed[field])
            case.assertEqual(stack[field], native[key])
        case.assertEqual(typed["inline_frame_count"], stack["frames"])
        case.assertEqual(len(typed["frames"]), native["frame_count"])
        case.assertEqual(native["frame_count"], stack["frames"])
        case.assertGreaterEqual(typed["indexed_frame_count"], stack["frames"])
        for raw, frame in zip(native["frames"], typed["frames"], strict=True):
            info = raw["image"]
            name = frame["leaf"].lower()
            case.assertEqual(info["leaf"].lower(), "ntoskrnl.exe" if name == "ntoskrnl" else name)
            case.assertEqual(info["rva"], frame["rva"])
            case.assertEqual(info["pdb_age"], frame["age"])
            case.assertEqual(info["pdb_guid"].strip("{}").lower(), frame["guid"].lower())
            case.assertIsNone(frame["function"])
    return records


def verify(case, report, observations, oracle, image, etl):
    FILES["verify"](case, report, oracle, etl, observations)
    disk, files, z = (report[k] for k in ("scheduler_disk", "scheduler_files", "scheduler_io_wake"))
    case.assertEqual(z["scope_gaps"], [])
    case.assertFalse(z["io_wait_cause_established"] or z["waking_thread_established"])
    case.assertIsNone(z["critical_path"])
    bounds, points, changes = observations[-1][3:]
    expected = []
    for side, actor in enumerate(report["actors"]):
        pid, tid = actor["pid"], actor["tid"]
        for times, life, triple in PHASE["from_tdh"](pid, tid, bounds[tid], changes[tid], points[tid]):
            a, b, c = times
            for j, req in enumerate(disk["requests"]):
                if req["actor"] != side:
                    continue
                indices = [k for k, f in enumerate(disk["fragments"]) if j in f["disk_indices"]
                           and a < int(f["qpc"][0]) < int(f["qpc"][1]) < c]
                if not indices:
                    continue
                expected.append((j, triple[1]["record_ordinal"]))
                candidate, = [v for v in z["candidates"] if v["disk_index"] == j
                              and z["episodes"][v["wake_episode"]]["ready_record"] == triple[1]["record_ordinal"]]
                case.assertEqual(candidate["disk_fragments"], indices)
                row = z["episodes"][candidate["wake_episode"]]
                case.assertEqual(row["actor"], side)
                origin = actor["episodes"][row["actor_episode"]]
                case.assertEqual(origin["thread_records"], life)
                query = z["wake_queries"][row["wake_query"]]["page"]
                for event, name in zip(triple, ("switch_out", "ready_event", "switch_in"), strict=True):
                    for key in ("record_ordinal", "raw_timestamp", "cpu", "logger_id"):
                        case.assertEqual(event[key], origin[name][key])
                case.assertEqual(query["selected_ready"], origin["ready_event"])
                case.assertEqual(query["relationship"], dict(relation="dpc_context", readying_tid=None, readying_pid=None))
                case.assertEqual(row["stack_record"], query["ready_stack"]["stack_records"][0]["record_ordinal"])
                ending, = candidate["file_endings"]
                ctx = files["contexts"][ending["file_context"]]
                raw, _ = FILES["original"](oracle, etl, ctx["file_start_record"], ctx["file_end_record"])
                lo, hi = req["init_record"], req["complete_record"]
                ordered = [ctx["file_start_record"], lo, triple[0]["record_ordinal"], hi, triple[1]["record_ordinal"],
                           triple[2]["record_ordinal"], ctx["file_end_record"]]
                case.assertEqual(ordered, sorted(set(ordered)))
                begin, done, end = (raw[n]["tick"] for n in (lo, hi, ordered[-1]))
                case.assertTrue(raw[ordered[0]]["tick"] < begin < a < done < b < c < end)
                case.assertEqual(int(ending["dispatch_to_file_end_ticks"]), end-c)
                case.assertEqual(int(candidate["init_to_wait_ticks"]), a-begin)
                case.assertEqual([int(row[k]) for k in ("off_cpu_ticks", "waiting_ticks", "wait_to_completion_ticks",
                    "completion_to_ready_ticks", "ready_to_dispatch_ticks")], [c-a, b-a, done-a, b-done, c-b])
                case.assertEqual(candidate, z["candidates"][row["split_candidate"]])
    case.assertCountEqual(expected, [(v["disk_index"], z["episodes"][v["wake_episode"]]["ready_record"])
                                     for v in z["candidates"]])
    case.assertEqual(len(z["episodes"]), len(set(n for _, n in expected)))
    case.assertEqual(z["totals"]["matched_wake_stacks"], len(z["episodes"]))
    return frames(case, image, etl, [q["page"] for q in z["wake_queries"]])


class Order(unittest.TestCase):
    def test_placement(self):
        episode = {k:dict(record_ordinal=n, raw_timestamp=str(n))
                   for n, k in zip((2, 5, 8), ("switch_out", "ready_event", "switch_in"))}
        for record, stamp in product(range(1, 10), repeat=2):
            state = "unresolved"
            for lo, hi, label in ((0, 2, "before_wait"), (2, 5, "waiting"), (5, 8, "ready"), (8, 10, "after_dispatch")):
                if lo < record < hi and lo < stamp < hi:
                    state = label
            self.assertEqual(wake.position(record, stamp, episode), state)
        def candidate(begin, done):
            req = dict(init_record=begin, complete_record=done, start_qpc=str(begin), stop_qpc=str(done))
            return wake.placement(episode, req, [], [])
        self.assertEqual(candidate(1, 5)["request_order"], "unresolved")
        for start, end in ((1, 6), (1, 9), (3, 4), (4, 7), (6, 9)):
            self.assertEqual(candidate(start, end)["request_order"], "contrary")
        supporting = candidate(1, 4)
        self.assertEqual(supporting["request_order"], "supporting")
        for rival in (candidate(1, 3), candidate(1, 5), candidate(3, 4)):
            split = wake.durations(episode, [0, 1], [supporting, rival])
            self.assertIsNone(split["split_candidate"])
            self.assertIsNone(split["completion_to_ready_ticks"])
        self.assertEqual(wake.durations(episode, [0, 1], [supporting, candidate(1, 6)])["split_candidate"], 0)


class Trace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory()
        cls.addClassCleanup(folder.cleanup)
        cls.path = Path(folder.name)/"wake.json"
        cls.receipt = invoke(*cls.full, "--output", cls.path, code=0)
        cls.d = json.loads(cls.path.read_bytes())
        cls.z = cls.d["scheduler_io_wake"]

    def test_recorded(self):
        data = FILES["DISK"]["observations"](self.tdh, self.etl)
        records = verify(self, self.d, data, self.tdh, self.traceevent, self.etl)
        self.assertEqual(sorted((v["inline_frame_count"], v["indexed_frame_count"]) for v in records),
                         [(24, 28), (24, 48), (38, 51)])
        self.assertEqual(self.z["point"]["wake_candidates"], [0, 1])
        self.assertEqual(self.z["point"]["wake_episodes"], [0, 1])
        self.assertEqual([c["fault_read_pairs"] for c in self.z["candidates"]], [[0], [1], [2]])
        self.assertEqual([r["guarded_disk_ticks"] for r in self.z["episodes"]], ["359", "2913", "2399"])
        self.assertEqual(self.z["totals"]["actor_ticks"][0], dict(guarded_disk="2758", off_cpu="3807",
                         ready_to_dispatch="472", wait_to_completion="3292", completion_to_ready="43", unsplit_waiting="0"))

    def test_replay(self):
        self.assertEqual(self.d["schema"], "kn.scheduler_wait_overlap.v11")
        self.assertEqual(self.receipt["schema"], "kn.scheduler_wait_receipt.v11")
        self.assertEqual(self.receipt["wake_episodes"], 3)
        self.assertEqual(self.receipt["matched_wake_stacks"], 3)
        self.assertEqual(invoke(*self.full, "--check-report", pin(self.path), code=0), dict(self.receipt, matched=True))
        self.assertFalse(invoke(*self.full, "--check-report", "0"*64, code=1)["matched"])
        invoke(*self.full, "--output", self.path, code=2)
        self.assertEqual(pin(self.path), self.receipt["report_sha256"])

    def test_options(self):
        for options in (["--wake-limit", 0], ["--wake-limit", 65], ["--wake-limit", 2, "--wake-limit", 2]):
            invoke(*self.full, *options, code=2)
        invoke(*self.selection, "--phases", "--io-wake", code=2)
        invoke(*self.selection, *self.disk, "--wake-limit", 1, code=2)
        d = invoke(*self.selection, *self.disk, "--io-wake", "--wake-limit", 1, code=1)
        self.assertNotIn("scheduler_faults", d)
        self.assertNotIn("scheduler_file_lifetimes", d)
        z = d["scheduler_io_wake"]
        self.assertEqual(z["scope_gaps"], ["wake_query_budget"])
        self.assertEqual(z["totals"]["actor_ticks"], self.z["totals"]["actor_ticks"])
        self.assertEqual([r["wake_query"] for r in z["episodes"]], [0, None, None])
        self.assertEqual(z["totals"]["matched_wake_stacks"], 1)
        self.assertTrue(all(c["fault_read_pairs"] is None for c in z["candidates"]))

    def replay(self, doc, problem=None):
        lookup = {q["wake_selector"]:q for q in self.z["wake_queries"]}

        def replace(exe, image, args, directory, files, item, **kwargs):
            item.update(deepcopy(lookup[args[-1]]))
            if problem and args[-1] == 123953:
                if isinstance(problem, int):
                    item["page"]["ready_stack"]["stack_records"][0]["record_ordinal"] = problem
                    return
                if problem == "reader":
                    item.update(page=None, reader=None)
                    raise wake.Unavailable("wake_reader_unavailable")
                item["page"]["ready_stack"]["stack_relation"] = problem

        with patch.object(wake.reader, "read", replace):
            return wake.measure(doc, (None,)*5, 32)

    def test_partial(self):
        self.assertEqual(self.replay(self.d), self.z)
        for relation in ("reader", "multiple_inline_stacks", "trigger_time_ambiguous", "no_matching_inline_stack"):
            z = self.replay(self.d, relation)
            self.assertEqual(z["status"], "partial")
            self.assertEqual(z["totals"]["matched_wake_stacks"], 2)
            self.assertEqual(z["episodes"][0]["completion_to_ready_ticks"], "25")
            self.assertIsNone(z["episodes"][0]["stack_record"])
            self.assertEqual(z["episodes"][1:], self.z["episodes"][1:])
        with patch.object(wake, "MAX_REFERENCES", 1):
            z = self.replay(self.d)
            self.assertEqual(z["scope_gaps"], ["wake_link_budget"])
            self.assertIsNone(z["totals"])
        doc = deepcopy(self.d)
        doc["scheduler_disk"]["totals"] = None
        self.assertIsNone(self.replay(doc)["episodes"])

    def test_overlapping_records(self):
        for n in (123963, 123969, 123971, 124061, 124025):
            with self.assertRaises(ValueError, msg=n):
                self.replay(self.d, n)

    def test_competing(self):
        doc = deepcopy(self.d)
        disk = doc["scheduler_disk"]
        j = len(disk["requests"])
        disk["requests"].append(dict(disk["requests"][0], complete_record=123951))
        disk["fragments"][0]["disk_indices"].append(j)
        result = self.replay(doc)
        row = result["episodes"][0]
        self.assertEqual(len(row["wake_candidates"]), 2)
        self.assertIsNone(row["split_candidate"])
        self.assertEqual(result["scope_gaps"], ["wake_file_context_unobserved"])
        self.assertEqual(result["totals"]["actor_ticks"][0]["unsplit_waiting"], "917")
        self.assertEqual(result["totals"]["actor_ticks"][0]["guarded_disk"], "2758")
        self.assertEqual(result["totals"]["matched_wake_stacks"], 3)
        disk["requests"][j]["stop_qpc"] = "6024508056236"
        self.assertIn("wake_order_unconfirmed", self.replay(doc)["scope_gaps"])

    def test_changed_evidence(self):
        args = self.d["scheduler_disk"]["source"], self.d["actors"][0], self.d["actors"][0]["episodes"][2]
        for keys in (("source_bytes",), ("log_header", "events_lost"), ("requested_ready_record",),
                     ("selected_ready", "cpu"), ("executing_dpc",), ("relationship", "readying_tid"),
                     ("target_dispatch", "thread_evidence", "before", "record_ordinal"),
                     ("target_dispatch", "switch_in", "payload_tid"),
                     ("target_dispatch", "ready_to_switch_in_ticks"), ("target_dispatch", "switch_out", "old_state"),
                     ("ready_stack", "matching_stack_records"), ("ready_stack", "first_other_trigger"),
                     ("ready_stack", "kernel_wait_object"), ("ready_stack", "stack_records", 0, "original_event_qpc"),
                     ("ready_stack", "stack_records", 0, "frames", 1, "payload_offset"),
                     ("ready_stack", "stack_records", 0, "stack_tid"), ("ready_stack", "stack_records", 0, "stack_payload_bytes")):
            q = deepcopy(self.z["wake_queries"][0])
            row = q["page"]
            for k in keys[:-1]:
                row = row[k]
            row[keys[-1]] = False
            with self.assertRaises(ValueError, msg=keys):
                reader.validate(q, *args)

    def test_strict_stack(self):
        proc = subprocess.run([self.traceevent, self.etl, "--ready-stack", "6024508056236"],
                              capture_output=True, timeout=240)
        self.assertEqual((proc.returncode, proc.stdout, proc.stderr.strip()), (1, b"", b"InvalidDataException"))

    def test_private(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        z = self.z
        for row in (self.receipt, z, z["wake_queries"][0], z["episodes"][0], z["point"], z["candidates"][0],
                    z["candidates"][0]["file_endings"][0], z["totals"], z["totals"]["actor_ticks"][0]):
            self.assertTrue(inspect("private.txt", json.dumps(row).encode()), list(row))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "etl", "disk", "traceevent", "tdh"):
        p.add_argument("--"+name, type=Path, required=True)
    args = p.parse_args()
    if pin(args.etl) != TASKBAR:
        p.error("use the original TaskbarLatency trace")
    Trace.etl, Trace.traceevent, Trace.tdh = args.etl.resolve(), args.traceevent.resolve(), args.tdh.resolve()
    Trace.selection = ["--exe", args.exe.resolve(), "--exe-sha256", pin(args.exe), "--etl", Trace.etl, "--etl-sha256",
                       TASKBAR, "--left", 88, 8932, "--right", 88, 33228]
    Trace.disk = ["--phases", "--disk-requests", args.disk.resolve(), pin(args.disk)]
    Trace.full = [*Trace.selection, *Trace.disk, "--io-wake", "--fault-io", "--at-qpc", "6024508055852"]
    suite = unittest.TestSuite(unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (Order, Trace))
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
