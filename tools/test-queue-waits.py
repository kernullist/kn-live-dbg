"""Live fixed-pool controls and independent checks on the recorder's exact original bytes."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
COMMON = runpy.run_path(str(HERE/"test-lock-waits.py"))
invoke, sha, rows, encode = (COMMON[name] for name in ("invoke", "sha", "rows", "encode"))
MODES = ("queue-one", "queue-all", "queue-spare", "queue-busy", "queue-cancel")


def select(seq, kind):
    return [row for row in seq if row["kind"] == kind]


class WorkerQueues(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory(prefix="kn-queues-")
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cls.raw, cls.graph, cls.receipt = {}, {}, {}
        for mode in MODES:
            path = cls.root/(mode+".jsonl")
            receipt = json.loads(invoke("capture", "--scenario", mode, "--output", path))
            raw = path.read_bytes()
            graph = invoke("replay", "--journal", path, "--sha256", sha(raw))
            if not (receipt["cleanup_confirmed"] and receipt["control_verified"] and
                    receipt["journal_sha256"] == sha(raw) and receipt["graph_sha256"] == sha(graph)):
                raise AssertionError("unsealed source or graph")
            cls.raw[mode], cls.graph[mode], cls.receipt[mode] = raw, json.loads(graph), receipt

    def replay(self, data, *opts, expected=0):
        raw = data if isinstance(data, bytes) else encode(data)
        path = self.root/"replay.jsonl"
        path.write_bytes(raw)
        result = invoke("replay", "--journal", path, "--sha256", sha(raw), *opts, expected=expected)
        self.assertEqual(path.read_bytes(), raw)
        return json.loads(result) if result else None

    def test_sources_and_retirement(self):
        scopes = set()
        for mode in MODES:
            raw, g = self.raw[mode], self.graph[mode]
            items = rows(raw)
            plan, end = items[0], items[-1]
            self.assertTrue(g["cleanup_confirmed"] and g["control_verified"] and g["status"] == "evaluated")
            self.assertFalse(g["deadlock_established"] or g["deadlock_excluded"] or
                             g["provider_authenticated"] or g["continuous_scheduler_blocking_established"])
            self.assertEqual((plan["initial_probe"], end["final_probe"], end["event_close"]), (258, 0, 1))
            self.assertEqual((end["depth"], end["occupied"]), (0, []))
            self.assertEqual([v["result"] for v in end["retired"]], [0]*len(plan["actors"]))
            self.assertEqual(len({a["tid"] for a in [plan["controller"], *plan["actors"]]}), 1+plan["worker_limit"])
            scopes.add(g["graph_scope"])
            by_id, offset = {}, 0
            for ref, chunk in zip(g["source_records"], raw.splitlines(keepends=True), strict=True):
                self.assertEqual((ref["byte_offset"], ref["byte_length"], ref["source_sha256"], ref["record_sha256"]),
                                 (offset, len(chunk), sha(raw), sha(chunk)))
                offset += len(chunk)
                self.assertNotIn(ref["evidence_id"], by_id)
                by_id[ref["evidence_id"]] = json.loads(chunk)
                self.assertEqual(ref["line"], 1+json.loads(chunk)["seq"])
            for part in g["edges"] + g["nodes"]:
                self.assertTrue(part["evidence"])
                for link in part["evidence"]:
                    for pointer in link["json_pointers"]:
                        obj = by_id[link["evidence_id"]]
                        for field in pointer.split("/")[1:]:
                            obj = obj[int(field)] if isinstance(obj, list) else obj[field]
            self.assertEqual(select(items, "signal")[0], by_id[g["resolution"]["notification"]["evidence_id"]])
        self.assertEqual(len(scopes), len(MODES))

    def test_wait_samples_and_paths(self):
        for mode, count in zip(MODES, (1, 2, 1, 1, 1), strict=True):
            items, g = rows(self.raw[mode]), self.graph[mode]
            nodes = {n["node_id"]: n for n in g["nodes"]}
            lookup = {v["evidence_id"]: items[v["line"]-1] for v in g["source_records"]}
            waits = [e for e in g["edges"] if e["relation"] == "waits_for"]
            self.assertEqual(len(waits), count)
            for edge in waits:
                actor = nodes[edge["source_node"]]
                self.assertEqual(nodes[edge["target_node"]]["kind"], "wait_object")
                proof = [lookup[ref["evidence_id"]] for ref in edge["evidence"]]
                call, = select(proof, "wait")
                self.assertEqual((actor["worker"], actor["tid"]), (call["worker"], call["tid"]))
                samples = select(proof, "sample")
                self.assertGreaterEqual(len(samples), 2)
                for sample in samples:
                    COMMON["confirm_sample"](self, dict(sample, end_qpc=sample["qpc"]), items[0], call)
                self.assertEqual(list(map(int, edge["valid_qpc"])),
                                 [int(samples[0]["qpc"])+1, int(samples[-1]["begin_qpc"])-1])

    def test_fixed_roster_is_one_collective_condition(self):
        for mode, capacity, expected in zip(MODES, (1, 2, 0, 2, 1), (1, 1, 0, 0, 1), strict=True):
            seq, g = rows(self.raw[mode]), self.graph[mode]
            submitted, = select(seq, "submit")
            starts = select(seq, "start")
            self.assertEqual([s["job"] for s in starts if s["seq"] < submitted["seq"]], seq[0]["initial_jobs"])
            blocks = [e for e in g["edges"] if e["relation"] == "blocked_by_policy"]
            self.assertEqual((len(blocks), len(g["cycles"])), (capacity, expected))
            queue, = [n for n in g["nodes"] if n["kind"] == "worker_queue"]
            self.assertEqual({e["source_node"] for e in blocks}, {queue["node_id"]} if blocks else set())
            pending, = [e for e in g["edges"] if e["relation"] == "scheduled_on"]
            request, = [e for e in g["edges"] if e["relation"] == "requires_completion"]
            self.assertEqual((pending["target_node"], pending["source_node"]), (queue["node_id"], request["target_node"]))
            if expected:
                cycle, = g["cycles"]
                self.assertEqual(cycle["classification"], "potential_wait_cycle")
                self.assertEqual(set(cycle["required_workers"]), {e["target_node"] for e in blocks})
                self.assertEqual(set(cycle["edge_ids"]), {e["edge_id"] for e in g["edges"]})
                self.assertEqual(list(map(int, cycle["valid_qpc"])),
                                 [max(int(e["valid_qpc"][0]) for e in g["edges"]),
                                  min(int(e["valid_qpc"][1]) for e in g["edges"])])
            else:
                wait, = select(seq, "wait")
                job = starts[-1]
                waiting, = [e for e in g["edges"] if e["relation"] == "waits_for"]
                self.assertEqual(job["job"], "completion")
                self.assertNotEqual(job["worker"], wait["worker"])
                if mode == "queue-busy":
                    self.assertEqual(waiting["cancellation"], "controller_before_dispatch")
                    other, = [s for s in select(seq, "finish") if s["job"] == "independent"]
                    self.assertLess(int(wait["begin_qpc"]), int(other["qpc"]))
                    self.assertLess(int(other["qpc"]), int(job["dequeue_qpc"]))
                else:
                    self.assertEqual(waiting["cancellation"], "unavailable_after_dispatch")
                    self.assertLess(int(job["qpc"]), int(wait["begin_qpc"]))

    def test_cancellation_never_dispatches(self):
        for mode in MODES:
            seq, g = rows(self.raw[mode]), self.graph[mode]
            cancelled = mode == "queue-cancel"
            expected = 258 if mode in ("queue-one", "queue-all") else 0
            self.assertEqual({r["result"] for r in g["resolution"]["wait_results"]}, {expected})
            self.assertEqual(g["resolution"]["outcome"], "cancelled" if cancelled else "dispatched")
            dispatched = [r for r in select(seq, "start") if r["job"] == "completion"]
            self.assertEqual(len(dispatched), int(not cancelled))
            if cancelled:
                self.assertEqual(select(seq, "signal")[0]["tid"], seq[0]["controller"]["tid"])
                self.assertEqual(g["cycles"][0]["resolution"], "cancelled")
                stop = select(seq, "cancel")[0]["cancel_qpc"]
            else:
                self.assertEqual(select(seq, "signal")[0]["worker"], dispatched[0]["worker"])
                stop = dispatched[0]["dequeue_qpc"]
            scheduled, = [e for e in g["edges"] if e["relation"] == "scheduled_on"]
            self.assertEqual(int(scheduled["valid_qpc"][1]), int(stop)-1)

    def test_focused_ticks_and_digest(self):
        raw = self.raw["queue-all"]
        lo, hi = map(int, self.graph["queue-all"]["cycles"][0]["valid_qpc"])
        for point in (lo-1, lo, hi-1, hi):
            q = self.replay(raw, "--at-qpc", point)
            self.assertEqual(len(q["point"]["cycle_ids"]), int(lo <= point < hi))
            self.assertEqual(len(q["point"]["active_edge_ids"]) == 6, lo <= point < hi)
        self.assertFalse(self.replay(raw, "--at-qpc", 1, expected=1)["point"]["active_edge_ids"])
        self.assertTrue(self.replay(raw, "--check-graph", self.receipt["queue-all"]["graph_sha256"])["matched"])
        self.assertFalse(self.replay(raw, "--check-graph", "f"*64, expected=1)["matched"])

    def test_fifo_controller_and_timeout_tampering(self):
        seq = rows(self.raw["queue-busy"])
        for name in ("tid", "worker", "job"):
            seq[1][name], seq[2][name] = seq[2][name], seq[1][name]
        self.replay(seq, expected=2)
        seq = rows(self.raw["queue-cancel"])
        select(seq, "signal")[0]["tid"] ^= 1
        self.replay(seq, expected=2)
        seq = rows(self.raw["queue-all"])
        select(seq, "wait")[0]["timeout_ms"] = 1
        self.replay(seq, expected=2)

    def test_lifetime_and_depth_inconsistency(self):
        for kind, field, value in (("start", "tid", 0), ("wait", "completion_event", "1"),
                                   ("submit", "occupied", []), ("submit", "depth", 2),
                                   ("sample", "worker", False), ("sample", "call", 1),
                                   ("sample", "request_id", "invalid"), ("sample", "begin_qpc", "1"),
                                   ("signal", "result", 0), ("signal", "signal_qpc", "1"),
                                   ("end", "depth", 1), ("end", "occupied", [0])):
            with self.subTest(kind=kind, field=field):
                seq = rows(self.raw["queue-all"])
                select(seq, kind)[0][field] = value
                self.replay(seq, expected=2)
        seq = rows(self.raw["queue-all"])
        seq[0]["actors"][0]["thread_created"] = "1"
        self.replay(seq, expected=2)
        seq = rows(self.raw["queue-cancel"])
        select(seq, "cancel")[0]["cancel_qpc"] = seq[0]["qpc"]
        self.replay(seq, expected=2)

    def test_no_cycle_from_individually_supported_intervals(self):
        seq = rows(self.raw["queue-all"])
        samples = select(seq, "sample")
        # Leave the two individual intervals positive, but remove their guarded intersection.
        samples[-2]["begin_qpc"] = str(int(samples[-3]["qpc"])+1)
        g = self.replay(seq, expected=1)
        self.assertEqual(len([e for e in g["edges"] if e["relation"] == "waits_for"]), 2)
        self.assertIn("no_common_interval", g["scope_gaps"])
        self.assertEqual(g["cycles"], [])

    def test_weak_worker_or_unfinished_run(self):
        seq = rows(self.raw["queue-all"])
        sample = select(seq, "sample")[-1]["observation"]["thread_row"]
        sample["thread_state"] = 2
        self.replay(seq, expected=2)
        fields = sample["native_fields"]
        fields["state_reason_le"] = "02000000"+fields["state_reason_le"][8:]
        weak = self.replay(seq, expected=1)
        self.assertIn("repeated_wait_unconfirmed", weak["scope_gaps"])
        self.assertEqual(weak["cycles"], [])
        seq = rows(self.raw["queue-all"])
        seq[-1]["retired"][1]["result"] = 258
        for data in (seq, seq[:-1], encode(seq[:-1])+b'{"kind":'):
            report = self.replay(data, expected=1)
            self.assertFalse(report["edges"] or report["cycles"] or report["cleanup_confirmed"])
        seq = rows(self.raw["queue-busy"])
        seq[0]["scenario"] = "queue-all"
        changed = self.replay(seq, expected=1)
        self.assertFalse(changed["cycles"] or changed["control_verified"])

    def test_file_and_schema_guards(self):
        path = self.root/"queue-one.jsonl"
        raw = path.read_bytes()
        invoke("capture", "--scenario", "queue-one", "--output", path, expected=2)
        invoke("replay", "--journal", path, "--sha256", "1"*64, expected=2)
        self.assertEqual(raw, path.read_bytes())
        self.replay(raw.replace(b'{"kind":', b'{"kind":"sample","kind":', 1), expected=2)
        self.replay(raw.replace(b"kn.queue_wait_journal.v1", b"kn.lock_wait_journal.v1"), expected=2)
        self.replay(raw+b"bad", expected=2)
        self.replay(raw, "--at-qpc", "01", expected=2)

    def test_private_fragments(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        for mode, g in self.graph.items():
            seq = rows(self.raw[mode])
            parts = [g, self.receipt[mode], *seq, seq[0]["controller"], *seq[0]["actors"], *g["nodes"], *g["edges"], *g["cycles"],
                     *g["source_records"], g["resolution"], *g["resolution"]["wait_results"]]
            for part in parts:
                self.assertTrue(inspect("renamed.txt", encode([part])), list(part))


class ManagedState(unittest.TestCase):
    def test_independent_windows_observations(self):
        from concurrent.futures import ThreadPoolExecutor

        sys.path.insert(0, str(HERE))
        self.addCleanup(sys.path.remove, str(HERE))
        from queue_wait_capture import Recording
        sample = runpy.run_path(str(HERE/"test-io-thread-waits.py"))["managed_samples"]

        class Observed(Recording):
            def independent(self, slot):
                plan = self.rows[0]
                return sample(oracle, dict(plan["process"], **plan["actors"][slot]))

            def observe(self):
                super().observe()
                lo = int(self.api.tick())
                slots = sorted(self.calls)
                views = list(pool.map(self.independent, slots))
                hi = int(self.api.tick())
                for slot, readings in zip(slots, views, strict=True):
                    brackets.append((slot, lo, hi, readings))
                super().observe()

        total = 0
        with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=2) as pool:
            oracle = Path(folder)/"WaitStateOracle.exe"
            compiler = Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            subprocess.run([compiler, "/nologo", "/target:exe", "/platform:x64", "/out:"+str(oracle),
                            HERE/"io-wait-state-oracle.cs"], check=True, timeout=30)
            for mode in MODES:
                brackets = []
                with ExitStack() as stack:
                    raw = Observed(secrets.token_hex(16), mode, stack).complete()
                path = Path(folder)/(mode+".jsonl")
                path.write_bytes(raw)
                g = json.loads(invoke("replay", "--journal", path, "--sha256", sha(raw)))
                self.assertEqual(len(brackets), 2 if mode == "queue-all" else 1)
                for slot, lo, hi, views in brackets:
                    node, = [n for n in g["nodes"] if n.get("worker") == slot]
                    edge, = [e for e in g["edges"] if e["source_node"] == node["node_id"] and e["relation"] == "waits_for"]
                    self.assertLess(int(edge["valid_qpc"][0]), lo)
                    self.assertLess(hi, int(edge["valid_qpc"][1]))
                    for v in views:
                        self.assertEqual(v["managed_thread_state"], 5)
                        self.assertEqual((v["tid"], v["thread_created"]), (node["tid"], node["thread_created"]))
                        self.assertEqual((v["pid"], v["process_created"]), (g["process"]["pid"], g["process"]["process_created"]))
                    total += len(views)
        self.assertEqual(total, 30)
        print("Independent .NET Waiting observations", total)


if __name__ == "__main__":
    if sys.argv[1:] == ["--managed"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ManagedState)
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    unittest.main(verbosity=2, defaultTest="WorkerQueues")
