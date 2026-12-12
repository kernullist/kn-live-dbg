"""Check retained-object graphs against real Windows waits and their independent owner probes."""
import argparse
import base64
import copy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
NATIVE = runpy.run_path(str(HERE / "test-wait-objects.py"))
LAB = runpy.run_path(str(HERE / "test-wait-lab-operation.py"))
from owned_module_benchmark import encoded, sha
from wait_lab_journal import READER
from wait_object_graph import LIMIT


def pointer(row, path):
    for key in path.split("/")[1:]:
        row = row[int(key)] if type(row) is list else row[key]
    return row


class Graphs(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory(prefix="kn-object-graph-")
        self.addCleanup(root.cleanup)
        self.native = NATIVE["WaitObjects"]()
        self.addCleanup(self.native.doCleanups)
        self.native.folder, self.native.exe = Path(root.name), self.exe
        self.path = self.native.folder / "대기 기록.jsonl"

    def operation(self):
        s = LAB["Operations"]()
        self.addCleanup(s.doCleanups)
        s.exe, s.digest = self.exe, sha(self.exe.read_bytes())
        s.setUp()
        return s

    def graph(self, raw, *args, code=0):
        self.path.write_bytes(raw)
        proc = self.native.cli(self.path, "--sha256", sha(raw), "--graph", *args)
        self.assertEqual(proc.returncode, code, (proc.stderr[-300:], proc.stdout[:110]))
        self.assertEqual(self.path.read_bytes(), raw)
        if code == 2:
            self.assertFalse(proc.stdout)
            return
        self.assertFalse(proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(proc.stdout, encoded(report))
        self.assertLessEqual(len(proc.stdout), LIMIT)
        self.assertTrue(LAB["PUBLIC"]("renamed.txt", proc.stdout))
        if "--check-graph" not in args:
            self.evidence(report, raw)
        return report

    def evidence(self, graph, raw, records=()):
        self.assertEqual(graph["receipt_sha256"], sha(raw))
        self.assertFalse(graph["continuous_blocking_established"] or graph["kernel_waker_identified"])
        self.assertEqual(graph["deadlock_assessment"], "not_assessed")
        sources = {}
        prefix = raw.split(b"\n")[:graph["qualified_prefix_lines"]]
        for item in graph["source_records"]:
            index, start, length = item["position"], item["byte_offset"], item["byte_length"]
            if item["source"] == "journal":
                data = raw[start:start+length]
                self.assertEqual(data, prefix[index-1]+b"\n")
                self.assertEqual(item["source_sha256"], sha(raw))
                self.assertEqual(item["kind"], json.loads(data)["kind"])
            else:
                self.assertEqual(item["source"], "checkpoint")
                data = records[index]
                self.assertEqual((start, length), (0, len(data)))
                self.assertEqual(item["source_sha256"], sha(records[-1]))
            self.assertEqual(item["record_sha256"], sha(data))
            self.assertNotIn(item["evidence_id"], sources)
            sources[item["evidence_id"]] = json.loads(data)
        self.assertEqual(len(sources), len(records)+len(prefix))
        nodes = {node["node_id"]: node for node in graph["nodes"]}
        self.assertEqual(len(nodes), len(graph["nodes"]))
        keys = set()
        for edge in graph["edges"]:
            self.assertNotIn(edge["edge_id"], keys)
            keys.add(edge["edge_id"])
            self.assertIn(edge["relation"], ("waits_for", "signals"))
            self.assertEqual(nodes[edge["source_node"]]["kind"], "thread")
            self.assertIn(edge["slot"], nodes[edge["target_node"]]["member_slots"])
            self.assertEqual(edge["owner_semantics"], "no_exclusive_owner")
            start, stop = (int(edge["call_interval"][key]) for key in ("begin_qpc", "end_qpc"))
            self.assertLessEqual(int(edge["object_lifetime"]["from_qpc"]), start)
            self.assertLessEqual(start, stop)
            self.assertLessEqual(stop, int(edge["object_lifetime"]["through_qpc"]))
            if edge["relation"] == "signals":
                self.assertIn(edge["wait_edge_id"], keys)
                self.assertTrue(graph["operation"]["effect_verified"])
            else:
                self.assertEqual(edge["condition_id"], graph["condition"]["condition_id"])
                self.assertEqual(edge["timeout_ms"], graph["condition"]["timeout_ms"])
        for item in [*graph["nodes"], *graph["edges"]]:
            refs = item["evidence"] + [o["evidence"] for o in item.get("observations", [])]
            self.assertTrue(refs)
            for ref in refs:
                original = sources[ref["evidence_id"]]
                self.assertTrue(ref["json_pointers"])
                for path in ref["json_pointers"]:
                    pointer(original, path)

    def test_native_conditions_and_real_consumption(self):
        n = self.native
        sem, sn = n.make("semaphore", 3, 4)
        auto, an = n.make("auto", True)
        manual, mn = n.make("manual", True)
        selectors = ["--semaphore", sn, "--event", an, "--event", mn]
        first = self.graph(n.run_capture(["any", 0, *selectors]))
        self.assertEqual(first["condition"]["required_count"], 1)
        self.assertEqual([e["selected_by_wait"] for e in first["edges"]], [True, False, False])
        self.assertEqual([e["observed_effect"] for e in first["edges"]], ["semaphore_decrement", None, None])
        second = self.graph(n.run_capture(["all", 0, *selectors]))
        self.assertEqual(second["condition"]["required_count"], 3)
        self.assertTrue(all(e["selected_by_wait"] for e in second["edges"]))
        self.assertEqual([e["observed_effect"] for e in second["edges"]],
                         ["semaphore_decrement", "auto_event_reset", "manual_event_satisfied"])
        self.assertEqual(n.permits(sem), 1)
        self.assertEqual([NATIVE["single"](h, 0) for h in (auto, manual, manual)], [258, 0, 0])
        self.assertFalse({o["node_id"] for o in first["nodes"]} & {o["node_id"] for o in second["nodes"]})
        self.assertNotEqual(first["graph_scope"], second["graph_scope"])
        self.assertNotIn(sn.encode("utf-16-le").hex().encode(), encoded(first))
        timed = self.graph(n.run_capture(["all", 40, *selectors]))
        self.assertEqual(timed["condition"]["wait_status"], "timeout")
        self.assertEqual(len(timed["edges"]), 3)
        self.assertTrue(all(e["selected_by_wait"] is None and e["observed_effect"] is None for e in timed["edges"]))

    def test_passive_aliases_and_disputed_identity(self):
        n = self.native
        sem, sn = n.make("semaphore", 1, 5)
        _, other = n.make("semaphore", 1, 5)
        raw = n.run_capture(["sample", 2, 0, "--semaphore", sn, "--semaphore", other, "--inherited-semaphore", sem],
                            passed=[sem])
        graph = self.graph(raw)
        self.assertEqual([o["member_slots"] for o in graph["nodes"][1:]], [[0, 2], [1]])
        self.assertEqual(graph["edges"], [])
        self.assertEqual(graph["wait_relation_status"], "passive_capture")
        self.assertEqual([len(o["observations"]) for o in graph["nodes"][1:]], [4, 2])
        rows = list(map(json.loads, raw.splitlines()))
        rows[1]["comparisons"][0] = dict(same=True, win32=0)
        bad = self.graph(NATIVE["encode"](rows), code=1)
        self.assertTrue(bad["alias_conflicts"])
        self.assertEqual(len(bad["unresolved_slots"]), 3)
        self.assertEqual(len(bad["nodes"]), 1)
        copies = [n.query_copy(sem) for _ in range(2)]
        passive = n.run_capture(["sample", 1, 0, "--allow-capture", "--max-observations", 2,
                                 "--inherited-semaphore", copies[0], "--inherited-semaphore", copies[1]],
                                collect=True, passed=copies)
        view = self.graph(passive)
        self.assertEqual(view["nodes"][1]["member_slots"], [0, 1])
        self.assertFalse(view["condition"] or view["edges"])
        skipped = n.run_capture(["any", 0, "--semaphore", sn, "--inherited-semaphore", sem], passed=[sem], code=1)
        denied = self.graph(skipped, code=1)
        self.assertEqual((denied["wait_relation_status"], denied["edges"]), ("skipped", []))
        self.assertEqual(n.permits(sem), 1)

    def test_prefixes_clocks_and_no_smaller_expression(self):
        n = self.native
        _, sn = n.make("semaphore", 1, 2)
        _, mn = n.make("manual", True)
        raw = n.run_capture(["all", 0, "--semaphore", sn, "--event", mn])
        lines = raw.splitlines(keepends=True)
        self.assertEqual(len(lines), 8)
        rows = list(map(json.loads, lines))
        for count in range(1, 8):
            partial = b"".join(lines[:count])+lines[count][:10]
            graph, code = READER["graph"](partial, sha(partial))
            self.assertEqual(code, 1)
            self.assertEqual(graph["trailing_bytes"], 10)
            self.evidence(graph, partial)
            self.assertEqual(len(graph["edges"]), 2 if count >= 5 else 0)
        gap = self.graph(b"".join(lines[:3]+lines[4:]), code=1)
        self.assertEqual((gap["edges"], gap["qualified_prefix_lines"]), ([], 3))
        self.assertTrue(gap["missing_sequences"])
        for index, key in ((0, "boot_id"), (1, "qpc"), (4, "begin_qpc"), (4, "end_qpc")):
            altered = copy.deepcopy(rows)
            altered[index][key] = None
            result = self.graph(NATIVE["encode"](altered), code=1)
            self.assertFalse(result["edges"] or result["condition"])
            self.assertEqual(result["wait_relation_status"], "clock_unconfirmed")
        rows[5]["objects"][0]["state"]["maximum_count"] += 1
        invalid = self.graph(NATIVE["encode"](rows), code=1)
        self.assertEqual(invalid["wait_relation_status"], "operands_unconfirmed")
        self.assertEqual(invalid["unresolved_slots"], [dict(slot=0, reason="identity_conflict")])
        self.assertIsNone(invalid["condition"])
        self.assertFalse(invalid["edges"])

    def test_complete_operation_and_distinct_pins(self):
        s = self.operation()
        first = None
        for mode, specs, target in (("any", ["auto:0", "sem:0:3"], 1),
                                    ("all", ["manual:0", "auto:1", "sem:2:4"], 0),
                                    ("any", ["auto:1", "sem:1:1"], None)):
            s.prepare(mode, specs, 4000, target)
            status = s.call("run", *s.dispatch)
            records = [p.read_bytes() for p in s.paths]
            raw = base64.b64decode(json.loads(records[4])["payload"]["journal_base64"], validate=True)
            args = [*s.operation, "--head", status["head_sha256"]]
            whole = s.call("graph", *args)
            self.evidence(whole, raw, records)
            self.assertTrue(whole["operation"]["effect_verified"])
            self.assertEqual(whole["operation"]["linked_parent_call"], target is not None)
            self.assertEqual(whole["edges"][:len(specs)], self.graph(raw)["edges"])
            if target is not None:
                self.assertEqual(len(whole["edges"]), len(specs)+1)
                witness = whole["edges"][-1]
                self.assertEqual(witness["relation"], "signals")
                self.assertEqual(witness["slot"], target)
                self.assertEqual(witness["wait_edge_id"], whole["edges"][target]["edge_id"])
                self.assertEqual(witness["target_node"], whole["edges"][target]["target_node"])
                self.assertEqual(witness["source_node"], whole["nodes"][-1]["node_id"])
                self.assertEqual(whole["nodes"][-1]["generation"], status["parent"])
                self.assertEqual(witness["wait_return_delta_ticks"], status["parent_signal"]["wait_return_delta_ticks"])
                self.assertEqual(witness["action"], "set_event" if mode == "all" else "release_one")
                self.assertEqual(witness["waiting_sample"]["sample"]["thread_row"]["thread_state"], 5)
            else:
                self.assertTrue(all(e["relation"] == "waits_for" for e in whole["edges"]))
            check = s.call("graph", *args, "--check-graph", sha(encoded(whole)))
            self.assertTrue(check["matched"])
            self.assertEqual(check["graph_sha256"], sha(encoded(whole)))
            self.assertFalse(s.call("graph", *args, "--check-graph", "0"*64, code=1)["matched"])
            s.call("graph", *s.operation, code=2)
            s.call("graph", *s.operation, "--head", "0"*64, code=2)
            s.call("graph", *args, "--approve", status["request_sha256"], code=2)
            self.assertEqual(records, [p.read_bytes() for p in s.paths])
            if first:
                other, other_head = first
                s.call("graph", *s.operation, "--head", other_head, code=2)
                with self.assertRaises(ValueError):
                    READER["graph"](other, sha(other), records=records, scope=status["scope"], head=status["head_sha256"])
            first = raw, status["head_sha256"]
            status["effect_verified"] = False
            with self.assertRaises(TypeError):
                READER["graph"](raw, sha(raw), operation=status, records=records)
            derived = READER["graph"](raw, sha(raw), records=records, scope=status["scope"], head=status["head_sha256"])
            self.assertEqual(derived, (whole, 0))

    def test_interruption_is_not_a_signal(self):
        s = self.operation()
        for phase in ("prepared", "dispatched", "engine_returned"):
            plan = s.prepare("any", ["auto:0"], 4000, 0)
            if phase == "prepared":
                s.call("graph", *s.operation, "--head", plan["head_sha256"], code=2)
                self.assertFalse(s.paths[1].exists())
                continue
            s.call("run", *s.dispatch, fault=(phase, "exit"), code=87)
            status = s.call("status", *s.operation, code=1)
            args = [*s.operation, "--head", status["head_sha256"]]
            result = s.call("graph", *args, code=1)
            self.assertFalse(result["operation"]["linked_parent_call"])
            self.assertEqual([e["relation"] for e in result["edges"]], [] if phase == "dispatched" else ["waits_for"])
            self.assertEqual(s.call("status", *s.operation, code=1), status)
            self.assertTrue(s.call("graph", *args, "--check-graph", sha(encoded(result)), code=1)["matched"])
            s.call("run", *s.dispatch, code=2)

    def test_maximum_roster_pins_and_output_alias(self):
        n = self.native
        names = [n.make("semaphore", i+1, 17)[1] for i in range(16)]
        selectors = [arg for name in names for arg in ("--semaphore", name)]
        passive = self.graph(n.run_capture(["sample", 8, 0, *selectors]))
        self.assertEqual(sum(len(o["observations"]) for o in passive["nodes"][1:]), 128)
        raw = n.run_capture(["all", 0, *selectors])
        graph = self.graph(raw)
        self.assertEqual(len(graph["edges"]), 16)
        self.assertEqual(graph, self.graph(raw))
        good = self.graph(raw, "--check-graph", sha(encoded(graph)))
        self.assertTrue(good["matched"])
        self.assertFalse(self.graph(raw, "--check-graph", sha(encoded(passive)), code=1)["matched"])
        for invalid in (("--graph",), ("--sha256", sha(raw)), ("--slot", "2"), ("--max-lines", "4"),
                        ("--investigate",), ("--check-graph", "x"), ("--check-graph", sha(raw), "--check-graph", sha(raw))):
            self.graph(raw, *invalid, code=2)
        self.assertEqual(n.cli(self.path, "--sha256", sha(raw), "--check-graph", sha(raw)).returncode, 2)
        self.assertEqual(n.cli(self.path, "--sha256", "0"*64, "--graph").returncode, 2)
        with self.path.open("ab") as sink:
            proc = subprocess.run([sys.executable, "-B", NATIVE["CLI"], self.path, "--sha256", sha(raw), "--graph"],
                                  stdout=sink, stderr=sink, timeout=20)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(self.path.read_bytes(), raw)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    Graphs.exe = parser.parse_args().exe.resolve(strict=True)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Graphs)
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
