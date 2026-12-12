"""Replay real directory waits through the graph CLI, checking the raw Windows observations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import threading
import unittest


HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", str(HERE/"replay-io-lifecycle.py")]
PORT = runpy.run_path(str(HERE/"test-io-completion-port.py"))
BASE = PORT["LEGACY"]


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


def records(raw):
    return list(map(json.loads, raw.splitlines()))


def one(rows, kind, generation=1):
    return next(r for r in rows if (r["kind"], r["generation"]) == (kind, generation))


def capture(exe, root, flags, count, changes, *, shared=False):
    """Advance an ordered wait-any run only after Windows returned and the issuer released the last request."""
    root.mkdir()
    dirs = [root/str(slot) for slot in range(1, count+1)]
    if shared:
        dirs = [dirs[0]]*count
    for path in set(dirs):
        path.mkdir()
    remaining = list(changes)
    all_wait = "--wait-all" in flags
    deadline = "5000" if count == 8 else "1200"
    with subprocess.Popen([exe, "--io-lifecycle", *flags, deadline, *dirs], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        watch = threading.Timer(25, child.kill)
        watch.start()
        try:
            data = bytearray()
            previous = None
            for line in child.stdout:
                data.extend(line)
                row = json.loads(line)
                ready = row["kind"] == "monitor" or (row["kind"] == "release" and row["generation"] == previous)
                if not ready:
                    continue
                while remaining:
                    previous = remaining.pop(0)
                    (dirs[previous-1]/"notice.txt").write_bytes(b"owned")
                    if not all_wait:
                        break
            if child.wait(timeout=5) or remaining or child.stderr.read():
                raise AssertionError("directory provider did not finish the planned changes")
            return bytes(data)
        finally:
            watch.cancel()
            watch.join()
            if child.poll() is None:
                child.kill()
                child.wait()


class Graph(unittest.TestCase):
    def invoke(self, raw, *flags, expected=0, port=False, digest=None, graph=True):
        if not isinstance(raw, bytes):
            raw = BASE["encode"](raw)
        self.path.write_bytes(raw)
        command = [*CLI, self.path, "--sha256", digest or pin(raw)]
        if graph:
            command.append("--graph")
        if port:
            command.append("--completion-port")
        p = subprocess.run([*command, *flags], capture_output=True, timeout=20)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(p.returncode, expected, p.stderr[-300:])
        if expected == 2:
            self.assertFalse(p.stdout)
            return
        self.assertFalse(p.stderr)
        return p.stdout

    def graph(self, raw, *flags, **kwargs):
        result = json.loads(self.invoke(raw, *flags, **kwargs))
        self.assertEqual(result["schema"], "kn.io_wait_graph.v1")
        self.assertEqual(result["status"], "partial" if kwargs.get("expected") else "evaluated")
        return result

    def verify_sources(self, raw, graph):
        rows = [json.loads(line) for line in raw.split(b"\n")[:-1]]
        index = {}
        offset = 0
        self.assertEqual(graph["journal_sha256"], pin(raw))
        self.assertEqual(len(graph["source_records"]), graph["qualified_prefix_lines"])
        for line, ref in enumerate(graph["source_records"], 1):
            length = ref["byte_length"]
            chunk = raw[offset:offset+length]
            self.assertEqual((ref["line"], ref["byte_offset"], ref["record_sha256"], ref["source_sha256"]),
                             (line, offset, pin(chunk), pin(raw)))
            self.assertTrue(chunk.endswith(b"\n"))
            self.assertEqual(json.loads(chunk), rows[line-1])
            self.assertNotIn(ref["evidence_id"], index)
            index[ref["evidence_id"]] = rows[line-1]
            offset += length

        def visit(obj):
            if isinstance(obj, list):
                for item in obj:
                    visit(item)
            if not isinstance(obj, dict):
                return
            if "json_pointers" in obj:
                for pointer in obj["json_pointers"]:
                    target = index[obj["evidence_id"]]
                    for part in pointer.split("/")[1:]:
                        target = target[int(part)] if isinstance(target, list) else target[part]
            for item in obj.values():
                visit(item)
        visit(graph)
        nodes = {n["node_id"]: n for n in graph["nodes"]}
        self.assertEqual(len(nodes), len(graph["nodes"]))
        edges = {e["edge_id"]: e for e in graph["edges"]}
        self.assertEqual(len(edges), len(graph["edges"]))
        seen = []
        for c in graph["conditions"]:
            row = rows[c["wait_line"]-1]
            for k in c["edge_ids"]:
                seen.append(k)
                e = edges[k]
                self.assertEqual(e["condition_id"], c["condition_id"])
                self.assertIn(e["source_node"], nodes)
                self.assertIn(e["target_node"], nodes)
                self.assertEqual(e["call_tick_ms"], [str(row["start"]), str(row["tick"])])
                self.assertEqual(e["timeout_ms"], row["timeout_ms"])
                self.assertIn(row, [index[x["evidence_id"]] for x in e["evidence"]])
                self.assertNotEqual(e["relation"], "owned_by")
        self.assertCountEqual(seen, edges.keys())
        for k in ("kernel_irp_generation_bound", "kernel_waker_identified", "deadlock_established", "deadlock_excluded",
                  "continuous_scheduler_blocking_established", "provider_authenticated", "cross_capture_joins"):
            self.assertFalse(graph[k])

    def test_ordered_waits_and_full_rosters(self):
        raw = self.data["ordered"]
        g = self.graph(raw, "--generation", "3")
        self.verify_sources(raw, g)
        rows = records(raw)
        order = [8, 1, 5, 3, 4, 7, 2, 6]
        active = list(range(1, 9))
        self.assertEqual(len(g["edges"]), 72)
        nodes = {n["node_id"]: n for n in g["nodes"]}
        self.assertEqual(g["focus"]["condition_ids"], [c["condition_id"] for c in g["conditions"][:4]])
        self.assertEqual(g["focus"]["return_lines"], [g["conditions"][3]["wait_line"]])
        for cond, selected in zip(g["conditions"], order, strict=True):
            row = rows[cond["wait_line"]-1]
            self.assertEqual((cond["mode"], cond["required_count"], cond["member_generations"]), ("any", 1, active))
            self.assertEqual(cond["qualified_generations"], [selected])
            self.assertEqual(row["generations"][row["result"]], selected)
            self.assertTrue(one(rows, "result", selected)["ok"])
            w = row["event_witness"]
            self.assertEqual(cond["call_qpc"], [w["wait_begin_qpc"], w["wait_return_qpc"]])
            for i, generation in enumerate(active):
                raw_slot = w["slots"][i]
                self.assertEqual(raw_slot["wait_input"], one(rows, "submit", generation)["operation_event"])
                self.assertEqual(raw_slot["same_as_wait_inputs"], [j == i for j in range(len(active))])
                pair = [e for e in g["edges"] if e["edge_id"] in cond["edge_ids"] and e["slot"] == i]
                self.assertEqual([e["relation"] for e in pair], ["waits_for", "requires_completion"])
                a, b = pair
                self.assertEqual(a["selected"], generation == selected)
                self.assertEqual(a["target_node"], b["source_node"])
                self.assertEqual(nodes[a["source_node"]]["kind"], "thread")
                self.assertEqual(nodes[a["target_node"]]["kind"], "manual_reset_event")
                self.assertEqual(nodes[b["target_node"]]["generation"], generation)
            active.remove(selected)

    def test_all_and_shared_directory(self):
        for name, satisfied in (("mixed", []), ("all", [1, 2]), ("shared", [1, 2])):
            raw = self.data[name]
            g = self.graph(raw)
            self.verify_sources(raw, g)
            c, = g["conditions"]
            self.assertEqual((c["mode"], c["required_count"], c["qualified_generations"]), ("all", 2, satisfied))
            self.assertEqual(len(c["edge_ids"]), 4)
            requests = [n for n in g["nodes"] if n["kind"] == "request"]
            self.assertTrue(all(len(n["directory_identity"]) == 64 for n in requests))
            self.assertNotIn(one(records(raw), "admit")["file_id"], json.dumps(g))
            self.assertEqual(requests[0]["directory_identity"] == requests[1]["directory_identity"], name == "shared")
            self.assertNotEqual(requests[0]["node_id"], requests[1]["node_id"])
            if name == "mixed":
                self.assertEqual(c["native_result"], 258)
                self.assertEqual([r["observed_outcome"] for r in requests], ["completed", "operation_aborted"])
                self.assertTrue(all(r["cancellation_attempt"]["arguments_match"] for r in requests))

    def test_port_packets_and_timeout(self):
        raw = self.data["port"]
        rows = records(raw)
        g = self.graph(raw, "--generation", "3", port=True)
        self.verify_sources(raw, g)
        calls = g["conditions"]
        self.assertEqual([c["mode"] for c in calls], ["queue"]*4)
        self.assertEqual([c["member_generations"] for c in calls], [[1, 2, 3], [1, 3], [3], [3]])
        self.assertEqual([c["qualified_generations"] for c in calls], [[2], [1], [], [3]])
        self.assertEqual([c["phase"] for c in calls], ["monitor"]*3+["drain"])
        self.assertEqual([len(c["edge_ids"]) for c in calls], [2, 2, 1, 2])
        self.assertEqual(g["focus"]["return_lines"], [calls[-1]["wait_line"]])
        self.assertEqual([e["relation"] for e in g["edges"]].count("waits_for"), 4)
        queue, = [n["node_id"] for n in g["nodes"] if n["kind"] == "completion_port"]
        for edge in g["edges"]:
            if edge["relation"] == "waits_for":
                self.assertEqual(edge["target_node"], queue)
                continue
            self.assertEqual((edge["relation"], edge["source_node"]), ("returns_completion_for", queue))
            gen = edge["generation"]
            c = next(c for c in calls if c["condition_id"] == edge["condition_id"])
            packet = rows[c["wait_line"]-1]
            self.assertEqual(packet["completion_key"], one(rows, "associate", gen)["completion_key"])
            self.assertEqual(packet["overlapped"], one(rows, "submit", gen)["overlapped"])
            self.assertEqual(packet["error"], one(rows, "result", gen)["error"])
            self.assertEqual(packet["error"], 995 if gen == 3 else None)

    def test_change_after_timeout_can_still_complete(self):
        raw = self.data["race"]
        g = self.graph(raw, "--generation", "1", port=True)
        self.verify_sources(raw, g)
        first, second = g["conditions"]
        self.assertEqual(first["native_result"], "timeout_without_packet")
        self.assertFalse(first["qualified_generations"])
        self.assertEqual(second["phase"], "drain")
        self.assertEqual(g["focus"]["return_lines"], [second["wait_line"]])
        request, = [n for n in g["nodes"] if n["kind"] == "request"]
        self.assertTrue(request["cancellation_attempt"]["arguments_match"])
        self.assertEqual(request["observed_outcome"], "completed")
        self.assertEqual([e["packet_outcome"] for e in g["edges"] if "packet_outcome" in e], ["completed"])

    def test_one_conflict_withholds_the_entire_event_condition(self):
        for issue in ("event", "matrix", "clock", "release"):
            rows = records(self.data["all"])
            w = one(rows, "wait", 0)["event_witness"]
            if issue == "event":
                one(rows, "result")["operation_event"] = one(rows, "admit", 2)["created_event"]
            elif issue == "matrix":
                w["slots"][1]["same_as_wait_inputs"][0] = True
            elif issue == "clock":
                w["wait_return_qpc"] = str(int(w["wait_begin_qpc"])-1)
            else:
                one(rows, "release")["event_error"] = 6
            g = self.graph(rows, expected=1)
            self.assertEqual(g["edges"], [])
            self.assertEqual(g["conditions"][0]["native_generations"], [1, 2])
            self.assertEqual(g["conditions"][0]["qualified_generations"], [])
            self.assertTrue(g["conditions"][0]["issues"])

    def test_port_identity_and_cancel_disagreements(self):
        for issue in ("cancel", "storage", "key", "bytes", "close", "directory_alias"):
            rows = records(self.data["port"])
            first, second, _, last = [r for r in rows if r["kind"] == "dequeue"]
            if issue == "cancel":
                one(rows, "cancel", 3)["overlapped"] = first["overlapped"]
            elif issue == "storage":
                first["overlapped"] = second["overlapped"]
            elif issue == "key":
                first["completion_key"] = last["completion_key"]
            elif issue == "bytes":
                first["bytes"] += 1
            elif issue == "directory_alias":
                for row in rows:
                    if row["generation"] == 1 and "directory_handle" in row:
                        row["directory_handle"] = first["port_handle"]
            else:
                one(rows, "port_close", 0)["port_handle"] = one(rows, "submit")["directory_handle"]
            g = self.graph(rows, port=True, expected=1)
            if issue in ("close", "directory_alias"):
                self.assertFalse(g["edges"])
                self.assertTrue(all("port_lifetime_unqualified" in c["issues"] for c in g["conditions"]))
                continue
            denied = 3 if issue == "cancel" else 2
            self.assertNotIn(denied, [e.get("generation") for e in g["edges"]])
            self.assertEqual([e["relation"] for e in g["edges"]].count("waits_for"), 4)

    def test_original_result_blocks_and_packet_receipts(self):
        raw = self.data["terminal"]
        g = self.graph(raw)
        self.verify_sources(raw, g)
        self.assertEqual(g["terminal_check"]["packets"], "both_kernel_completion_packets_observed")
        self.assertEqual([c["qualified_generations"] for c in g["conditions"]], [[2], []])
        self.assertFalse(any(n["kind"] == "completion_port" for n in g["nodes"]))
        self.assertNotIn(b"notification_buffer_hex", json.dumps(g).encode())
        for issue in ("context", "status", "time"):
            rows = records(raw)
            if issue == "context":
                rows[-1]["terminal_port"]["packets"][0]["context"] = "1"
            elif issue == "status":
                block = one(rows, "result", 2)["terminal_block"]
                block["words_hex"] = "ff" * (len(block["words_hex"])//2)
            else:
                one(rows, "submit")["submit_return_qpc"] = one(rows, "wait", 0)["event_witness"]["wait_return_qpc"]
            denied = self.graph(rows, expected=1)
            self.assertFalse(denied["conditions"][0]["edge_ids"])

    def test_prefix_gap_and_retirement(self):
        rows = records(self.data["ordered"])
        before_end = BASE["encode"](rows[:-1])+b'{"kind":"en'
        partial = self.graph(before_end, expected=1)
        self.verify_sources(before_end, partial)
        self.assertEqual(len(partial["edges"]), 72)
        self.assertEqual(partial["trailing_bytes"], 11)
        pos = rows.index(one(rows, "release", 6))
        gap = self.graph(rows[:pos]+rows[pos+1:], expected=1)
        self.assertEqual(gap["qualified_prefix_lines"], pos)
        self.assertEqual(len(gap["source_records"]), pos)
        self.assertFalse(gap["edges"])
        self.assertEqual(len(gap["conditions"]), 8)
        self.assertTrue(gap["unjoined_records"])
        plan = self.graph(rows[:1], expected=1)
        self.assertFalse(plan["conditions"])
        self.assertEqual(len(plan["nodes"]), 9)
        other = records(self.data["all"])
        rows[1]["run"] = other[0]["run"]
        self.invoke(rows, expected=2)

    def test_legacy_missing_identity_and_rejected_directory(self):
        old = self.graph(self.data["legacy"], expected=1)
        self.assertFalse(old["edges"])
        self.assertIn("event_witness_missing", old["conditions"][0]["issues"])
        self.assertEqual(old["nodes"][1]["observed_outcome"], "operation_aborted")
        self.assertIsNone(old["nodes"][1]["cancellation_attempt"]["arguments_match"])
        declined = self.graph(self.data["declined"], expected=1)
        self.assertFalse(declined["conditions"])
        self.assertFalse(declined["nodes"][1]["admitted"])
        self.assertIn("no_wait_observed", declined["scope_gaps"])

    def test_graph_receipts_and_scope(self):
        raw = self.data["port"]
        actual = self.invoke(raw, port=True)
        self.assertEqual(actual, self.invoke(raw, port=True))
        self.assertTrue(actual.endswith(b"\n") and not actual.endswith(b"\r\n"))
        same = json.loads(self.invoke(raw, "--check-graph", pin(actual), port=True))
        self.assertTrue(same["matched"])
        self.assertEqual(same["graph_sha256"], pin(actual))
        changed = json.loads(self.invoke(raw, "--generation", "1", "--check-graph", pin(actual), port=True, expected=1))
        self.assertFalse(changed["matched"])
        self.assertEqual(changed["graph_scope"], same["graph_scope"])
        spaced = raw.replace(b"{", b"{ ", 1)
        self.assertNotEqual(self.graph(spaced, port=True)["graph_scope"], same["graph_scope"])
        self.invoke(spaced, port=True, digest=pin(raw), expected=2)
        partial = self.invoke(self.data["legacy"], expected=1)
        self.assertTrue(json.loads(self.invoke(self.data["legacy"], "--check-graph", pin(partial), expected=1))["matched"])

    def test_strict_options_and_output_aliases(self):
        raw = self.data["all"]
        for args in [("--timing",), ("--sha256", pin(raw)), ("--graph",), ("--max-lines", "3"),
                     ("--investigate",), ("--generation", "0"), ("--generation", "3"), ("--gen", "1"),
                     ("--generation", "1", "--generation", "2"), ("--check-graph", "G"*64),
                     ("--check-graph", pin(raw), "--check-graph", pin(raw))]:
            self.invoke(raw, *args, expected=2)
        self.invoke(raw, "--check-graph", pin(raw), graph=False, expected=2)
        self.invoke(self.data["port"], "--completion-port", port=True, expected=2)
        self.path.write_bytes(raw)
        alias = self.path.with_suffix(".alias")
        os.link(self.path, alias)
        try:
            for channel in ("stdout", "stderr"):
                for args in (["--graph"], ["--graph", "--help"], ["--graph", "--bad"]):
                    with alias.open("ab") as sink:
                        streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        streams[channel] = sink
                        p = subprocess.run([*CLI, self.path, "--sha256", pin(raw), *args], **streams, timeout=15)
                    self.assertEqual(p.returncode, 2)
                    self.assertEqual(self.path.read_bytes(), raw)
        finally:
            alias.unlink()


def main():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--exe", type=Path, required=True)
    exe = p.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="kn-io-graph-") as tmp:
        root = Path(tmp)
        dirs = [root/f"port-{n}" for n in (1, 2, 3)]
        for d in dirs:
            d.mkdir()
        every = ["--event-witness", "--wait-all"]
        Graph.path = root/"original.jsonl"
        Graph.data = dict(ordered=capture(exe, root/"any", ["--event-witness"], 8, [8, 1, 5, 3, 4, 7, 2, 6]),
                          all=capture(exe, root/"both", every, 2, [1, 2]),
                          mixed=capture(exe, root/"mixed", every, 2, [1]),
                          shared=capture(exe, root/"same", every, 2, [1], shared=True),
                          terminal=capture(exe, root/"result", ["--basic-change-witness", "--terminal-port"], 2, [2]),
                          port=PORT["changes"](exe, dirs),
                          race=BASE["completion_during_cancel"](exe, dirs[2], port=True),
                          legacy=BASE["command"]([exe, "--io-lifecycle", "50", dirs[2]]),
                          declined=BASE["command"]([exe, "--io-lifecycle", "--event-witness", "50", root/"absent"]))
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(Graph)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
