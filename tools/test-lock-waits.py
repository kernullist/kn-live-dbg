"""Live cooperative Windows lock calls and black-box checks of the saved journal reader."""
from contextlib import ExitStack
import copy
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", str(HERE/"measure-lock-waits.py")]
MODES = ("shared", "recursive", "cycle", "serial", "fan-in")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(rows):
    return b"".join((json.dumps(r, separators=(",", ":"))+"\n").encode("ascii") for r in rows)


def invoke(*args, expected=0):
    p = subprocess.run([*CLI, *map(str, args)], capture_output=True, timeout=50)
    if p.returncode != expected or (p.stdout if expected == 2 else p.stderr):
        raise AssertionError((args, p.returncode, p.stderr[-250:]))
    return p.stdout


def rows(raw):
    return list(map(json.loads, raw.splitlines()))


def operating(items, actor, action):
    return [r for r in items if r["kind"] == "call" and r["actor"] == actor and r["action"] == action]


def confirm_sample(test, sample, plan, op):
    obs = sample["observation"]
    fields = obs["thread_row"]["native_fields"]
    test.assertEqual(struct.unpack("<I", bytes.fromhex(fields["state_reason_le"])[:4])[0], 5)
    test.assertEqual(struct.unpack("<QQ", bytes.fromhex(fields["client_id_le"])), (plan["process"]["pid"], op["tid"]))
    test.assertEqual((obs["before"]["result"], obs["after"]["result"]), (258, 258))
    test.assertEqual(sample["call"], op["seq"])
    test.assertLess(int(op["begin_qpc"]), int(sample["begin_qpc"]))
    test.assertLess(int(sample["end_qpc"]), int(op["end_qpc"]))


class Locks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = tempfile.TemporaryDirectory(prefix="kn-shared-locks-")
        cls.addClassCleanup(folder.cleanup)
        cls.root = Path(folder.name)
        cls.raw, cls.views, cls.receipts = {}, {}, {}
        for mode in MODES:
            f = cls.root/(mode+".jsonl")
            receipt = json.loads(invoke("capture", "--scenario", mode, "--output", f))
            raw = f.read_bytes()
            if receipt["journal_sha256"] != sha(raw) or not receipt["cleanup_confirmed"]:
                raise AssertionError("journal not sealed after teardown")
            graph = invoke("replay", "--journal", f, "--sha256", sha(raw))
            if receipt["graph_sha256"] != sha(graph):
                raise AssertionError("replay changed after retirement")
            cls.raw[mode], cls.views[mode], cls.receipts[mode] = raw, json.loads(graph), receipt

    def replay(self, data, *opts, expected=0):
        raw = data if isinstance(data, bytes) else encode(data)
        path = self.root/"test.jsonl"
        path.write_bytes(raw)
        body = invoke("replay", "--journal", path, "--sha256", sha(raw), *opts, expected=expected)
        self.assertEqual(path.read_bytes(), raw)
        return json.loads(body) if body else None

    def test_live_sources_and_retirement(self):
        scopes = set()
        for mode in MODES:
            raw, g = self.raw[mode], self.views[mode]
            items = rows(raw)
            plan, ending = items[0], items[-1]
            self.assertEqual(g["status"], "evaluated")
            self.assertTrue(g["control_verified"] and g["cleanup_confirmed"])
            self.assertFalse(g["deadlock_established"] or g["deadlock_excluded"] or
                             g["continuous_scheduler_blocking_established"] or g["provider_authenticated"])
            self.assertEqual((ending["exclusive_try"], ending["mutex_try"], ending["mutex_release"], ending["mutex_close"]),
                             (1, 0, 1, 1))
            self.assertEqual([x["result"] for x in ending["retired"]], [0]*len(plan["actors"]))
            self.assertEqual(len({a["tid"] for a in plan["actors"]}), len(plan["actors"]))
            for a in plan["actors"]:
                b = a["binding"]
                self.assertEqual((plan["process"]["pid"], a["tid"], a["thread_created"]),
                                 (b["owner_pid"], b["thread_id"], b["thread_created"]))
            scopes.add(g["graph_scope"])
            index, offset = {}, 0
            for s, chunk in zip(g["source_records"], raw.splitlines(keepends=True), strict=True):
                self.assertEqual((offset, len(chunk), sha(chunk), sha(raw)),
                                 (s["byte_offset"], s["byte_length"], s["record_sha256"], s["source_sha256"]))
                offset += len(chunk)
                source = json.loads(chunk)
                self.assertEqual(s["line"], source["seq"]+1)
                self.assertNotIn(s["evidence_id"], index)
                index[s["evidence_id"]] = source

            def visit(obj):
                if isinstance(obj, list):
                    for entry in obj:
                        visit(entry)
                if not isinstance(obj, dict):
                    return
                if "json_pointers" in obj:
                    for pointer in obj["json_pointers"]:
                        target = index[obj["evidence_id"]]
                        for field in pointer.split("/")[1:]:
                            target = target[int(field)] if isinstance(target, list) else target[field]
                for v in obj.values():
                    visit(v)

            visit(g)
            nodes = {n["node_id"]: n for n in g["nodes"]}
            self.assertEqual(len(nodes), len(plan["actors"])+2)
            edges = {e["edge_id"]: e for e in g["edges"]}
            self.assertEqual(len(edges), len(g["edges"]))
            for edge in edges.values():
                refs = [index[r["evidence_id"]] for r in edge["evidence"]]
                if edge["relation"] == "owned_by":
                    self.assertEqual(nodes[edge["source_node"]]["kind"], edge["lock"])
                    self.assertEqual(nodes[edge["target_node"]]["actor"], edge["actor"])
                    operations = refs[1:]
                    depth = sum(-1 if op["action"] == "release" else 1 for op in operations[:-1])
                    self.assertEqual(edge["depth"], depth)
                    self.assertEqual(edge["valid_qpc"], [str(int(operations[-2]["end_qpc"])+1),
                                                         str(int(operations[-1]["begin_qpc"])-1)])
                    continue
                self.assertEqual(edge["relation"], "waits_for")
                self.assertEqual(nodes[edge["source_node"]]["actor"], edge["actor"])
                self.assertEqual(nodes[edge["target_node"]]["kind"], edge["lock"])
                attempt, wait = refs[1:3]
                self.assertEqual(attempt["result"], 258 if wait["mode"] == "mutex" else 0)
                self.assertEqual(attempt["instance"], wait["instance"])
                self.assertEqual(wait["instance"], plan["locks"][edge["lock"]])
                self.assertGreaterEqual(len(refs[3:]), 2)
                for s in refs[3:]:
                    confirm_sample(self, s, plan, wait)
                lo, hi = int(refs[3]["end_qpc"])+1, int(refs[-1]["begin_qpc"])-1
                self.assertEqual(edge["valid_qpc"], [str(lo), str(hi)])
                for oid in edge["blocking_owner_ids"]:
                    o = edges[oid]
                    self.assertNotEqual(o["actor"], edge["actor"])
                    self.assertEqual(o["source_node"], edge["target_node"])
                    self.assertNotEqual((o["mode"], edge["mode"]), ("shared", "shared"))
                    self.assertLessEqual(int(o["valid_qpc"][0]), lo)
                    self.assertGreaterEqual(int(o["valid_qpc"][1]), hi)
        self.assertEqual(len(scopes), 5)

    def test_two_compatible_readers_then_writer_and_reader(self):
        g, items = self.views["shared"], rows(self.raw["shared"])
        for actor in (0, 2):
            self.assertEqual(operating(items, actor, "try")[0]["result"], 1)
        attempts = [e for e in g["edges"] if e["relation"] == "waits_for"]
        self.assertEqual([(e["actor"], e["mode"], len(e["blocking_owner_ids"])) for e in attempts],
                         [(1, "exclusive", 2), (1, "exclusive", 1), (0, "shared", 1)])
        self.assertFalse(g["cycles"])

    def test_recursive_release_still_held(self):
        g, items = self.views["recursive"], rows(self.raw["recursive"])
        self.assertEqual([r["result"] for r in operating(items, 0, "try")], [0, 0])
        first, last = operating(items, 0, "release")
        waiter, = operating(items, 1, "wait")
        self.assertLess(int(waiter["begin_qpc"]), int(first["begin_qpc"]))
        self.assertGreaterEqual(int(waiter["end_qpc"]), int(last["begin_qpc"]))
        owners = [e for e in g["edges"] if e["relation"] == "owned_by" and e["actor"] == 0]
        self.assertEqual([o["depth"] for o in owners], [1, 2, 1])
        self.assertEqual(len(owners[-1]["evidence"]), 5)
        self.assertEqual([w["blocking_owner_ids"] for w in g["edges"] if w["relation"] == "waits_for"],
                         [[owners[1]["edge_id"]], [owners[2]["edge_id"]]])
        self.assertFalse(g["cycles"])

    def test_cycles_require_simultaneity(self):
        for name, expected in (("cycle", [[0, 1]]), ("fan-in", [[0, 1], [1, 2]]), ("serial", [])):
            items, g = rows(self.raw[name]), self.views[name]
            left, = operating(items, 0, "wait")
            writer, = operating(items, 1, "wait")
            self.assertEqual((left["result"], left["timeout_ms"]), (258, 2000))
            self.assertEqual(int(left["end_qpc"]) < int(writer["begin_qpc"]), name == "serial")
            self.assertEqual([c["actors"] for c in g["cycles"]], expected)
            edges = {e["edge_id"]: e for e in g["edges"]}
            for c in g["cycles"]:
                path = [edges[i] for i in c["edge_ids"]]
                self.assertEqual(len({p["source_node"] for p in path}), 4)
                self.assertEqual(c["classification"], "potential_wait_cycle")
                for a, b in zip(path, path[1:]+path[:1]):
                    self.assertEqual(a["target_node"], b["source_node"])
                lo = max(int(e["valid_qpc"][0]) for e in path)
                hi = min(int(e["valid_qpc"][1]) for e in path)
                self.assertTrue(lo < hi and hi-lo == int(c["lower_bound_ticks"]))
                self.assertEqual(c["valid_qpc"], [str(lo), str(hi)])

    def test_half_open_points_and_check_receipts(self):
        raw, g = self.raw["fan-in"], self.views["fan-in"]
        start = max(int(c["valid_qpc"][0]) for c in g["cycles"])
        stop = min(int(c["valid_qpc"][1]) for c in g["cycles"])
        inside = self.replay(raw, "--at-qpc", start)["point"]
        self.assertEqual(len(inside["active_edge_ids"]), 6)
        self.assertEqual(len(inside["cycle_ids"]), 2)
        self.assertLess(len(self.replay(raw, "--at-qpc", stop)["point"]["cycle_ids"]), 2)
        self.assertIn("point_outside_supported_intervals", self.replay(raw, "--at-qpc", 1, expected=1)["scope_gaps"])
        digest = self.receipts["fan-in"]["graph_sha256"]
        self.assertTrue(self.replay(raw, "--check-graph", digest)["matched"])
        self.assertFalse(self.replay(raw, "--at-qpc", start, "--check-graph", digest, expected=1)["matched"])

    def test_weak_sample_and_relabelled_control(self):
        data = rows(self.raw["cycle"])
        wait, = operating(data, 0, "wait")
        obs = [r["observation"] for r in data if r["kind"] == "sample" and r["call"] == wait["seq"]]
        for sample in obs[1:]:
            row = sample["thread_row"]
            row["thread_state"] = 1
            native = row["native_fields"]
            native["state_reason_le"] = "01000000"+native["state_reason_le"][8:]
        weakened = self.replay(data, expected=1)
        self.assertFalse(weakened["cycles"])
        self.assertIn("wait_interval_unqualified", weakened["scope_gaps"])
        for source, label, count in (("cycle", "serial", 1), ("serial", "cycle", 0)):
            altered = rows(self.raw[source])
            altered[0]["scenario"] = label
            g = self.replay(altered, expected=1)
            self.assertEqual(len(g["cycles"]), count)
            self.assertFalse(g["control_verified"])

    def test_unconfirmed_teardown_and_torn_tail(self):
        data = rows(self.raw["fan-in"])
        for cut in (encode(data[:-1]), encode(data[:-1])+b'{"kind":"en', encode(data[:1])):
            g = self.replay(cut, expected=1)
            self.assertFalse(g["cleanup_confirmed"] or g["edges"] or g["cycles"])
            self.assertIn("incomplete_journal", g["scope_gaps"])
        for key, value in (("mutex_try", 128), ("mutex_close", 0), ("exclusive_try", 0)):
            bad = copy.deepcopy(data)
            bad[-1][key] = value
            g = self.replay(bad, expected=1)
            self.assertIn("cleanup_unconfirmed", g["scope_gaps"])
            self.assertFalse(g["edges"])
        data[-1]["retired"][1]["result"] = 258
        self.assertFalse(self.replay(data, expected=1)["edges"])

    def test_native_field_and_identity_disagreements(self):
        for issue in ("thread", "instance", "run", "busy", "clock", "state", "duplicate", "self", "type", "mode"):
            with self.subTest(issue=issue):
                data = rows(self.raw["recursive"])
                attempt, = operating(data, 1, "try")
                a, b = data[0]["actors"]
                if issue == "thread":
                    a["thread_created"] = str(int(a["thread_created"])+1)
                elif issue == "instance":
                    attempt["instance"] = str(int(attempt["instance"])+1)
                elif issue == "run":
                    attempt["run"] = "0"*32
                elif issue == "busy":
                    attempt["result"] = 0
                elif issue == "clock":
                    attempt["begin_qpc"] = str(int(attempt["end_qpc"])+1)
                elif issue == "state":
                    native = next(r["observation"]["thread_row"] for r in data if r["kind"] == "sample")
                    native["thread_state"] ^= 1
                elif issue == "duplicate":
                    b.update(a)
                elif issue == "self":
                    operating(data, 0, "try")[1]["result"] = 258
                elif issue == "type":
                    attempt["actor"] = True
                else:
                    attempt["mode"] = "shared"
                self.replay(data, expected=2)

    def test_aliases_pins_and_grammar(self):
        raw = self.raw["cycle"]
        path, alias = self.root/"cycle.jsonl", self.root/"alias"
        os.link(path, alias)
        args = ["replay", "--journal", path, "--sha256", sha(raw)]
        for channel in ("stdout", "stderr"):
            for extra in ([], ["--help"], ["--invalid"]):
                with alias.open("ab") as sink:
                    streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    streams[channel] = sink
                    p = subprocess.run([*CLI, *args, *extra], **streams, timeout=15)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(path.read_bytes(), raw)
        invoke("capture", "--scenario", "shared", "--output", alias, expected=2)
        invoke("replay", "--journal", path, "--sha256", "0"*64, expected=2)
        for bad in (["--sha256", sha(raw)], ["--journal", path], ["--at-qpc", "01"], ["--at-qpc", "0"],
                    ["--at-qpc", "4", "--at-qpc", "5"], ["--at-qpc", 1 << 63], ["--check-graph", "g"*64],
                    ["--check-graph", sha(raw), "--check-graph", sha(raw)], ["--at", 1]):
            invoke(*args, *bad, expected=2)
        self.assertEqual(path.read_bytes(), raw)
        self.replay(raw.replace(b'{"kind":', b'{"kind":"plan","kind":', 1), expected=2)
        self.replay(raw+b"x", expected=2)
        self.replay(b"x"*(512*1024+1), expected=2)

    def test_child_failure_and_stale_transcript(self):
        record = runpy.run_path(CLI[-1])["record"]
        target = self.root/"not-published.jsonl"
        args = type("Request", (), dict(scenario="shared", output=target))
        children = []

        class Deadline(subprocess.Popen):
            def communicate(self, input=None, timeout=None):
                self.deadline = timeout
                return super().communicate(input, timeout=0.2)

        launch = subprocess.Popen
        for failure in ("timed_out", "stale"):
            def substitute(command, **kwargs):
                if failure == "timed_out":
                    child = Deadline([*command[:3], "-c", "import threading; threading.Event().wait(15)"], **kwargs)
                else:
                    child = launch([*command[:3], "-c", "import sys; sys.stdout.buffer.write(open(sys.argv[1], 'rb').read())",
                                    self.root/"shared.jsonl"], **kwargs)
                children.append(child)
                return child

            with patch.object(subprocess, "Popen", substitute), ExitStack() as stack:
                if failure == "timed_out":
                    with self.assertRaises(subprocess.TimeoutExpired):
                        record(stack, args)
                    self.assertEqual(children[-1].deadline, 35)
                else:
                    with self.assertRaisesRegex(ValueError, "child identity changed"):
                        record(stack, args)
            self.assertIsNotNone(children[-1].poll())
            self.assertFalse(target.exists())

    def test_destination_created_during_capture(self):
        record = runpy.run_path(CLI[-1])["record"]
        publish = record.__globals__["publish_new"]
        target = self.root/"competing.jsonl"
        args = type("Request", (), dict(scenario="shared", output=target))

        def compete(path, write):
            with path.open("xb") as f:
                f.write(b"other writer")
            return publish(path, write)

        with patch.dict(record.__globals__, publish_new=compete), ExitStack() as stack:
            with self.assertRaises(FileExistsError):
                record(stack, args)
        self.assertEqual(target.read_bytes(), b"other writer")
        self.assertFalse(list(target.parent.glob(".knbench-*")))

    def test_private_record_disclosure(self):
        inspect = runpy.run_path(str(HERE/"validate-public-content.py"))["inspect"]
        for mode in MODES:
            g = self.views[mode]
            parts = [self.receipts[mode], g, *rows(self.raw[mode]), *g["edges"], *g["cycles"], *g["attempts"],
                     *g["source_records"], *g["nodes"]]
            for value in parts:
                self.assertTrue(inspect("renamed.txt", encode([value])), list(value))


class ManagedState(unittest.TestCase):
    def test_windows_samples_between_native_observations(self):
        import secrets
        from concurrent.futures import ThreadPoolExecutor

        sys.path.insert(0, str(HERE))
        self.addCleanup(sys.path.remove, str(HERE))
        from lock_wait_capture import Recording
        sample = runpy.run_path(str(HERE/"test-io-thread-waits.py"))["managed_samples"]

        class Instrumented(Recording):
            def independent(self, actor):
                plan = self.rows[0]
                identity = dict(plan["process"], **plan["actors"][actor.index])
                return sample(oracle, identity)

            def observe(self, *actors):
                super().observe(*actors)
                lo = int(self.api.tick())
                views = list(pool.map(self.independent, actors))
                hi = int(self.api.tick())
                for actor, samples in zip(actors, views, strict=True):
                    brackets.append((actor.current["seq"]+1, actor.index, lo, hi, samples))
                super().observe(*actors)

        total = 0
        with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(max_workers=3) as pool:
            oracle = Path(folder)/"WaitStateOracle.exe"
            compiler = Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
            subprocess.run([compiler, "/nologo", "/target:exe", "/platform:x64", "/out:"+str(oracle),
                            HERE/"io-wait-state-oracle.cs"], check=True, timeout=30)
            for name, expected in zip(MODES, (3, 2, 4, 3, 5), strict=True):
                brackets = []
                with ExitStack() as stack:
                    raw = Instrumented(secrets.token_hex(16), name, stack).complete()
                path = Path(folder)/(name+".jsonl")
                path.write_bytes(raw)
                graph = json.loads(invoke("replay", "--journal", path, "--sha256", sha(raw)))
                self.assertEqual(len(brackets), expected)
                for line, actor, lo, hi, readings in brackets:
                    matches = [e for e in graph["edges"] if e["relation"] == "waits_for" and e["actor"] == actor and
                               e["wait_line"] == line and int(e["valid_qpc"][0]) <= lo <= hi < int(e["valid_qpc"][1])]
                    self.assertEqual(len(matches), 1)
                    self.assertEqual([v["managed_thread_state"] for v in readings], [5]*5)
                    for v in readings:
                        self.assertEqual((v["pid"], v["process_created"]), (graph["process"]["pid"], graph["process"]["process_created"]))
                        thread = next(n for n in graph["nodes"] if n["node_id"] == matches[0]["source_node"])
                        self.assertEqual((v["tid"], v["thread_created"]), (thread["tid"], thread["thread_created"]))
                    total += len(readings)
        self.assertEqual(total, 85)
        print("Independent .NET Waiting observations", total)


if __name__ == "__main__":
    # The ordinary CLI suite also works without the Framework compiler.
    if sys.argv[1:] == ["--managed"]:
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(ManagedState)
        raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
    unittest.main(verbosity=2, defaultTest="Locks")
