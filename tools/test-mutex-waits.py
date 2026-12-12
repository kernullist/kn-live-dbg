"""Check live mutex handles, independent call brackets and replay after the participants exit."""
import argparse
import base64
from contextlib import ExitStack
import copy
import hashlib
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
MEASURE, REPLAY = HERE / "measure-mutex-waits.py", HERE / "replay-wait-chain.py"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def decode(record):
    raw = base64.b64decode(record["base64"], validate=True)
    assert len(raw) == record["byte_count"] and sha(raw) == record["original_sha256"] == record["retained_sha256"]
    return raw


def encoded(obj):
    return (json.dumps(obj, separators=(",", ":")) + "\n").encode()


def retain(raw):
    return dict(byte_count=len(raw), original_sha256=sha(raw), retained_sha256=sha(raw), base64=base64.b64encode(raw).decode())


def command(args, expected=0):
    p = subprocess.run(list(map(str, args)), capture_output=True, timeout=35)
    if p.returncode != expected or (expected == 2 and p.stdout):
        raise AssertionError((expected, p.returncode, p.stderr[-500:]))
    return p.stdout


def measure(*args, expected=0):
    return command([sys.executable, "-I", "-B", MEASURE, *args], expected)


def transcript(actor):
    return [json.loads(line) for line in decode(actor["stdout"]).splitlines()]


def oracle(wct, journal):
    """Intersect only original native observations within one pair of call and ownership records."""
    actors = [transcript(a) for a in journal["actors"]]
    expected = []
    for i, rows in enumerate(actors):
        peer_rows = actors[1-i]
        owner = next(r for r in peer_rows if r["event"] == "acquire")
        released = next((r["begin"] for r in peer_rows if r["event"] == "release" and r["object"] == 1-i),
                        peer_rows[-1]["qpc"])
        root, peer = rows[0]["root"], peer_rows[0]["root"]
        assert rows[0]["same_objects"] == [True, True]
        name = bytes.fromhex(journal["objects"][1-i]["native_name"]["utf16le"]).decode("utf-16-le")
        calls = {}
        for start in (r for r in rows if r["event"] == "wait_begin"):
            stop = next(r for r in rows if r["event"] == "wait_end" and r["attempt"] == start["attempt"])
            points = []
            for raw in wct["rounds"]:
                v = raw["views"][i]
                q = v["receipt"]["query"]
                if not q or not q["ok"] or len(q["nodes"]) != 3:
                    continue
                a, obj, b = q["nodes"]
                if ([n["type"] for n in (a, obj, b)] != [8, 3, 8] or obj["status"] != 6 or a["status"] != 3 or
                        (a["pid"], a["tid"], b["pid"], b["tid"]) != (root["pid"], root["tid"], peer["pid"], peer["tid"])):
                    continue
                (m,) = v["mutex_names"]
                suffix = f"\\BaseNamedObjects\\KnLiveDbg-Mutex-{wct['witness_id']}-{1-i}"
                canonical = f"\\Sessions\\{wct['session_id']}" + suffix if m["comparison"] == "session_name" else suffix
                assert m["slot"] == 1-i and canonical == name and bytes.fromhex(m["name_utf16le"]).decode("utf-16-le") == name
                x, y = int(v["timing"]["begin"]), int(v["timing"]["end"])
                if max(int(start["qpc"]), int(owner["end"])) + 1 < x and y + 1 < min(int(stop["qpc"]), int(released)):
                    points.append((x, y))
            if len(points) >= 2:
                calls[start["attempt"]] = (points[0][1]+1, points[-1][0]-1)
        expected.append(calls)
    spans = []
    for i, (start, end) in expected[0].items():
        for j, (other_start, other_end) in expected[1].items():
            a, b = max(start, other_start), min(end, other_end)
            if a < b:
                spans.append(([i, j], [str(a), str(b)]))
    return spans


class MutexWaits(unittest.TestCase):
    def capture(self, mode):
        return self.folder / (mode + ".json")

    def sources(self, mode="reciprocal"):
        package = json.loads(self.capture(mode).read_bytes())
        return decode(package["wct"]), json.loads(decode(package["journal"]))

    def replay(self, mode, expected=0):
        path = self.capture(mode)
        return json.loads(measure("replay", "--capture", path, "--sha256", sha(path.read_bytes()), expected=expected))

    def compare(self, wct, journal, code=0, *, graph=False):
        raw = wct if type(wct) is bytes else encoded(wct)
        journal["wct_sha256"] = sha(raw)
        with tempfile.TemporaryDirectory() as tmp:
            native, participant = Path(tmp)/"wct", Path(tmp)/"journal"
            native.write_bytes(raw)
            participant.write_bytes(encoded(journal))
            out = measure("compare", "--wct", native, "--wct-sha256", sha(raw), "--journal", participant,
                          "--journal-sha256", sha(participant.read_bytes()), *(["--graph"] if graph else []), expected=code)
        return json.loads(out) if code != 2 else None

    def test_live_intersections_and_real_outcomes(self):
        for mode, outcomes, count in (
                ("one-way", [["acquired"], []], 0), ("reciprocal", [["acquired"], ["timed_out"]], 1),
                ("serial", [["timed_out"], ["acquired"]], 0),
                ("retry", [["timed_out", "acquired"], ["timed_out"]], 2),
                ("abandoned", [["abandoned_acquired"], []], 0)):
            with self.subTest(mode=mode):
                raw, journal = self.sources(mode)
                report = self.replay(mode)
                self.assertEqual(report["status"], "evaluated")
                actual = [(r["attempts"], r["qpc"]) for r in report["intersections"]]
                self.assertEqual(actual, oracle(json.loads(raw), journal))
                self.assertEqual(len(actual), count)
                for interval in report["intersections"]:
                    for witness in interval["evidence"]:
                        slot = witness["actor"]
                        a, b = journal["actors"][slot], journal["actors"][1-slot]
                        self.assertEqual((witness["actor_sha256"], witness["owner_sha256"]),
                                         (a["stdout"]["original_sha256"], b["stdout"]["original_sha256"]))
                        self.assertEqual([transcript(a)[n-1]["event"] for n in witness["wait_lines"]], ["wait_begin", "wait_end"])
                        for pointer in witness["wct_names"]:
                            value = json.loads(raw)
                            for part in pointer.split("/")[1:]:
                                value = value[int(part)] if type(value) is list else value[part]
                            self.assertEqual(value["slot"], 1-slot)
                self.assertEqual([[c["outcome"] for c in a["waits"]] for a in report["actors"]], outcomes)
                self.assertTrue(all(c["sightings"] for a in report["actors"] for c in a["waits"]))
                self.assertFalse(report["continuous_scheduler_blocking_established"] or report["deadlock_established"])
                if mode == "retry":
                    self.assertLess(int(actual[0][1][1]), int(actual[1][1][0]))
                if mode == "abandoned":
                    self.assertEqual(report["actors"][1]["owner"]["end"], "still_owned_at_last_actor_marker")

    def test_retirement_and_interruption(self):
        import ctypes as ct
        from ctypes import wintypes as w
        wct = runpy.run_path(str(HERE / "test-wait-chain.py"))
        op = wct["api"]("OpenProcess", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
        report = self.replay("interrupted", 1)
        self.assertIn("participant_incomplete", report["scope_gaps"])
        self.assertFalse(report["actors"][1]["complete"] or report["intersections"])
        self.assertEqual(report["actors"][0]["waits"][0]["outcome"], "abandoned_acquired")
        self.assertEqual(report["actors"][1]["waits"][0]["outcome"], "unobserved")
        for mode in ("one-way", "reciprocal", "retry", "abandoned", "interrupted", "serial"):
            _, j = self.sources(mode)
            for row in [j["collector"], *j["actors"]]:
                ident = row["process"]
                handle = op(0x101000, False, ident["pid"])
                if not handle:
                    self.assertEqual(ct.get_last_error(), 87)
                    continue
                try:
                    stamps = [w.FILETIME() for _ in range(4)]
                    self.assertTrue(wct["times"][0](handle, *(ct.byref(s) for s in stamps)))
                    actual = stamps[0].dwLowDateTime | stamps[0].dwHighDateTime << 32
                    self.assertTrue(str(actual) != ident["process_created"] or wct["wait"](handle, 0) == 0)
                finally:
                    wct["close"](handle)

    def test_separate_originals_and_normal_wct_entry(self):
        path = self.capture("reciprocal")
        pin = sha(path.read_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            files = {}
            for part in ("journal", "wct"):
                out = Path(tmp) / part
                receipt = json.loads(measure("extract", "--source", part, "--capture", path, "--sha256", pin, "--output", out))
                data = out.read_bytes()
                self.assertEqual(data, decode(json.loads(path.read_bytes())[part]))
                self.assertEqual(receipt["source_sha256"], sha(data))
                files[part] = (out, sha(data))
            wct, wp = files["wct"]
            journal, jp = files["journal"]
            direct = measure("compare", "--wct", wct, "--wct-sha256", wp, "--journal", journal, "--journal-sha256", jp)
            self.assertEqual(direct, measure("replay", "--capture", path, "--sha256", pin))
            args = [sys.executable, "-I", "-B", REPLAY, wct, "--sha256", wp]
            self.assertEqual(json.loads(command(args))["schema"], "kn.wait_process_series_assessment.v2")
            self.assertEqual(json.loads(command([*args, "--investigate"]))["policy"], "kn.wait_process_claim_policy.v1")
            self.assertFalse(json.loads(command([*args, "--diagnose"]))["deadlock_established"])
            other, _ = self.sources("one-way")
            wct.write_bytes(other)
            measure("compare", "--wct", wct, "--wct-sha256", sha(other), "--journal", journal, "--journal-sha256", jp, expected=2)

    def test_scope_conflicts_and_missing_witnesses(self):
        raw, source = self.sources()
        for case in ("boot", "run", "process", "thread", "frequency", "no_boot", "no_alias", "no_object", "collector_clock",
                     "no_collector_generation", "failed_release"):
            with self.subTest(case=case):
                wct, j = json.loads(raw), copy.deepcopy(source)
                transcript0 = transcript(j["actors"][0])
                if case == "boot":
                    j["boot_id"] = "e" * 32
                elif case == "run":
                    wct["witness_id"] = "e" * 32
                elif case == "process":
                    j["collector"]["process"]["process_created"] = "1"
                elif case == "thread":
                    transcript0[0]["root"]["thread_created"] = "1"
                elif case == "frequency":
                    transcript0[0]["qpc_hz"] = "1"
                elif case == "no_boot":
                    wct["boot_id"] = None
                elif case == "no_alias":
                    transcript0[0]["same_objects"][1] = False
                elif case == "no_object":
                    j["objects"][0]["native_name"] = dict(ntstatus=0xc0000004, utf16le=None)
                elif case == "collector_clock":
                    wct["qpc_hz"] = None
                elif case == "no_collector_generation":
                    wct["collector"]["created"] = None
                else:
                    i = next(n for n, r in enumerate(transcript0) if r["event"] == "release")
                    failed = dict(transcript0[i], ok=False, error=288, end=transcript0[i]["begin"])
                    transcript0.insert(i, failed)
                j["actors"][0]["stdout"] = retain(b"".join(map(encoded, transcript0)))
                code = 1 if case in ("no_boot", "no_alias", "no_object", "collector_clock", "no_collector_generation", "failed_release") else 2
                r = self.compare(wct, j, code)
                if code == 1:
                    self.assertTrue(r["scope_gaps"])
                    self.assertFalse(r["intersections"])

    def test_object_selection_and_call_boundaries(self):
        raw, original = self.sources()
        for case in ("other_name", "other_slot", "other_namespace", "one_sighting", "missing_clock", "outside_wait"):
            with self.subTest(case=case):
                wct, j = json.loads(raw), copy.deepcopy(original)
                matches = 0
                if case == "other_namespace":
                    info = j["objects"][1]["native_name"]
                    info["utf16le"] = ("another namespace" + bytes.fromhex(info["utf16le"]).decode("utf-16-le")).encode("utf-16-le").hex()
                for row in wct["rounds"]:
                    v = row["views"][0]
                    if not v["mutex_names"]:
                        continue
                    m = v["mutex_names"][0]
                    matches += 1
                    if case == "other_name" or (case == "one_sighting" and matches > 1):
                        m.update(slot=None, comparison="different_name", name_utf16le=None)
                    elif case == "other_slot":
                        m["slot"] = 0
                        m["name_utf16le"] = j["objects"][0]["native_name"]["utf16le"]
                    elif case == "missing_clock":
                        v["timing"]["end"] = None
                if case == "outside_wait":
                    rows = transcript(j["actors"][0])
                    end = next(v for v in rows if v["event"] == "wait_end")["qpc"]
                    next(v for v in rows if v["event"] == "wait_begin")["qpc"] = end
                    j["actors"][0]["stdout"] = retain(b"".join(map(encoded, rows)))
                r = self.compare(wct, j)
                self.assertFalse(r["intersections"])
                if case in ("other_name", "other_slot", "other_namespace"):
                    self.assertTrue(r["unmatched_mutex_observations"])

        wct = json.loads(raw)
        m = next(v["mutex_names"][0] for row in wct["rounds"] for v in row["views"] if v["mutex_names"])
        m["name_utf16le"] += "0000"
        self.compare(wct, original, 2)

    def test_partial_transcript_preserves_preceding_closed_attempt(self):
        raw, journal = self.sources("retry")
        actor = journal["actors"][0]
        rows = transcript(actor)
        i = next(i for i, r in enumerate(rows) if r["event"] == "wait_begin" and r["attempt"] == 2)
        actor.update(stdout=retain(b"".join(map(encoded, rows[:i+1]))), terminated_by_coordinator=True, exit_code=1)
        r = self.compare(raw, journal, 1)
        self.assertEqual([v["attempts"] for v in r["intersections"]], [[1, 1]])
        self.assertEqual(r["actors"][0]["waits"][1]["outcome"], "unobserved")
        self.assertFalse(r["actors"][0]["waits"][1]["sightings"])
        graph = self.compare(raw, journal, 1, graph=True)
        self.assertEqual([c["attempts"] for c in graph["cycles"]], [[1, 1]])
        self.assertIsNone(graph["calls"][0][1]["wait_edge_id"])
        self.assertEqual(graph["attempt_pairs"][1]["relation"], "unresolved")

    def test_owner_and_return_contradictions(self):
        raw, original = self.sources()
        for case in ("release_after_acquire", "return_of_other_attempt", "truncated_success", "double_return"):
            with self.subTest(case=case):
                j = copy.deepcopy(original)
                a, b = [transcript(v) for v in j["actors"]]
                returned = next(r for r in a if r["event"] == "wait_end")
                if case == "release_after_acquire":
                    released = next(r for r in b if r["event"] == "release")
                    released["begin"] = released["end"] = str(int(returned["qpc"])+50)
                    b[-1]["qpc"] = str(int(released["end"])+1)
                elif case == "return_of_other_attempt":
                    returned["attempt"] += 1
                elif case == "truncated_success":
                    a.pop()
                else:
                    a.insert(a.index(returned)+1, returned)
                for entry, rows in zip(j["actors"], (a,b)):
                    entry["stdout"] = retain(b"".join(map(encoded, rows)))
                self.compare(raw, j, 2)

    def test_same_owner_of_a_different_live_mutex(self):
        import ctypes as ct
        other = runpy.run_path(str(HERE/"test-wait-processes.py"))
        win = other["WCT"]
        run = secrets.token_hex(16)
        base = f"Local\\KnLiveDbg-Mutex-{run}-"
        with ExitStack() as stack:
            for suffix in ("1", "decoy"):
                h = win["mutex"](None, True, base+suffix)
                self.assertTrue(h and ct.get_last_error() != 183)
                stack.callback(win["close"], h)
                if suffix == "decoy":
                    decoy = h
                else:
                    registered = h
            a = stack.enter_context(other["start_actor"]())
            a.command("mutex", base+"decoy", 12000)
            self.assertEqual(a.read(), dict(initial=258))
            import threading
            peer = [os.getpid(), win["creation"](False), threading.get_native_id(), win["creation"](True)]
            args = [self.exe, "--wait-chain", *a.identity, "--corroborate-process", *peer, 4, 80, "--witness-id", run]
            for before_release in (True, False):
                if not before_release:
                    self.assertTrue(win["release"](registered))
                wct = json.loads(command(args))
                observed = 0
                for row in wct["rounds"]:
                    v = row["views"][0]
                    if not v["mutex_names"]:
                        continue
                    self.assertEqual(v["receipt"]["query"]["nodes"][-1]["tid"], peer[2])
                    self.assertEqual(v["mutex_names"], [dict(node=1, slot=None, comparison="different_name", name_utf16le=None)])
                    observed += 1
                self.assertGreaterEqual(observed, 2)
            self.assertTrue(win["release"](decoy))
            self.assertEqual(a.read(), dict(result=0))
            a.finish()

    def test_separately_recorded_wait_after_a_third_owner_acquires(self):
        # The selected owner releases normally. A different thread then abandons the very same object.
        import ctypes as ct
        import threading
        sys.path.insert(0, str(HERE))
        import mutex_wait_capture as live
        api, files = live.Windows(), live.WindowsFiles()
        run = secrets.token_hex(16)
        with ExitStack() as stack:
            objects, handles, actors = [], [], []
            for i in range(2):
                ct.set_last_error(0)
                h = api.create(None, False, live.object_name(run, i))
                status = ct.get_last_error()
                self.assertTrue(h and status != 183)
                stack.callback(api.close, h)
                objects.append(dict(slot=i, held_from=api.tick(), create_error=status, native_name=api.object_name(h)))
                os.set_handle_inheritable(h, True)
                handles.append(h)
            python = sys._base_executable if sys.prefix != sys.base_prefix else sys.executable
            for i in range(2):
                actor, err = stack.enter_context(live.launched([python, "-I", "-B", MEASURE, "--actor", run, i, *handles],
                                                               live.ACTOR_LIMIT, handles))
                root = json.loads(actor.line())["root"]
                self.assertEqual(json.loads(actor.line())["result"], 0)
                process = files.process_identity(actor.proc.pid, process_handle=actor.proc._handle)
                self.assertEqual((root["pid"], root["process_created"]), (process["pid"], process["process_created"]))
                actors.append((actor, err, root, process))
            for h in handles:
                os.set_handle_inheritable(h, False)
            (a, ae, left, ap), (b, be, right, bp) = actors
            b.command("release")
            br = b.finish(be, live.ACTOR_LIMIT)
            owned, finish, outcomes = threading.Event(), threading.Event(), []
            def third_owner():
                outcomes.append(api.wait(handles[1], 1500))
                owned.set()
                finish.wait(timeout=12)
                # Thread termination abandons its mutex.
            third = threading.Thread(target=third_owner)
            third.start()
            stack.callback(third.join)
            stack.callback(finish.set)
            self.assertTrue(owned.wait(3))
            self.assertEqual(outcomes, [0])
            a.command(8500)
            self.assertEqual(json.loads(a.line())["event"], "wait_begin")
            def target(r):
                return [r[k] for k in ("pid", "process_created", "tid", "thread_created")]
            image = stack.enter_context(files.hold(self.exe))
            begin = api.tick()
            reader, err = stack.enter_context(live.launched([self.exe, "--wait-chain", *target(left), "--corroborate-process",
                                         *target(right), 3, 80, "--witness-id", run], live.SERIES_LIMIT))
            identity = files.process_identity(reader.proc.pid, process_handle=reader.proc._handle)
            binding = files.image_binding(reader.proc.pid, image, process_handle=reader.proc._handle)
            record = reader.finish(err, live.SERIES_LIMIT)
            record.update(process=identity, exe_sha256=sha(image.read()), image_binding=binding, begin=begin, end=api.tick(), control="completed")
            raw = decode(record.pop("stdout"))
            self.assertTrue(any(v["mutex_names"] and v["receipt"]["query"]["nodes"][-1].get("tid") == third.native_id and
                                v["mutex_names"][0]["slot"] == 1 for r in json.loads(raw)["rounds"] for v in r["views"][:1]))
            finish.set()
            third.join(timeout=4)
            a.command("release")
            ar = a.finish(ae, live.ACTOR_LIMIT)
            ar.update(process=ap, terminated_by_coordinator=False)
            br.update(process=bp, terminated_by_coordinator=False)
            journal = dict(schema="kn.mutex_lifetimes.v1", scenario="cooperative", witness_id=run, boot_id=api.boot(),
                           qpc_hz=api.tick(hz=True), held_until=api.tick(), objects=objects, actors=[ar, br], collector=record)
            report = self.compare(raw, journal)
            self.assertEqual(report["actors"][0]["waits"][0]["outcome"], "abandoned_acquired")
            self.assertEqual(report["actors"][1]["owner"]["end"], "explicit_release")
            self.assertFalse(report["actors"][0]["waits"][0]["sightings"] or report["intersections"] or
                             report["previous_owner_at_wait_return_established"])
            graph = self.compare(raw, journal, 1, graph=True)
            self.assertIsNone(graph["calls"][0][0]["wait_edge_id"])
            self.assertFalse(graph["cycles"] or graph["previous_owner_at_wait_return_established"])
            self.assertIn("foreign_thread_outside_selected_pair", [v["reason"] for v in report["unqualified_wct_views"]])

    def graph(self, mode, *flags, code=0):
        path = self.capture(mode)
        raw = path.read_bytes()
        out = measure("replay", "--capture", path, "--sha256", sha(raw), "--graph", *flags, expected=code)
        self.assertEqual(raw, path.read_bytes())
        if code == 2:
            return
        self.assertLessEqual(len(out), 512 << 10)
        self.assertEqual(out, encoded(json.loads(out)))
        return json.loads(out)

    def graph_evidence(self, graph, wct, journal):
        content = {"wct": wct, "journal": encoded(journal)}
        sources = {}
        for row in graph["source_records"]:
            if row["source"] == "actor_stdout":
                source = decode(journal["actors"][row["actor"]]["stdout"])
            else:
                source = content[row["source"]]
            self.assertEqual(sha(source), row["source_sha256"])
            start, length = row["byte_offset"], row["byte_length"]
            data = source[start:start+length]
            self.assertEqual((len(data), sha(data)), (length, row["record_sha256"]))
            if row["source"] == "actor_stdout":
                self.assertEqual(data, source.splitlines(keepends=True)[row["line"]-1])
            self.assertNotIn(row["evidence_id"], sources)
            sources[row["evidence_id"]] = json.loads(data)
        for item in graph["nodes"] + graph["edges"] + graph["calls"][0] + graph["calls"][1]:
            self.assertTrue(item["evidence"])
            for ref in item["evidence"]:
                self.assertTrue(ref["json_pointers"])
                for path in ref["json_pointers"]:
                    row = sources[ref["evidence_id"]]
                    for part in path.split("/")[1:]:
                        row = row[int(part)] if type(row) is list else row[part]
        nodes = {n["node_id"]: n for n in graph["nodes"]}
        self.assertEqual(len(nodes), 4)
        edges = {e["edge_id"]: e for e in graph["edges"]}
        self.assertEqual(len(edges), len(graph["edges"]))
        for edge in edges.values():
            actor = edge["actor"]
            index = edge["object_slot"]
            first, second = (nodes[edge[k]] for k in ("source_node", "target_node"))
            waiting = edge["relation"] == "waits_for"
            thread, obj = (first, second) if waiting else (second, first)
            rows = transcript(journal["actors"][actor])
            self.assertEqual(thread["generation"], rows[0]["root"])
            self.assertEqual(obj["object_slot"], index)
            lo, hi = map(int, edge["valid_qpc"])
            self.assertLess(int(journal["objects"][index]["held_from"]), lo)
            self.assertLess(lo, hi)
            self.assertLess(hi, int(journal["held_until"]))
            if waiting:
                start = next(r for r in rows if r["event"] == "wait_begin" and r["attempt"] == edge["attempt"])
                stop = next(r for r in rows if r["event"] == "wait_end" and r["attempt"] == edge["attempt"])
                self.assertEqual(edge["timeout_ms"], start["timeout_ms"])
                self.assertLess(int(start["qpc"]), lo)
                self.assertLess(hi, int(stop["qpc"]))
                self.assertEqual((lo, hi), (int(edge["evidence"][-2]["query_qpc"][1])+1,
                                             int(edge["evidence"][-1]["query_qpc"][0])-1))
            else:
                self.assertEqual(edge["relation"], "owned_by")
                start = rows[1] if actor == index else next(
                    r for r in rows if r["event"] == "wait_end" and r["attempt"] == edge["attempt"])
                self.assertEqual(lo, int(start["end" if actor == index else "qpc"])+1)
                released = next((r["begin"] for r in rows if r["event"] == "release" and r["object"] == index),
                                rows[-1].get("qpc"))
                self.assertEqual(hi, int(released)-1)
        for cycle in graph["cycles"]:
            path = [edges[eid] for eid in cycle["edge_ids"]]
            self.assertEqual(cycle["classification"], "potential_wait_cycle")
            self.assertEqual([e["relation"] for e in path], ["waits_for", "owned_by"]*2)
            self.assertEqual(len({e["source_node"] for e in path}), 4)
            self.assertEqual([e["target_node"] for e in path], [e["source_node"] for e in path[1:]+path[:1]])
            lo, hi = max(int(e["valid_qpc"][0]) for e in path), min(int(e["valid_qpc"][1]) for e in path)
            self.assertEqual(cycle["valid_qpc"], [str(lo), str(hi)])
            self.assertEqual(int(cycle["lower_bound_ticks"]), hi-lo)

    def test_graph_cycle_lifetimes_and_evidence(self):
        seen = set()
        for mode in ("reciprocal", "serial", "retry", "one-way", "abandoned", "interrupted"):
            with self.subTest(mode=mode):
                raw, journal = self.sources(mode)
                code = int(mode == "interrupted")
                graph = self.graph(mode, code=code)
                self.assertEqual(graph, self.compare(raw, journal, code, graph=True))
                self.assertFalse(graph["deadlock_established"] or graph["deadlock_excluded"] or
                                 graph["continuous_scheduler_blocking_established"])
                self.graph_evidence(graph, raw, journal)
                ids = {n["node_id"] for n in graph["nodes"]}
                self.assertFalse(seen & ids)
                seen.update(ids)
                if mode != "interrupted":
                    spans = oracle(json.loads(raw), journal)
                    self.assertEqual([(c["attempts"], c["valid_qpc"]) for c in graph["cycles"]], spans)
                else:
                    self.assertFalse(graph["cycles"])
                    self.assertEqual(graph["attempt_pairs"][0]["relation"], "unresolved")
                if mode == "abandoned":
                    self.assertFalse(graph["previous_owner_at_wait_return_established"])
                    self.assertTrue(any(e.get("acquisition") == "abandoned_acquired" for e in graph["edges"]))

    def test_serial_control_and_retry_point_queries(self):
        serial = self.graph("serial")
        self.assertEqual([p["relation"] for p in serial["attempt_pairs"]], ["left_returned_before_right_begin"])
        self.assertFalse(serial["cycles"])
        self.assertEqual(len([e for e in serial["edges"] if e["relation"] == "waits_for"]), 2)
        self.assertLess(int(serial["calls"][0][0]["return_qpc"])+1, int(serial["calls"][1][0]["begin_qpc"])-1)
        self.assertTrue(all(len(s["active_edge_ids"]) < 4 for s in serial["intervals"]))
        retry = self.graph("retry")
        self.assertEqual([c["attempts"] for c in retry["cycles"]], [[1, 1], [2, 1]])
        self.assertLess(int(retry["cycles"][0]["valid_qpc"][1]), int(retry["cycles"][1]["valid_qpc"][0]))
        for item in retry["cycles"]:
            start, stop = item["valid_qpc"]
            for qpc in (start, str(int(stop)-1)):
                point = self.graph("retry", "--at-qpc", qpc)["point"]
                self.assertEqual(point["cycle_id"], item["cycle_id"])
                self.assertCountEqual(point["active_edge_ids"], item["edge_ids"])
            for qpc in (str(int(start)-1), stop):
                self.assertIsNone(self.graph("retry", "--at-qpc", qpc)["point"]["cycle_id"])
        outside = self.graph("retry", "--at-qpc", "1", code=1)
        self.assertEqual(outside["point"]["status"], "outside_supported_intervals")
        self.assertFalse(outside["point"]["active_edge_ids"])

    def test_graph_rejects_weak_temporal_evidence(self):
        raw, journal = self.sources()
        changed = dict(journal, scenario="serial")
        contradictory = self.compare(raw, changed, 1, graph=True)
        self.assertIn("serial_control_unconfirmed", contradictory["scope_gaps"])
        self.assertEqual(len(contradictory["cycles"]), 1)
        wct = json.loads(raw)
        for row in wct["rounds"]:
            for name in row["views"][0]["mutex_names"]:
                name.update(comparison="different_name", slot=None, name_utf16le=None)
        incomplete = self.compare(wct, copy.deepcopy(journal), 1, graph=True)
        self.assertIsNone(incomplete["calls"][0][0]["wait_edge_id"])
        self.assertFalse(incomplete["cycles"])
        self.assertEqual(incomplete["attempt_pairs"][0]["relation"], "unresolved")
        for key in ("boot_id", "qpc_hz"):
            altered = dict(json.loads(raw), **{key: None})
            view = self.compare(altered, copy.deepcopy(journal), 1, graph=True)
            self.assertFalse(view["edges"] or view["cycles"])
        _, foreign = self.sources("serial")
        self.compare(raw, foreign, 2, graph=True)
        # The primary of the sole waiter has no incoming WCT wait. Its
        # owner still needs evidence of the matching retained object.
        raw, journal = self.sources("one-way")
        journal["objects"][0]["native_name"]["utf16le"] += "5800"
        view = self.compare(raw, journal, 1, graph=True)
        self.assertIn("retained_name_mismatch", view["scope_gaps"])
        self.assertFalse(view["edges"] or view["cycles"])

    def test_graph_pins_and_grammar(self):
        graph = self.graph("reciprocal")
        pin = sha(encoded(graph))
        match = self.graph("reciprocal", "--check-graph", pin)
        self.assertTrue(match["matched"])
        self.assertEqual(match["graph_sha256"], pin)
        self.assertFalse(self.graph("serial", "--check-graph", pin, code=1)["matched"])
        tick = graph["cycles"][0]["valid_qpc"][0]
        self.assertFalse(self.graph("reciprocal", "--at-qpc", tick, "--check-graph", pin, code=1)["matched"])
        partial = self.graph("interrupted", code=1)
        self.assertTrue(self.graph("interrupted", "--check-graph", sha(encoded(partial)), code=1)["matched"])
        for options in (("--graph",), ("--at-qpc", "0"), ("--at-qpc", "01"), ("--at-qpc", "-1"),
                        ("--at-qpc", str(1 << 63)), ("--check-graph", ""), ("--sha256", pin),
                        ("--at-qpc", tick, "--at-qpc", tick), ("--check-graph", pin, "--check-graph", pin)):
            self.graph("serial", *options, code=2)
        path = self.capture("serial")
        data = path.read_bytes()
        args = ["replay", "--capture", path, "--sha256", sha(data)]
        measure(*args, "--at-qpc", tick, expected=2)
        measure(*args, "--check-graph", pin, expected=2)
        with path.open("ab") as sink:
            rc = subprocess.run([sys.executable, "-I", "-B", MEASURE, *args, "--graph"],
                                stdout=sink, stderr=sink, timeout=15).returncode
        self.assertEqual(rc, 2)
        self.assertEqual(data, path.read_bytes())

    def test_pins_cli_grammar_and_output_aliases(self):
        path = self.capture("one-way")
        raw = path.read_bytes()
        pin = sha(raw)
        measure("replay", "--capture", path, "--sha256", "0"*64, expected=2)
        measure("extract", "--capture", path, "--sha256", pin, "--source", "wct", "--output", path, expected=2)
        with tempfile.TemporaryDirectory() as tmp:
            local, alias = Path(tmp)/"source", Path(tmp)/"alias"
            local.write_bytes(raw)
            os.link(local, alias)
            with alias.open("ab") as sink:
                proc = subprocess.run([sys.executable, "-I", "-B", MEASURE, "replay", "--capture", local, "--sha256", pin],
                                      stdout=sink, stderr=sink, timeout=10)
                self.assertEqual(proc.returncode, 2)
            self.assertEqual(local.read_bytes(), raw)
        self.assertEqual(path.read_bytes(), raw)
        base = [self.exe, "--wait-chain", "1", "2", "3", "4", "--corroborate-process", "5", "6", "7", "8", "2", "1"]
        for token in ("0"*32, "A"*32, "1"*31, "1"*33):
            command([*base, "--witness-id", token], 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--keep", type=Path, help="new private directory for all six original captures")
    args = parser.parse_args()
    with ExitStack() as stack:
        MutexWaits.exe = args.exe.resolve(strict=True)
        pin = sha(MutexWaits.exe.read_bytes())
        if args.keep:
            args.keep.mkdir()
            folder = args.keep
        else:
            folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        MutexWaits.folder = folder
        for case in ("reciprocal", "one-way", "retry", "abandoned", "interrupted", "serial"):
            receipt = json.loads(measure("capture", "--exe", MutexWaits.exe, "--exe-sha256", pin, "--scenario", case,
                                         *(["--scheduler-witness"] if case == "serial" else []),
                                         "--output", folder/(case+".json"), expected=int(case == "interrupted")))
            assert receipt["capture_sha256"] == sha((folder/(case+".json")).read_bytes())
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(MutexWaits)
        return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
