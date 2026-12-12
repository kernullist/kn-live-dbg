"""Compare two-root WCT receipts with waits and completions in owned Windows processes."""
import argparse
from contextlib import ExitStack, contextmanager
import copy
import ctypes as c
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import queue
import runpy
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid


HERE = Path(__file__).resolve()
WCT = runpy.run_path(str(HERE.with_name("test-wait-chain.py")))
REPLAY = HERE.with_name("replay-wait-chain.py")
api, wait, close = WCT["api"], WCT["wait"], WCT["close"]
open_mutex = api("OpenMutexW", w.HANDLE, w.DWORD, w.BOOL, w.LPCWSTR)
open_thread = api("OpenThread", w.HANDLE, w.DWORD, w.BOOL, w.DWORD)
TIMEOUT = WCT["WAIT_TIMEOUT"]


def window_api(name, result, *args):
    f = getattr(c.WinDLL("user32", use_last_error=True), name)
    f.restype, f.argtypes = result, args
    return f


def emit(value):
    print(json.dumps(value), flush=True)


def bridge_to_peer(name):
    local = WCT["mutex"](None, False, None)
    if not local:
        raise c.WinError(c.get_last_error())
    ready = threading.Event()
    outcomes = []

    def worker():
        target = open_mutex(0x100001, False, name)
        if not target:
            return
        try:
            if wait(local, 1000) != 0:
                return
            try:
                first = wait(target, 0)
                if first == 0:
                    WCT["release"](target)
                if first != TIMEOUT:
                    return
                emit(dict(bridge=[threading.get_native_id(), WCT["creation"](True)]))
                ready.set()
                result = wait(target, 20000)
                if result == 0 and WCT["release"](target):
                    outcomes.append(result)
            finally:
                WCT["release"](local)
        finally:
            close(target)

    thread = threading.Thread(target=worker)
    thread.start()
    try:
        if not ready.wait(4):
            raise RuntimeError("local mutex owner unavailable")
        initial = wait(local, 0)
        if initial == 0:
            WCT["release"](local)
        if initial != TIMEOUT:
            raise RuntimeError("local mutex was already available")
        result = wait(local, 25000)
        if result != 0 or not WCT["release"](local):
            raise RuntimeError("local wait did not complete")
        thread.join()
        emit(dict(local=result, peer=outcomes))
    finally:
        thread.join()
        close(local)


def actor(name, with_window):
    handle = WCT["mutex"](None, True, name)
    if not handle or c.get_last_error() == 183:
        raise RuntimeError("fixture mutex was unavailable or already existed")
    window = None
    try:
        identity = [os.getpid(), WCT["creation"](False), threading.get_native_id(), WCT["creation"](True)]
        if with_window:
            create = window_api("CreateWindowExW", w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
                                c.c_int, c.c_int, c.c_int, c.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
            window = create(0, "STATIC", "peerwait", 0, 0, 0, 0, 0, -3, None, None, None)
            if not window:
                raise c.WinError(c.get_last_error())
        emit(dict(identity=identity, window=window))
        op, *args = json.loads(sys.stdin.readline())
        if op in ("mutex", "thread"):
            target = open_mutex(0x100001, False, args[0]) if op == "mutex" else open_thread(0x100000, False, args[0])
            if not target:
                raise c.WinError(c.get_last_error())
            try:
                initial = wait(target, 0)
                if initial == 0 and op == "mutex":
                    WCT["release"](target)
                if initial != TIMEOUT:
                    raise RuntimeError("peer fixture was already available")
                emit(dict(initial=initial))
                result = wait(target, args[1])
                if result == 0 and op == "mutex" and not WCT["release"](target):
                    raise c.WinError(c.get_last_error())
                emit(dict(result=result))
            finally:
                close(target)
        elif op == "bridge":
            bridge_to_peer(args[0])
        elif op == "message":
            owner = window_api("GetWindowThreadProcessId", w.DWORD, w.HWND, c.POINTER(w.DWORD))
            send = window_api("SendMessageTimeoutW", w.LPARAM, w.HWND, w.UINT, w.WPARAM, w.LPARAM,
                              w.UINT, w.UINT, c.POINTER(c.c_size_t))
            pid, length = w.DWORD(), c.c_size_t()
            tid = owner(args[0], c.byref(pid))
            emit(dict(receiver=[pid.value, tid]))
            if not send(args[0], 0x000E, 0, 0, 1, 20000, c.byref(length)):  # WM_GETTEXTLENGTH, SMTO_BLOCK
                raise c.WinError(c.get_last_error())
            emit(dict(length=length.value))
        elif op == "pump" and window:
            peek = window_api("PeekMessageW", w.BOOL, c.POINTER(w.MSG), w.HWND, w.UINT, w.UINT, w.UINT)
            peek(c.byref(w.MSG()), None, 0, 0, 0)  # Dispatch the pending synchronous send.
        elif op != "exit":
            raise ValueError("unknown fixture command")
    finally:
        if window:
            window_api("DestroyWindow", w.BOOL, w.HWND)(window)
        if not WCT["release"](handle):
            raise c.WinError(c.get_last_error())
        close(handle)


class Actor:
    def __init__(self, process, name):
        self.process, self.name = process, name
        self.lines = queue.Queue()

        def read():
            for line in process.stdout:
                self.lines.put(line)
            self.lines.put(b"")

        threading.Thread(target=read, daemon=True).start()
        ready = self.read()
        self.identity, self.window = ready["identity"], ready["window"]
        if self.identity[0] != process.pid:
            raise AssertionError("fixture PID differs from its process handle")

    def read(self):
        line = self.lines.get(timeout=12)
        if not line:
            raise AssertionError(self.process.stderr.read()[-600:])
        return json.loads(line)

    def command(self, *values):
        self.process.stdin.write((json.dumps(values) + "\n").encode("ascii"))
        self.process.stdin.flush()

    def finish(self):
        if self.process.wait(timeout=12) or self.process.stderr.read():
            raise AssertionError("fixture process did not finish cleanly")


@contextmanager
def start_actor(window=False, *, name=None):
    if name is None:
        name = "Local\\KnWaitPair-" + uuid.uuid4().hex
    # The actor's PID must match Popen even when this test runs in a Windows venv.
    python = sys._base_executable if sys.prefix != sys.base_prefix else sys.executable
    args = [python, "-I", "-B", str(HERE), "--actor", name]
    if window:
        args.append("--window")
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            yield Actor(p, name)
        finally:
            if p.poll() is None:
                p.kill()
            p.wait(timeout=10)


def capture_thread_exit(exe, folder, a, b):
    args = [exe, "--wait-chain", *a.identity, "--corroborate-process", *b.identity, 4, 400]
    with subprocess.Popen(list(map(str, args)), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as p:
        try:
            lines = queue.Queue()
            threading.Thread(target=lambda: lines.put(p.stdout.readline() + p.stdout.readline()), daemon=True).start()
            prefix = lines.get(timeout=8)
            first = json.loads(prefix + b"]}")["rounds"][0]["views"][0]["receipt"]
            assert [n["type"] for n in first["query"]["nodes"]] == [8, 6, 8]
            b.command("exit")
            b.finish()
            assert a.read() == dict(result=0)
            a.finish()
            rest, errors = p.communicate(timeout=8)
            if p.returncode or errors:
                raise AssertionError("capture across target exit failed")
            (folder / "exit-during.json").write_bytes(prefix + rest)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=10)


def acquire(exe, folder):
    def capture(label, primary, peer, *, expected=(), reciprocal=False):
        end = time.monotonic() + 6
        while True:
            raw = WCT["run"]([exe, "--wait-chain", *primary, "--corroborate-process", *peer, 4, 40])
            doc = json.loads(raw)
            if doc["schema"] != "kn.wait_process_series.v1":
                raise AssertionError("expected the two-process receipt")
            matched = True
            for slot, obj in enumerate(expected):
                types = [8]
                for step in (obj,) if isinstance(obj, int) else obj:
                    types.extend((step, 8))
                for row in doc["rounds"]:
                    q = row["views"][slot]["receipt"]["query"]
                    target = (peer, primary)[slot]
                    if not q or not q["ok"] or [n["type"] for n in q["nodes"]] != types:
                        matched = False
                    elif (q["nodes"][-1]["pid"], q["nodes"][-1]["tid"]) != (target[0], target[2]):
                        matched = False
            if matched:
                (folder / (label + ".json")).write_bytes(raw)
                if not reciprocal or replay_file(folder / (label + ".json"))["repeated_peer_groups"]:
                    return doc
            if time.monotonic() >= end:
                raise AssertionError(f"Windows did not observe the selected wait for {label}")

    with ExitStack() as fixtures:
        a, b, other = [fixtures.enter_context(start_actor()) for _ in range(3)]
        a.command("mutex", b.name, 45000)
        assert a.read() == dict(initial=TIMEOUT)
        capture("one-way", a.identity, b.identity, expected=(3,))
        capture("unselected", a.identity, other.identity)
        for label, field in (("stale-process", 1), ("stale-thread", 3)):
            stale = b.identity.copy()
            stale[field] = str(int(stale[field]) + 1)
            capture(label, a.identity, stale)
        b.command("mutex", a.name, 9000)
        assert b.read() == dict(initial=TIMEOUT)
        capture("reciprocal", a.identity, b.identity, expected=(3, 3), reciprocal=True)
        assert b.read() == dict(result=TIMEOUT) and a.read() == dict(result=0)
        other.command("exit")
        for owned in (a, b, other):
            owned.finish()
        capture("retired", a.identity, b.identity)
    with start_actor() as a, start_actor() as b:
        a.command("bridge", b.name)
        middle = a.read()["bridge"]
        b.command("mutex", a.name, 8000)
        assert b.read() == dict(initial=TIMEOUT)
        doc = capture("local-prefix", a.identity, b.identity, expected=((3, 3), 3), reciprocal=True)
        for row in doc["rounds"]:
            left = row["views"][0]["receipt"]
            assert (left["query"]["nodes"][2]["pid"], left["query"]["nodes"][2]["tid"]) == (a.identity[0], middle[0])
            assert [left["threads"][1]["id"], left["threads"][1]["created"]] == middle
        assert b.read() == dict(result=TIMEOUT) and a.read() == dict(local=0, peer=[0])
        b.finish()
        a.finish()
    for kind, obj in (("thread", 6), ("message", 2)):
        with start_actor() as a, start_actor(window=kind == "message") as b:
            if kind == "thread":
                a.command("thread", b.identity[2], 22000)
                assert a.read() == dict(initial=TIMEOUT)
            else:
                a.command("message", b.window)
                assert a.read() == dict(receiver=[b.identity[0], b.identity[2]])
            capture(kind, a.identity, b.identity, expected=(obj,))
            if kind == "thread":
                capture_thread_exit(exe, folder, a, b)
            else:
                b.command("pump")
                b.finish()
                assert a.read() == dict(length=len("peerwait"))
                a.finish()


def replay_file(path, *args, code=0, proposal=None):
    pin = hashlib.sha256(path.read_bytes()).hexdigest()
    command = [sys.executable, "-I", "-B", str(REPLAY), str(path), "--sha256", pin, *args]
    result = subprocess.run(command, input=None if proposal is None else json.dumps(proposal).encode("ascii"),
                            capture_output=True, timeout=12)
    if result.returncode != code or (code == 2 and result.stdout):
        raise AssertionError((code, result.returncode, result.stderr[-500:]))
    return json.loads(result.stdout) if code != 2 else None


class ProcessWaits(unittest.TestCase):
    def replay(self, label, *args, **kwargs):
        return replay_file(self.folder / (label + ".json"), *args, **kwargs)

    def source(self, label="reciprocal"):
        return json.loads((self.folder / (label + ".json")).read_bytes())

    def replay_modified(self, raw, *, code=0):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "altered.json"
            path.write_text(json.dumps(raw), encoding="utf-8")
            return replay_file(path, code=code)

    def test_endpoints_and_original_evidence(self):
        for label, semantics in (("one-way", "mutex"), ("reciprocal", "mutex"),
                                 ("thread", "thread_termination"), ("message", "synchronous_message")):
            raw = json.loads((self.folder / (label + ".json")).read_bytes())
            assessment = self.replay(label)
            self.assertEqual(assessment["schema"], "kn.wait_process_series_assessment.v1")
            self.assertFalse(assessment["deadlock_established"] or assessment["wait_interval_intersection_known"])
            for i, row in enumerate(assessment["rounds"]):
                identities = [v["receipt"]["requested"] for v in raw["rounds"][i]["views"]]
                for slot, view in enumerate(row["views"]):
                    if slot and label != "reciprocal":
                        self.assertFalse(view["peer_path"])
                        continue
                    (step,) = view["peer_path"]
                    self.assertEqual((step["semantics"], step["waiter"], step["target"]),
                                     (semantics, identities[slot], identities[1 - slot]))
                    self.assertEqual(step["node_indices"], [0, 1, 2])
                    self.assertEqual(step["target_role"], {"mutex": "lock_owner", "thread_termination": "awaited_thread",
                                                           "synchronous_message": "message_receiver"}[semantics])
                    self.assertEqual(step["observation_interval"], view["observation_interval"])
                    self.assertEqual(step["observation_clock"], "GetTickCount64_ms")
                    for pointer in step["evidence"]:
                        value = raw
                        for token in pointer.split("/")[1:]:
                            value = value[int(token)] if isinstance(value, list) else value[token]
                        self.assertIsNotNone(value)
                    self.assertIn(f"/rounds/{i}/views/{1 - slot}/receipt/threads/0", step["evidence"])
            if label != "reciprocal":
                self.assertEqual(assessment["conclusion"], "interprocess_wait_observed")
        self.assertEqual(self.replay("reciprocal")["conclusion"], "repeated_potential_interprocess_wait_cycle")

    def test_unavailable_generations_and_foreign_peer(self):
        for label, reason in (("stale-process", "peer_generation_unavailable"), ("stale-thread", "peer_generation_unavailable"),
                              ("unselected", "foreign_thread_outside_selected_pair"), ("retired", "target_binding_unavailable")):
            report = self.replay(label)
            self.assertEqual(report["coverage"]["qualified_peer_paths"], 0)
            self.assertEqual(report["rounds"][0]["views"][0]["peer_path_reason"], reason)
            self.assertFalse(report["repeated_peer_groups"])
        self.assertEqual(self.replay("retired")["coverage"]["issued_queries"], 0)

    def test_local_prefix_and_observed_exit(self):
        report = self.replay("local-prefix")
        self.assertTrue(report["repeated_peer_groups"])
        for row in report["rounds"]:
            first, crossing = row["views"][0]["peer_path"]
            self.assertEqual(first["target"], crossing["waiter"])
            self.assertEqual(first["waiter"]["pid"], first["target"]["pid"])
            self.assertEqual(crossing["target"], row["views"][1]["requested"])
            self.assertEqual(crossing["node_indices"], [2, 3, 4])
        ended = self.replay("exit-during")
        self.assertEqual(ended["rounds"][0]["views"][0]["peer_path"][0]["semantics"], "thread_termination")
        self.assertFalse(ended["rounds"][-1]["views"][0]["peer_path"])
        self.assertGreater(ended["coverage"]["unissued_queries"], 0)
        self.assertFalse(ended["repeated_peer_groups"])

    def test_timing_and_clock_gaps_keep_directional_observations(self):
        for case in ("disjoint", "ambiguous", "serial_fallback", "clock_unavailable", "unidentified_collector"):
            with self.subTest(case=case):
                doc = self.source()
                for row in doc["rounds"]:
                    left, right = row["views"]
                    if case == "unidentified_collector":
                        doc["collector"]["created"] = None
                    elif case == "clock_unavailable":
                        right["timing"]["end"] = None
                    else:
                        a, b = int(row["begin_qpc"]), int(row["end_qpc"])
                        mid = (a + b) // 2
                        left["timing"].update(begin=str(a), end=str(mid))
                        right["timing"].update(begin=str(mid + (0 if case == "ambiguous" else 4)), end=str(b))
                        if case == "serial_fallback":
                            row.update(dispatch="serial_fallback", failure=dict(stage="create_work", win32_error=8))
                            right["timing"]["reader_tid"] = doc["collector"]["coordinator_tid"]
                            q0, q1 = left["receipt"]["query"], right["receipt"]["query"]
                            q0["end"], q1["start"] = q0["start"], q1["end"]
                assessed = self.replay_modified(doc)
                self.assertEqual(assessed["coverage"]["qualified_peer_paths"], 8)
                self.assertEqual(assessed["coverage"]["overlapping_reciprocal_rounds"], 0)
                self.assertEqual(assessed["conclusion"], "interprocess_wait_observed")
                self.assertFalse(assessed["repeated_peer_groups"])

    def test_rounds_and_path_types_do_not_splice(self):
        for case in ("alternating_directions", "different_types", "short_gap", "running_endpoint"):
            with self.subTest(case=case):
                doc = self.source()
                for i, row in enumerate(doc["rounds"]):
                    q = row["views"][i % 2]["receipt"]["query"]
                    if case == "alternating_directions":
                        q.update(nodes=q["nodes"][:1], reported=1, cycle=False)
                    elif case == "different_types":
                        q["nodes"][1]["type"] = 6
                    elif case == "running_endpoint":
                        q["nodes"][-1]["status"] = 2
                    else:
                        doc["pause_ms"] = 5000
                a = self.replay_modified(doc)
                self.assertFalse(a["repeated_peer_groups"])
                if case in ("short_gap", "different_types"):
                    self.assertGreater(a["coverage"]["overlapping_reciprocal_rounds"], 0)
                else:
                    self.assertEqual(a["coverage"]["overlapping_reciprocal_rounds"], 0)
                    self.assertEqual(a["coverage"]["qualified_peer_paths"], 4 if case == "alternating_directions" else 8)

    def test_partial_or_unsupported_crossings_keep_originals(self):
        cases = {"failed": "traversal_failed", "partial": "partial_traversal", "no_access": "foreign_thread_status_unavailable",
                 "wrong_owner_status": "wait_or_owner_status_unavailable", "local_only_lock": "unsupported_peer_wait_object",
                 "beyond_peer": "foreign_endpoint_not_terminal", "failed_fence": "peer_generation_unavailable"}
        for case, reason in cases.items():
            with self.subTest(case=case):
                doc = self.source()
                for row in doc["rounds"]:
                    left, right = (v["receipt"] for v in row["views"])
                    q = left["query"]
                    if case == "failed":
                        q.update(ok=False, error=5, cycle=None, reported=0, nodes=[])
                    elif case == "partial":
                        q.update(ok=False, error=234, cycle=None)
                    elif case == "no_access":
                        q["nodes"][-1]["status"] = 1
                    elif case == "wrong_owner_status":
                        q["nodes"][1]["status"] = 5
                    elif case == "local_only_lock":
                        q["nodes"][1]["type"] = 1
                    elif case == "beyond_peer":
                        q["nodes"].extend(copy.deepcopy(q["nodes"][1:]))
                        q["reported"] += 2
                    else:
                        right["threads"][0]["after"].update(result=0xffffffff, error=6)
                assessed = self.replay_modified(doc)
                for row in assessed["rounds"]:
                    self.assertFalse(row["views"][0]["peer_path"])
                    self.assertEqual(row["views"][0]["peer_path_reason"], reason)
                self.assertEqual(assessed["coverage"]["overlapping_reciprocal_rounds"], 0)

    def test_contradictory_rosters_and_wrong_schema_rejected(self):
        doc = self.source("local-prefix")
        for row in doc["rounds"]:
            left, right = (v["receipt"] for v in row["views"])
            new = right["requested"]["tid"]
            pin = left["threads"][1]
            old = pin["id"]
            pin.update(id=new, requested=new)
            for q in (left["query"], left["discovery"]):
                for n in q["nodes"]:
                    if n.get("tid") == old:
                        n["tid"] = new
        self.replay_modified(doc, code=2)
        doc = self.source()
        doc["schema"] = "kn.wait_series.v1"
        self.replay_modified(doc, code=2)

    def test_one_source_can_observe_a_pinned_peer_after_its_session_fails(self):
        doc = self.source()
        for row in doc["rounds"]:
            view = row["views"][1]
            view["receipt"].update(session=dict(ok=False, error=5), discovery=None, query=None)
            view["timing"] = None
            row.update(dispatch="single", failure=None)
        assessment = self.replay_modified(doc)
        self.assertEqual(assessment["coverage"]["unissued_queries"], 4)
        self.assertEqual(assessment["coverage"]["qualified_peer_paths"], 4)
        self.assertEqual(assessment["coverage"]["reciprocal_rounds"], 0)
        doc = self.source("local-prefix")
        for row in doc["rounds"]:
            row["views"][0]["receipt"]["query"]["nodes"][1]["type"] = 4
        assessment = self.replay_modified(doc)
        self.assertTrue(all(r["views"][0]["peer_path_reason"] == "unsupported_peer_wait_object" for r in assessment["rounds"]))
        self.assertEqual(assessment["coverage"]["reciprocal_rounds"], 0)

    def test_native_option_rejects_ambiguous_or_out_of_range_inputs(self):
        root = ["1", "2", "3", "4"]
        tail = ["--corroborate-process", "5", "6", "7", "8", "2", "10"]
        for slot, value in ((1, "1"), (3, "3"), (1, "4294967296"), (2, "0"), (4, "18446744073709551616"),
                            (5, "1"), (5, "9"), (6, "0"), (6, "5001"), (1, "-1")):
            with self.subTest(slot=slot, value=value):
                invalid = tail.copy()
                invalid[slot] = value
                WCT["run"]([self.exe, "--wait-chain", *root, *invalid], code=2)
        for invalid in (tail[:-1], [*tail, "extra"]):
            WCT["run"]([self.exe, "--wait-chain", *root, *invalid], code=2)

    def test_claims_require_original_round_and_scope(self):
        report = self.replay("reciprocal", "--investigate")
        self.assertEqual(report["policy"], "kn.wait_process_claim_policy.v1")
        self.assertEqual(report["status"], "evaluated")
        self.assertEqual({h["verdict"] for h in report["hypotheses"]}, {"supported"})
        h = report["hypotheses"][-1]
        proposed = dict(schema="kn.wait_claim_proposal.v1", policy=report["policy"], receipt_sha256=report["receipt_sha256"],
                        target=report["target"], claims=[dict(claim=h["claim"], verdict="supported",
                        evidence_ids=[h["required_evidence_groups"][0][0]])])
        self.assertEqual(self.replay("reciprocal", "--check-claims", proposal=proposed)["proposal_checks"][0]["result"], "verified")
        proposed["claims"][0]["evidence_ids"] = [report["hypotheses"][0]["required_evidence_groups"][0][0]]
        check = self.replay("reciprocal", "--check-claims", proposal=proposed, code=1)
        self.assertEqual(check["proposal_checks"][0]["result"], "citation_outside_decisive_evidence")
        limited = self.replay("reciprocal", "--investigate", "--max-views", "7", code=1)
        self.assertEqual(limited["plan"]["evaluated_views"], 0)
        self.replay("reciprocal", "--investigate", "--policy", "kn.wait_claim_policy.v2", code=2)
        self.assertFalse(self.replay("one-way", "--diagnose")["cause_of_hang_established"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--actor", help=argparse.SUPPRESS)
    parser.add_argument("--window", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--keep", type=Path, help="new private directory for original captures")
    args = parser.parse_args()
    if args.actor:
        actor(args.actor, args.window)
        return 0
    if not args.exe:
        parser.error("--exe is required")
    with ExitStack() as lifetime:
        if args.keep:
            args.keep.mkdir()
            folder = args.keep
        else:
            folder = Path(lifetime.enter_context(tempfile.TemporaryDirectory()))
        ProcessWaits.exe, ProcessWaits.folder = args.exe.resolve(strict=True), folder
        acquire(ProcessWaits.exe, folder)
        return int(not unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ProcessWaits)).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
