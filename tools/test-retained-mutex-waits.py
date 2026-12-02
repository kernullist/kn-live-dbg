"""Observe named Windows mutexes from outside the owning processes and replay the original WCT evidence."""
import argparse
from contextlib import ExitStack, contextmanager
import copy
import ctypes
from ctypes import wintypes
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import runpy
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid


HERE = Path(__file__).resolve().parent
FIXTURE = runpy.run_path(str(HERE / "test-wait-processes.py"))
WIN = FIXTURE["WCT"]
READER = HERE / "replay-wait-chain.py"
REPLAY = runpy.run_path(str(READER))
start_actor, open_mutex, close = (FIXTURE[key] for key in ("start_actor", "open_mutex", "close"))
TIMEOUT = WIN["WAIT_TIMEOUT"]
SYNCHRONIZE = 0x100000


def name():
    return "Local\\Inventory-" + uuid.uuid4().hex + "-재고"


def create_new(spelling, owned=False):
    ctypes.set_last_error(0)
    handle = WIN["mutex"](None, owned, spelling)
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == 183:
        close(handle)
        raise AssertionError("fixture name was already in use")
    return handle


def identity(parts):
    return dict(zip(("pid", "process_created", "tid", "thread_created"), parts))


def collect_args(roots, names):
    args = [EXE, "--wait-chain", *roots]
    for selected in names:
        args.extend(("--retain-mutex", selected))
    return list(map(str, args))


def collect(roots, names):
    return subprocess.run(collect_args(roots, names), check=True, capture_output=True, timeout=60).stdout


def paired(a, b, rounds=3, pause=30):
    return [*a.identity, "--corroborate-process", *b.identity, rounds, pause]


def replay(raw, explain=False):
    return REPLAY["replay_stream"](io.BytesIO(raw), hashlib.sha256(raw).hexdigest(), explain)


def encode(doc):
    return json.dumps(doc, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def original(doc, pointer):
    assert pointer.startswith("/")
    for part in pointer[1:].split("/"):
        doc = doc[int(part)] if isinstance(doc, list) else doc[part]
    return doc


@contextmanager
def one_way(*, target=None):
    with start_actor(name=name()) as a, start_actor(name=target or name()) as b:
        a.command("mutex", b.name, 120000)
        assert a.read() == dict(initial=TIMEOUT)
        yield a, b
        b.command("exit")
        b.finish()
        assert a.read() == dict(result=0)
        a.finish()


@contextmanager
def after_first_round(args):
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
        try:
            prefix = queue.Queue()
            def read_round():
                prefix.put(observer.stdout.readline() + observer.stdout.readline())
            threading.Thread(target=read_round, daemon=True).start()
            head = prefix.get(timeout=60)
            assert len(json.loads(head + b"]}")["rounds"]) == 1
            yield observer, head
        finally:
            if observer.poll() is None:
                observer.kill()
                observer.wait(timeout=15)


class RetainedMutexTests(unittest.TestCase):
    def test_external_wait_and_owner(self):
        with one_way() as (a, b):
            names = [b.name, b.name.removeprefix("Local\\"), a.name, name()]
            single = replay(collect(a.identity, names))
            self.assertEqual(single["wct"]["schema"], "kn.wait_assessment.v1")
            self.assertEqual(len(single["sightings"]), 1)
            self.assertIsNone(single["sightings"][0]["observed_owner"])
            self.assertEqual(single["sightings"][0]["waiter"], identity(a.identity))
            self.assertEqual(single["sightings"][0]["retained_slots"], [0, 1])

            raw = collect(paired(a, b), names)
            doc, result = json.loads(raw), replay(raw)
            self.assertEqual(result["receipt_sha256"], hashlib.sha256(raw).hexdigest())
            roster = doc["mutex_observation"]["objects"]
            self.assertEqual(roster[0]["requested_utf16le"], b.name.encode("utf-16-le").hex())
            self.assertEqual(roster[0]["native_name_utf16le"], roster[1]["native_name_utf16le"])
            self.assertNotEqual(roster[0]["native_name_utf16le"], roster[2]["native_name_utf16le"])
            compare = ctypes.WinDLL("kernelbase", use_last_error=True).CompareObjectHandles
            compare.restype, compare.argtypes = wintypes.BOOL, (wintypes.HANDLE, wintypes.HANDLE)
            with ExitStack() as handles:
                observed = []
                for spelling in names[:3]:
                    handle = open_mutex(SYNCHRONIZE, False, spelling)
                    self.assertTrue(handle)
                    handles.callback(close, handle)
                    observed.append(handle)
                self.assertTrue(compare(observed[0], observed[1]))
                ctypes.set_last_error(0)
                self.assertFalse(compare(observed[0], observed[2]))
                self.assertEqual(ctypes.get_last_error(), 1656)
            self.assertEqual([o["state"] for o in result["objects"]], ["retained"] * 3 + ["open_failed"])
            self.assertEqual(roster[3]["open_win32"], 2)
            self.assertEqual(result["coverage"], dict(views=6, mutex_nodes=3, selected_name_nodes=3, qualified_sightings=3))
            self.assertEqual(result["unqualified_nodes"], [])
            for i, row in enumerate(result["sightings"]):
                self.assertEqual((row["query_index"], row["retained_slots"]), (2 * i, [0, 1]))
                self.assertEqual((row["waiter"], row["observed_owner"]), (identity(a.identity), identity(b.identity)))
                for pointer in row["evidence"]:
                    self.assertIsNotNone(original(doc, pointer))
                q = doc["rounds"][i]["views"][0]
                self.assertEqual(row["query_qpc"], [q["timing"]["begin"], q["timing"]["end"]])
                self.assertEqual(q["receipt"]["query"]["nodes"][row["mutex_node"]]["type"], 3)

            unrelated_raw = collect(paired(a, b, 2), [a.name])
            unrelated = replay(unrelated_raw)
            self.assertEqual(unrelated["coverage"], dict(views=4, mutex_nodes=2, selected_name_nodes=0, qualified_sightings=0))
            self.assertTrue(all(node["reason"] == "no_complete_selected_name" for node in unrelated["unqualified_nodes"]))
            self.assertNotIn(b.name[6:].encode("utf-16-le").hex().encode(), unrelated_raw)

            stale = b.identity.copy()
            stale[3] = str(int(stale[3]) + 1)
            partial = replay(collect([*a.identity, "--corroborate-process", *stale, 2, 10], [b.name]))
            self.assertEqual(len(partial["sightings"]), 2)
            self.assertTrue(all(s["observed_owner"] is None for s in partial["sightings"]))
            witnessed = collect([*paired(a, b, 2), "--witness-id", uuid.uuid4().hex], [b.name])
            self.assertEqual(json.loads(witnessed)["rounds"][0]["views"][0]["mutex_names"][0]["comparison"], "different_name")
            self.assertEqual(len(replay(witnessed)["sightings"]), 2)

    def test_two_names_for_one_wct_node(self):
        run = uuid.uuid4().hex
        with one_way(target=f"Local\\KnLiveDbg-Mutex-{run}-1") as (a, b):
            args = [*paired(a, b, 2), "--witness-id", run]
            raw = collect(args, [a.name, b.name])
            unselected = collect(args, [a.name])
        doc = json.loads(raw)
        self.assertEqual(len(replay(raw)["sightings"]), 2)
        self.assertEqual(replay(unselected)["coverage"]["qualified_sightings"], 0)
        target = doc["mutex_observation"]["objects"][1]["native_name_utf16le"]
        self.assertEqual(doc["rounds"][0]["views"][0]["mutex_names"][0]["name_utf16le"], target)
        for spelling in (None, doc["mutex_observation"]["objects"][0]["native_name_utf16le"]):
            changed = copy.deepcopy(doc)
            changed["mutex_observation"]["queries"][0]["mutex_nodes"][0]["name_utf16le"] = spelling
            with self.assertRaises(ValueError):
                replay(encode(changed))
        for comparison in ("different_name", "unavailable"):
            changed = copy.deepcopy(doc)
            changed["rounds"][0]["views"][0]["mutex_names"][0].update(slot=None, comparison=comparison, name_utf16le=None)
            with self.assertRaises(ValueError):
                replay(encode(changed))

    def test_retention_and_same_name_recreation(self):
        selected = name()
        with start_actor() as a, start_actor() as b:
            holder = create_new(selected)
            try:
                with after_first_round(collect_args(paired(a, b, 3, 1500), [selected])) as (observer, head):
                    self.assertTrue(close(holder))
                    holder = None
                    check_handle = open_mutex(SYNCHRONIZE, False, selected)
                    self.assertTrue(check_handle)
                    self.assertTrue(close(check_handle))
                    tail, err = observer.communicate(timeout=60)
                    self.assertEqual((observer.returncode, err), (0, b""))
                first = head + tail
                self.assertEqual(replay(first)["objects"][0]["state"], "retained")
                after = open_mutex(SYNCHRONIZE, False, selected)
                after_error = ctypes.get_last_error()
                if after:
                    close(after)
                self.assertFalse(after)
                self.assertEqual(after_error, 2)
                holder = create_new(selected)
                second = collect(a.identity, [selected])
                self.assertEqual(replay(second)["objects"][0]["state"], "retained")
                self.assertEqual(json.loads(first)["mutex_observation"]["objects"][0],
                                 json.loads(second)["mutex_observation"]["objects"][0])
                self.assertNotEqual(replay(first)["receipt_sha256"], replay(second)["receipt_sha256"])
            finally:
                if holder:
                    close(holder)
            for actor in (a, b):
                actor.command("exit")
                actor.finish()

    def test_reciprocal_wait(self):
        with start_actor(name=name()) as a, start_actor(name=name()) as b:
            a.command("mutex", b.name, 120000)
            self.assertEqual(a.read(), dict(initial=TIMEOUT))
            b.command("mutex", a.name, 8500)
            self.assertEqual(b.read(), dict(initial=TIMEOUT))
            result = replay(collect(paired(a, b), [a.name, b.name]))
            self.assertEqual(len(result["sightings"]), 6)
            for i, s in enumerate(result["sightings"]):
                waiter, target, selected = (a, b, 1) if i % 2 == 0 else (b, a, 0)
                self.assertEqual((s["waiter"], s["observed_owner"], s["retained_slots"]),
                                 (identity(waiter.identity), identity(target.identity), [selected]))
            self.assertFalse(result["continuous_ownership_established"])
            self.assertFalse(result["continuous_wait_established"])
            self.assertFalse(result["deadlock_established"])
            self.assertEqual(b.read(), dict(result=TIMEOUT))
            self.assertEqual(a.read(), dict(result=0))
            a.finish()
            b.finish()

    def test_broken_output_releases_held_mutex(self):
        selected = name()
        with start_actor() as a, start_actor() as b:
            app_handle = create_new(selected)
            try:
                with after_first_round(collect_args(paired(a, b, 3, 800), [selected])) as (observer, _):
                    self.assertTrue(close(app_handle))
                    app_handle = None
                    observer.stdout.close()
                    self.assertNotEqual(observer.wait(timeout=60), 0)
                recreated = create_new(selected)
                self.assertTrue(close(recreated))
            finally:
                if app_handle:
                    close(app_handle)
            for actor in (a, b):
                actor.command("exit")
                actor.finish()

    def test_same_process_and_incomplete_names(self):
        def acquire(spelling, selections=None):
            gate = create_new(spelling, owned=True)
            ready, completed = queue.Queue(), queue.Queue()
            def worker():
                first = WIN["wait"](gate, 0)
                ready.put((threading.get_native_id(), WIN["creation"](True), first))
                result = WIN["wait"](gate, 120000)
                completed.put((result, bool(WIN["release"](gate)) if result == 0 else False))
            thread = threading.Thread(target=worker)
            thread.start()
            try:
                tid, created, probe = ready.get(timeout=20)
                self.assertEqual(probe, TIMEOUT)
                pid, pc = os.getpid(), WIN["creation"](False)
                owner = [pid, pc, threading.get_native_id(), WIN["creation"](True)]
                roots = [pid, pc, tid, created, "--corroborate", *owner[2:], 2, 25]
                result = replay(collect(roots, selections or [spelling or name()]))
                return result, identity(owner)
            finally:
                WIN["release"](gate)
                thread.join(20)
                self.assertFalse(thread.is_alive())
                close(gate)
                self.assertEqual(completed.get(timeout=5), (0, True))

        stem = name()
        probe = create_new(stem)
        try:
            with start_actor() as a:
                measured = json.loads(collect(a.identity, [stem]))["mutex_observation"]["objects"][0]["native_name_utf16le"]
                a.command("exit")
                a.finish()
        finally:
            close(probe)
        boundary = stem + "x" * (126 - len(bytes.fromhex(measured)) // 2)
        positive, owner = acquire(boundary)
        self.assertEqual(len(positive["sightings"]), 2)
        self.assertTrue(all(row["observed_owner"] == owner for row in positive["sightings"]))
        for spelling, state in ((boundary + "x", "outside_wct_name_bound"), (None, "open_failed")):
            report, _ = acquire(spelling)
            self.assertEqual(report["objects"][0]["state"], state)
            self.assertEqual(report["sightings"], [])
            self.assertGreaterEqual(len(report["unqualified_nodes"]), 2)
        decoy = create_new(boundary)
        try:
            report, _ = acquire(boundary + "y" * 70, [boundary])
            self.assertEqual(report["objects"][0]["state"], "retained")
            self.assertEqual(report["sightings"], [])
            self.assertGreaterEqual(len(report["unqualified_nodes"]), 2)
        finally:
            close(decoy)

    def test_replay_rejects_conflicts_and_keeps_failures(self):
        with one_way() as (a, b):
            raw = collect(paired(a, b, 2), [b.name])
            single = collect(a.identity, [b.name])
        doc = json.loads(raw)
        for field, value in (("boot_id", None), ("held_from_qpc", None), ("collector_created", None), ("qpc_hz", None)):
            changed = json.loads(single)
            changed["mutex_observation"][field] = value
            res = replay(encode(changed))
            self.assertFalse(res["sightings"])
            self.assertEqual(res["unqualified_nodes"][0]["reason"], "observer_identity_or_clock_unavailable")
        for updates, state in ((dict(same_object=False, compare_win32=1656), "object_comparison_mismatch"),
                               (dict(same_object=False, compare_win32=6), "object_comparison_unavailable"),
                               (dict(same_object=None, compare_win32=127), "object_comparison_unavailable"),
                               (dict(reopen_win32=5, same_object=None, compare_win32=None), "reopen_failed"),
                               (dict(close_win32=6), "close_failed")):
            changed = copy.deepcopy(doc)
            changed["mutex_observation"]["objects"][0].update(updates)
            result = replay(encode(changed))
            self.assertEqual(result["objects"][0]["state"], state)
            self.assertFalse(result["sightings"])
            self.assertEqual([n["reason"] for n in result["unqualified_nodes"]], ["object_binding_unavailable"] * 2)
        for pointer, key, value in (
                ("/mutex_observation/objects/0", "open_win32", 2),
                ("/mutex_observation/objects/0", "compare_win32", 5),
                ("/mutex_observation/objects/0", "name_ntstatus", 0xC0000022),
                ("/mutex_observation/queries/0", "mutex_nodes", []),
                ("/mutex_observation/queries/0/mutex_nodes/0", "node", 2),
                ("/mutex_observation/queries/0/mutex_nodes/0", "name_utf16le", "4100"),
                ("/mutex_observation/queries/0/mutex_nodes/0", "name_utf16le", "4100" * 127),
                ("/mutex_observation/queries/0", "begin_qpc", "1"),
                ("/mutex_observation", "held_through_qpc", "1"),
                ("/mutex_observation", "collector_pid", 0),
                ("/mutex_observation", "queries", [])):
            with self.subTest(pointer=pointer, key=key), self.assertRaises(ValueError):
                changed = copy.deepcopy(doc)
                original(changed, pointer)[key] = value
                replay(encode(changed))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.json"
            path.write_bytes(raw)
            pin = hashlib.sha256(raw).hexdigest()
            def cli(*args, expected=0, data=None):
                p = subprocess.run([sys.executable, "-I", "-B", READER, path, "--sha256", pin, *args],
                                   input=data, capture_output=True, timeout=45)
                self.assertEqual(p.returncode, expected, p.stderr)
                return json.loads(p.stdout) if expected != 2 else p.stdout
            self.assertEqual(cli(), replay(raw))
            self.assertEqual(cli("--diagnose")["wct_diagnosis"], replay(raw, explain=True)["wct_diagnosis"])
            self.assertEqual(cli("--investigate", "--max-views", "0", expected=1)["plan"]["evaluated_views"], 0)
            investigation = cli("--investigate")
            self.assertEqual(investigation["retained_mutex_coverage"], replay(raw)["coverage"])
            for fact in investigation["facts"]:
                for pointer in fact["evidence"]:
                    self.assertIsNotNone(original(doc, pointer))
            h = next(row for row in investigation["hypotheses"] if row["verdict"] == "supported")
            citations = list(dict.fromkeys(group[0] for group in h["required_evidence_groups"]))
            proposal = dict(schema="kn.wait_claim_proposal.v1", policy=investigation["policy"], receipt_sha256=pin,
                            target=investigation["target"], claims=[dict(claim=h["claim"], verdict="supported", evidence_ids=citations)])
            checked = cli("--check-claims", data=encode(proposal))
            self.assertEqual(checked["proposal_checks"][0]["result"], "verified")
            proposal["receipt_sha256"] = "0" * 64
            self.assertEqual(cli("--check-claims", expected=2, data=encode(proposal)), b"")
            path.write_bytes(raw + b" ")
            self.assertEqual(cli(expected=2), b"")

    def test_cli_limits(self):
        with start_actor() as a:
            for tail in (["--retain-mutex"], ["--retain-mutex", ""], ["--retain-mutex", "x" * 261],
                         ["--retain-mutex", name(), "extra"], ["--retain-mutex", name()] * 17):
                proc = subprocess.run([str(EXE), "--wait-chain", *map(str, a.identity), *tail], capture_output=True, timeout=60)
                self.assertEqual((proc.returncode, proc.stdout), (2, b""))
            self.assertEqual(len(replay(collect(a.identity, [a.name] * 16))["objects"]), 16)
            event_name = name()
            event = WIN["api"]("CreateEventW", wintypes.HANDLE, wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
            handle = event(None, True, False, event_name)
            self.assertTrue(handle)
            try:
                wrong_type = collect(a.identity, [event_name])
                self.assertEqual(json.loads(wrong_type)["mutex_observation"]["objects"][0]["open_win32"], 6)
                self.assertEqual(replay(wrong_type)["objects"][0]["state"], "open_failed")
            finally:
                close(handle)
            a.command("exit")
            a.finish()
            retired = collect(a.identity, [a.name])
            self.assertEqual(json.loads(retired)["mutex_observation"]["queries"], [None])
            self.assertEqual(replay(retired)["sightings"], [])
            changed = json.loads(retired)
            changed["mutex_observation"]["queries"][0] = dict(begin_qpc=None, end_qpc=None, mutex_nodes=[])
            with self.assertRaises(ValueError):
                replay(encode(changed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args, tests = parser.parse_known_args()
    EXE = args.exe.resolve(strict=True)
    unittest.main(argv=[sys.argv[0], *tests])
