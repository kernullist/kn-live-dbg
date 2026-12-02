"""Check Windows mutex ownership snapshots against actual acquisitions, releases and abandonment."""
import argparse
from contextlib import contextmanager, ExitStack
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


HERE = Path(__file__).resolve()
TEST = runpy.run_path(str(HERE.with_name("test-retained-mutex-waits.py")))
WIN, replay, encode, identity = (TEST[k] for k in ("WIN", "replay", "encode", "identity"))
close, create_new, name = (TEST[k] for k in ("close", "create_new", "name"))


def own_identity():
    return identity([os.getpid(), WIN["creation"](False), threading.get_native_id(), WIN["creation"](True)])


def worker(handles):
    print(json.dumps(own_identity()), flush=True)
    for command in sys.stdin:
        command = command.strip()
        if command == "exit_holding":
            return
        if command == "acquire":
            replies = [WIN["wait"](h, 15000) for h in handles]
        elif command == "release":
            replies = [int(WIN["release"](h)) for h in handles]
        else:
            raise ValueError("unknown fixture operation")
        print(json.dumps(replies), flush=True)


def start_info(handles):
    si = subprocess.STARTUPINFO()
    si.lpAttributeList = dict(handle_list=handles)
    return si


def command(roots, *selections):
    return list(map(str, [EXE, "--wait-chain", *roots, "--sample-mutex-owners", *selections]))


def capture(roots, *selections, inherit=()):
    return subprocess.run(command(roots, *selections), capture_output=True, check=True, close_fds=True,
                          startupinfo=start_info(list(inherit)), timeout=60).stdout


@contextmanager
def streaming(args, handles):
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          close_fds=True, startupinfo=start_info(handles)) as p:
        inbox = queue.Queue()
        def read():
            for line in p.stdout:
                inbox.put(line)
            inbox.put(b"")
        thread = threading.Thread(target=read, daemon=True)
        thread.start()
        try:
            yield p, lambda: inbox.get(timeout=60)
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=15)
            thread.join(timeout=10)


class OwnerHistory(unittest.TestCase):
    def test_named_mutex_wct_and_originals(self):
        with TEST["one_way"]() as (a, b):
            options = ["--retain-mutex", b.name, "--retain-mutex", b.name.removeprefix("Local\\"), "--retain-mutex", name()]
            raw = capture(TEST["paired"](a, b), *options)
            single = replay(capture(a.identity, *options))
            owner = identity(b.identity)
        report, doc = replay(raw), json.loads(raw)
        self.assertEqual(report["schema"], "kn.mutex_owner_assessment.v1")
        self.assertEqual(report["receipt_sha256"], hashlib.sha256(raw).hexdigest())
        history = report["owner_history"]
        self.assertEqual(history["coverage"], dict(selections=3, samples=6, slot_samples=18, generation_bound_owners=12,
                                                    observed_state_changes=0, named_wct_comparisons=6))
        self.assertEqual(len(report["sightings"]), 3)
        self.assertTrue(all(s["relation"] == "same_owner_at_three_observations" for s in history["wct_comparisons"]))
        self.assertIsNone(single["sightings"][0]["observed_owner"])
        self.assertTrue(all(s["relation"] == "same_sampled_owner_wct_owner_unbound" for s in single["owner_history"]["wct_comparisons"]))
        for sample in history["samples"]:
            self.assertEqual(sample["slots"][2]["state"], "object_binding_unavailable")
            for item in sample["slots"][:2]:
                self.assertEqual(item["owner"], owner)
                for ptr in item["evidence"]:
                    self.assertIsNotNone(TEST["original"](doc, ptr))
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "case.json"
            path.write_bytes(raw)
            args = [sys.executable, "-I", "-B", TEST["READER"], path, "--sha256", report["receipt_sha256"]]
            for op in ([], ["--diagnose"], ["--investigate"], ["--investigate", "--max-views", "0"]):
                p = subprocess.run([*args, *op], capture_output=True, timeout=45)
                self.assertEqual(p.returncode, int("0" in op), p.stderr)
                result = json.loads(p.stdout)
                if "--investigate" not in op:
                    self.assertEqual(result["owner_history"], history)
                elif "0" in op:
                    self.assertEqual(result["plan"]["evaluated_views"], 0)
                else:
                    self.assertEqual(result["owner_coverage"], history["coverage"])
                    investigation = result
            h = next(row for row in investigation["hypotheses"] if row["verdict"] == "supported")
            ids = list(dict.fromkeys(group[0] for group in h["required_evidence_groups"]))
            proposal = dict(schema="kn.wait_claim_proposal.v1", policy=investigation["policy"], receipt_sha256=report["receipt_sha256"],
                            target=investigation["target"], claims=[dict(claim=h["claim"], verdict="supported", evidence_ids=ids)])
            verified = subprocess.run([*args, "--check-claims"], input=encode(proposal), capture_output=True, check=True, timeout=45)
            self.assertEqual(json.loads(verified.stdout)["proposal_checks"][0]["result"], "verified")

    def test_handoff_abandonment_and_unseen_reacquisition(self):
        with ExitStack() as stack:
            spelling = name()
            handles = []
            for n in (spelling, None):
                h = create_new(n, owned=True)
                stack.callback(close, h)
                os.set_handle_inheritable(h, True)
                handles.append(h)
            a, b = [stack.enter_context(TEST["start_actor"]()) for _ in range(2)]
            child, reply = stack.enter_context(streaming([sys.executable, "-I", "-B", str(HERE), "--worker", *map(str, handles)], handles))
            child_id, parent_id = json.loads(reply()), own_identity()
            self.assertEqual(child_id["pid"], child.pid)
            def tell(op):
                child.stdin.write((op + "\n").encode("ascii"))
                child.stdin.flush()
            def grant_child():
                for h in handles:
                    self.assertTrue(WIN["release"](h))
                tell("acquire")
                self.assertEqual(json.loads(reply()), [0, 0])
            roots = TEST["paired"](a, b, 5, 1800)
            proc, line = stack.enter_context(streaming(command(roots, "--retain-mutex", spelling, "--inherited-mutex", handles[1]), [handles[1]]))
            fragments = [line()]
            for i in range(5):
                chunk = line()
                self.assertEqual(len(json.loads(chunk.lstrip(b",").strip())["views"]), 2)
                fragments.append(chunk)
                if i == 0:
                    grant_child()
                    tell("release")
                    self.assertEqual(json.loads(reply()), [1, 1])
                    self.assertEqual([WIN["wait"](h, 0) for h in handles], [0, 0])
                elif i == 1:
                    grant_child()
                elif i == 2:
                    tell("exit_holding")
                    self.assertEqual(child.wait(timeout=15), 0)
                elif i == 3:
                    self.assertEqual([WIN["wait"](h, 0) for h in handles], [128, 128])  # WAIT_ABANDONED
            fragments.append(line())
            self.assertEqual(line(), b"")
            self.assertEqual(proc.wait(timeout=15), 0)
            self.assertEqual(proc.stderr.read(), b"")
            for h in handles:
                self.assertTrue(WIN["release"](h))
            for actor in (a, b):
                actor.command("exit")
                actor.finish()
        raw = b"".join(fragments)
        doc, result = json.loads(raw), replay(raw)
        history = result["owner_history"]
        self.assertEqual(history["coverage"], dict(selections=2, samples=10, slot_samples=20, generation_bound_owners=16,
                                                   observed_state_changes=6, named_wct_comparisons=0))
        for i, sample in enumerate(history["samples"]):
            state, owner = ("abandoned_reported", None) if i in (6, 7) else ("owned", child_id if i in (4, 5) else parent_id)
            self.assertEqual([(s["state"], s["owner"]) for s in sample["slots"]], [(state, owner)] * 2)
        for info in history["changes"]:
            prev, nxt = info["earlier_sample"], info["later_sample"]
            self.assertIn((prev, nxt), ((3, 4), (5, 6), (7, 8)))
            self.assertEqual(info["outer_qpc"], [history["samples"][prev]["sample_qpc"][0], history["samples"][nxt]["sample_qpc"][1]])
            for pointer in info["evidence"]:
                self.assertIsNotNone(TEST["original"](doc, pointer))
        self.assertFalse(history["continuous_ownership_established"])
        self.assertFalse(history["direct_transfer_established"])
        self.assertFalse(history["exact_change_time_established"])

    def test_inherited_handle_rights_and_types(self):
        with TEST["one_way"]() as (a, b), ExitStack() as stack:
            h = TEST["open_mutex"](TEST["SYNCHRONIZE"], False, b.name)
            event = WIN["api"]("CreateEventW", wintypes.HANDLE, wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
            handles = [h, event(None, True, True, None), create_new(None)]
            for handle in handles:
                self.assertTrue(handle)
                stack.callback(close, handle)
                os.set_handle_inheritable(handle, True)
            options = [s for handle in handles for s in ("--inherited-mutex", handle)]
            raw = capture(a.identity, *options, "--inherited-mutex", 123456789, inherit=handles)
            doc, result = json.loads(raw), replay(raw)
            src = doc["owner_observation"]
            self.assertEqual(src["selections"][-1]["input"], "input_query_failed")
            observed = src["rounds"][0]["before"]["observation"]["entries"]
            self.assertEqual(observed[1]["pss_type"], 4)
            self.assertIsNone(observed[1]["mutant"])
            self.assertIsNone(observed[0]["mutant"])
            self.assertNotIn("sightings", result)
            for sample in result["owner_history"]["samples"]:
                self.assertEqual([x["state"] for x in sample["slots"]],
                                 ["mutex_type_data_unavailable", "mutex_type_data_unavailable", "no_owner_reported", "object_binding_unavailable"])
            self.assertEqual(result["owner_history"]["wct_comparisons"], [])
            unavailable = replay(capture([4294967295, 1, 4294967295, 1], "--inherited-mutex", handles[2], inherit=[handles[2]]))
            self.assertIsNone(unavailable["wct"]["observation_interval"])
            self.assertEqual([x["slots"][0]["state"] for x in unavailable["owner_history"]["samples"]], ["no_owner_reported"] * 2)
            self.assertEqual(unavailable["owner_history"]["wct_comparisons"], [])
            for tail in ([], ["--inherited-mutex", "0"], ["--inherited-mutex", "-1"], ["--inherited-mutex", "0x4"],
                         ["--retain-mutex", a.name] * 17):
                bad = subprocess.run(command(a.identity, *tail), capture_output=True, timeout=45)
                self.assertEqual((bad.returncode, bad.stdout), (2, b""))

    def test_two_objects_with_one_owner(self):
        with ExitStack() as stack:
            spelling, handles = name(), []
            for n in (spelling, None):
                handle = create_new(n)
                stack.callback(close, handle)
                os.set_handle_inheritable(handle, True)
                handles.append(handle)
            child, reply = stack.enter_context(streaming([sys.executable, "-I", "-B", str(HERE), "--worker", *map(str, handles)], handles))
            owner = json.loads(reply())
            child.stdin.write(b"acquire\n")
            child.stdin.flush()
            self.assertEqual(json.loads(reply()), [0, 0])
            a = stack.enter_context(TEST["start_actor"]())
            a.command("mutex", spelling, 120000)
            self.assertEqual(a.read(), dict(initial=TEST["TIMEOUT"]))
            roots = [*a.identity, "--corroborate-process", owner["pid"], owner["process_created"],
                     owner["tid"], owner["thread_created"], 3, 40]
            raw = capture(roots, "--retain-mutex", spelling, "--inherited-mutex", handles[1], inherit=[handles[1]])
            result = replay(raw)
            child.stdin.write(b"release\n")
            child.stdin.flush()
            self.assertEqual(json.loads(reply()), [1, 1])
            self.assertEqual(a.read(), dict(result=0))
            a.finish()
            child.stdin.close()
            self.assertEqual(child.wait(timeout=15), 0)
        history = result["owner_history"]
        self.assertEqual(len(result["sightings"]), 3)
        for s in history["samples"]:
            self.assertEqual([item["owner"] for item in s["slots"]], [owner, owner])
        self.assertEqual([(c["slot"], c["relation"]) for c in history["wct_comparisons"]],
                         [(0, "same_owner_at_three_observations")] * 3)

    def test_denied_type_query_preserves_named_wct(self):
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        descriptor = wintypes.LPVOID()
        convert = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.DWORD))
        convert.restype = wintypes.BOOL
        set_security = adv.SetKernelObjectSecurity
        set_security.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID)
        set_security.restype = wintypes.BOOL
        with ExitStack() as stack:
            a = stack.enter_context(TEST["start_actor"]())
            spelling = name()
            own = create_new(spelling, owned=True)
            stack.callback(close, own)
            a.command("mutex", spelling, 120000)
            self.assertEqual(a.read(), dict(initial=TEST["TIMEOUT"]))
            ordinary = list(map(str, [EXE, "--wait-chain", *a.identity, "--retain-mutex", spelling]))
            before = replay(subprocess.run(ordinary, check=True, capture_output=True, timeout=45).stdout)
            self.assertEqual(len(before["sightings"]), 1)
            self.assertTrue(convert("D:P(A;;0x00100000;;;WD)", 1, ctypes.byref(descriptor), None))
            stack.callback(WIN["api"]("LocalFree", wintypes.HANDLE, wintypes.HANDLE), descriptor)
            self.assertTrue(set_security(own, 4, descriptor))  # Only this newly created fixture mutex.
            baseline = subprocess.run(ordinary, check=True, capture_output=True, timeout=45).stdout
            raw = capture(a.identity, "--retain-mutex", spelling)
            doc, report = json.loads(raw), replay(raw)
            self.assertEqual(doc["owner_observation"]["selections"][0]["open_win32"], 5)
            self.assertEqual(report["objects"][0]["state"], "retained")
            baseline_nodes = json.loads(baseline)["query"]["nodes"]
            self.assertEqual([(n["type"], n["status"]) for n in doc["query"]["nodes"]],
                             [(n["type"], n["status"]) for n in baseline_nodes])
            self.assertEqual(report["coverage"], replay(baseline)["coverage"])
            self.assertEqual(report["wct"]["reason"], replay(baseline)["wct"]["reason"])
            self.assertTrue(all(s["slots"][0]["state"] == "object_binding_unavailable" for s in report["owner_history"]["samples"]))
            self.assertTrue(WIN["release"](own))
            self.assertEqual(a.read(), dict(result=0))
            a.finish()

    def test_broken_output_releases_owner_handles(self):
        with TEST["start_actor"]() as a, TEST["start_actor"]() as b:
            spelling = name()
            app_handle = create_new(spelling)
            try:
                args = command(TEST["paired"](a, b, 3, 800), "--retain-mutex", spelling)
                with TEST["after_first_round"](args) as (observer, _):
                    self.assertTrue(close(app_handle))
                    app_handle = None
                    retained = TEST["open_mutex"](TEST["SYNCHRONIZE"], False, spelling)
                    self.assertTrue(retained)
                    self.assertTrue(close(retained))
                    observer.stdout.close()
                    self.assertNotEqual(observer.wait(timeout=60), 0)
                new = create_new(spelling)
                self.assertTrue(close(new))
            finally:
                if app_handle:
                    close(app_handle)
            for actor in (a, b):
                actor.command("exit")
                actor.finish()

    def test_full_owner_roster_and_round_limit(self):
        with ExitStack() as stack:
            ready, completed = queue.Queue(), queue.Queue()
            stop = threading.Event()
            handles, threads = [], []
            def own(slot, handle):
                result = WIN["wait"](handle, 0)
                ready.put((slot, own_identity(), result))
                if result == 0:
                    stop.wait(90)
                    completed.put(bool(WIN["release"](handle)))
            a, b = [stack.enter_context(TEST["start_actor"]()) for _ in range(2)]
            try:
                for slot in range(16):
                    handle = create_new(None)
                    stack.callback(close, handle)
                    os.set_handle_inheritable(handle, True)
                    handles.append(handle)
                    thread = threading.Thread(target=own, args=(slot, handle))
                    thread.start()
                    threads.append(thread)
                owners = {}
                for _ in threads:
                    slot, generation, acquired = ready.get(timeout=20)
                    self.assertEqual(acquired, 0)
                    owners[slot] = generation
                options = [part for handle in handles for part in ("--inherited-mutex", handle)]
                raw = capture(TEST["paired"](a, b, 8, 1), *options, inherit=handles)
                self.assertLessEqual(len(raw), TEST["REPLAY"]["OWNER_CAPTURE_LIMIT"])
                result = replay(raw)["owner_history"]
                self.assertEqual(result["coverage"]["generation_bound_owners"], 256)
                self.assertFalse(result["changes"])
                for sample in result["samples"]:
                    self.assertEqual([row["owner"] for row in sample["slots"]], [owners[i] for i in range(16)])
            finally:
                stop.set()
                for thread in threads:
                    thread.join(20)
                    self.assertFalse(thread.is_alive())
            self.assertTrue(all(completed.get(timeout=5) for _ in threads))
            for actor in (a, b):
                actor.command("exit")
                actor.finish()

    def test_snapshot_and_generation_boundaries(self):
        with TEST["one_way"]() as (a, b):
            raw = capture(TEST["paired"](a, b, 2), "--retain-mutex", b.name)
        doc = json.loads(raw)
        base = "/owner_observation/rounds/0/before"
        at = TEST["original"]
        for ptr, key, value in (
                (base + "/observation/entries/0", "pss_flags", 1),
                (base + "/observation/entries/0", "pss_type", 4),
                (base + "/observation", "capture_win32", 5),
                (base + "/observation", "marker_win32", 5),
                (base + "/observation", "end_qpc", "1"),
                (base, "actors", []),
                (base + "/actors/0/thread", "requested", 1),
                ("/owner_observation/selections/0", "same_object", None),
                ("/owner_observation", "collector_pid", 1),
                ("/owner_observation/rounds/0", "wct_end_qpc", None),
                ("/owner_observation", "rounds", [])):
            with self.subTest(ptr=ptr, key=key), self.assertRaises(ValueError):
                changed = copy.deepcopy(doc)
                at(changed, ptr)[key] = value
                replay(encode(changed))
        for ptr, key, value, expected in (
                (base + "/observation", "walk_win32", 0, "snapshot_incomplete"),
                (base + "/discovery", "snapshot_free_win32", 6, "snapshot_incomplete"),
                (base + "/observation", "begin_qpc", None, "observer_identity_or_clock_unavailable"),
                (base + "/actors/0/thread/after", "result", 0, "owner_generation_unavailable"),
                (base + "/observation/entries/0/mutant", "owner_tid", 0, "inconsistent_owner_fields"),
                ("/owner_observation/selections/0", "close_win32", 6, "object_binding_unavailable")):
            with self.subTest(ptr=ptr, key=key):
                changed = copy.deepcopy(doc)
                at(changed, ptr)[key] = value
                item = replay(encode(changed))["owner_history"]["samples"][0]["slots"][0]
                self.assertEqual((item["state"], item["owner"]), (expected, None))
        malformed = copy.deepcopy(doc)
        actor = at(malformed, base + "/actors/0")
        for h in (actor["process"], actor["thread"]):
            for fence in ("initial", "before", "after"):
                h[fence]["tick"] = 1
        with self.assertRaisesRegex(ValueError, "bracket"):
            replay(encode(malformed))
        malformed = copy.deepcopy(doc)
        del malformed["owner_observation"]
        with self.assertRaises(ValueError):
            replay(encode(malformed))
        with self.assertRaises(ValueError):
            TEST["REPLAY"]["replay_stream"](io.BytesIO(raw + b" "), hashlib.sha256(raw).hexdigest(), False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", nargs="+", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--exe", type=Path)
    args, tests = parser.parse_known_args()
    if args.worker:
        worker(args.worker)
    else:
        if not args.exe:
            parser.error("--exe is required")
        EXE = args.exe.resolve(strict=True)
        unittest.main(argv=[sys.argv[0], *tests])
