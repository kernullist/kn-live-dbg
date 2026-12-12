"""Exercise real Windows event and semaphore waits and the pinned replay."""
import argparse
import copy
import ctypes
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


HERE = Path(__file__).resolve().parent
CLI = HERE / "replay-wait-objects.py"
READ = runpy.run_path(str(CLI))["assess"]
K = ctypes.WinDLL("kernel32", use_last_error=True)


def api(name, result, *args):
    fn = getattr(K, name)
    fn.argtypes, fn.restype = args, result
    return fn


semaphore = api("CreateSemaphoreW", w.HANDLE, w.LPVOID, w.LONG, w.LONG, w.LPCWSTR)
open_semaphore = api("OpenSemaphoreW", w.HANDLE, w.DWORD, w.BOOL, w.LPCWSTR)
event = api("CreateEventW", w.HANDLE, w.LPVOID, w.BOOL, w.BOOL, w.LPCWSTR)
release = api("ReleaseSemaphore", w.BOOL, w.HANDLE, w.LONG, ctypes.POINTER(w.LONG))
set_event = api("SetEvent", w.BOOL, w.HANDLE)
single = api("WaitForSingleObject", w.DWORD, w.HANDLE, w.DWORD)
close = api("CloseHandle", w.BOOL, w.HANDLE)
duplicate = api("DuplicateHandle", w.BOOL, w.HANDLE, w.HANDLE, w.HANDLE, ctypes.POINTER(w.HANDLE), w.DWORD, w.BOOL, w.DWORD)
self_process = api("GetCurrentProcess", w.HANDLE)
inheritance = api("SetHandleInformation", w.BOOL, w.HANDLE, w.DWORD, w.DWORD)
counter = api("QueryPerformanceCounter", w.BOOL, ctypes.POINTER(ctypes.c_longlong))


def qpc():
    value = ctypes.c_longlong()
    assert counter(ctypes.byref(value))
    return value.value


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(rows):
    return b"".join(json.dumps(r, separators=(",", ":")).encode() + b"\n" for r in rows)


def assess(raw):
    return READ(raw, pin(raw))


def action_names(view):
    return [(e["slot"], e["action"]) for e in view["wait"]["effects"]]


FIRST = "first_snapshot_ready"
EVERY = "ready_at_every_planned_snapshot"
CHANGE = "change_between_adjacent_snapshots"
SATISFIED = "wait_satisfied"
SELECTED = "slot_selected_by_wait"
CONSUMED = "wait_consumed_signal_or_permit"
PREDICTED = "slot_matches_wait_only_transition"


def verdicts(report):
    return {h["claim"]: h["verdict"] for h in report["hypotheses"]}


def proposal(report, *names):
    claims = []
    for name in names:
        finding = next(h for h in report["hypotheses"] if h["claim"] == name)
        groups = finding["required_evidence_groups"]
        assert groups
        claims.append(dict(claim=name, verdict=finding["verdict"], evidence_ids=[group[0] for group in groups]))
    return dict(schema="kn.wait_object_claim_proposal.v1", policy="kn.wait_object_claim_policy.v1",
                receipt_sha256=report["receipt_sha256"], issuer=report["issuer"], slot=report["slot"], claims=claims)


class WaitObjects(unittest.TestCase):
    def owned(self, handle):
        self.assertTrue(handle)
        self.addCleanup(close, handle)
        return handle

    def make(self, kind, initial, maximum=None, named=True):
        name = "Local\\KnWaitObjects-" + uuid.uuid4().hex if named else None
        handle = semaphore(None, initial, maximum, name) if kind == "semaphore" else event(None, kind == "manual", initial, name)
        return self.owned(handle), name

    def permits(self, handle):
        count = 0
        while True:
            result = single(handle, 0)
            if result == 258:
                return count
            self.assertEqual(result, 0)
            count += 1
            self.assertLessEqual(count, 32)

    def add_permits(self, handle, amount):
        previous = w.LONG(-1)
        self.assertTrue(release(handle, amount, ctypes.byref(previous)))
        return previous.value

    def run_capture(self, args, *, code=0, passed=(), on_record=None, save=None, collect=False, lab_reply=None):
        start = subprocess.STARTUPINFO()
        for h in passed:
            self.assertTrue(inheritance(h, 1, 1))
        if passed:
            start.lpAttributeList = {"handle_list": list(passed)}
        mode = ["--mode", "lab"] if lab_reply else ["--mode", "collect"] if collect else []
        command = [str(self.exe), *mode, "--wait-objects", *map(str, args)]
        source = subprocess.PIPE if lab_reply else subprocess.DEVNULL
        with subprocess.Popen(command, startupinfo=start, close_fds=True, stdin=source,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            lines, observed = queue.Queue(), []
            def pump():
                for line in child.stdout:
                    lines.put(line)
                lines.put(b"")
            reader = threading.Thread(target=pump, daemon=True)
            reader.start()
            try:
                while line := lines.get(timeout=45):
                    observed.append(line)
                    if on_record:
                        on_record(json.loads(line))
                    if lab_reply:
                        row = json.loads(line)
                        if row.get("kind") == "wait_offer":
                            reply = lab_reply(row)
                            if reply is None:
                                child.stdin.close()
                            elif reply:
                                child.stdin.write(reply)
                                child.stdin.flush()
                result = child.wait(timeout=10)
                self.assertEqual(result, code, child.stderr.read()[-240:])
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                reader.join(timeout=10)
        raw = b"".join(observed)
        if save:
            (self.folder / (save + ".jsonl")).write_bytes(raw)
        return raw

    def cli(self, path, *opts):
        return subprocess.run([sys.executable, "-B", str(CLI), str(path), *opts], capture_output=True, timeout=45)

    def investigate(self, raw, slot=0, *options, packet=None, code=0):
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            path = Path(tmp) / "호출 기록.jsonl"
            path.write_bytes(raw)
            mode = "--investigate" if packet is None else "--check-claims"
            data = encode([packet]) if isinstance(packet, dict) else packet
            args = [sys.executable, "-B", CLI, path, "--sha256", pin(raw), "--slot", str(slot), mode, *options]
            result = subprocess.run(args, input=data, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertEqual(path.read_bytes(), raw)
            if code == 2:
                self.assertFalse(result.stdout)
                self.assertNotIn(b"Traceback", result.stderr)
                return
            self.assertFalse(result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report["schema"], "kn.wait_object_investigation.v1")
            self.assertEqual(report["policy"], "kn.wait_object_claim_policy.v1")
            self.assertEqual((report["receipt_sha256"], report["slot"]), (pin(raw), slot))
            self.assertEqual(report["proposal_sha256"], pin(data) if data is not None else None)
            return report

    def query_copy(self, handle, rights=1):
        selected = w.HANDLE()
        self.assertTrue(duplicate(self_process(), handle, self_process(), ctypes.byref(selected), rights, True, 0))
        return self.owned(selected.value)

    @staticmethod
    def approve(offer):
        return ("approve " + offer["challenge"] + "\n").encode("ascii")

    @staticmethod
    def lab_args(mode, limit, slots, timeout=0):
        args = [mode, timeout, "--allow-capture", "--allow-consume", "--max-satisfied", limit]
        for kind, handle in slots:
            args.extend(["--inherited-" + kind, handle])
        return args

    def lab(self, mode, limit, slots, *, timeout=0, reply=None, code=0, on_record=None):
        return self.run_capture(self.lab_args(mode, limit, slots, timeout), passed=[h for _, h in slots],
                                code=code, lab_reply=reply or self.approve, on_record=on_record)

    def test_lab_approval_before_any_and_all(self):
        auto, _ = self.make("auto", True, named=False)
        manual, _ = self.make("manual", True, named=False)
        sem, _ = self.make("semaphore", 3, 6, named=False)
        slots = [(kind, self.query_copy(handle, 0x100001))
                 for kind, handle in (("event", auto), ("semaphore", sem), ("event", manual))]
        effects = ["auto_event_reset", "semaphore_decrement", "manual_event_satisfied"]
        offers = []
        def review(offer):
            self.assertEqual(offer["possible_effects"], effects)
            offers.append((offer["challenge"], qpc()))
            return self.approve(offer)

        for mode, cap in (("any", 1), ("all", 3)):
            raw = self.lab(mode, cap, slots, reply=review)
            rows = list(map(json.loads, raw.splitlines()))
            self.assertEqual([r["kind"] for r in rows], ["plan", "handles", "snapshot", "wait_offer",
                             "wait_decision", "wait_intent", "wait_return", "snapshot", "close", "end"])
            self.assertEqual({r["schema"] for r in rows}, {"kn.wait_objects.v3"})
            self.assertEqual(rows[0]["lab"]["max_satisfied"], cap)
            self.assertEqual(rows[4]["for_challenge"], offers[-1][0])
            self.assertEqual(rows[4]["status"], "approved")
            self.assertLess(int(rows[3]["qpc"]), offers[-1][1])
            self.assertLess(offers[-1][1], int(rows[6]["begin_qpc"]))
            self.assertEqual([x["granted_access"] for x in rows[2]["objects"]], [0x100001] * 3)
            self.assertEqual(rows[8]["close_win32"], [0, 0, 0])
            self.assertEqual(rows[9]["observations_attempted"], 6)
            self.assertEqual(single(auto, 0), 258)
            self.assertEqual(single(manual, 0), 0)
            self.assertEqual(self.add_permits(sem, 1), 3)
            self.assertTrue(set_event(auto))
            view = assess(raw)
            self.assertEqual(view["status"], "complete")
            self.assertEqual(action_names(view), list(enumerate(effects[:cap])))
            self.assertEqual(view["lab"]["recorded_observations"], 6)
            self.assertTrue(view["lab"]["totals_confirmed"])
            report = self.investigate(raw, 0)
            self.assertEqual(verdicts(report)["lab_wait_approved"], "supported")
            self.assertEqual(verdicts(report)[CONSUMED], "supported")
            self.assertEqual(report["lab"], view["lab"])
            fact = next(f for f in report["facts"] if f["kind"] == "native_wait_return")
            self.assertEqual(fact["evidence_lines"], [1, 2, 3, 4, 5, 6, 7])
            self.assertEqual(self.investigate(raw, packet=proposal(report, "lab_wait_approved", CONSUMED))["status"], "evaluated")
        self.assertNotEqual(offers[0][0], offers[1][0])
        self.assertEqual(self.permits(sem), 4)

    def test_lab_no_approval_no_effect(self):
        ev, _ = self.make("auto", True, named=False)
        sem, _ = self.make("semaphore", 2, 3, named=False)
        slots = [("event", self.query_copy(ev, 0x100001)), ("semaphore", self.query_copy(sem, 0x100001))]
        stale = []
        def decline(offer):
            stale.append(self.approve(offer))
            return b"decline\n"
        cases = [(decline, "declined"), (lambda _: stale[0], "invalid_reply"), (lambda _: None, "pipe_error"),
                 (lambda offer: self.approve(offer) + b"second\n", "invalid_reply"),
                 (lambda _: b"approve ", "expired")]
        for reply, status in cases:
            with self.subTest(status=status):
                raw = self.lab("all", 2, slots, reply=reply, code=1)
                rows = list(map(json.loads, raw.splitlines()))
                self.assertEqual(rows[4]["status"], status)
                self.assertEqual([r["kind"] for r in rows[5:]], ["wait_skipped", "close", "end"])
                self.assertEqual(rows[-2]["close_win32"], [0, 0])
                self.assertEqual(rows[-1]["observations_attempted"], 2)
                self.assertEqual(single(ev, 0), 0)
                self.assertTrue(set_event(ev))
                view = assess(raw)
                self.assertEqual(view["wait"]["status"], "skipped")
                self.assertEqual(view["status"], "partial")
                self.assertTrue(view["lab"]["totals_confirmed"])
                report = self.investigate(encode(rows[:5]), code=1)
                self.assertEqual(verdicts(report)["lab_wait_approved"], "refuted")
                self.assertEqual(verdicts(report)[CONSUMED], "inconclusive")
                self.assertIsNone(report["plan"]["next_observation"])
        self.assertEqual(self.permits(sem), 2)

    def test_lab_scoping_and_preflight(self):
        ev, _ = self.make("auto", True, named=False)
        named, name = self.make("auto", True)
        h = self.query_copy(ev, 0x100001)
        named_copy = self.query_copy(named, 0x100001)
        query = self.query_copy(ev)
        masked = self.query_copy(ev, 0x100003)
        good = self.lab_args("any", 1, [("event", h)])
        def unexpected(_):
            raise AssertionError("unexpected request for approval")
        bad = [[], good[:2] + good[3:], good[:3] + good[4:], good[:4] + good[6:], good + ["extra"],
               good[:6] + ["--event", name], good + good[6:], ["any", 30001, *good[2:]],
               ["sample", 1, 0, *good[2:]], ["any", 0, *good[3:5], "--allow-capture", *good[5:]]]
        bad.extend([*good[:5], cap, *good[6:]] for cap in (0, "+1", "17", "1.0", "18446744073709551617"))
        cases = [(args, "lab_wait_requires_explicit_scope") for args in bad]
        cases.append((["all", *good[1:], "--inherited-event", named_copy], "wait_effect_limit_exceeded"))
        cases.extend((good[:6] + [key, handle], "unnamed_query_sync_handles_required") for key, handle in
                     [("--inherited-event", named_copy), ("--inherited-event", query), ("--inherited-event", masked),
                      ("--inherited-semaphore", h)])
        for args, why in cases:
            with self.subTest(args=args):
                raw = self.run_capture(args, passed=[h, named_copy, query, masked], lab_reply=unexpected, code=5)
                result = json.loads(raw)
                self.assertEqual((result["mode"], result["reason"]), ("lab", why))
                self.assertNotIn(name.encode(), raw)
        alias = self.query_copy(ev, 0x100001)
        raw = self.lab("any", 1, [("event", h), ("event", alias)], reply=unexpected, code=1)
        self.assertEqual([json.loads(l)["kind"] for l in raw.splitlines()],
                         ["plan", "handles", "snapshot", "wait_skipped", "close", "end"])
        self.assertIsNone(assess(raw)["lab"]["offer_line"])
        self.assertEqual(single(ev, 0), 0)
        self.assertEqual(single(named, 0), 0)

    def test_lab_timeout_and_full_selection(self):
        ev, _ = self.make("auto", True, named=False)
        sem, _ = self.make("semaphore", 0, 3, named=False)
        slots = [("event", self.query_copy(ev, 0x100001)), ("semaphore", self.query_copy(sem, 0x100001))]
        raw = self.lab("all", 2, slots, timeout=20)
        view = assess(raw)
        self.assertEqual((view["status"], view["wait"]["status"]), ("complete", "timeout"))
        self.assertFalse(view["wait"]["effects"])
        self.assertEqual(single(ev, 0), 0)
        self.assertEqual(self.permits(sem), 0)
        handles = [self.make("auto", True, named=False)[0] for _ in range(16)]
        slots = [("event", self.query_copy(h, 0x100001)) for h in handles]
        view = assess(self.lab("all", 16, slots))
        self.assertEqual(view["status"], "complete")
        self.assertEqual(view["wait"]["native_satisfied_slots"], list(range(16)))
        self.assertEqual(view["lab"]["recorded_observations"], 32)
        self.assertEqual(view["close_win32"], [0] * 16)
        self.assertEqual([single(h, 0) for h in handles], [258] * 16)

    def test_lab_replay_binds_confirmation_and_return(self):
        event_handle, _ = self.make("auto", True, named=False)
        raw = self.lab("any", 1, [("event", self.query_copy(event_handle, 0x100001))])
        rows = list(map(json.loads, raw.splitlines()))
        self.assertEqual(single(event_handle, 0), 258)
        mutations = [(0, "lab", k, v) for k, v in
                     (("allow_capture", 1), ("allow_consume", False), ("unnamed_only", False), ("max_satisfied", True),
                      ("wait_access", 1), ("max_observations", 1), ("approval_timeout_ms", 5001),
                      ("observer_effects", []), ("observer_actions", []), ("preflight_end_qpc", "0"))]
        mutations += [(0, "selectors", 0, dict(type="event", source="named", name_utf16le="4200")),
                      (2, "objects", 0, "granted_access", 0x100003),
                      (3, "challenge", rows[0]["run"]), (3, "possible_effects", ["manual_event_satisfied"]),
                      (4, "status", "declined"), (4, "for_challenge", "f"*32), (4, "elapsed_ms", 5000),
                      (4, "win32", 5), (4, "begin_qpc", "0"), (4, "end_qpc", None),
                      (5, "wait_all", True), (5, "timeout_ms", 123), (6, "schema", "kn.wait_objects.v1"),
                      (7, "objects", 0, "granted_access", 0x100003),
                      (9, "observations_attempted", 1), (9, "snapshot_attempts", 1)]
        for *path, key, value in mutations:
            damaged = copy.deepcopy(rows)
            node = damaged
            for step in path:
                node = node[step]
            node[key] = value
            with self.subTest(mutation=(path, key, value)), self.assertRaises(ValueError):
                assess(encode(damaged))
        for end in range(1, len(rows)):
            prefix = assess(encode(rows[:end]))
            self.assertEqual(prefix["status"], "partial")
            self.assertFalse(prefix["lab"]["totals_confirmed"])
            self.assertEqual(prefix["lab"]["decision_line"], 5 if end >= 5 else None)
            self.assertEqual(prefix["lab"]["wait_intent_line"], 6 if end >= 6 else None)
            self.assertEqual(len(prefix["wait"]["effects"]), int(end >= 7))
        missing = self.investigate(encode(rows[:4] + rows[5:]), code=1)
        self.assertEqual(verdicts(missing)["lab_wait_approved"], "inconclusive")
        self.assertEqual(verdicts(missing)[CONSUMED], "inconclusive")
        torn = self.investigate(encode(rows[:6]) + b'{"seq"', code=1)
        self.assertEqual(verdicts(torn)["lab_wait_approved"], "supported")
        self.assertEqual(verdicts(torn)[CONSUMED], "inconclusive")
        self.assertEqual(torn["coverage"]["wait_status"], "return_unobserved")
        limited = self.investigate(raw, 0, "--max-lines", "1", code=1)
        self.assertEqual(limited["lab"], rows[0]["lab"])
        self.assertFalse(limited["facts"])

    def test_lab_channel_and_delivery_failures(self):
        sem, _ = self.make("semaphore", 2, 4, named=False)
        h = self.query_copy(sem, 0x100001)
        start = subprocess.STARTUPINFO()
        start.lpAttributeList = {"handle_list": [h]}
        args = self.lab_args("any", 1, [("semaphore", h)])
        cmd = [self.exe, "--mode", "lab", "--wait-objects", *map(str, args)]
        with tempfile.TemporaryDirectory(dir=self.folder) as folder:
            destination = Path(folder) / "evidence"
            with destination.open("xb") as out:
                child = subprocess.run(cmd, stdout=out, input=b"approve\n", stderr=subprocess.PIPE,
                                       close_fds=True, startupinfo=start, timeout=15)
                self.assertEqual((child.returncode, child.stderr), (3, b""))
            self.assertEqual(destination.read_bytes(), b"")
            with destination.open("rb") as source:
                child = subprocess.run(cmd, stdin=source, capture_output=True, close_fds=True, startupinfo=start, timeout=15)
                self.assertEqual((child.returncode, child.stdout, child.stderr), (3, b"", b""))
        def disconnect(command, after_intent):
            with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  close_fds=True, startupinfo=start) as process:
                watchdog = threading.Timer(35, process.kill)
                watchdog.start()
                try:
                    lines = [process.stdout.readline() for _ in range(4)]
                    offer = json.loads(lines[-1])
                    self.assertEqual(offer["kind"], "wait_offer")
                    if not after_intent:
                        process.stdout.close()
                    process.stdin.write(self.approve(offer))
                    process.stdin.flush()
                    if after_intent:
                        lines.extend([process.stdout.readline(), process.stdout.readline()])
                        self.assertEqual(json.loads(lines[-1])["kind"], "wait_intent")
                        plan = json.loads(lines[0])
                        self.assertEqual(plan["pid"], process.pid)
                        views = subprocess.check_output([self.oracle, str(process.pid), str(plan["tid"])], timeout=15)
                        samples = [json.loads(line) for line in views.splitlines()]
                        self.assertTrue(any(s["managed_thread_state"] == 5 for s in samples))
                        self.assertTrue(all(all(s[k] == plan[k] for k in ("pid", "tid", "process_created", "thread_created"))
                                            for s in samples))
                        process.stdout.close()
                        self.assertEqual(self.add_permits(sem, 2), 0)
                    self.assertEqual(process.wait(timeout=15), 3)
                finally:
                    watchdog.cancel()
                    watchdog.join()
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                return b"".join(lines)

        # Disconnect before sending a correct reply. Even a ready semaphore
        # must not be consumed if approval cannot be recorded.
        disconnect(cmd, False)
        self.assertEqual(self.permits(sem), 2)
        # After a committed intent the same exit code cannot establish that
        # no wait occurred. Release two permits and check exactly one remains.
        cmd[5] = "20000"
        prefix = disconnect(cmd, True)
        self.assertEqual(self.permits(sem), 1)
        partial = assess(prefix)
        self.assertEqual(partial["wait"]["status"], "return_unobserved")
        self.assertFalse(partial["wait"]["effects"])
        self.assertFalse(partial["lab"]["totals_confirmed"])

    def test_collect_is_passive_and_metered(self):
        auto, _ = self.make("auto", True, named=False)
        sem, name = self.make("semaphore", 2, 5)
        event_handle, first, second = map(self.query_copy, (auto, sem, sem))
        selection = ["--inherited-event", event_handle, "--inherited-semaphore", first, "--inherited-semaphore", second]
        bracket = []
        def on_record(row):
            if row["kind"] == "snapshot" and not bracket:
                bracket.append(qpc())
                self.assertEqual(self.add_permits(sem, 1), 2)
                bracket.append(qpc())

        started = qpc()
        raw = self.run_capture(["sample", 2, 600, "--allow-capture", "--max-observations", 6, *selection],
                               collect=True, passed=[event_handle, first, second], on_record=on_record)
        finished = qpc()
        self.assertNotIn(name.encode("utf-16le").hex().encode(), raw)
        rows = list(map(json.loads, raw.splitlines()))
        self.assertEqual([r["schema"] for r in rows], ["kn.wait_objects.v2"] * 6)
        self.assertEqual([r["kind"] for r in rows], ["plan", "handles", "snapshot", "snapshot", "close", "end"])
        self.assertEqual([r["seq"] for r in rows], list(range(6)))
        self.assertEqual((rows[-1]["snapshot_attempts"], rows[-1]["observations_attempted"]), (2, 6))
        self.assertEqual(rows[-2]["close_win32"], [0, 0, 0])
        self.assertTrue(rows[1]["comparisons"][-1]["same"])
        self.assertEqual([s["granted_access"] for r in rows[2:4] for s in r["objects"]], [1] * 6)
        self.assertEqual([r["objects"][1]["state"]["current_count"] for r in rows[2:4]], [2, 3])
        self.assertTrue(all(r["objects"][0]["state"] == {"manual_reset": False, "signaled": True} for r in rows[2:4]))
        self.assertLess(int(rows[2]["end_qpc"]), bracket[0])
        self.assertLess(bracket[1], int(rows[3]["begin_qpc"]))
        self.assertEqual([single(auto, 0) for _ in range(2)], [0, 258])
        self.assertEqual(self.permits(sem), 3)
        view = assess(raw)
        self.assertEqual(view["status"], "complete")
        self.assertIsNone(view["wait"])
        audit = view["collection"]
        self.assertEqual(audit["observer_effects"], ["handles_may_extend_object_lifetime", "self_snapshot_includes_other_handles"])
        self.assertEqual((audit["max_observations"], audit["recorded_observations"], audit["totals_confirmed"]), (6, 6, True))
        self.assertLessEqual(started, int(audit["preflight_begin_qpc"]))
        self.assertLessEqual(int(audit["preflight_end_qpc"]), int(rows[0]["qpc"]))
        self.assertLessEqual(int(rows[-1]["qpc"]), finished)
        self.assertEqual(READ(raw, pin(raw), 1)["collection"], audit)
        report = self.investigate(raw, 1)
        self.assertEqual(report["collection"], audit)
        self.assertEqual(verdicts(report)[CHANGE], "supported")
        self.assertEqual(self.investigate(raw, 1, packet=proposal(report, CHANGE))["collection"], audit)
        limited = self.investigate(raw, 1, "--max-lines", "0", code=1)
        self.assertEqual(limited["collection"], rows[0]["collection"])

    def test_collect_rejects_unapproved_or_ineligible_requests(self):
        auto, name = self.make("auto", True)
        query, sync, broad = (self.query_copy(auto, mask) for mask in (1, 0x100000, 0x100001))
        key = "--inherited-event"
        prefix = ["sample", 1, 0, "--allow-capture", "--max-observations"]
        selector = [key, query]
        valid = [*prefix, 1, *selector]
        invalid = [[], valid[:3] + selector, valid[:3] + valid[4:], valid[:4] + selector, valid + ["extra"],
                   ["any", 0, *selector], ["all", 0, *valid[3:]], ["sample", 9, *valid[2:]], ["sample", 1, 5001, *valid[3:]],
                   [*prefix, 1, "--event", name], [*prefix, 1, "--semaphore", name],
                   [*prefix, 2, *selector, *selector], [*prefix, 128, *(selector * 17)],
                   [*prefix, 1, key, query + 1], [*prefix, 1, key, "0x4"], [*prefix, 1, key, "-1"]]
        invalid += [[*prefix, budget, *selector] for budget in (0, 129, "1.0", "+1", "1 ", "18446744073709551617")]
        denied = [(args, "wait_capture_requires_explicit_scope") for args in invalid]
        denied += [(["sample", 2, *valid[2:]], "capture_budget_exceeded"),
                   ([*prefix, 1, "--inherited-semaphore", query], "inherited_query_handles_required"),
                   ([*prefix, 2, *selector, key, broad], "inherited_query_handles_required"),
                   ([*prefix, 1, key, sync], "inherited_query_handles_required"),
                   ([*prefix, 1, key, 0x7ffffffc], "inherited_query_handles_required")]
        for args, reason in denied:
            with self.subTest(args=args):
                raw = self.run_capture(args, code=5, collect=True, passed=[query, sync, broad])
                result = json.loads(raw)
                self.assertEqual((result["mode"], result["status"], result["reason"]), ("collect", "blocked_by_policy", reason))
                self.assertNotIn(name.encode(), raw)
        self.assertEqual(single(auto, 0), 0)
        self.assertEqual(self.run_capture(valid, code=2, passed=[query]), b"")

    def test_collect_output_and_lifetime(self):
        sem, _ = self.make("semaphore", 2, 5, named=False)
        h = self.query_copy(sem)
        start = subprocess.STARTUPINFO()
        start.lpAttributeList = {"handle_list": [h]}
        cmd = [self.exe, "--mode", "collect", "--wait-objects", "sample", "2", "0", "--allow-capture",
               "--max-observations", "2", "--inherited-semaphore", str(h)]
        query = ctypes.WinDLL("ntdll").NtQueryObject
        query.restype = w.LONG
        query.argtypes = [w.HANDLE, w.ULONG, w.LPVOID, w.ULONG, w.LPVOID]

        def handles():
            info = (w.ULONG * 14)()
            self.assertEqual(query(sem, 0, info, ctypes.sizeof(info), None), 0)
            return info[2]  # PUBLIC_OBJECT_BASIC_INFORMATION.HandleCount

        def launch(sink, code, source=subprocess.DEVNULL, argv=cmd):
            result = subprocess.run(argv, startupinfo=start, close_fds=True, stdin=source, stdout=sink,
                                    stderr=subprocess.PIPE, timeout=15)
            self.assertEqual((result.returncode, result.stderr), (code, b""))
            self.assertEqual(handles(), 2)

        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            file = Path(tmp) / "report.jsonl"
            with file.open("xb") as sink:
                launch(sink, 0)
            saved = file.read_bytes()
            self.assertEqual(assess(saved)["status"], "complete")
            with file.open("r+b") as sink:
                launch(sink, 3)
                launch(sink, 5, argv=cmd + ["--event", "PRIVATE-SENTINEL"])
            self.assertEqual(file.read_bytes(), saved)
            with file.open("w+b") as sink:
                sink.seek(4)
                launch(sink, 3)
                sink.seek(0)
                launch(sink, 3, source=sink)
                link = file.with_suffix(".link")
                os.link(file, link)
                launch(sink, 3)
                link.unlink()
            with file.open("rb") as sink:
                launch(sink, 3)
            self.assertEqual(file.read_bytes(), b"")

            cmd[6] = "1000"
            with file.open("r+b", buffering=0) as sink:
                with subprocess.Popen(cmd, startupinfo=start, close_fds=True, stdin=subprocess.DEVNULL,
                                      stdout=sink, stderr=subprocess.PIPE) as child:
                    try:
                        # Wait for both the inherited and retained handle. Only
                        # then change the output, after its first admission.
                        deadline = time.monotonic() + 10
                        while handles() < 4:
                            self.assertIsNone(child.poll())
                            self.assertLess(time.monotonic(), deadline)
                            time.sleep(.005)
                        sink.write(b"preserve")
                        self.assertEqual(child.wait(timeout=10), 3)
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
            self.assertEqual(file.read_bytes(), b"preserve")
            self.assertEqual(handles(), 2)
            with subprocess.Popen(cmd, startupinfo=start, close_fds=True, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                try:
                    child.stdout.close()
                    self.assertEqual(child.wait(timeout=10), 3)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.wait()
            self.assertEqual(handles(), 2)
            self.assertEqual(self.permits(sem), 2)

    def test_collect_budget_boundary(self):
        sem, _ = self.make("semaphore", 1, 2, named=False)
        handles = [self.query_copy(sem) for _ in range(16)]
        args = ["sample", 8, 0, "--allow-capture", "--max-observations", 128]
        for h in handles:
            args.extend(["--inherited-semaphore", h])
        raw = self.run_capture(args, collect=True, passed=handles)
        self.assertLess(len(raw), 128 * 1024)
        view = assess(raw)
        self.assertEqual(view["collection"]["recorded_observations"], 128)
        self.assertEqual(view["close_win32"], [0] * 16)
        self.assertEqual(len(view["comparisons"]), 120)
        self.assertEqual(view["status"], "complete")
        args[5] = 127
        self.assertEqual(json.loads(self.run_capture(args, code=5, passed=handles, collect=True))["reason"], "capture_budget_exceeded")
        self.assertEqual(self.permits(sem), 1)

    def test_collect_incomplete_self_walk(self):
        # Force the real 4096-call bound with local query handles. Only the
        # last handle is selected, regardless of the native enumeration order.
        sem, _ = self.make("semaphore", 2, 3, named=False)
        copies = [self.query_copy(sem) for _ in range(4100)]
        raw = self.run_capture(["sample", 1, 0, "--allow-capture", "--max-observations", 1,
                                "--inherited-semaphore", copies[-1]], collect=True, passed=copies, code=1)
        snap = json.loads(raw.splitlines()[2])
        self.assertEqual([snap[k] for k in ("capture_win32", "marker_win32", "walk_win32",
                                            "marker_free_win32", "snapshot_free_win32")], [0] * 5)
        self.assertEqual(len(snap["objects"]), 1)
        view = assess(raw)
        self.assertEqual(view["status"], "partial")
        self.assertIsNone(view["snapshots"][0]["slots"][0]["state"])
        self.assertEqual(view["collection"]["recorded_observations"], 1)
        self.assertEqual(view["close_win32"], [0])
        self.assertEqual(self.permits(sem), 2)

    def test_collect_replay_checks_charges_even_on_loss(self):
        ev, _ = self.make("manual", True, named=False)
        h = self.query_copy(ev)
        raw = self.run_capture(["sample", 2, 0, "--allow-capture", "--max-observations", 2, "--inherited-event", h],
                               collect=True, passed=[h])
        rows = list(map(json.loads, raw.splitlines()))
        mutations = [(0, "collection", k, value) for k, value in
                     (("max_observations", 1), ("max_observations", 129), ("requested_observations", True),
                      ("query_access", 3), ("allow_capture", 1), ("mode", "observe"),
                      ("preflight_begin_qpc", rows[-1]["qpc"]), ("preflight_end_qpc", "0"),
                      ("observer_actions", []), ("observer_effects", []))]
        mutations += [(1, "schema", "kn.wait_objects.v1"), (0, "mode", "all"), (2, "objects", 0, "granted_access", 0x100001),
                      (3, "kind", "wait_skipped"), (-1, "snapshot_attempts", 1), (-1, "observations_attempted", 3),
                      (0, "selectors", 0, dict(type="event", source="named", name_utf16le="4100"))]
        for *path, key, value in mutations:
            mutated = copy.deepcopy(rows)
            node = mutated
            for step in path:
                node = node[step]
            node[key] = value
            with self.subTest(mutation=(path, key, value)), self.assertRaises(ValueError):
                assess(encode(mutated))
        for fragment in [encode(rows[:3]) + b'{"seq"', encode(rows[:3] + rows[4:])]:
            view = assess(fragment)
            self.assertEqual(view["status"], "partial")
            self.assertEqual(view["collection"]["recorded_observations"], 1)
            self.assertIsNone(view["collection"]["close_win32"])
            self.assertFalse(view["collection"]["totals_confirmed"])
        rows[2].update(capture_win32=5, marker_win32=None, walk_win32=None, marker_free_win32=None,
                       snapshot_free_win32=None, objects=[None])
        rows[-2]["close_win32"] = [6]
        view = assess(encode(rows))
        self.assertEqual(view["status"], "partial")
        self.assertEqual(view["collection"]["close_win32"], [6])
        self.assertEqual(view["collection"]["recorded_observations"], 2)
        self.assertTrue(view["collection"]["totals_confirmed"])
        self.assertIsNone(view["snapshots"][0]["slots"][0]["state"])

    def test_passive_preserves_aliases_event_signals_and_counts(self):
        sem, sn = self.make("semaphore", 3, 7)
        auto, an = self.make("auto", True)
        manual, mn = self.make("manual", True)
        raw = self.run_capture(["sample", 2, 0, "--semaphore", sn, "--event", an, "--event", mn, "--inherited-semaphore", sem],
                               passed=[sem], save="passive")
        view = assess(raw)
        self.assertEqual(view["status"], "complete")
        self.assertIsNone(view["wait"])
        self.assertEqual([p["slots"] for p in view["comparisons"] if p["relation"] == "same"], [[0, 3]])
        for sample in view["snapshots"]:
            states = [s["state"] for s in sample["slots"]]
            self.assertEqual(states[0], dict(current_count=3, maximum_count=7))
            self.assertEqual(states[0], states[3])
            self.assertEqual(states[1:3], [dict(manual_reset=False, signaled=True), dict(manual_reset=True, signaled=True)])
        self.assertEqual(self.permits(sem), 3)
        self.assertEqual([single(auto, 0), single(auto, 0), single(manual, 0), single(manual, 0)], [0, 258, 0, 0])

    def test_wait_any_priority_and_wait_all_consumption(self):
        sem, sn = self.make("semaphore", 3, 4)
        auto, an = self.make("auto", True)
        manual, mn = self.make("manual", True)
        selectors = ["--semaphore", sn, "--event", an, "--event", mn]
        first = assess(self.run_capture(["any", 0, *selectors], save="any"))
        self.assertEqual(first["wait"]["result"], 0)
        self.assertEqual(action_names(first), [(0, "semaphore_decrement")])
        second = assess(self.run_capture(["all", 0, *selectors], save="all"))
        self.assertEqual(second["wait"]["native_satisfied_slots"], [0, 1, 2])
        self.assertEqual(action_names(second), [(0, "semaphore_decrement"), (1, "auto_event_reset"), (2, "manual_event_satisfied")])
        self.assertEqual(self.permits(sem), 1)
        self.assertEqual([single(auto, 0), single(manual, 0), single(manual, 0)], [258, 0, 0])
        later = assess(self.run_capture(["any", 0, *selectors]))
        self.assertEqual(later["wait"]["result"], 2)
        self.assertEqual(action_names(later), [(2, "manual_event_satisfied")])

    def test_wait_all_timeout_preserves_ready_members(self):
        sem, sn = self.make("semaphore", 2, 3)
        auto, an = self.make("auto", True)
        _, mn = self.make("manual", False)
        view = assess(self.run_capture(["all", 80, "--semaphore", sn, "--event", an, "--event", mn], save="timeout"))
        self.assertEqual((view["status"], view["wait"]["status"], action_names(view)), ("complete", "timeout", []))
        self.assertFalse(view["observed_changes"])
        self.assertEqual((self.permits(sem), single(auto, 0)), (2, 0))

    def test_external_release_after_observed_blocked_wait(self):
        sem, _ = self.make("semaphore", 0, 5, named=False)
        _, en = self.make("manual", True)
        state = {}
        def supply(row):
            if row["kind"] == "plan":
                state["plan"] = row
            if row["kind"] == "wait_intent":
                p = state["plan"]
                for attempt in range(2):
                    state["from"] = qpc()
                    views = subprocess.check_output([self.oracle, str(p["pid"]), str(p["tid"])], timeout=15)
                    samples = [json.loads(line) for line in views.splitlines()]
                    self.assertTrue(any(s["managed_thread_state"] == 5 for s in samples))
                    self.assertTrue(all(all(s[k] == p[k] for k in ("pid", "tid", "process_created", "thread_created")) for s in samples))
                    (self.folder / f"external-witness-{attempt+1}.jsonl").write_bytes(views)
                state["before_release"] = qpc()
                self.assertEqual(self.add_permits(sem, 3), 0)
        raw = self.run_capture(["all", 15000, "--inherited-semaphore", sem, "--event", en], passed=[sem], on_record=supply, save="external")
        view = assess(raw)
        call = view["wait"]
        self.assertEqual(call["native_satisfied_slots"], [0, 1])
        self.assertLess(int(call["begin_qpc"]), state["from"])
        self.assertLess(state["before_release"], int(call["end_qpc"]))
        self.assertEqual(self.permits(sem), 2)
        self.assertEqual(view["observed_changes"], [dict(slot=0, property="current_count", before=0, after=2,
            from_qpc=view["snapshots"][0]["begin_qpc"], through_qpc=view["snapshots"][1]["end_qpc"], evidence_lines=[3, 6])])
        report = self.investigate(raw)
        self.assertEqual(verdicts(report), {FIRST: "refuted", EVERY: "refuted", CHANGE: "supported", SATISFIED: "supported",
                                           SELECTED: "supported", CONSUMED: "supported", PREDICTED: "refuted"})
        self.assertEqual(report["wait_only_prediction"]["comparison"], "initially_not_ready")
        self.assertFalse(report["external_actor_identified"])
        check = self.investigate(raw, packet=proposal(report, CONSUMED, PREDICTED))
        self.assertEqual([item["result"] for item in check["proposal_checks"]], ["verified", "verified"])

    def test_sample_changes_and_unobserved_round_trip(self):
        sem, sn = self.make("semaphore", 1, 5)
        actions = []
        def change(row):
            if row["kind"] != "snapshot" or len(actions) == 2:
                return
            begin = qpc()
            if not actions:
                self.assertEqual(self.add_permits(sem, 2), 1)
            else:
                self.assertEqual(single(sem, 0), 0)
                self.assertEqual(self.add_permits(sem, 1), 2)
            actions.append((begin, qpc()))
        raw = self.run_capture(["sample", 3, 900, "--semaphore", sn], on_record=change, save="changes")
        view = assess(raw)
        samples = view["snapshots"]
        self.assertEqual([s["slots"][0]["state"]["current_count"] for s in samples], [1, 3, 3])
        for i, (begin, end) in enumerate(actions):
            self.assertLess(int(samples[i]["end_qpc"]), begin)
            self.assertLess(end, int(samples[i+1]["begin_qpc"]))
        self.assertEqual(view["observed_changes"], [dict(slot=0, property="current_count", before=1, after=3,
            from_qpc=samples[0]["begin_qpc"], through_qpc=samples[1]["end_qpc"], evidence_lines=[3, 4])])
        report = self.investigate(raw)
        self.assertEqual(verdicts(report), {FIRST: "supported", EVERY: "supported", CHANGE: "supported"})
        self.assertFalse(report["continuous_readiness_established"])
        self.assertIsNone(report["wait_only_prediction"])
        packet = proposal(report, CHANGE, EVERY)
        self.assertEqual([len(c["evidence_ids"]) for c in packet["claims"]], [2, 3])
        self.assertEqual(self.investigate(raw, packet=packet)["status"], "evaluated")

    def test_alias_wrong_type_rights_and_partial_admission(self):
        sem, sn = self.make("semaphore", 2, 5)
        evt, _ = self.make("auto", True, named=False)
        restricted = w.HANDLE()
        self.assertTrue(duplicate(self_process(), sem, self_process(), ctypes.byref(restricted), 1, True, 0))
        query_only = self.owned(restricted.value)
        self.assertTrue(duplicate(self_process(), sem, self_process(), ctypes.byref(restricted), 0x100000, True, 0))
        sync_only = self.owned(restricted.value)
        cases = [(["--semaphore", sn, "--inherited-semaphore", sem], [sem]),
                 (["--semaphore", sn, "--inherited-semaphore", evt], [evt]),
                 (["--inherited-semaphore", query_only], [query_only]),
                 (["--inherited-semaphore", sync_only], [sync_only]),
                 (["--semaphore", sn, "--event", sn+"-missing"], [])]
        for index, (args, inherited) in enumerate(cases):
            with self.subTest(index=index):
                raw = self.run_capture(["any", 0, *args], code=1, passed=inherited)
                view = assess(raw)
                self.assertEqual((view["status"], view["wait"]["status"], view["wait"]["intent_line"]), ("partial", "skipped", None))
                report = self.investigate(raw, code=1)
                self.assertEqual(report["coverage"]["wait_status"], "skipped")
                self.assertEqual([verdicts(report)[key] for key in (SATISFIED, SELECTED, CONSUMED, PREDICTED)], ["inconclusive"] * 4)
        partial = assess(self.run_capture(["sample", 1, 0, "--semaphore", sn, "--event", sn+"-missing"], code=1))
        self.assertEqual([s["status"] for s in partial["snapshots"][0]["slots"]], ["observed", "no_handle"])
        partial = assess(self.run_capture(["sample", 1, 0, "--inherited-semaphore", sync_only], code=1, passed=[sync_only]))
        self.assertIsNone(partial["snapshots"][0]["slots"][0]["state"])
        self.assertEqual((self.permits(sem), single(evt, 0)), (2, 0))

    def test_sixteen_slots_eight_samples(self):
        objects = [self.make("semaphore", i, 17) for i in range(16)]
        selectors = [v for _, n in objects for v in ("--semaphore", n)]
        raw = self.run_capture(["sample", 8, 0, *selectors], save="maximum")
        view = assess(raw)
        self.assertEqual(len(view["comparisons"]), 120)
        self.assertEqual(len(view["snapshots"]), 8)
        for sample in view["snapshots"]:
            self.assertEqual([s["state"]["current_count"] for s in sample["slots"]], list(range(16)))
        report = self.investigate(raw, 15)
        self.assertEqual(verdicts(report), {FIRST: "supported", EVERY: "supported", CHANGE: "inconclusive"})
        self.assertEqual(report["coverage"]["qualified_snapshots"], 8)
        packet = proposal(report, EVERY)
        self.assertEqual(len(packet["claims"][0]["evidence_ids"]), 8)
        self.assertEqual(self.investigate(raw, 15, packet=packet)["status"], "evaluated")
        packet["claims"][0]["evidence_ids"].pop(3)
        missing = self.investigate(raw, 15, packet=packet, code=1)
        self.assertEqual(missing["proposal_checks"][0]["result"], "missing_required_witness")
        for args in (["sample", 9, 0, *selectors], ["any", 30001, *selectors], ["all", 0, *selectors, "--event", "overflow"],
                     ["sample", 1, 0, "--inherited-event", 0], ["any", 0, "--event", ""]):
            self.assertFalse(self.run_capture(args, code=2))

    def test_alias_conflicts_keep_individual_observations(self):
        _, sn = self.make("semaphore", 2, 5)
        args = ["sample", 2, 0, *(["--semaphore", sn]*3)]
        rows = [json.loads(l) for l in self.run_capture(args).splitlines()]
        inconsistent = copy.deepcopy(rows)
        inconsistent[1]["comparisons"][1] = dict(same=False, win32=1656)
        view = assess(encode(inconsistent))
        self.assertEqual(view["status"], "partial")
        conflict, = view["alias_conflicts"]
        self.assertEqual((conflict["reason"], conflict["comparison_indices"], conflict["distinct_indices"]),
                         ("inconsistent_handle_comparisons", [0, 2], [1]))
        for r in rows[2:4]:
            r["objects"][2]["state"]["maximum_count"] = 7
        view = assess(encode(rows))
        conflict, = view["alias_conflicts"]
        self.assertEqual((conflict["property"], conflict["first_observation"], conflict["other_observation"]), ("maximum_count", [3, 0], [3, 2]))
        self.assertEqual(view["snapshots"][1]["slots"][2]["state"]["maximum_count"], 7)
        self.assertEqual(view["status"], "partial")
        for conflicting in (inconsistent, rows):
            report = self.investigate(encode(conflicting), 1, code=1)
            self.assertEqual(set(verdicts(report).values()), {"inconclusive"})
            self.assertTrue(report["coverage"]["alias_conflicts"])
            self.assertEqual(len(report["facts"]), 2)
        for r in rows[2:4]:
            r["objects"][2]["state"].update(maximum_count=5, current_count=1)
        self.assertEqual(assess(encode(rows))["status"], "complete")  # Per-handle reads can bracket a concurrent release.

    def test_incomplete_walk_and_disconnected_output(self):
        sem, sn = self.make("semaphore", 2, 5)
        raw = self.run_capture(["sample", 1, 0, "--semaphore", sn])
        rows = [json.loads(l) for l in raw.splitlines()]
        rows[2]["walk_win32"] = 0  # A bounded walk stopped before ERROR_NO_MORE_ITEMS.
        view = assess(encode(rows))
        self.assertEqual((view["status"], view["snapshots"][0]["slots"][0]["status"]), ("partial", "snapshot_incomplete"))
        self.assertIsNone(view["snapshots"][0]["slots"][0]["state"])
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        with os.fdopen(write_fd, "wb") as sink:
            child = subprocess.run([self.exe, "--wait-objects", "any", "0", "--semaphore", sn], stdout=sink,
                                   stderr=subprocess.PIPE, timeout=45)
        self.assertEqual(child.returncode, 1)
        self.assertEqual(self.permits(sem), 2)

    def test_replay_prefix_and_conflicts(self):
        _, sn = self.make("semaphore", 2, 5)
        _, en = self.make("manual", True)
        rows = [json.loads(l) for l in self.run_capture(["all", 0, "--semaphore", sn, "--event", en]).splitlines()]
        for stop in range(1, len(rows)):
            view = assess(encode(rows[:stop]))
            self.assertFalse(view["journal_complete"])
            self.assertEqual(view["wait"]["native_satisfied_slots"], [0, 1] if stop >= 5 else [])
        before_return = assess(encode(rows[:4])+b'{"seq"')
        self.assertEqual((before_return["wait"]["status"], before_return["trailing_bytes"]), ("return_unobserved", 6))
        gap = assess(encode(rows[:4]+rows[5:]))
        self.assertEqual((gap["missing_sequences"], gap["wait"]["status"], gap["qualified_prefix_lines"]), ([[4, 4]], "return_unobserved", 4))
        bad = copy.deepcopy(rows)
        bad[5]["objects"][0]["state"]["maximum_count"] += 1
        view = assess(encode(bad))
        self.assertEqual(view["property_conflicts"], [dict(slot=0, property="maximum_count", evidence_lines=[3, 6])])
        self.assertEqual(view["status"], "partial")
        self.assertEqual(action_names(view), [(1, "manual_event_satisfied")])
        nonzero = copy.deepcopy(rows)
        nonzero[4]["result"] = 1
        self.assertEqual(assess(encode(nonzero))["wait"]["native_satisfied_slots"], [0, 1])
        for line, key, value in ((3, "slots", [1, 0]), (3, "wait_all", False), (4, "win32", 6), (5, "run", "a"*32),
                                 (4, "begin_qpc", "0"), (6, "close_win32", [None, 0])):
            invalid = copy.deepcopy(rows)
            invalid[line][key] = value
            with self.assertRaises(ValueError):
                assess(encode(invalid))
        for result, error, status in ((0xffffffff, 6, "failed"), (128, None, "unexpected_return")):
            returned = copy.deepcopy(rows)
            returned[4].update(result=result, win32=error)
            view = assess(encode(returned))
            self.assertEqual((view["wait"]["status"], view["status"], action_names(view)), (status, "partial", []))
            self.assertIsNone(view["wait"]["call_relation"])

    def test_retired_capture_cli_pin_and_output_alias(self):
        sn = "Local\\KnWaitObjects-" + uuid.uuid4().hex
        sem = semaphore(None, 1, 3, sn)
        self.assertTrue(sem)
        try:
            raw = self.run_capture(["any", 0, "--semaphore", sn])
            self.assertEqual(self.permits(sem), 0)
        finally:
            close(sem)
        self.assertFalse(open_semaphore(1, False, sn))
        self.assertEqual(ctypes.get_last_error(), 2)
        replacement = self.owned(semaphore(None, 3, 3, sn))
        path = self.folder / "replay.jsonl"
        path.write_bytes(raw)
        first = self.cli(path, "--sha256", pin(raw))
        self.assertEqual(first.returncode, 0)
        self.assertEqual(first.stdout, self.cli(path, "--sha256", pin(raw)).stdout)
        self.assertEqual(self.cli(path, "--sha256", "0"*64).returncode, 2)
        alias = self.folder / "alias.jsonl"
        alias.hardlink_to(path)
        with alias.open("ab") as sink:
            run = subprocess.run([sys.executable, "-B", CLI, path, "--help"], stdout=sink, stderr=sink, timeout=45)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(path.read_bytes(), raw)
        report = self.investigate(raw)
        self.assertEqual(verdicts(report)[CONSUMED], "supported")
        self.assertEqual(report["facts"][0]["state"]["current_count"], 1)
        self.assertEqual(self.permits(replacement), 3)

    def test_slot_citations_resolve_in_original_bytes(self):
        _, sn = self.make("semaphore", 2, 5)
        _, en = self.make("auto", True)
        raw = self.run_capture(["any", 0, "--semaphore", sn, "--event", en], save="slot-any")
        # Pin a second serialization with the BOM, CRLF and unusual whitespace intact.
        variants = [raw, b"\xef\xbb\xbf" + b"".join(b" " + line + b" \r\n" for line in raw.splitlines())]
        for source in variants:
            physical = source.splitlines(keepends=True)
            for slot in (0, 1):
                view = READ(source, pin(source), slot)
                self.assertEqual(view["receipt_sha256"], pin(source))
                self.assertEqual((view["status"], view["wait_status"], view["selected_by_wait"]), ("complete", "satisfied", slot == 0))
                self.assertEqual(view["effect"]["action"] if view["effect"] else None, "semaphore_decrement" if slot == 0 else None)
                self.assertEqual(len(view["sources"]), len(physical))
                offset = 0
                for i, (ref, line) in enumerate(zip(view["sources"], physical), 1):
                    self.assertEqual((ref["line"], ref["byte_offset"], ref["byte_length"], ref["line_sha256"]),
                                     (i, offset, len(line), pin(line)))
                    end = offset + len(line)
                    native = json.loads(source[offset:end])
                    self.assertEqual(ref["kind"], native["kind"])
                    value = native
                    for part in ref["json_pointer"].split("/")[1:]:
                        value = value[int(part) if isinstance(value, list) else part]
                    if ref["kind"] == "plan":
                        self.assertEqual(value, view["selector"])
                    elif ref["kind"] == "snapshot":
                        snap = next(s for s in view["observations"] if s["line"] == i)
                        self.assertEqual(value["state"], snap["state"])
                    elif ref["kind"] == "wait_intent":
                        self.assertEqual(value, slot)
                    elif ref["kind"] == "wait_return":
                        self.assertIs(view["selected_by_wait"], value == slot)
                    offset = end
                self.assertEqual(offset, len(source))

    def test_last_slot_selected_and_alias_comparison_sources(self):
        clear = [self.make("manual", False)[1] for _ in range(15)]
        sem, name = self.make("semaphore", 1, 3)
        args = ["any", 0]
        for en in clear:
            args.extend(["--event", en])
        raw = self.run_capture([*args, "--semaphore", name], save="slot-last")
        rows = [json.loads(line) for line in raw.splitlines()]
        self.assertEqual(rows[4]["result"], 15)
        for slot in range(16):
            view = READ(raw, pin(raw), slot)
            self.assertIs(view["selected_by_wait"], slot == 15)
            self.assertEqual(len(view["comparisons"]), 15)
            self.assertTrue(all(p["relation"] == "distinct" for p in view["comparisons"]))
        self.assertEqual(READ(raw, pin(raw), 15)["effect"]["action"], "semaphore_decrement")
        self.assertEqual(self.permits(sem), 0)
        raw = self.run_capture(["sample", 1, 0, "--semaphore", name, "--event", clear[0], "--inherited-semaphore", sem],
                               passed=[sem], save="slot-alias")
        view = READ(raw, pin(raw), 2)
        self.assertEqual([(p["slots"], p["relation"]) for p in view["comparisons"]], [([0, 2], "same"), ([1, 2], "distinct")])
        rows = [json.loads(line) for line in raw.splitlines()]
        for pair in view["comparisons"]:
            _, key, index = pair["json_pointer"].split("/")
            native = rows[pair["line"]-1][key][int(index)]
            self.assertEqual(native, pair["native"])
            self.assertIs(native["same"], pair["relation"] == "same")

    def test_slot_handles_partial_evidence_and_disputed_effects(self):
        _, sn = self.make("semaphore", 2, 5)
        _, en = self.make("manual", True)
        raw = self.run_capture(["all", 0, "--semaphore", sn, "--event", en])
        lines = raw.splitlines(keepends=True)
        cases = ((b"".join(lines[:4]) + lines[4][:12], 4, "return_unobserved", None),
                 (b"".join(lines[:3] + lines[4:]), 3, "unobserved", None),
                 (b"".join(lines[:5]), 5, "satisfied", True))
        for source, count, outcome, selected in cases:
            view = READ(source, pin(source), 0)
            self.assertEqual((view["status"], view["wait_status"], view["selected_by_wait"]), ("partial", outcome, selected))
            self.assertEqual([r["line"] for r in view["sources"]], list(range(1, count+1)))
            self.assertEqual(view["effect"]["action"] if view["effect"] else None, "semaphore_decrement" if selected else None)
        rows = [json.loads(line) for line in lines]
        rows[5]["objects"][0]["state"]["maximum_count"] += 1
        source = encode(rows)
        affected, peer = [READ(source, pin(source), slot) for slot in (0, 1)]
        self.assertTrue(affected["selected_by_wait"] and peer["selected_by_wait"])
        self.assertEqual((affected["status"], affected["effect"], affected["property_conflicts"][0]["evidence_lines"]),
                         ("partial", None, [3, 6]))
        self.assertEqual((peer["effect"]["action"], peer["property_conflicts"]), ("manual_event_satisfied", []))
        _, clear = self.make("manual", False)
        for args, outcome in ((["all", 0, "--semaphore", sn, "--event", clear], "timeout"),
                              (["sample", 2, 0, "--semaphore", sn], None)):
            source = self.run_capture(args)
            view = READ(source, pin(source), 0)
            self.assertEqual((view["status"], view["wait_status"], view["selected_by_wait"], view["effect"]),
                             ("complete", outcome, None, None))

    def test_wait_claims_keep_readiness_selection_and_effect_separate(self):
        sem, sn = self.make("semaphore", 3, 4)
        auto, an = self.make("auto", True)
        manual, mn = self.make("manual", True)
        slots = ["--semaphore", sn, "--event", an, "--event", mn]
        one = self.run_capture(["any", 0, *slots])
        all_ready = self.run_capture(["all", 0, *slots])
        timeout = self.run_capture(["all", 0, *slots])
        self.assertEqual((self.permits(sem), single(auto, 0), single(manual, 0)), (1, 258, 0))

        report = self.investigate(one, 1)
        self.assertEqual(verdicts(report), {FIRST: "supported", EVERY: "supported", CHANGE: "inconclusive",
                         SATISFIED: "supported", SELECTED: "refuted", CONSUMED: "refuted", PREDICTED: "supported"})
        self.assertEqual(report["wait_only_prediction"]["slot_action"], "not_selected")
        actions = ("semaphore_decrement", "auto_event_reset", "manual_event_satisfied")
        for slot, action in enumerate(actions):
            result = self.investigate(all_ready, slot)
            v = verdicts(result)
            self.assertEqual((v[SELECTED], v[SATISFIED], v[PREDICTED]), ("supported",) * 3)
            self.assertEqual(v[CONSUMED], "refuted" if slot == 2 else "supported")
            self.assertEqual(result["wait_only_prediction"]["slot_action"], action)
            self.assertEqual(result["wait_only_prediction"]["expected_after"], result["facts"][1]["state"])
            self.assertFalse(result["wait_only_cause_established"])
            self.assertEqual(result["coverage"]["wait_status"], "satisfied")
            blocked = self.investigate(timeout, slot)
            b = verdicts(blocked)
            self.assertEqual(b[FIRST], "refuted" if slot == 1 else "supported")
            self.assertEqual(b[SATISFIED], "refuted")
            self.assertEqual([b[k] for k in (SELECTED, CONSUMED, PREDICTED)], ["inconclusive"] * 3)
            self.assertEqual(self.investigate(timeout, slot, packet=proposal(blocked, SATISFIED))["status"], "evaluated")

    def test_claim_proof_bytes_and_rejections(self):
        _, sn = self.make("semaphore", 1, 4)
        _, en = self.make("auto", True)
        original = self.run_capture(["all", 0, "--semaphore", sn, "--event", en])
        raw = b"\xef\xbb\xbf" + b"".join(b" " + line + b" \r\n" for line in original.splitlines())
        report = self.investigate(raw)
        self.assertNotIn("name_utf16le", json.dumps(report))
        self.assertEqual(report["sources"], READ(raw, pin(raw), 0)["sources"])
        for part in report["sources"]:
            at = part["byte_offset"]
            chunk = raw[at:at + part["byte_length"]]
            self.assertEqual((pin(chunk), chunk), (part["line_sha256"], raw.splitlines(keepends=True)[part["line"] - 1]))
        for fact in report["facts"]:
            body = {key: value for key, value in fact.items() if key != "id"}
            self.assertEqual(fact["id"], pin(encode([["kn.wait_object_fact.v1", pin(raw), body]])))
        before, after, returned = [f["id"] for f in report["facts"]]
        self.assertEqual([f["evidence_lines"] for f in report["facts"]], [[1, 2, 3], [1, 2, 6], [1, 2, 3, 4, 5]])
        packet = proposal(report, PREDICTED, CHANGE, SELECTED, CONSUMED, EVERY)
        self.assertEqual([r["evidence_ids"] for r in packet["claims"]],
                         [[before, returned, after], [before, after], [returned], [before, returned], [after]])
        self.assertEqual(self.investigate(raw, packet=packet)["status"], "evaluated")
        self.investigate(original, packet=packet, code=2)
        stale = self.investigate(original, packet=dict(packet, receipt_sha256=pin(original)), code=1)
        self.assertEqual({r["result"] for r in stale["proposal_checks"]}, {"citation_outside_decisive_evidence"})
        crossed = self.investigate(raw, 1, packet=dict(packet, slot=1), code=1)
        self.assertEqual(crossed["proposal_checks"][0]["result"], "citation_outside_decisive_evidence")

        mixed = copy.deepcopy(packet)
        mixed["claims"][0]["evidence_ids"].remove(returned)
        mixed["claims"][1]["verdict"] = "refuted"
        mixed["claims"][2]["evidence_ids"].append(before)
        rejected = self.investigate(raw, packet=mixed, code=1)
        self.assertEqual([c["result"] for c in rejected["proposal_checks"]],
                         ["missing_required_witness", "verdict_not_established", "citation_outside_decisive_evidence", "verified", "verified"])
        first = packet["claims"][0]
        for update in (dict(slot=True), dict(slot=1), dict(slot=-1), dict(command="ignored"), dict(policy="unknown"),
                       dict(issuer=dict(packet["issuer"], thread_created="1")), dict(schema="kn.wait_claim_proposal.v1"),
                       dict(claims=[first, first]), dict(claims=[dict(first, evidence_ids=[before, before])]),
                       dict(claims=[dict(first, claim="unknown")]), dict(claims=[dict(first, verdict="inconclusive")])):
            self.investigate(raw, packet=dict(packet, **update), code=2)
        data = encode([packet])
        for malformed in (b"null", b"[]", b"\xff", data.replace(b'"slot":0', b'"slot":1,"slot":0'), data.ljust(32769)):
            self.investigate(raw, packet=malformed, code=2)
        self.assertEqual(self.investigate(raw, packet=data.ljust(32768))["status"], "evaluated")

    def test_claims_respect_commit_boundaries(self):
        _, sn = self.make("semaphore", 1, 5)
        raw = self.run_capture(["all", 0, "--semaphore", sn])
        lines = raw.splitlines(keepends=True)
        packet = proposal(self.investigate(raw), SELECTED)
        for opts in (("--max-lines", "-1"), ("--max-lines", "33"), ("--slot", "1"), ("--sha256", pin(raw)),
                     ("--check-report", pin(raw)), ("--check-claims",)):
            self.investigate(raw, 0, *opts, code=2)
        for budget in (0, 7):
            deferred = self.investigate(raw, 0, "--max-lines", str(budget), packet=packet, code=1)
            self.assertEqual((deferred["status"], deferred["plan"]["evaluated_lines"]), ("deferred", 0))
            self.assertFalse(deferred["facts"] or deferred["issuer"] or deferred["sources"] or deferred["proposal_checks"])
        self.assertEqual(self.investigate(raw, 0, "--max-lines", "8", packet=packet)["status"], "evaluated")

        for i in range(1, len(lines)):
            partial = b"".join(lines[:i]) + b'{"kind":'
            r = self.investigate(partial, code=1)
            self.assertEqual((r["replay_status"], r["plan"]["evaluated_lines"]), ("partial", i))
            self.assertEqual(verdicts(r)[SELECTED], "supported" if i >= 5 else "inconclusive")
            self.assertEqual(verdicts(r)[PREDICTED], "supported" if i >= 6 else "inconclusive")
        gap = b"".join(lines[:4] + lines[5:])
        r = self.investigate(gap, code=1)
        self.assertEqual((r["plan"]["committed_lines"], r["plan"]["evaluated_lines"]), (7, 4))
        self.assertEqual(r["coverage"]["missing_sequences"], [[4, 4]])
        self.assertEqual(verdicts(r)[SELECTED], "inconclusive")
        self.assertEqual(self.investigate(gap, 0, "--max-lines", "4", code=1)["status"], "deferred")
        r = self.investigate(gap, packet=proposal(r, FIRST), code=1)
        self.assertEqual((r["status"], r["proposal_checks"][0]["result"]), ("evaluated", "verified"))

        rows = [json.loads(line) for line in lines]
        rows[5]["objects"][0]["state"]["current_count"] = 2
        contrary = self.investigate(encode(rows))
        self.assertEqual(verdicts(contrary)[PREDICTED], "refuted")
        self.assertEqual(contrary["wait_only_prediction"]["comparison"], "different")
        rows[5]["objects"][0]["state"]["maximum_count"] += 1
        conflict = self.investigate(encode(rows), code=1)
        self.assertEqual(verdicts(conflict), {FIRST: "inconclusive", EVERY: "inconclusive", CHANGE: "inconclusive",
                         SATISFIED: "supported", SELECTED: "supported", CONSUMED: "inconclusive", PREDICTED: "inconclusive"})
        rows = [json.loads(line) for line in lines]
        rows[4]["begin_qpc"] = None
        untimed = self.investigate(encode(rows), code=1)
        self.assertEqual((verdicts(untimed)[CONSUMED], verdicts(untimed)[PREDICTED]), ("supported", "inconclusive"))
        self.assertEqual(untimed["wait_only_prediction"]["comparison"], "order_unconfirmed")
        rows[4]["begin_qpc"] = rows[3]["qpc"] = rows[2]["qpc"] = rows[2]["end_qpc"]
        tied = self.investigate(encode(rows))
        self.assertEqual(verdicts(tied)[PREDICTED], "inconclusive")
        for result, error in ((0xffffffff, 6), (128, None)):
            rows[4].update(result=result, win32=error)
            uncertain = verdicts(self.investigate(encode(rows), code=1))
            self.assertEqual([uncertain[k] for k in (SATISFIED, SELECTED, CONSUMED, PREDICTED)], ["inconclusive"] * 4)

    def test_claim_file_identity_and_retry(self):
        _, name = self.make("auto", True)
        raw = self.run_capture(["any", 0, "--event", name])
        packet = encode([proposal(self.investigate(raw), PREDICTED)])
        with tempfile.TemporaryDirectory(dir=self.folder) as tmp:
            source, request = (Path(tmp) / n for n in ("capture", "proposal"))
            source.write_bytes(raw)
            request.write_bytes(packet)
            args = [sys.executable, "-B", CLI, source, "--sha256", pin(raw), "--slot", "0", "--check-claims"]
            for original in (source, request):
                alias = original.with_suffix(".copy")
                alias.hardlink_to(original)
                for channel in ("stdout", "stderr"):
                    for tail in ([], ["--help"], ["--invalid"]):
                        with alias.open("ab", buffering=0) as sink, request.open("rb") as proposal_file:
                            pipes = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                            pipes[channel] = sink
                            result = subprocess.run([*args, *tail], stdin=proposal_file, **pipes, timeout=30)
                            self.assertEqual(result.returncode, 2)
                            self.assertEqual(proposal_file.tell(), 0)
                        self.assertEqual((source.read_bytes(), request.read_bytes()), (raw, packet))
            blocked = Path(tmp) / "readonly"
            blocked.touch()
            with blocked.open("rb") as sink:
                denied = subprocess.run(args, input=packet, stdout=sink, stderr=subprocess.PIPE, timeout=30)
                self.assertEqual((denied.returncode, blocked.read_bytes()), (2, b""))
            result = subprocess.run(args, input=packet, capture_output=True, check=True, timeout=30)
            self.assertEqual(json.loads(result.stdout)["proposal_checks"][0]["result"], "verified")

    def test_check_saved_slot_report(self):
        name = "Local\\KnWaitObjects-" + uuid.uuid4().hex
        handle = semaphore(None, 1, 3, name)
        self.assertTrue(handle)
        _, en = self.make("manual", True)
        try:
            raw = self.run_capture(["all", 0, "--semaphore", name, "--event", en])
        finally:
            close(handle)
        self.assertFalse(open_semaphore(1, False, name))
        path = self.folder / "slot-pin.jsonl"
        path.write_bytes(raw)
        args = ("--sha256", pin(raw), "--slot", "0")
        original = self.cli(path, *args)
        self.assertEqual(original.returncode, 0)
        expected = pin(original.stdout)
        check = self.cli(path, *args, "--check-report", expected)
        self.assertEqual(check.returncode, 0)
        self.assertEqual(json.loads(check.stdout), dict(schema="kn.wait_object_slot_check.v1", receipt_sha256=pin(raw),
                         slot=0, report_sha256=expected, matched=True, status="complete"))
        for slot, proposed in ((1, expected), (0, pin(original.stdout + b" "))):
            wrong = self.cli(path, "--sha256", pin(raw), "--slot", str(slot), "--check-report", proposed)
            self.assertEqual(wrong.returncode, 1)
            self.assertFalse(json.loads(wrong.stdout)["matched"])
        for extra in (("--check-report", expected), ("--slot", "-1"), ("--slot", "2"), ("--slot", "0", "--check-report", "bad")):
            self.assertEqual(self.cli(path, "--sha256", pin(raw), *extra).returncode, 2)
        rewritten = b"\xef\xbb\xbf" + b"\r\n".join(raw.splitlines()) + b"\r\n"
        path.write_bytes(rewritten)
        wrong = self.cli(path, "--sha256", pin(rewritten), "--slot", "0", "--check-report", expected)
        self.assertEqual(wrong.returncode, 1)
        self.assertFalse(json.loads(wrong.stdout)["matched"])
        shortened = b"".join(raw.splitlines(keepends=True)[:4])
        path.write_bytes(shortened)
        args = ("--sha256", pin(shortened), "--slot", "0")
        partial = self.cli(path, *args)
        verified = self.cli(path, *args, "--check-report", pin(partial.stdout))
        self.assertEqual((partial.returncode, verified.returncode), (1, 1))
        self.assertTrue(json.loads(verified.stdout)["matched"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, required=True, help="compiled io-wait-state-oracle.cs")
    parser.add_argument("--keep", type=Path, help="retain private journals in a new directory")
    args = parser.parse_args()
    WaitObjects.exe = args.exe.resolve(strict=True)
    WaitObjects.oracle = args.oracle.resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp:
        WaitObjects.folder = args.keep or Path(temp)
        if args.keep:
            args.keep.mkdir()
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(WaitObjects)
        return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
