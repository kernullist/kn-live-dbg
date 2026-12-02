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

    def run_capture(self, args, *, code=0, passed=(), on_record=None, save=None):
        start = subprocess.STARTUPINFO()
        for h in passed:
            self.assertTrue(inheritance(h, 1, 1))
        if passed:
            start.lpAttributeList = {"handle_list": list(passed)}
        command = [str(self.exe), "--wait-objects", *map(str, args)]
        with subprocess.Popen(command, startupinfo=start, close_fds=True, stdin=subprocess.DEVNULL,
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
        view = assess(self.run_capture(["sample", 3, 900, "--semaphore", sn], on_record=change, save="changes"))
        samples = view["snapshots"]
        self.assertEqual([s["slots"][0]["state"]["current_count"] for s in samples], [1, 3, 3])
        for i, (begin, end) in enumerate(actions):
            self.assertLess(int(samples[i]["end_qpc"]), begin)
            self.assertLess(end, int(samples[i+1]["begin_qpc"]))
        self.assertEqual(view["observed_changes"], [dict(slot=0, property="current_count", before=1, after=3,
            from_qpc=samples[0]["begin_qpc"], through_qpc=samples[1]["end_qpc"], evidence_lines=[3, 4])])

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
                view = assess(self.run_capture(["any", 0, *args], code=1, passed=inherited))
                self.assertEqual((view["status"], view["wait"]["status"], view["wait"]["intent_line"]), ("partial", "skipped", None))
        partial = assess(self.run_capture(["sample", 1, 0, "--semaphore", sn, "--event", sn+"-missing"], code=1))
        self.assertEqual([s["status"] for s in partial["snapshots"][0]["slots"]], ["observed", "no_handle"])
        partial = assess(self.run_capture(["sample", 1, 0, "--inherited-semaphore", sync_only], code=1, passed=[sync_only]))
        self.assertIsNone(partial["snapshots"][0]["slots"][0]["state"])
        self.assertEqual((self.permits(sem), single(evt, 0)), (2, 0))

    def test_sixteen_slots_eight_samples(self):
        objects = [self.make("semaphore", i, 17) for i in range(16)]
        selectors = [v for _, n in objects for v in ("--semaphore", n)]
        view = assess(self.run_capture(["sample", 8, 0, *selectors], save="maximum"))
        self.assertEqual(len(view["comparisons"]), 120)
        self.assertEqual(len(view["snapshots"]), 8)
        for sample in view["snapshots"]:
            self.assertEqual([s["state"]["current_count"] for s in sample["slots"]], list(range(16)))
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
