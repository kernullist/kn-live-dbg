"""Exercise registered Windows runs, observed supervisor loss and offline denominators."""
import argparse
from concurrent.futures import ThreadPoolExecutor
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
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import owned_module_campaign as campaign
import owned_module_benchmark as package


TOOLS = Path(__file__).resolve().parent
RUNNER = TOOLS / "test-user-module-workload.py"
EVALUATE = TOOLS / "evaluate-corpus.py"
WIN = runpy.run_path(str(RUNNER))


def command(*args):
    return [sys.executable, "-B", *map(str, args)]


def cli(args, expected=0):
    result = subprocess.run(command(*args), capture_output=True, timeout=240)
    if result.returncode != expected:
        if args[0] == RUNNER and result.returncode == 1 and result.stdout:
            end = json.loads(result.stdout)["ended"]
            failure = end["worker_failure"] or {}
            raise AssertionError((end["outcome"], end["worker_exit"], end["error_code"], end["forced_cleanup"],
                                  (end["job"] or {}).get("active"), failure.get("phase"), failure.get("domain"),
                                  failure.get("code"), failure.get("workload_controller_line")))
        raise AssertionError((args[0], result.returncode, result.stderr[-1000:]))
    if expected == 2:
        assert result.stdout == b"" and b"Traceback" not in result.stderr
    return result.stdout


@contextmanager
def managed(argv):
    p = subprocess.Popen(command(*argv), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        yield p
    finally:
        if p.poll() is None:
            p.kill()
        p.wait(timeout=15)
        p.stdout.close()
        p.stderr.close()
        p._handle.Close()


def plan(directory, exe, slots, timeout, *, paired=False, gap=None):
    flags = ["--paired-costs"] if paired else []
    if gap is not None:
        flags.extend(("--max-gap-ms", gap))
    raw = cli([TOOLS / "owned_module_campaign.py", "create", "--directory", directory, "--core-exe", exe,
               "--attempts", slots, "--timeout-ms", timeout, *flags])
    pin = json.loads(raw)["plan_sha256"]
    (directory / "plan.pin").write_text(pin, encoding="ascii")
    return pin


def freeze(directory, pin, name):
    out = directory / (name + ".knruns")
    raw = cli([TOOLS / "owned_module_campaign.py", "snapshot", "--directory", directory, "--plan-sha256", pin, "--out", out])
    snapshot_pin = json.loads(raw)["snapshot_sha256"]
    assert hashlib.sha256(out.read_bytes()).hexdigest() == snapshot_pin
    (directory / (name + ".pin")).write_text(snapshot_pin, encoding="ascii")
    return out, snapshot_pin


def replay(path, pin, plan_hash, expected=0):
    return cli([EVALUATE, "--owned-module-campaign", path, "--sha256", pin, "--plan-sha256", plan_hash], expected)


class ProcessEntry(c.Structure):
    _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("pid", w.DWORD), ("heap", c.c_size_t),
                ("module", w.DWORD), ("threads", w.DWORD), ("parent", w.DWORD), ("priority", w.LONG),
                ("flags", w.DWORD), ("exe", w.WCHAR * 260)]


def direct_children(parent):
    take = WIN["api"]("CreateToolhelp32Snapshot", w.HANDLE, w.DWORD, w.DWORD)
    first = WIN["api"]("Process32FirstW", w.BOOL, w.HANDLE, c.POINTER(ProcessEntry))
    advance = WIN["api"]("Process32NextW", w.BOOL, w.HANDLE, c.POINTER(ProcessEntry))
    handle = take(2, 0)
    if handle == c.c_void_p(-1).value:
        raise c.WinError(c.get_last_error())
    try:
        entry = ProcessEntry()
        entry.size = c.sizeof(entry)
        ok = first(handle, c.byref(entry))
        children = []
        while ok:
            if entry.parent == parent:
                children.append((entry.pid, entry.exe))
            ok = advance(handle, c.byref(entry))
        return children
    finally:
        WIN["close_handle"](handle)


def when(predicate, process):
    deadline = time.monotonic() + 25
    while time.monotonic() < deadline and process.poll() is None:
        value = predicate()
        if value:
            return value
        time.sleep(0.02)
    raise AssertionError("owned process ended or timed out before the expected evidence appeared")


def arm(watcher):
    lines = queue.Queue()
    threading.Thread(target=lambda: lines.put(watcher.stdout.readline()), daemon=True).start()
    signal = lines.get(timeout=25)
    if not signal or json.loads(signal)["status"] != "armed":
        raise AssertionError("independent observer did not pin both original live processes")


def pin_descendants(stack, worker, generation, exe):
    children = direct_children(worker)
    with ExitStack() as attempt:
        handles = []
        for path in (exe, Path(sys.executable)):
            for pid, leaf in children:
                if leaf.lower() != path.name.lower():
                    continue
                handle = WIN["open_process"](0x00101000, False, pid)
                if not handle:
                    continue
                attempt.callback(WIN["close_handle"], handle)
                image = c.create_unicode_buffer(32768)
                size = w.DWORD(len(image))
                if (WIN["process_image"](handle, 0, image, c.byref(size)) and Path(image.value).samefile(path) and
                        WIN["peer_pid"](handle) == pid and WIN["creation"](handle) >= int(generation) and WIN["wait"](handle, 0) == 258):
                    handles.append((pid, handle))
                    break
            else:
                return None
        current = {pid for pid, _ in direct_children(worker)}
        if any(pid not in current or WIN["wait"](h, 0) != 258 for pid, h in handles):
            return None
        stack.enter_context(attempt.pop_all())
        return [h for _, h in handles]


def interrupt_slot(directory, pin, exe, slot, witnessed):
    args = [RUNNER, "--campaign", directory, "--plan-sha256", pin, "--slot", slot]
    with ExitStack() as stack:
        owner = stack.enter_context(managed([*args, "--core-exe", exe]))
        bound = when(lambda: campaign.current_snapshot(directory, pin)["attempts"][slot - 1]["bound"], owner)
        worker_pid, generation = bound["worker"]
        handle = WIN["native"](WIN["open_process"](0x00101000, False, worker_pid))
        stack.callback(WIN["close_handle"], handle)
        assert str(WIN["creation"](handle)) == generation and WIN["wait"](handle, 0) == 258
        if witnessed:
            watcher = stack.enter_context(managed([*args, "--watch-owner", "--watch-seconds", 30]))
            arm(watcher)
        # Wait for a real native observer and an actual Python subject in this worker's tree.
        children = when(lambda: pin_descendants(stack, worker_pid, generation, exe), owner)
        before = campaign.current_snapshot(directory, pin)["attempts"][slot - 1]
        assert before["admitted"]["supervisor"] == [owner.pid, str(WIN["creation"](int(owner._handle)))]
        assert before["ended"] is before["loss"] is None
        out = directory / f"live-{slot}.knruns"
        active_pin = campaign.freeze(directory, pin, out)
        owner.kill()
        assert owner.wait(timeout=10) != 0
        for peer in [handle, *children]:
            assert WIN["wait"](peer, 10000) == 0
        if witnessed:
            stdout, stderr = watcher.communicate(timeout=20)
            assert watcher.returncode == 0 and json.loads(stdout)["status"] == "owner_lost", stderr[-500:]
    live = json.loads(replay(out, active_pin, pin))
    assert live["attempts"][slot - 1]["status"] == "unresolved"
    return active_pin


def acquire(root, exe):
    directory = root / "series"
    pin = plan(directory, exe, 6, 180000)
    args = [RUNNER, "--campaign", directory, "--plan-sha256", pin]
    empty, empty_pin = freeze(directory, pin, "empty")
    empty_report = replay(empty, empty_pin, pin)
    assert json.loads(empty_report)["success_per_admission"]["value"] is None
    with ThreadPoolExecutor(max_workers=2) as pool:
        argv = command(*args, "--slot", 2, "--core-exe", root / "missing.exe")
        writers = [pool.submit(subprocess.run, argv, capture_output=True, timeout=60) for _ in range(2)]
        results = sorted((w.result() for w in writers), key=lambda r: r.returncode)
    assert [r.returncode for r in results] == [1, 2] and not results[1].stdout
    assert json.loads(results[0].stdout)["ended"]["outcome"] == "input_unavailable"
    altered = root / "inert-input.txt"
    altered.write_bytes(b"owned non-executable control\n")
    different = json.loads(cli([*args, "--slot", 5, "--core-exe", altered], 1))
    assert different["ended"]["outcome"] == "input_mismatch" and different["bound"] is None
    interrupt_slot(directory, pin, exe, 3, True)
    interrupt_slot(directory, pin, exe, 6, False)
    with managed([*args, "--slot", 1, "--core-exe", exe]) as owner:
        when(lambda: campaign.current_snapshot(directory, pin)["attempts"][0]["bound"], owner)
        with managed([*args, "--slot", 1, "--watch-owner", "--watch-seconds", 180]) as watcher:
            arm(watcher)
            stdout, stderr = owner.communicate(timeout=240)
            assert owner.returncode == 0 and json.loads(stdout)["ended"]["outcome"] == "published", stderr[-1000:]
            stdout, stderr = watcher.communicate(timeout=20)
            assert watcher.returncode == 0 and json.loads(stdout)["status"] == "already_recorded", stderr[-500:]
    out, snapshot_pin = freeze(directory, pin, "final")
    data = replay(out, snapshot_pin, pin)
    assert data == replay(out, snapshot_pin, pin) and empty_report == replay(empty, empty_pin, pin)
    (directory / "evaluation.json").write_bytes(data)
    cli([*args, "--slot", 1, "--core-exe", exe], 2)
    assert campaign.freeze(directory, pin, directory / "unchanged.knruns") == snapshot_pin
    for label, core, deadline, expected in (("deadline", exe, 50, "timed_out"), ("worker-failure", altered, 180000, "worker_error")):
        fixture = root / label
        p = plan(fixture, core, 1, deadline)
        cli([RUNNER, "--campaign", fixture, "--plan-sha256", p, "--slot", 1, "--core-exe", core], 1)
        frozen, frozen_pin = freeze(fixture, p, "final")
        result = json.loads(replay(frozen, frozen_pin, p))
        row = result["attempts"][0]
        assert row["status"] == expected and row["ended"]["job"]["active"] == 0 and row["workloads"] is None
        if expected == "worker_error":
            failure = row["ended"]["worker_failure"]
            assert (failure["phase"], failure["domain"], failure["code"]) == ("fixed", "win32", 193)
        assert result["success_per_admission"] == {"numerator": 0, "denominator": 1, "value": 0}
    return out, snapshot_pin, pin


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.snapshot = json.loads(self.path.read_bytes())

    def test_confirmed_job_drain_requires_zero_and_preserves_forced_cleanup(self):
        def run(outcome, counts, clocks, expected):
            history = []
            remaining = iter(counts)

            def query(job, kind, ptr, size, unused):
                if kind == 8:
                    active = next(remaining)
                    history.append(active)
                    use = c.cast(ptr, c.POINTER(WIN["JobUsage"])).contents
                    use.basic.total = 42
                    use.basic.active = active
                return True

            def force(job, code):
                history.append("terminate")
                return True

            end = dict(outcome=outcome, worker_exit=0, forced_cleanup=False)
            with patch.dict(WIN["final_job_usage"].__globals__, query_job=query, terminate_job=force), \
                    patch.object(time, "monotonic", side_effect=clocks), patch.object(time, "sleep"):
                usage = WIN["final_job_usage"](0, end)
            self.assertEqual(history, expected)
            self.assertEqual(usage["active"], counts[-1])
            self.assertEqual(end["forced_cleanup"], "terminate" in expected)

        run("published", [1, 0], [0, .01], [1, 0])
        run("published", [1, 1, 0], [0, .01, 1, 1, 1], [1, 1, "terminate", 0])
        run("timed_out", [1, 0], [0, 1, 1], [1, "terminate", 0])
        run("timed_out", [1, 1], [0, 1, 1, 11], [1, "terminate", 1])

    def test_interval_replay_keeps_interrupted_and_missing_slots(self):
        raw = cli([EVALUATE, "--owned-module-campaign", self.path, "--sha256", self.pin,
                   "--plan-sha256", self.plan, "--observation-intervals"])
        report = json.loads(raw)
        self.assertEqual(report["schema"], "kn.owned_module_campaign_evaluation.v2")
        baseline = json.loads(replay(self.path, self.pin, self.plan))
        for name in ("counts", "outcomes", "evidence"):
            self.assertEqual(report[name], baseline[name])
        timing = report["observation_intervals"]
        self.assertEqual((timing["verified_slots"], timing["planned_slots"], timing["complete"]), (1, 6, False))
        self.assertEqual([d["slot"] for d in timing["initial_max_gap_deltas"]], [1])
        self.assertNotIn("gap_budget", timing["by_workload"]["fixed"]["initial"])

    def test_implicit_inputs_survive_redirected_help_and_diagnostics(self):
        with tempfile.TemporaryDirectory(prefix="kn-owned-alias-") as tmp:
            root = Path(tmp)
            path = root / "snapshot.knruns"
            path.write_bytes(self.path.read_bytes())
            for name in (self.snapshot["attempts"][0]["ticket"]+".knbench", "attempts.kncampaign",
                         "attempts.kncampaign-wal", "attempts.kncampaign-journal"):
                source = root / name
                source.write_bytes(b"preserve this file")
                alias = root / (name+".alias")
                os.link(source, alias)
                for argv in ([EVALUATE, "--owned-module-campaign", path, "--sha256", self.pin, "--plan-sha256", self.plan],
                             [EVALUATE, "--help", "--owned-module-campaign="+str(path)],
                             [EVALUATE, "--owned-module-camp", path, "--invalid"],
                             [TOOLS / "owned_module_campaign.py", "snapshot", "--help", "--directory", root],
                             [RUNNER, "--campaign", root, "--invalid"]):
                    with alias.open("ab") as output:
                        r = subprocess.run(command(*argv), stdout=output, stderr=output, timeout=30)
                    self.assertEqual((r.returncode, source.read_bytes()), (2, b"preserve this file"))

    def test_entry_crossing_requires_adjacent_successes(self):
        from owned_module_entry import entry_gap, entry_stats, entry_wait
        base, pressure = (5, 6, 10, 15), (6, 8, 15, 17)
        row = dict(hits=[(10, 5), (15, 6), (16, 6), (18, 8)])
        self.assertEqual(entry_gap(row, base, pressure), dict(
            before_reply=15, after_reply=16, previous_to_marker_ms=0, marker_to_first_ms=0, crossing_ms=0))
        for reply in (15, 16):
            sparse = dict(hits=[(n, t) for n, t in row["hits"] if n != reply])
            self.assertIsNone(entry_gap(sparse, base, pressure)["crossing_ms"])
        deferred = dict(ready=2, attach_start=17, attach_end=20, admission=21, first_success=None,
                        truth_event=3, attach_event=20, admission_reply=12, first_qualified_reply=None)
        wait = entry_wait(deferred, dict(launch=1))
        self.assertEqual((wait["ready_to_assignment_start_ms"], wait["assignment_ms"],
                          wait["assignment_end_to_admission_ms"], wait["ready_to_admission_ms"]), (15, 3, 1, 19))
        self.assertIsNone(wait["ready_to_first_ms"])
        self.assertEqual(entry_stats([wait])["admission_to_first_ms"]["n"], 0)
        with self.assertRaises(ValueError):
            entry_wait(dict(deferred, attach_end=22), dict(launch=1))

    def test_deferred_child_failure_keeps_original_handle(self):
        records = []

        class Recorder:
            def event(self, kind, **values):
                records.append((kind, values))

        with WIN["owned_job"]() as job:
            with ExitStack() as stack:
                population = WIN["Population"](stack, job)
                key = population.start("prepared", member=False)
                outside = population.start("out_of_scope", member=False)
                population.capture = Recorder()
                self.assertFalse(population.live())
                with self.assertRaisesRegex(AssertionError, "unexpected deferred"):
                    population.attach(outside)
                attach = population.attach
                with patch.dict(attach.__globals__, creation=lambda handle: int(key[1])+1):
                    with self.assertRaisesRegex(AssertionError, "already assigned or inactive"):
                        attach(key)
                self.assertFalse(records)
                self.assertEqual(WIN["job_usage"](job, confirmed_exit=False).basic.total, 0)
                # Simulate a lost acknowledgement after the OS assignment.
                results = iter([258, 0])
                with patch.dict(attach.__globals__, wait=lambda handle, timeout: next(results)):
                    with self.assertRaisesRegex(AssertionError, "lost child"):
                        attach(key)
                with self.assertRaisesRegex(AssertionError, "already assigned or inactive"):
                    attach(key)
                self.assertFalse(records)
                self.assertFalse(population.live())
            final = WIN["job_usage"](job, confirmed_exit=True).basic
            self.assertEqual((final.total, final.active), (1, 0))

    def test_registered_entry_campaign(self):
        with tempfile.TemporaryDirectory(prefix="kn-entry-") as tmp:
            root = Path(tmp)
            d = root / "series"
            create = [TOOLS / "owned_module_campaign.py", "create", "--directory", d, "--core-exe", self.core,
                      "--entry-rounds", 16, "--cadence-ms", 25, "--attempts"]
            for flags in ([3], [4, "--startup-study"], [4, "--steady-rounds", 32], [4, "--recovery-rounds", 32],
                          [4, "--paired-costs"], [4, "--entry-rounds=32"], [4, "--entry-r=16"]):
                cli([*create, *flags], 2)
                self.assertFalse(d.exists())
            for width in (0, 17, 128, True):
                with self.assertRaises(ValueError):
                    campaign.entry_block(4, width, 100)
            self.assertEqual(package.validate_entry(campaign.entry_block(32, 112, 1000)[-1]), 576)
            pin = json.loads(cli([*create, 8, "--max-gap-ms", 1000]))["plan_sha256"]
            empty, empty_pin = freeze(d, pin, "before")
            plan = json.loads(empty.read_bytes())["plan"]
            self.assertEqual(plan["timeout_ms"], 180000+2*95*25)
            schedule = plan["entry_schedule"]
            self.assertEqual([(v["burst"], v["entry_order"][0], v["first_workload"]) for v in schedule],
                             [(6, "serial", "fixed"), (12, "prepared", "fixed"), (6, "prepared", "changing"),
                              (12, "serial", "changing"), (12, "serial", "fixed"), (6, "prepared", "fixed"),
                              (12, "prepared", "changing"), (6, "serial", "changing")])
            blank = json.loads(replay(empty, empty_pin, pin))["entry_campaign"]
            self.assertTrue(all(c["withheld"] == "no_verified_package" for c in blank["comparisons"]))
            for key, value in (("entry_order", ["prepared", "serial"]), ("steady_rounds", 80.0),
                               ("first_workload", "changing"), ("burst", 12), ("cadence_ms", 30)):
                altered = copy.deepcopy(plan)
                altered["entry_schedule"][0][key] = value
                with self.assertRaises(ValueError):
                    campaign.validate_plan(altered, campaign.content_pin(altered))

            runner = [RUNNER, "--campaign", d, "--core-exe", self.core, "--plan-sha256", pin]
            cli([*runner, "--slot", 2, "--study-entry", 16, 6, "serial", "fixed"], 2)
            for slot in (2, 4):
                end = json.loads(cli([*runner, "--slot", slot]))["ended"]
                self.assertEqual(end["job"]["active"], 0)
                self.assertFalse(end["forced_cleanup"])
            path, snap = freeze(d, pin, "measured")
            report = json.loads(replay(path, snap, pin))
            self.assertEqual(report["schema"], "kn.owned_module_campaign_evaluation.v6")
            self.assertEqual(report["counts"]["verified_packages"], 2)
            study = report["entry_campaign"]
            self.assertEqual(study["direction"], "serial_minus_prepared")
            self.assertEqual(len(study["conditions"]), 4)
            for i in (1, 3):
                row = report["attempts"][i]
                raw = campaign.package_path(d, row["ticket"])
                digest = row["ended"]["package_sha256"]
                run = json.loads(cli([EVALUATE, "--owned-module-run", raw, "--sha256", digest]))
                self.assertEqual(run["schema"], "kn.owned_module_evaluation.v6")
                self.assertEqual(run["entry_schedule"], schedule[i])
                self.assertEqual([s["workload"] for s in run["scopes"]], ["fixed", "changing"])
                for j, scope in enumerate(run["scopes"]):
                    phases = scope["phase_measurements"]
                    self.assertEqual(phases, row["workloads"][j]["phase_measurements"])
                    self.assertEqual(sum(phases["initial_tiers"].values()), 12)
                    cases = {c["truth_event"]: c["observation_window"] for c in scope["cases"]}
                    original = {n for n, w in cases.items() if w["role"] == "initial"}
                    for num, mode in enumerate(schedule[i]["entry_order"], 1):
                        arm = phases["entries"][mode]
                        self.assertEqual(arm["ordinal"], num)
                        self.assertEqual({r["truth_event"] for r in arm["initial_crossings"]}, original)
                        self.assertEqual(sum(arm["added_tiers"].values()), 12*j)
                        self.assertEqual(len(arm["entry_waits"]), 12*j)
                        self.assertTrue(set(arm["previous_selection"]) <= original)
                        self.assertTrue(set(arm["first_selection"]) <= original |
                                        {w["truth_event"] for w in arm["entry_waits"]})
                        for wait in arm["entry_waits"]:
                            w = cases[wait["truth_event"]]
                            self.assertEqual(w["role"], mode)
                            self.assertEqual(w["admission_reply"], arm["first_census_reply"])
                            self.assertEqual(wait["ready_to_assignment_start_ms"] + wait["assignment_ms"] +
                                             wait["assignment_end_to_admission_ms"], w["ready_to_admission_ms"])
                            self.assertEqual(wait["ready_to_first_ms"], w["ready_to_first_ms"])
                    by_mode = phases["entries"]
                    diff = study["comparisons"][i]["by_workload"][scope["workload"]]
                    self.assertEqual(diff["marker_to_admission_ms"], by_mode["serial"]["marker_to_admission_ms"] -
                                     by_mode["prepared"]["marker_to_admission_ms"])
                    self.assertEqual({d["truth_event"] for d in diff["original_deltas"]}, original)
            self.check_entry_changes(root, raw, digest)
            snapshot = json.loads(path.read_bytes())
            snapshot["attempts"][1]["ended"]["tick_ms"] = snapshot["attempts"][3]["admitted"]["tick_ms"]
            other = path.parent / "tie.knruns"
            other.write_bytes(package.encoded(snapshot))
            overlap = json.loads(replay(other, package.sha(other.read_bytes()), pin))["entry_campaign"]
            for i in (1, 3):
                self.assertEqual(overlap["comparisons"][i]["withheld"], "order_or_overlap")
                self.assertFalse(overlap["conditions"][i]["observation_intervals"]["initial_max_gap_deltas"])
            raw.unlink()
            missing = json.loads(replay(path, snap, pin))["entry_campaign"]
            self.assertEqual(missing["comparisons"][3]["withheld"], "no_verified_package")
            self.assertEqual(missing["conditions"][3]["verified"], 0)

    def check_entry_changes(self, root, raw, digest):
        manifest, blobs = package.read_bundle(raw, digest, json.loads)
        truth = json.loads(blobs["truth.json"])
        self.assertEqual(truth["worlds"][0]["name"], "changing")
        events = truth["worlds"][0]["events"]
        attach = [i for i, e in enumerate(events) if e["kind"] == "attach"]
        serial, prepared = attach[0], attach[12]
        earlier = events[serial]["key"]
        pending = next(i for i, e in enumerate(events) if e.get("role") == "prepared")
        outside = events[0]["child"]
        pressure = next(i for i, e in enumerate(events) if e["kind"] == "pressure")
        last_check = max(i for i, e in enumerate(events) if e["kind"] == "recovered")

        def stale(e):
            at = e[last_check]["start"]
            pids = e[last_check]["samples"][-1]["pids"]
            e[last_check]["samples"].insert(0, dict(at=at, assigned=13, pids=sorted([*pids, earlier[0]])))

        def reject(parts, meta=manifest):
            target = root / "changed.knbench"
            pin = package.write_bundle(target, meta, parts)
            cli([EVALUATE, "--owned-module-run", target, "--sha256", pin], 2)
            target.unlink()

        for change in (lambda e: e[pending].update(member=True), lambda e: e[prepared].update(parent=earlier),
                       lambda e: e[prepared].update(key=outside, parent=outside), lambda e: e.pop(serial),
                       lambda e: e[pressure].update(mode="prepared"), lambda e: e[prepared].update(end=e[prepared]["start"]-1),
                       lambda e: e[serial].update(key=e[serial+1]["key"], parent=e[serial+1]["parent"]),
                       lambda e: e[last_check-1].update(key=earlier), stale):
            changed = copy.deepcopy(truth)
            change(changed["worlds"][0]["events"])
            reject({**blobs, "truth.json": package.encoded(changed)})
        # Native membership must exclude the held child even if the controller agrees with itself.
        lines = blobs["changing.jsonl"].splitlines(keepends=True)
        frame = json.loads(lines[1])
        frame["payload"]["members"].append(events[pending]["child"])
        lines[1] = package.encoded(frame)
        reject({**blobs, "changing.jsonl": b"".join(lines)})
        for key, value in (("entry_order", ["prepared", "serial"]), ("first_workload", "fixed"),
                           ("entry_rounds", 32), ("burst", 6)):
            reject(blobs, dict(manifest, entry_schedule={**manifest["entry_schedule"], key: value}))

    def test_recovery_waits_for_exact_private_membership(self):
        from owned_module_recovery import check_membership
        confirm = WIN["confirm_recovery"]
        live = {(i+101, "1") for i in range(12)}
        persistent = sorted(k[0] for k in live)
        removed = [(200, "2")]
        population = {k: dict(member=True, exit_boundary=None) for k in live}
        population[removed[0]] = dict(member=True, exit_boundary="pressure_removed")

        def run(samples, clock):
            it = iter(samples)

            def query(job, kind, ptr, size, unused):
                self.assertEqual(kind, 3)
                data = c.cast(ptr, c.POINTER(WIN["JobMembers"])).contents
                data.assigned, pids = next(it)
                data.count = len(pids)
                for i, pid in enumerate(pids):
                    data.pids[i] = pid
                return True

            with patch.dict(confirm.__globals__, query_job=query, tick=iter(clock).__next__), patch.object(time, "sleep"):
                return confirm(0, live, removed)

        stale = (13, persistent+[200])
        valid = (12, persistent)
        event = dict(kind="recovered", **run([stale, (13, persistent), valid], [9, 10, 11, 12]))
        self.assertEqual(len(event["samples"]), 3)
        check_membership(event, 8, population, live)
        for bad in [(13, persistent+[300]), (11, persistent[:-1]), (12, persistent[:-1]+[101])]:
            with self.assertRaisesRegex(AssertionError, "unexpected recovery membership"):
                run([bad, valid], [9, 10, 11])
        with self.assertRaisesRegex(AssertionError, "remained"):
            run([stale]*101, [1]*102)
        with self.assertRaisesRegex(AssertionError, "unexpected recovery membership"):
            run([valid], [1, 1002])
        for change in (lambda e: e["samples"].pop(), lambda e: e["samples"].insert(0, e["samples"][-1]),
                       lambda e: e["samples"][0]["pids"].__setitem__(-1, 300),
                       lambda e: e["samples"][-1].update(assigned=13),
                       lambda e: e["samples"][0].update(at=13), lambda e: e.update(at=14)):
            changed = copy.deepcopy(event)
            change(changed)
            with self.assertRaises(ValueError):
                check_membership(changed, 8, population, live)

    def test_registered_recovery_campaign(self):
        with tempfile.TemporaryDirectory(prefix="kn-recovery-") as tmp:
            root = Path(tmp)
            d = root / "series"
            create = [TOOLS / "owned_module_campaign.py", "create", "--directory", d, "--core-exe", self.core,
                      "--recovery-rounds", 32, "--cadence-ms", 25, "--attempts"]
            for flags in ([3], [4, "--startup-study"], [4, "--paired-costs"], [4, "--steady-rounds", 32],
                          [4, "--recovery-rounds=64"], [4, "--cadence-ms=40"]):
                cli([*create, *flags], 2)
                self.assertFalse(d.exists())
            for width in (0, 16, 33, 224):
                with self.assertRaises(ValueError):
                    campaign.recovery_block(4, width, 100)
            pin = json.loads(cli([*create, 8, "--max-gap-ms", 3600000]))["plan_sha256"]
            empty, empty_pin = freeze(d, pin, "before")
            data = json.loads(empty.read_bytes())
            self.assertEqual(data["plan"]["timeout_ms"], 180000+2*111*25)
            schedule = data["plan"]["recovery_schedule"]
            self.assertEqual([(v["burst"], v["replace_every"], v["first_workload"]) for v in schedule],
                             [(6, 16, "fixed"), (12, 8, "fixed"), (6, 8, "changing"), (12, 16, "changing"),
                              (12, 16, "fixed"), (6, 8, "fixed"), (12, 8, "changing"), (6, 16, "changing")])
            self.assertTrue(all(c["withheld"] == "no_verified_package" for c in
                                json.loads(replay(empty, empty_pin, pin))["recovery_campaign"]["comparisons"]))
            for key, replacement in (("burst", 6.0), ("first_workload", "changing"), ("replace_every", 8),
                                     ("phase_rounds", 48)):
                altered = copy.deepcopy(data["plan"])
                altered["recovery_schedule"][0][key] = replacement
                with self.assertRaises(ValueError):
                    campaign.validate_plan(altered, campaign.content_pin(altered))

            runner = [RUNNER, "--campaign", d, "--core-exe", self.core, "--plan-sha256", pin]
            cli([*runner, "--slot", 2, "--study-recovery", 32, 6, 8, "changing"], 2)
            for slot in (2, 3):
                end = json.loads(cli([*runner, "--slot", slot]))["ended"]
                self.assertEqual(end["job"]["active"], 0)
                self.assertFalse(end["forced_cleanup"])
            path, snap = freeze(d, pin, "measured")
            report = json.loads(replay(path, snap, pin))
            self.assertEqual(report["schema"], "kn.owned_module_campaign_evaluation.v5")
            self.assertEqual((report["counts"]["passed"], report["counts"]["unadmitted"]), (2, 6))
            study = report["recovery_campaign"]
            self.assertEqual([r["verified"] for r in study["conditions"]], [0, 1, 1, 0])
            for condition in study["conditions"]:
                self.assertEqual(condition["planned"], 2)
                self.assertEqual(condition["observation_intervals"]["by_workload"]["changing"]["initial"]["gap_budget"]["status"],
                                 "incomplete")
            for i in (1, 2):
                row = report["attempts"][i]
                raw = campaign.package_path(d, row["ticket"])
                digest = row["ended"]["package_sha256"]
                run = json.loads(cli([EVALUATE, "--owned-module-run", raw, "--sha256", digest]))
                self.assertEqual(run["schema"], "kn.owned_module_evaluation.v5")
                self.assertEqual(run["recovery_schedule"], schedule[i])
                self.assertEqual([w["workload"] for w in run["scopes"]], ["fixed", "changing"])
                for j, scope in enumerate(run["scopes"]):
                    phases = scope["phase_measurements"]
                    self.assertEqual(phases, row["workloads"][j]["phase_measurements"])
                    self.assertEqual(phases["removal"]["removed"], j*schedule[i]["burst"])
                    self.assertEqual(phases["pressure"]["replacement"]["generations"], 6*j)
                    self.assertEqual(phases["pressure"]["growth"]["generations"], j*schedule[i]["burst"])
                    original = phases["original_trajectories"]
                    self.assertEqual({p["truth_event"] for p in original},
                                     {c["truth_event"] for c in scope["cases"] if c["observation_window"]["role"] == "initial"})
                    self.assertEqual(len(original), 12)
                    for label in ("baseline", "pressure", "recovery"):
                        part = phases[label]
                        self.assertEqual(sum(t["opportunities"] for t in part["selection_by_tier"].values()), 384)
                        self.assertEqual(sum(p[label]["selected"] for p in original), part["initial"]["attempts"])
                        self.assertEqual(part["initial"]["peak_gap"]["gap_ms"], max(p[label]["longest_unobserved_ms"] for p in original))
                        for p in original:
                            self.assertEqual(p[label]["selected"]+p[label]["not_selected"], 32)
                            self.assertEqual(sum(p["removal_gap"]["elapsed_parts"].values()), p["removal_gap"]["gap_ms"])
                    diff = study["comparisons"][i]["by_workload"][scope["workload"]]["pressure_minus_baseline"]
                    self.assertEqual(diff["generations_worse"], sum(p["pressure"]["longest_unobserved_ms"] >
                                                               p["baseline"]["longest_unobserved_ms"] for p in original))
            self.check_recovery_changes(root, raw, digest, path)
            raw.unlink()
            missing = json.loads(replay(path, snap, pin))["recovery_campaign"]
            self.assertEqual(missing["comparisons"][2]["withheld"], "no_verified_package")
            self.assertEqual(missing["conditions"][2]["verified"], 0)

    def check_recovery_changes(self, root, raw, digest, path):
        manifest, blobs = package.read_bundle(raw, digest, json.loads)
        truth = json.loads(blobs["truth.json"])
        self.assertEqual(truth["worlds"][0]["name"], "changing")
        events = truth["worlds"][0]["events"]
        index = next(i for i, e in enumerate(events) if e["kind"] == "recovered")
        pressure = next(i for i, e in enumerate(events) if e["kind"] == "pressure")
        initial = next(e["child"] for e in events if e.get("role") == "initial")
        for change in (lambda e: e.pop(index), lambda e: e.insert(index-1, e.pop(index)),
                       lambda e: e[index-1].update(key=initial), lambda e: e[pressure].update(at=e[pressure-1]["end"]-1),
                       lambda e: e[index]["samples"][-1]["pids"].pop(), lambda e: e[index].update(samples=[])):
            changed = copy.deepcopy(truth)
            change(changed["worlds"][0]["events"])
            target = root / "forged.knbench"
            pin = package.write_bundle(target, manifest, {**blobs, "truth.json": package.encoded(changed)})
            cli([EVALUATE, "--owned-module-run", target, "--sha256", pin], 2)
            target.unlink()
        for key, value in (("first_workload", "fixed"), ("burst", 12), ("replace_every", 16), ("steady_rounds", 80)):
            changed = copy.deepcopy(manifest)
            changed["recovery_schedule"][key] = value
            target = root / "altered.knbench"
            pin = package.write_bundle(target, changed, blobs)
            cli([EVALUATE, "--owned-module-run", target, "--sha256", pin], 2)
            target.unlink()
        snapshot = json.loads(path.read_bytes())
        snapshot["attempts"][1]["ended"]["tick_ms"] = snapshot["attempts"][2]["admitted"]["tick_ms"]
        other = path.parent / "tie.knruns"
        other.write_bytes(package.encoded(snapshot))
        report = json.loads(replay(other, package.sha(other.read_bytes()), snapshot["plan_sha256"]))
        for i in (1, 2):
            self.assertEqual(report["recovery_campaign"]["comparisons"][i]["withheld"], "order_or_overlap")
            self.assertEqual(report["recovery_campaign"]["conditions"][i]["observation_intervals"]["initial_max_gap_deltas"], [])

    def test_steady_phase_boundary_ticks_and_failures(self):
        from owned_module_intervals import campaign_intervals, window
        from owned_module_steady import Sustained
        # Three visits share the boundary tick. Only reply order distinguishes
        # warmup hits from later failures and successes.
        study = Sustained.__new__(Sustained)
        study.cut, study.last_warmup_reply = 500, 20
        study.spans = dict(pacing_ms=[(300, 400), (510, 560)], roster_change_ms=[(570, 600)])
        first = dict(role="initial", truth_event=1, ready=100, window_end=700, exit_boundary="workload_cutoff",
                     hits=[(20, 500), (22, 500), (23, 650)],
                     dispatches=[(20, "observed"), (21, "access_denied"), (22, "observed"), (23, "observed")])
        second = dict(role="replacement", truth_event=2, ready=580, window_end=810, exit_boundary="scheduled_replacement",
                      dispatches=[(24, "incomplete")])
        early = study.cohort([first], False)
        self.assertEqual((early["attempts"], early["failed_attempts"], early["peak_gap"]["gap_ms"]), (1, 0, 400))
        late = study.cohort([first, second], True)
        self.assertEqual((late["attempts"], late["failed_attempts"], late["no_success"]), (4, 2, 1))
        self.assertEqual((late["left_censored"], late["right_censored"]), (1, 1))
        self.assertEqual(late["peak_gap"]["gap_ms"], 230)
        self.assertIsNone(late["peak_gap"]["gap_to_reply"])
        self.assertEqual(late["peak_revisit"], dict(gap_ms=150, truth_event=1, gap_from_reply=22, gap_to_reply=23,
                         elapsed_parts=dict(pacing_ms=50, roster_change_ms=30, other_work_ms=70)))
        self.assertIsNone(study.cohort([second], True)["peak_revisit"])

        # A single revisit can exceed a lifetime budget even when neither
        # clipped interval exceeds it. An unsuccessful, verified run still counts.
        crossing = dict(first, ready=300, window_end=700, window_end_event=15,
                        hits=[(19, 350), (22, 650)], dispatches=[(19, "observed"), (22, "observed")], admission=320)
        for steady in (False, True):
            self.assertEqual(study.cohort([crossing], steady)["peak_gap"]["gap_ms"], 150)
        case = dict(admitted=True, observation_window=window(crossing))
        slot = dict(slot=1, workloads=[dict(workload=name, cases=[case],
                    observation_intervals=dict(by_generation=dict(initial=dict(longest_unobserved_ms=dict(maximum=300)))))
                    for name in ("fixed", "changing")])
        intervals = campaign_intervals(dict(counts=dict(planned=1, passed=0), attempts=[slot]), 200)
        self.assertFalse(intervals["complete"])
        budget = intervals["by_workload"]["changing"]["initial"]["gap_budget"]
        self.assertEqual((budget["status"], budget["exceeded_by_phase"]), ("exceeded", {"revisit": 1}))

    def test_registered_steady_rounds(self):
        with tempfile.TemporaryDirectory(prefix="kn-steady-") as tmp:
            root = Path(tmp)
            series = root / "registered"
            create = [TOOLS / "owned_module_campaign.py", "create", "--directory", series,
                      "--core-exe", self.core, "--attempts", 2]
            for flags in (["--cadence-ms", 25], ["--steady-rounds", 16], ["--steady-rounds", 33],
                          ["--steady-rounds", 656], ["--steady-rounds", 32, "--startup-study"],
                          ["--steady-rounds", 32, "--paired-costs"], ["--steady-rounds", 32, "--cadence-ms", 24],
                          ["--steady-rounds", 32, "--cadence-ms", 1001], ["--steady-rounds", 32, "--steady-rounds=64"]):
                cli([*create, *flags], 2)
                self.assertFalse(series.exists())
            raw = cli([*create, "--steady-rounds", 80, "--cadence-ms", 25, "--max-gap-ms", 3600000])
            pin = json.loads(raw)["plan_sha256"]
            args = [RUNNER, "--campaign", series, "--core-exe", self.core, "--plan-sha256", pin, "--slot", 1]
            cli([*args, "--study-steady-rounds", 32], 2)
            receipt = json.loads(cli(args))
            self.assertEqual(receipt["ended"]["job"]["active"], 0)
            self.assertFalse(receipt["ended"]["forced_cleanup"])
            path, snap = freeze(series, pin, "first")
            report = json.loads(replay(path, snap, pin))
            self.assertEqual(report["schema"], "kn.owned_module_campaign_evaluation.v4")
            self.assertEqual((report["counts"]["planned"], report["counts"]["passed"]), (2, 1))
            self.assertEqual(report["timeout_ms"], 180000+2*95*25)
            self.assertEqual(report["steady_campaign"]["schedule"]["steady_rounds"], 80)
            self.assertEqual(report["steady_campaign"]["comparisons"][1]["withheld"], "no_verified_package")
            self.assertEqual(report["observation_intervals"]["by_workload"]["fixed"]["all"]["gap_budget"]["status"], "incomplete")
            self.assertEqual(json.loads(replay(path, snap, pin)), report)
            raw = campaign.package_path(series, receipt["ticket"])
            digest = receipt["ended"]["package_sha256"]
            run = json.loads(cli([EVALUATE, "--owned-module-run", raw, "--sha256", digest]))
            self.assertEqual(run["schema"], "kn.owned_module_evaluation.v4")
            self.assertEqual(run["steady_schedule"], report["steady_campaign"]["schedule"])
            for i, scope in enumerate(run["scopes"]):
                short = report["attempts"][0]["workloads"][i]
                self.assertEqual(len(scope["startup_measurement"]["later_censuses"]), 95)
                self.assertEqual(short["startup_measurement"]["later_census_count"], 95)
                self.assertNotIn("later_censuses", short["startup_measurement"])
                phases = scope["phase_measurements"]
                self.assertEqual(short["phase_measurements"], phases)
                warm, steady = phases["warmup"], phases["steady"]
                self.assertEqual((warm["censuses"], steady["censuses"]), (16, 80))
                self.assertEqual(phases["before_census_controls"], i)
                self.assertEqual(warm["initial"]["attempts"]+steady["all"]["attempts"], scope["attempts"])
                self.assertEqual(steady["admission_intervals_ms"]["with_change"]["n"], 5*i)
                self.assertEqual((steady["initial"]["generations"], steady["initial"]["left_censored"],
                                  steady["initial"]["right_censored"]), (12, 12, 12))
                self.assertEqual((steady["growth"]["generations"], steady["replacement"]["generations"]), (6*i, 8*i))
                self.assertEqual(steady["all"]["right_censored"], 12+6*i)
                for phase in (warm, steady):
                    self.assertEqual(sum(phase["elapsed_parts"].values()), phase["duration_ms"])
                for full, compact in zip(scope["cases"], short["cases"], strict=True):
                    self.assertEqual(len(full["observation_window"]["successes"]), compact["observation_window"]["success_count"])
            fixed, changing = [w["phase_measurements"]["steady"]["initial"] for w in run["scopes"]]
            diff = report["steady_campaign"]["comparisons"][0]["changing_minus_fixed"]
            self.assertEqual(diff["longest_gap_ms"], changing["peak_gap"]["gap_ms"]-fixed["peak_gap"]["gap_ms"])
            self.check_steady_changes(root, raw, digest, path)
            failed = json.loads(path.read_bytes())
            failed["attempts"][0]["ended"]["forced_cleanup"] = True
            copy_path = series / "failed.knruns"
            copy_path.write_bytes(package.encoded(failed))
            retained = json.loads(replay(copy_path, package.sha(copy_path.read_bytes()), pin))
            self.assertEqual((retained["counts"]["passed"], retained["counts"]["verified_packages"]), (0, 1))
            self.assertEqual(retained["steady_campaign"]["comparisons"][0]["changing_minus_fixed"], diff)
            raw.unlink()
            missing = json.loads(replay(path, snap, pin))
            self.assertEqual(missing["evidence"]["missing"], 1)
            self.assertTrue(all(item["changing_minus_fixed"] is None for item in missing["steady_campaign"]["comparisons"]))

    def check_steady_changes(self, root, raw, pin, path):
        manifest, blobs = package.read_bundle(raw, pin, json.loads)
        truth = json.loads(blobs["truth.json"])
        events = truth["worlds"][1]["events"]
        boundary = next(i for i, e in enumerate(events) if e["kind"] == "steady")
        retire = next(i for i, e in enumerate(events) if i > boundary and e["kind"] == "exit")
        initial = next(e["child"] for e in events if e.get("role") == "initial")

        def reject(**changes):
            target = root / "changed.knbench"
            digest = package.write_bundle(target, changes.get("manifest", manifest), {**blobs, **changes.get("parts", {})})
            cli([EVALUATE, "--owned-module-run", target, "--sha256", digest], 2)
            target.unlink()

        for change in (lambda e: e.pop(boundary), lambda e: e.insert(boundary+1, e.pop(boundary)),
                       lambda e: e[boundary].update(at=e[boundary-1]["end"]-1),
                       lambda e: e[retire].update(key=initial), lambda e: e[retire].update(key=e[retire+2]["key"]),
                       lambda e: e[retire+1].update(role="growth")):
            altered = copy.deepcopy(truth)
            change(altered["worlds"][1]["events"])
            reject(parts={"truth.json": package.encoded(altered)})
        for key, value in (("replace_every", 8), ("burst", 6.0), ("steady_rounds", 96)):
            other = copy.deepcopy(manifest)
            other["steady_schedule"][key] = value
            reject(manifest=other)
        for change in ("rotation", "loan", "retired"):
            replies = [json.loads(s) for s in blobs["changing.jsonl"].splitlines()]
            inventories = [r["payload"] for r in replies if r["payload"]["kind"] == "inventory"]
            if change == "rotation":
                inventories[20]["selected"].reverse()
            elif change == "loan":
                inventories[19]["loan"] = [0, "0"]
            else:
                replies[-1]["payload"]["ledger"]["retired_absent"] = "0"
            reject(parts={"changing.jsonl": b"".join(map(package.encoded, replies))})

        # Keep the receipts internally consistent but assign a different valid schedule.
        data = json.loads(path.read_bytes())
        data["plan"]["steady_schedule"]["cadence_ms"] = 30
        data["plan_sha256"] = campaign.content_pin(data["plan"])
        row = data["attempts"][0]
        row["admitted"]["plan_sha256"] = data["plan_sha256"]
        row["bound"]["previous_sha256"] = campaign.content_pin(row["admitted"])
        row["ended"]["previous_sha256"] = campaign.content_pin(row["bound"])
        campaign.validate_snapshot(data, data["plan_sha256"])
        changed = path.parent / "modified.knruns"
        changed.write_bytes(package.encoded(data))
        replay(changed, package.sha(changed.read_bytes()), data["plan_sha256"], 2)

    def test_startup_registration(self):
        with tempfile.TemporaryDirectory(prefix="kn-start-plan-") as tmp:
            series = Path(tmp) / "registered"
            create = [TOOLS / "owned_module_campaign.py", "create", "--directory", series,
                      "--core-exe", self.core, "--startup-study", "--attempts"]
            for flags in ([3], [33], [4, "--startup-study"], [4, "--max-gap-ms", 0], [4, "--attempts=8"]):
                cli([*create, *flags], 2)
                self.assertFalse(series.exists())
            pin = json.loads(cli([*create, 8, "--max-gap-ms", 1000]))["plan_sha256"]
            slot = [RUNNER, "--core-exe", self.core, "--campaign", series, "--plan-sha256", pin, "--slot", 1]
            cli([*slot, "--study-startup", "batch", "--study-cadence-ms", 25], 2)
            path, snap = freeze(series, pin, "empty")
            data = json.loads(path.read_bytes())
            design = data["plan"]
            sequence = [(r["startup"], r["cadence_ms"]) for r in design["startup_schedule"]]
            block = [("serial", 25), ("batch", 100), ("batch", 25), ("serial", 100)]
            self.assertEqual(sequence, block+block[::-1])
            report = json.loads(replay(path, snap, pin))
            self.assertEqual(report["counts"]["unadmitted"], 8)
            for group in report["startup_study"]["conditions"]:
                self.assertEqual(group["counts"], dict(planned=2, passed=0))
                fixed = group["observation_intervals"]["by_workload"]["fixed"]
                self.assertEqual(fixed["initial"]["gap_budget"]["status"], "incomplete")
                self.assertIsNone(fixed["startup"]["initial_wait_ms"]["maximum"])
            for k, value in (("startup", "batch"), ("cadence_ms", 25.0), ("cadence_ms", 100)):
                altered = copy.deepcopy(data)
                altered["plan"]["startup_schedule"][0][k] = value
                altered["plan_sha256"] = campaign.content_pin(altered["plan"])
                bad = series / "unregistered.knruns"
                bad.write_bytes(package.encoded(altered))
                replay(bad, package.sha(bad.read_bytes()), altered["plan_sha256"], 2)

    def test_batch_failure_before_confirmation(self):
        # All assigned children, including the last one, must already be owned by the stack.
        with WIN["owned_job"]() as job:
            with self.assertRaisesRegex(OSError, "interrupted batch"), ExitStack() as stack:
                capture = WIN["BenchmarkCapture"](stack, self.core, study=dict(startup="batch", cadence_ms=25))
                capture.begin("fixed")
                population = WIN["Population"](stack, job, capture)
                for _ in range(3):
                    population.launch("initial")
                with patch.object(capture, "event", side_effect=OSError("interrupted batch")):
                    population.launch("initial")
            usage = WIN["job_usage"](job, confirmed_exit=True).basic
            self.assertEqual((usage.total, usage.active), (4, 0))

    def test_startup_study_replay(self):
        with tempfile.TemporaryDirectory(prefix="kn-start-study-") as tmp:
            root = Path(tmp)
            series = root / "study"
            raw = cli([TOOLS / "owned_module_campaign.py", "create", "--directory", series, "--core-exe", self.core,
                       "--attempts", 4, "--startup-study", "--paired-costs"])
            pin = json.loads(raw)["plan_sha256"]
            for slot in range(1, 5):
                receipt = json.loads(cli([RUNNER, "--campaign", series, "--core-exe", self.core,
                                          "--plan-sha256", pin, "--slot", slot]))
                self.assertEqual(receipt["ended"]["job"]["active"], 0)
                self.assertFalse(receipt["ended"]["forced_cleanup"])
            path, snap = freeze(series, pin, "all")
            report = json.loads(replay(path, snap, pin))
            self.assertEqual(report["schema"], "kn.owned_module_campaign_evaluation.v3")
            self.assertNotIn("observation_intervals", report)
            self.assertEqual(report["counts"]["passed"], 4)
            self.assertIsNone(report["startup_study"]["max_gap_ms"])
            for row, group in zip(report["attempts"], report["startup_study"]["conditions"]):
                self.assertEqual(group["slots"], [row["slot"]])
                self.assertIn("paired_costs", row["workloads"][0])
                self.assertNotIn("paired_costs", row["workloads"][1])
                for scope in row["workloads"]:
                    summary = group["observation_intervals"]["by_workload"][scope["workload"]]
                    self.assertNotIn("gap_budget", summary["initial"])
                    m = scope["startup_measurement"]
                    self.assertEqual(m["initial_wait_ms"]["n"], 12)
                    self.assertEqual(m["initial_wait_ms"], summary["startup"]["initial_wait_ms"])
                    cases = {case["truth_event"]: case["observation_window"] for case in scope["cases"]}
                    for child in m["initial"]:
                        wait = child["ready_to_group_confirmation_ms"] + m["last_confirmation_to_request_ms"]
                        self.assertEqual(wait+m["request_to_first_admission_ms"], cases[child["truth_event"]]["ready_to_admission_ms"])
                    self.assertEqual(len(m["later_censuses"]), 15)
                    for step in m["later_censuses"]:
                        total = step["work_ms"]+step["pacing_ms"]+step["release_to_admission_ms"]
                        self.assertEqual(total, step["interval_ms"])
                        self.assertEqual(step["work_ms"]+step["pacing_ms"],
                                         row["condition"]["cadence_ms"]+step["release_after_due_ms"])
            contrasts = report["startup_study"]["blocks"][0]["contrasts"]
            for pair, (a, b) in zip(contrasts, [(3, 1), (2, 4), (4, 1), (2, 3)], strict=True):
                self.assertEqual((pair["minuend_slot"], pair["subtrahend_slot"]), (a, b))
                self.assertIsNone(pair["withheld"])
                waits = [r["workloads"][0]["startup_measurement"]["initial_wait_ms"]["maximum"] for r in report["attempts"]]
                self.assertEqual(pair["by_workload"]["fixed"]["initial_wait_max_ms"], waits[a-1]-waits[b-1])
            self.check_study_changes(root, path, pin)

    def check_study_changes(self, root, path, pin):
        data = json.loads(path.read_bytes())
        slot = data["attempts"][1]
        original = campaign.package_path(path.parent, slot["ticket"])
        manifest, blobs = package.read_bundle(original, slot["ended"]["package_sha256"], json.loads)
        truth = json.loads(blobs["truth.json"])
        self.assertEqual(manifest["startup"], "batch")
        self.assertEqual(manifest["cadence_ms"], 100)
        def run(name, alter, accepted=False):
            body, description = copy.deepcopy(truth), manifest.copy()
            events = body["worlds"][1]["events"]
            alter(description, events)
            target = root / (name + ".knbench")
            digest = package.write_bundle(target, description, {**blobs, "truth.json": package.encoded(body)})
            output = cli([EVALUATE, "--owned-module-run", target, "--sha256", digest], 0 if accepted else 2)
            if accepted:
                self.assertEqual(json.loads(output)["schema"], "kn.owned_module_evaluation.v3")
        run("original", lambda m, e: None, True)
        start = next(i for i, e in enumerate(truth["worlds"][1]["events"]) if e["kind"] == "spawn")
        pace = next(i for i, e in enumerate(truth["worlds"][1]["events"]) if e["kind"] == "pace")
        run("missing", lambda m, e: e.pop(start))
        run("order", lambda m, e: e.insert(start+1, e.pop(start+12)))
        run("mode", lambda m, e: m.update(startup="serial"))
        run("launch", lambda m, e: e[start+12].update(launch=e[start]["launch"]+1))
        run("bind", lambda m, e: e[start].update(parent=e[start+1]["parent"]))
        run("clock", lambda m, e: e[start].update(bound=e[start]["launch"]-1))
        run("confirmation", lambda m, e: e[start+12].update(confirmed=e[start+11]["bound"]-1))
        run("late", lambda m, e: e[start+12].update(ready=e[start+12]["confirmed"]+1))
        run("cadence", lambda m, e: m.update(cadence_ms=25))
        run("deadline", lambda m, e: e[pace].update(due=e[pace]["due"]-1))
        run("early", lambda m, e: e[pace].update(released=e[pace]["due"]-1))
        run("absent", lambda m, e: e.pop(pace))
        run("extra", lambda m, e: e.insert(pace, e[pace]))
        run("reverse", lambda m, e: e[pace].update(before=e[pace]["released"]+1))

        def changed(snapshot, code=0):
            out = path.parent / "modified.knruns"
            out.write_bytes(package.encoded(snapshot))
            raw = replay(out, package.sha(out.read_bytes()), snapshot["plan_sha256"], code)
            if not code:
                return json.loads(raw)["startup_study"]["blocks"][0]["contrasts"]
        overlap = copy.deepcopy(data)
        for delay in (0, 1):
            overlap["attempts"][1]["ended"]["tick_ms"] = data["attempts"][2]["admitted"]["tick_ms"]+delay
            self.assertEqual([p["withheld"] for p in changed(overlap)],
                             ["order_or_overlap", "order_or_overlap", None, "order_or_overlap"])
        outside = copy.deepcopy(data)
        outside["attempts"][1]["ended"]["tick_ms"] = slot["bound"]["tick_ms"]
        self.assertEqual(changed(outside)[1]["withheld"], "missing_or_unsuccessful")
        unfinished = copy.deepcopy(data)
        unfinished["attempts"][1]["ended"] = None
        self.assertEqual([p["withheld"] for p in changed(unfinished)],
                         ["order_or_overlap", "missing_or_unsuccessful", "order_or_overlap", "missing_or_unsuccessful"])
        # A repinned, valid package for another condition must not fill this slot.
        swapped = copy.deepcopy(data)
        tickets = swapped["plan"]["tickets"]
        tickets[1], tickets[2] = tickets[2], tickets[1]
        swapped["attempts"][1], swapped["attempts"][2] = swapped["attempts"][2], swapped["attempts"][1]
        swapped["plan_sha256"] = campaign.content_pin(swapped["plan"])
        for i, row in enumerate(swapped["attempts"], 1):
            row["slot"] = i
            row["admitted"].update(slot=i, plan_sha256=swapped["plan_sha256"])
            row["bound"]["previous_sha256"] = campaign.content_pin(row["admitted"])
            row["ended"]["previous_sha256"] = campaign.content_pin(row["bound"])
        campaign.validate_snapshot(swapped, swapped["plan_sha256"])
        changed(swapped, 2)
        original.unlink()
        self.assertEqual(changed(data)[1]["withheld"], "missing_or_unsuccessful")
        env = dict(manifest["environment"], os_build="0")
        slot["ended"]["package_sha256"] = package.write_bundle(original, dict(manifest, environment=env), blobs)
        self.assertEqual(changed(data)[1]["withheld"], "incomparable_environment")

    def test_registered_gap_limit(self):
        with tempfile.TemporaryDirectory(prefix="kn-owned-gap-") as tmp:
            root = Path(tmp)
            series = root / "series"
            command = [TOOLS / "owned_module_campaign.py", "create", "--directory", series,
                       "--core-exe", self.core, "--attempts", 2]
            for flags in (["--max-gap-ms", 0], ["--max-gap-ms", -1], ["--max-gap-ms", 10, "--max-gap-ms=20"]):
                cli([*command, *flags], 2)
                self.assertFalse(series.exists())

            # The large control exceeds the registered attempt deadline.
            limit = 3600000
            p = plan(series, self.core, 2, 180000, paired=True, gap=limit)
            for done in range(3):
                if done:
                    cli([RUNNER, "--campaign", series, "--plan-sha256", p, "--slot", done, "--core-exe", self.core])
                path, snap = freeze(series, p, f"after-{done}")
                raw = replay(path, snap, p)
                self.assertEqual(raw, cli([EVALUATE, "--owned-module-campaign", path, "--sha256", snap,
                                           "--plan-sha256", p, "--observation-intervals"]))
                report = json.loads(raw)
                self.assertEqual(report["schema"], "kn.owned_module_campaign_evaluation.v2")
                timing = report["observation_intervals"]
                self.assertEqual((timing["planned_slots"], timing["verified_slots"], timing["complete"]), (2, done, done == 2))
                for name, size in (("fixed", 12), ("changing", 22)):
                    cohorts = timing["by_workload"][name]
                    for group, total in (("all", size), ("initial", 12)):
                        summary = cohorts[group]
                        self.assertEqual(summary["generations"], done*total)
                        self.assertEqual(summary["gap_budget"], dict(max_gap_ms=limit, exceeded=0,
                                         exceeded_by_phase={}, admitted_after_limit=0,
                                         status="within_recorded_windows" if done == 2 else "incomplete"))
                        if not done:
                            self.assertIsNone(summary["longest_unobserved_ms"]["p99"])
                self.assertEqual(timing["by_workload"]["changing"]["all"]["never_observed"], 2*done)
                self.assertEqual(timing["by_workload"]["changing"]["initial"]["never_observed"], done)
                self.assertEqual(len(timing["initial_max_gap_deltas"]), done)
                for i, pair in enumerate(timing["initial_max_gap_deltas"]):
                    peaks = [max(case["observation_window"]["longest_unobserved_ms"] for case in w["cases"]
                                 if case["observation_window"]["role"] == "initial")
                             for w in report["attempts"][i]["workloads"]]
                    self.assertEqual(pair, dict(slot=i+1, changing_minus_fixed_ms=peaks[1]-peaks[0]))
            other = root / "missing.knruns"
            other.write_bytes(path.read_bytes())
            missing = json.loads(replay(other, snap, p))
            self.assertEqual(missing["evidence"]["missing"], 2)
            self.assertEqual(missing["observation_intervals"]["by_workload"]["changing"]["all"]["gap_budget"]["status"],
                             "incomplete")
            altered = json.loads(path.read_bytes())
            altered["plan"]["max_gap_ms"] = limit-1
            other.write_bytes(package.encoded(altered))
            replay(other, package.sha(other.read_bytes()), p, 2)

            strict = root / "strict"
            p = plan(strict, self.core, 2, 180000, gap=1)
            cli([RUNNER, "--campaign", strict, "--plan-sha256", p, "--slot", 1, "--core-exe", self.core])
            path, snap = freeze(strict, p, "after-one")
            report = json.loads(replay(path, snap, p))
            timing = report["observation_intervals"]
            self.assertFalse(timing["complete"])
            for name in ("fixed", "changing"):
                budget = timing["by_workload"][name]["all"]["gap_budget"]
                self.assertEqual(budget["status"], "exceeded")
                self.assertGreater(budget["exceeded"], 0)
                self.assertEqual(sum(budget["exceeded_by_phase"].values()), budget["exceeded"])
                self.assertLessEqual(budget["admitted_after_limit"], budget["exceeded"])
            for duplicate in ("--s", "--sha256", "--plan-sha256"):
                cli([EVALUATE, duplicate, "0"*64, "--owned-module-campaign", path, "--sha256", snap, "--plan-sha256", p], 2)

    def test_paired_plan_and_missing_evidence(self):
        with tempfile.TemporaryDirectory(prefix="kn-owned-paired-") as tmp:
            root = Path(tmp)
            series = root / "series"
            plan_pin = plan(series, self.core, 2, 180000, paired=True)
            args = [RUNNER, "--campaign", series, "--plan-sha256", plan_pin, "--slot", 1, "--core-exe", self.core]
            cli([*args, "--paired-costs"], 2)
            cli(args)
            path, pin = freeze(series, plan_pin, "cutoff")
            result = json.loads(replay(path, pin, plan_pin))
            self.assertEqual(result["paired_costs_per_planned_run"], dict(numerator=1, denominator=2, value=0.5))
            measured, pending = result["attempts"]
            self.assertEqual(measured["workloads"][0]["paired_costs"]["operations"]["inventory"]["pairs"], 16)
            self.assertIsNone(pending["workloads"])
            copy = root / "cutoff.knruns"
            copy.write_bytes(path.read_bytes())
            missing = json.loads(replay(copy, pin, plan_pin))
            self.assertEqual(missing["paired_costs_per_planned_run"], dict(numerator=0, denominator=2, value=0.0))

            # A valid legacy package may describe the same ticket and inputs but carries no paired measurement.
            legacy = self.snapshot["attempts"][0]
            old = campaign.package_path(self.path.parent, legacy["ticket"])
            manifest, contents = package.read_bundle(old, legacy["ended"]["package_sha256"], json.loads)
            snapshot = json.loads(copy.read_bytes())
            row = snapshot["attempts"][0]
            truth = json.loads(contents["truth.json"])
            truth["run_id"] = manifest["run_id"] = row["ticket"]
            contents["truth.json"] = package.encoded(truth)
            dest = campaign.package_path(root, row["ticket"])
            row["ended"]["package_sha256"] = package.write_bundle(dest, manifest, contents)
            plain = json.loads(cli([EVALUATE, "--owned-module-run", dest, "--sha256", row["ended"]["package_sha256"]]))
            self.assertNotIn("paired_costs", plain["scopes"][0])
            raw = json.dumps(snapshot).encode()
            copy.write_bytes(raw)
            replay(copy, hashlib.sha256(raw).hexdigest(), plan_pin, 2)

    def test_real_denominators_and_cost_scope(self):
        result = json.loads(replay(self.path, self.pin, self.plan))
        self.assertEqual(result["counts"], {"planned": 6, "admitted": 5, "worker_bound": 3, "terminal": 4, "unresolved": 1,
                                           "unadmitted": 1, "published_packages": 1, "verified_packages": 1, "passed": 1, "job_accounted": 1,
                                           "admitted_without_process_truth": 4})
        self.assertEqual([r["status"] for r in result["attempts"]],
                         ["published", "input_unavailable", "owner_lost", "unadmitted", "input_mismatch", "unresolved"])
        self.assertEqual((result["success_per_admission"]["denominator"], result["success_per_planned_run"]["denominator"]), (5, 6))
        native = result["attempts"][0]
        self.assertEqual([(s["metrics"]["true_positives"], s["metrics"]["cases"]) for s in native["workloads"]], [(12, 12), (20, 22)])
        total = native["ended"]["job"]
        self.assertGreaterEqual(total["total"], 42)
        self.assertEqual(total["active"], 0)
        for metric in ("user_100ns", "kernel_100ns", "read_bytes", "written_bytes"):
            self.assertGreater(int(total[metric]), 0)
        if total["peak_job_bytes"] is None:
            self.assertGreater(total["peak_error"], 0)
        else:
            self.assertGreater(int(total["peak_job_bytes"]), 0)
        self.assertTrue(all(r["workloads"] is None for r in result["attempts"][1:]))
        self.assertEqual(result["declared_independence_groups"], 1)

    def test_repinned_contradictions(self):
        from importlib.util import module_from_spec, spec_from_file_location
        spec = spec_from_file_location("evaluator", EVALUATE)
        evaluator = module_from_spec(spec)
        spec.loader.exec_module(evaluator)
        def swap_claims(rows):
            rows[1]["admitted"], rows[4]["admitted"] = rows[4]["admitted"], rows[1]["admitted"]
        for change, reason in (
            (lambda rows: rows.pop(), "lost planned"),
            (lambda rows: rows.reverse(), "slot or ticket"),
            (swap_claims, "different campaign or slot"),
            (lambda rows: rows[0]["bound"].update(previous_sha256="0" * 64), "another admission"),
            (lambda rows: rows[0]["ended"].update(previous_sha256="0" * 64), "another attempt"),
            (lambda rows: rows[2]["loss"]["worker"].update(after=258), "pinned transition"),
            (lambda rows: rows[2].update(ended=rows[0]["ended"]), "conflicting owner-loss"),
            (lambda rows: rows[0]["ended"].update(worker_exit=1), "workload gate"),
            (lambda rows: rows[0]["ended"]["job"].update(total=1), "omits a witnessed process"),
            (lambda rows: rows[1]["ended"].update(package_sha256="0" * 64), "unacknowledged package"),
        ):
            data = copy.deepcopy(self.snapshot)
            change(data["attempts"])
            raw = json.dumps(data).encode()
            with tempfile.NamedTemporaryFile(dir=self.path.parent, suffix=".knruns", delete=False) as file:
                path = Path(file.name)
                file.write(raw)
            try:
                with self.assertRaisesRegex(ValueError, reason):
                    evaluator.evaluate_campaign(path, hashlib.sha256(raw).hexdigest(), self.plan)
            finally:
                path.unlink()

    def test_external_pins_and_missing_package(self):
        replay(self.path, "0" * 64, self.plan, 2)
        replay(self.path, self.pin, "0" * 64, 2)
        with tempfile.TemporaryDirectory() as temp:
            copied = Path(temp) / "copy.knruns"
            copied.write_bytes(self.path.read_bytes())
            absent = json.loads(replay(copied, self.pin, self.plan))
            self.assertEqual((absent["counts"]["planned"], absent["counts"]["published_packages"], absent["counts"]["verified_packages"]), (6, 1, 0))
            self.assertEqual((absent["evidence"]["missing"], absent["evidence_survival_per_publication"]["value"]), (1, 0))
            wrong = campaign.package_path(copied.parent, self.snapshot["attempts"][0]["ticket"])
            wrong.mkdir()
            unreadable = json.loads(replay(copied, self.pin, self.plan))
            self.assertEqual(unreadable["evidence"]["unreadable"], 1)
            wrong.rmdir()
            wrong.write_bytes(b"altered evidence")
            altered = json.loads(replay(copied, self.pin, self.plan))
            self.assertEqual((altered["evidence"]["pin_mismatch"], altered["counts"]["admitted_without_process_truth"]), (1, 5))
            self.assertTrue(all(row["workloads"] is None for row in altered["attempts"]))
            self.snapshot["attempts"][0]["ended"]["package_sha256"] = hashlib.sha256(wrong.read_bytes()).hexdigest()
            raw = json.dumps(self.snapshot).encode()
            copied.write_bytes(raw)
            malformed = json.loads(replay(copied, hashlib.sha256(raw).hexdigest(), self.plan))
            self.assertEqual((malformed["evidence"]["invalid_records"], malformed["success_per_admission"]["numerator"]), (1, 0))
        cli([EVALUATE, "--owned-module-campaign", self.path, "--sha256", self.pin], 2)
        cli([EVALUATE, "--owned-module-run", self.path, "--sha256", self.pin, "--plan-sha256", self.plan], 2)

    def test_foreign_valid_acquisition_cannot_fill_a_ticket(self):
        row = self.snapshot["attempts"][0]
        original = campaign.package_path(self.path.parent, row["ticket"])
        manifest, parts = package.read_bundle(original, row["ended"]["package_sha256"], json.loads)
        foreign = "0" * 32 if row["ticket"] != "0" * 32 else "1" * 32
        truth = json.loads(parts["truth.json"])
        truth["run_id"] = manifest["run_id"] = foreign
        parts["truth.json"] = package.encoded(truth)
        with tempfile.TemporaryDirectory() as temp:
            copied = Path(temp) / "copy.knruns"
            wrong = campaign.package_path(copied.parent, row["ticket"])
            row["ended"]["package_sha256"] = package.write_bundle(wrong, manifest, parts)
            self.assertEqual(json.loads(cli([EVALUATE, "--owned-module-run", wrong, "--sha256", row["ended"]["package_sha256"]]))["run_id"], foreign)
            raw = json.dumps(self.snapshot).encode()
            copied.write_bytes(raw)
            replay(copied, hashlib.sha256(raw).hexdigest(), self.plan, 2)

    def test_snapshot_during_write_and_after_writer_loss(self):
        with tempfile.TemporaryDirectory(prefix="kn-owned-campaign-recovery-") as temp:
            folder = Path(temp)
            with campaign.database(self.path.parent, "ro") as original:
                clone = sqlite3.connect(folder / campaign.DATABASE)
                try:
                    original.backup(clone)
                finally:
                    clone.close()
            writer = (
                "import sqlite3,sys,time\n"
                "db=sqlite3.connect(sys.argv[1])\n"
                "db.execute('PRAGMA cache_size=1')\n"
                "db.execute('BEGIN IMMEDIATE')\n"
                "db.execute('UPDATE slots SET ended=zeroblob(32768)')\n"
                "print('uncommitted',flush=True)\n"
                "time.sleep(40)\n"
            )
            with managed(["-c", writer, folder / campaign.DATABASE]) as process:
                self.assertEqual(process.stdout.readline().strip(), b"uncommitted")
                journal = folder / (campaign.DATABASE + "-journal")
                self.assertGreater(journal.stat().st_size, 512)
                process.kill()
                process.wait(timeout=10)
            self.assertEqual(campaign.freeze(folder, self.plan, folder / "recovered.knruns"), self.pin)
            # An uncommitted transaction without spilled pages permits a concurrent snapshot.
            with campaign.database(folder, "rw") as pending:
                pending.execute("BEGIN IMMEDIATE")
                pending.execute("UPDATE slots SET ended=NULL WHERE slot=1")
                self.assertEqual(campaign.freeze(folder, self.plan, folder / "concurrent.knruns"), self.pin)
                pending.rollback()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", type=Path, required=True)
    parser.add_argument("--evidence-directory", type=Path, help="retain private evidence in a new directory")
    args = parser.parse_args()
    with ExitStack() as stack:
        if args.evidence_directory:
            root = args.evidence_directory.resolve()
            root.mkdir()
        else:
            root = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kn-owned-campaign-")))
        CampaignTests.core = args.core_exe.resolve(strict=True)
        CampaignTests.path, CampaignTests.pin, CampaignTests.plan = acquire(root, CampaignTests.core)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(CampaignTests)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
