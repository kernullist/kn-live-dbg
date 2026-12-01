"""Compare overlapping scheduler waits with original TDH records and a live owned mutex acquisition."""

import argparse
import copy
import ctypes as ct
from ctypes import wintypes as w
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mutex_scheduler_evidence as evidence
from mutex_wait_evidence import assess, decode, unpack


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(argv, codes=(0,)):
    p = subprocess.run(list(map(str, argv)), capture_output=True, timeout=120)
    if p.returncode not in codes:
        raise AssertionError((p.returncode, p.stderr[-400:]))
    return p


def python(tool, *args, codes=(0,)):
    return run([sys.executable, "-I", "-B", HERE / tool, *args], codes)


def independent(tid, pid, boundaries, switches, ready):
    spans = []
    for (role, a), (next_role, b) in zip(switches, switches[1:]):
        if role != "out" or next_role != "in" or a["old_state"] != 5:
            continue
        start, stop = a["record_ordinal"], b["record_ordinal"]
        before = next((r for r in reversed(boundaries) if r["record_ordinal"] < start), None)
        after = next((r for r in boundaries if r["record_ordinal"] > start), None)
        if not (
            before
            and after
            and before["opcode"] in (1, 3)
            and after["opcode"] in (2, 4)
            and stop < after["record_ordinal"]
            and before["payload_pid"] == after["payload_pid"] == pid
        ):
            continue
        points = [r for r in ready if start < r["record_ordinal"] < stop]
        if len(points) != 1 or points[0]["ready_flags"] not in (0, 1) or points[0]["reserved_field"]:
            continue
        r = points[0]
        if len({v["logger_id"] for v in (before, a, r, b, after)}) != 1:
            continue
        x, y, z = [int(v["raw_timestamp"]) for v in (a, r, b)]
        if int(before["raw_timestamp"]) < x + 1 < y - 1 < z < int(after["raw_timestamp"]):
            spans.append((x + 1, y - 1, [start, r["record_ordinal"], stop]))
    return spans


class SchedulerWaits(unittest.TestCase):
    def compare(self, *flags, codes=(0,)):
        return python("measure-scheduler-waits.py", *self.common, *flags, codes=codes)

    def test_independent_archive_and_paging(self):
        report = json.loads(self.compare(*self.pair).stdout)
        self.assertEqual(report["status"], "evaluated")
        tdh = runpy.run_path(str(HERE / "test-etl-fault-schedule.py"))["tdh"]
        footer, _, _, lives, ready, switches = tdh(self.oracle, self.etl)
        self.assertEqual(int(report["qpc_hz"]), footer["frequency"])
        sides = [independent(t, p, lives[t], switches[t], ready[t]) for p, t in self.roots]
        expected = sorted(
            (max(x, u), min(y, v), left, right)
            for x, y, left in sides[0]
            for u, v, right in sides[1]
            if max(x, u) < min(y, v)
        )
        self.assertTrue(expected, "the supplied two generations need a real overlapping Waiting-to-Ready interval")
        for data in (report, json.loads(self.compare(*self.pair, "--page-size", "7").stdout)):
            actual = []
            for item in data["waiting_overlaps"]:
                x, y = map(int, item["qpc"])
                triples = [
                    [a["spans"][i][k] for k in ("switch_out", "ready", "switch_in")]
                    for a, i in zip(data["actors"], item["span_indices"])
                ]
                self.assertEqual(y - x, int(item["lower_bound_ticks"]))
                actual.append((x, y, *triples))
            self.assertEqual(actual, expected)
            self.assertFalse(data["deadlock_established"] or data["absence_of_other_waits_established"])
        sparse = json.loads(self.compare(*self.pair, "--page-size", 1, "--max-pages", 1, codes=(1,)).stdout)
        self.assertIn("scheduler_page_budget", sparse["scope_gaps"])
        self.assertFalse(sparse["waiting_overlaps"])
        other = json.loads(
            self.compare("--left", 0xFFFFFFFE, self.roots[0][1], "--right", *self.roots[1], codes=(1,)).stdout
        )
        self.assertIn("selected_thread_lifetime_unavailable", other["scope_gaps"])

    def test_process_start_hashes_against_tdh(self):
        rows = [json.loads(line) for line in run([self.oracle, self.etl, "--process-commands"]).stdout.splitlines()]
        commands = [r for r in rows if "command_utf16le_sha256" in r]
        self.assertTrue(commands, "this regression ETL needs at least one recorded process launch with a command")
        for pid in {r["payload_pid"] for r in commands}:
            page = json.loads(
                run(
                    [
                        self.exe,
                        "--etl-switches",
                        self.etl,
                        "--sha256",
                        self.etl_pin,
                        "--thread-id",
                        self.roots[0][1],
                        "--wait-process",
                        pid,
                        "--limit",
                        1,
                    ]
                ).stdout
            )
            actual = {
                r["record_ordinal"]: r["command_utf16le_sha256"]
                for r in page["wait_lifetimes"]["boundaries"]
                if r["command_utf16le_sha256"]
            }
            expected = {r["record_ordinal"]: r["command_utf16le_sha256"] for r in commands if r["payload_pid"] == pid}
            self.assertEqual(actual, expected)

    def test_live_acquisition_and_foreign_trace(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "owned"
            flags = [
                "capture-scheduler",
                "--directory",
                folder,
                "--exe",
                self.exe,
                "--exe-sha256",
                self.exe_pin,
                "--scenario",
                "retry",
            ]
            p = python("measure-mutex-waits.py", *flags, codes=(0, 1))
            receipt = json.loads(p.stdout)
            for name, key in (
                ("waits.json", "capture_sha256"),
                ("owner.json", "owner_sha256"),
                ("session.json", "session_sha256"),
            ):
                self.assertEqual(pin(folder / name), receipt[key])
            report = json.loads((folder / "session.json").read_bytes())
            package = unpack(decode((folder / "waits.json").read_bytes()))
            app = assess(package["wct"], package["journal"])
            self.assertEqual(app["schema"], "kn.mutex_wait_assessment.v2")
            for a, launch in zip(app["actors"], app["actor_launches"]):
                self.assertEqual(a["command_utf16le_sha256"], launch["command_utf16le_sha256"])
            if report["start_win32"] == 0:
                self.assertEqual(report["cleanup"]["final_query_win32"], 4201)
                self.assertEqual(report["status"], "captured")
                joint = json.loads(
                    python(
                        "measure-scheduler-waits.py",
                        "--exe",
                        self.exe,
                        "--exe-sha256",
                        self.exe_pin,
                        "--etl",
                        folder / report["etl_file"],
                        "--etl-sha256",
                        report["etl_sha256"],
                        "--capture",
                        folder / "waits.json",
                        "--capture-sha256",
                        receipt["capture_sha256"],
                    ).stdout
                )
                rows = joint["mutex_comparison"]["overlaps"]
                self.assertTrue(any(r["both_mutex_waits_witnessed_in_scheduler_spans"] for r in rows))
            else:
                self.assertEqual(
                    (p.returncode, report["start_win32"], report["wait_status"], report["etl_sha256"]),
                    (1, 5, "evaluated", None),
                )
            recovery = python(
                "measure-mutex-waits.py",
                "stop-scheduler",
                "--directory",
                folder,
                "--owner-sha256",
                receipt["owner_sha256"],
            )
            self.assertEqual(json.loads(recovery.stdout)["query_win32"], 4201)
            mismatch = json.loads(
                self.compare(
                    "--capture", folder / "waits.json", "--capture-sha256", receipt["capture_sha256"], codes=(1,)
                ).stdout
            )
            self.assertFalse(mismatch["mutex_comparison"]["overlaps"])
            # The collector and each actor independently recorded the command actually passed to Windows.
            journal = decode(package["journal"])
            journal["actor_launches"][0]["command_utf16le_sha256"] = "0" * 64
            with self.assertRaisesRegex(ValueError, "actor command"):
                assess(package["wct"], json.dumps(journal).encode())

    def test_exclusive_output_pins_and_argument_grammar(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            receipt = json.loads(self.compare(*self.pair, "--output", output).stdout)
            original = output.read_bytes()
            self.assertEqual(receipt["report_sha256"], pin(output))
            self.compare(*self.pair, "--output", output, codes=(2,))
            alias = Path(tmp) / "alias"
            os.link(output, alias)
            with alias.open("ab") as stream:
                p = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        "-B",
                        HERE / "measure-scheduler-waits.py",
                        *map(str, self.common),
                        "--capture",
                        output,
                        "--capture-sha256",
                        pin(output),
                    ],
                    stdout=stream,
                    stderr=stream,
                )
                self.assertEqual(p.returncode, 2)
            self.assertEqual(output.read_bytes(), original)
            self.compare(*self.pair, "--etl-sha256", "0" * 64, codes=(2,))
            self.compare("--left", *self.roots[0], codes=(2,))
        base = [self.exe, "--etl-switches", self.etl, "--sha256", self.etl_pin]
        for flags in (
            ["--wait-process", "1"],
            ["--wait-process", "1", "--thread-id", "0"],
            ["--thread-id", "12", "--wait-process", "1", "--capture-settings"],
        ):
            self.assertEqual(run([*base, *flags], codes=(2,)).returncode, 2)

    def test_foreign_session_survives_recovery_and_output_redirection(self):
        from mutex_scheduler_session import Buffer, Session, recover_session, save

        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            identity = uuid.uuid4()
            session = Session(folder, identity)
            owner = save(folder / "owner.json", dict(schema="kn.mutex_scheduler_owner.v1", session_id=identity.hex))
            api = ct.WinDLL("advapi32")
            api.EventRegister.restype, api.EventRegister.argtypes = (
                w.ULONG,
                [w.LPVOID, w.LPVOID, w.LPVOID, ct.POINTER(ct.c_ulonglong)],
            )
            api.EventUnregister.restype, api.EventUnregister.argtypes = w.ULONG, [ct.c_ulonglong]
            provider = (ct.c_ubyte * 16).from_buffer_copy(uuid.uuid4().bytes_le)
            registration = ct.c_ulonglong()
            self.assertEqual(api.EventRegister(provider, None, None, ct.byref(registration)), 0)
            try:
                props = Buffer(identity)
                props.p.node.clock, props.p.node.flags = 1, 0x20000
                # Private in-process logger with the same name, path and GUID as the recovery receipt.
                props.p.mode, props.p.buffer_kb = 0x20801, 16
                props.file = str(session.path)
                self.assertEqual(session.start_api(ct.byref(session.handle), session.name, ct.byref(props.p)), 0)
                try:
                    handle = session.handle.value
                    save(
                        folder / "started.json",
                        dict(schema="kn.mutex_scheduler_started.v1", owner_sha256=owner, session_handle=str(handle)),
                    )
                    with self.assertRaisesRegex(ValueError, "ownership"):
                        recover_session(SimpleNamespace(directory=str(folder), owner_sha256=owner))
                    with self.assertRaisesRegex(ValueError, "ownership"):
                        session.stop(handle)
                    query = Buffer(identity)
                    self.assertEqual(session.control(handle, None, ct.byref(query.p), 0), 0)
                    self.assertEqual(
                        (query.p.node.context, query.name, query.file), (handle, session.name, str(session.path))
                    )
                finally:
                    stop = Buffer(identity)
                    self.assertEqual(session.control(session.handle.value, None, ct.byref(stop.p), 1), 0)
            finally:
                self.assertEqual(api.EventUnregister(registration), 0)

            self.assertEqual(session.current_handle(session.handle.value), (4201, 0))
            original = pin(session.path)
            alias = folder / "redirect"
            os.link(session.path, alias)
            flags = ["stop-scheduler", "--directory", str(folder), "--owner-sha256", owner]
            with alias.open("ab") as stream:
                p = subprocess.run(
                    [sys.executable, "-I", "-B", HERE / "measure-mutex-waits.py", *flags],
                    stdout=stream,
                    stderr=stream,
                    timeout=30,
                )
            self.assertEqual(p.returncode, 2)
            self.assertEqual(pin(session.path), original)


class JoinPolicy(unittest.TestCase):
    """Explicit data-only alignments exercise clock uncertainty, reuse and separate call attempts."""

    def setUp(self):
        self.views, actors, launches = [], [], []
        for i in range(2):
            pid, tid = 30 + i, 70 + i
            cmd = str(i + 1) * 64
            span = dict(
                qpc=["111", "199"],
                switch_out=8 + i,
                ready=14 + i,
                switch_in=18 + i,
                thread_records=[3 + i, 26 + i],
                logger=2,
            )

            def bound(ordinal, qpc, op, thread):
                return dict(
                    record_ordinal=ordinal,
                    raw_timestamp=str(qpc),
                    opcode=op,
                    logger_id=2,
                    payload_pid=pid,
                    payload_tid=tid if thread else None,
                    key_record=None if thread else 1 + i,
                    command_utf16le_sha256=cmd if not thread and op == 1 else None,
                )

            bounds = [
                bound(1 + i, 60, 1, False),
                bound(3 + i, 65, 1, True),
                bound(26 + i, 250, 2, True),
                bound(28 + i, 255, 2, False),
            ]
            self.views.append(
                dict(
                    log_mode=0x2000001,
                    spans=[span],
                    lifetimes=dict(boundaries=bounds, omitted_boundaries=0, unsupported_process_boundaries=0),
                )
            )
            sight = dict(query_qpc=["1145", "1150"], name_comparison="/original/name")
            actors.append(
                dict(
                    root=dict(tid=tid, pid=pid),
                    last_qpc=1240,
                    owner=dict(acquired_qpc="1070"),
                    waits=[dict(sightings=[sight]), dict(sightings=[])],
                )
            )
            launches.append(dict(command_utf16le_sha256=cmd, before_qpc="1050", retired_by_qpc="1270"))
        self.app = dict(
            actors=actors,
            actor_launches=launches,
            boot_id="1" * 32,
            qpc_hz="100",
            scope_gaps=[],
            intersections=[dict(attempts=[1, 1], qpc=["1120", "1160"]), dict(attempts=[2, 1], qpc=["1170", "1199"])],
        )
        self.both = evidence.intersect(*[v["spans"] for v in self.views])

    def join(self):
        return evidence.join_calls(self.app, self.views, self.both, "100")

    def test_interiors_for_every_feasible_clock_offset(self):
        result = self.join()
        self.assertEqual(result["status"], "evaluated")
        low, high = map(int, result["offset_ticks"])
        self.assertLess(low, high)
        self.assertEqual(len(result["overlaps"]), 2)
        for entry, call in zip(result["overlaps"], self.app["intersections"]):
            lo, hi = map(int, entry["qpc"])
            starts, ends = [], []
            for delta in range(low, high + 1):
                starts.append(max(111 + delta, int(call["qpc"][0])))
                ends.append(min(199 + delta, int(call["qpc"][1])))
            self.assertEqual((lo, hi), (max(starts), min(ends)))
        self.assertTrue(result["overlaps"][0]["both_mutex_waits_witnessed_in_scheduler_spans"])
        self.assertFalse(result["overlaps"][1]["both_mutex_waits_witnessed_in_scheduler_spans"])

    def test_unrelated_launch_thread_and_clock(self):
        saved = copy.deepcopy(self.views)
        for case in ("command", "old_pid", "reused_tid", "rundown", "log", "lost", "clock", "key"):
            with self.subTest(case=case):
                self.views = copy.deepcopy(saved)
                view = self.views[0]
                bounds = view["lifetimes"]["boundaries"]
                if case == "command":
                    bounds[0]["command_utf16le_sha256"] = "0" * 64
                elif case == "old_pid":
                    bounds[-1]["payload_pid"] += 1
                elif case == "reused_tid":
                    bounds.insert(2, dict(bounds[2], opcode=2, record_ordinal=7, raw_timestamp="90"))
                elif case == "rundown":
                    bounds[1]["opcode"] = 3
                elif case == "log":
                    view["log_mode"] |= 0x10000
                elif case == "lost":
                    view["lifetimes"]["unsupported_process_boundaries"] = 1
                elif case == "key":
                    bounds[-1]["key_record"] = 30
                else:
                    for b in bounds:
                        b["raw_timestamp"] = str(int(b["raw_timestamp"]) + 100)
                result = self.join()
                self.assertEqual(result["status"], "partial")
                self.assertFalse(result["overlaps"])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("etl", "exe", "oracle"):
        p.add_argument("--" + name, type=Path, required=True)
    for side in ("left", "right"):
        p.add_argument("--" + side, nargs=2, type=int, required=True, metavar=("PID", "TID"))
    a = p.parse_args()
    t = SchedulerWaits
    t.exe, t.etl, t.oracle = [p.resolve(strict=True) for p in (a.exe, a.etl, a.oracle)]
    t.exe_pin, t.etl_pin = pin(t.exe), pin(t.etl)
    t.common = ["--exe", t.exe, "--exe-sha256", t.exe_pin, "--etl", t.etl, "--etl-sha256", t.etl_pin]
    t.pair = ["--left", *a.left, "--right", *a.right]
    t.roots = [a.left, a.right]
    suite = unittest.TestSuite(
        unittest.defaultTestLoader.loadTestsFromTestCase(c) for c in (JoinPolicy, SchedulerWaits)
    )
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    raise SystemExit(main())
