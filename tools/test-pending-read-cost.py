"""Controlled two-order READ cost study. No service, filter or ETW session is started."""
import argparse
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import COST_COUNTERS, encoded, sha
import pending_read_cost as cost
import pending_page_audit as audit
import pipe_scheduler_clock as clock

PROGRAM = HERE / "measure-pending-read-cost.py"
CLI = runpy.run_path(str(PROGRAM))
FINAL = runpy.run_path(str(HERE / "test-pending-read-final.py"))
CAPTURE = FINAL["CAPTURE"]
NAMES = ("first", "pending", "retired", "drain-first", "drain-pending", "drained")


def shifted(cut, offset, generation):
    # Move the native ring in QPC time without changing durations, lengths or sequence numbers.
    data = bytearray(cut)
    for base in range(0, len(data), 648):
        struct.pack_into("<I", data, base + 16, generation)
        for slot in range(struct.unpack_from("<I", data, base + 12)[0]):
            pos = base + 72 * (slot + 1)
            kind = struct.unpack_from("<I", data, pos + 48)[0]
            for field in ([32, 40] if kind in (12, 13, 15, 16) else [32]):
                old = struct.unpack_from("<Q", data, pos + field)[0]
                struct.pack_into("<Q", data, pos + field, old + offset)
    return bytes(data)


def translate(value, offset, generation, key=""):
    if isinstance(value, dict):
        return {k: translate(v, offset, generation, k) for k, v in value.items()}
    if isinstance(value, list):
        return [translate(v, offset, generation, key) for v in value]
    if key.endswith("_qpc") or key == "raw_timestamp":
        return type(value)(int(value) + offset)
    if key in ("trace_caller_clock", "started", "finished"):
        return value + offset * 100
    if key in ("trace_launch_created", "trace_process_created", "process_created"):
        return str(9001 + generation * 10)
    if key == "thread_created":
        return str(int(value) + generation * 10)
    if key == "command_utf16le_sha256" and value:
        return sha(encoded(generation))
    return value


def fixture(folder, index):
    case = VIEWS["PendingReads"]("test_read_clock_drives_all_scheduler_comparisons")
    with tempfile.TemporaryDirectory() as tmp:
        _, note, page, source = case.clock_run(Path(tmp))
    offset, generation = 1000 * (index + 1), index + 1
    pages = [shifted(raw, offset, generation) for raw in case.pages]
    for name, data in zip(NAMES, pages, strict=True):
        (folder / (name + ".kniotrace")).write_bytes(data)
    records, launch, views, note, page = translate([case.records, case.launch, case.views, note, page], offset, generation)
    for i, batch in enumerate(records):
        batch["trace_caller_pages"] = list(map(sha, pages[i*3:i*3+3]))
        launch["trace_launch_callers"][i] = sha(encoded(batch))
        (folder / (NAMES[i*3+2] + ".kniocaller")).write_bytes(encoded(batch))
    path = folder / "launch.knioschedule"
    path.write_bytes(encoded(launch))
    note["trace_launch_sha256"] = sha(encoded(launch))
    data = b"controlled ETL " + bytes([index])
    note["etl_sha256"] = source["source_sha256"] = sha(data)
    source["source_bytes"] = len(data)
    page.update(source)
    return (path, note["trace_launch_sha256"]), (note, data, page, views, source)


def usage(active=1, total=1, value=10):
    return dict(win32=0, active=active, total=total, **{k: str(value) for k in COST_COUNTERS})


class ReadCost(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="READ cost ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name) / "series"
        self.pin = sha(EXE.read_bytes())
        self.enterContext(patch.object(cost, "FIXTURE", EXE))
        self.schedulers = {}

    def cli(self, args, rc):
        results = []
        main = CLI["main"]
        with patch.object(sys, "argv", ["cost", *map(str, args)]), patch.dict(
                main.__globals__, write_result=lambda raw: results.append(json.loads(raw)) or 0,
                own_reader_lifetime=Mock(), subprocess=SimpleNamespace(run=self.scheduler)):
            self.assertEqual(main(), rc)
        self.assertEqual(len(results), 1)
        return results[0]

    def plan(self, control=False, detailed=False):
        self.reader = [] if control else ["--exe", EXE, "--exe-sha256", self.pin]
        options = ["--page-audit"] if detailed else []
        seed = SimpleNamespace(uuid4=lambda: SimpleNamespace(hex="2"*32))
        with patch.object(cost, "uuid", seed):
            result = self.cli(["--plan", self.root, *options, *(["--control"] if control else self.reader[2:])], 0)
        self.assertEqual(result["schema"], "kn.pending_read_cost_order.v2" if detailed else "kn.pending_read_cost_order.v1")
        self.tail = result["trace_cost_prefix_sha256"]
        self.assertEqual(self.tail, sha((self.root / cost.PLAN).read_bytes()))
        self.assertEqual([r["arm"] for r in result["order"]], ["baseline", "candidate", "candidate", "baseline"])
        self.assertEqual([r["traced"] for r in result["order"]], [False, not control, not control, False])

    def collect(self, index, *, count=33, failure=False, extra=(), lost=0, bad_content=False):
        path = self.root / str(index)
        driver = CAPTURE["race"]["Suite"]
        suite = driver.__new__(driver)
        suite.hash, suite.output, suite.checks, suite.children = self.pin, path, [], [Mock(), Mock()]
        for child in suite.children:
            child.proc.poll.return_value = 0
        suite.loaded = suite.owned = False
        suite.cleanup_in_progress, suite.cleanup_errors, suite.audits = False, [], []

        def setup():
            path.mkdir()
            suite.owned = True

        def unload(name):
            suite.loaded = False
            suite.audit(name)

        def run(*args, **kwargs):
            self.assertIn(args[:2], [("fltmc.exe", "filters"), ("sc.exe", "delete"), ("sc.exe", "query")])
            return SimpleNamespace(stdout=b"", returncode=0 if failure else 1060)

        def query(key, name):
            if suite.loaded or not unloaded[0]:
                raise FileNotFoundError
            if name == "PendingIoPageFinalAudit":
                self.assertTrue(suite.page_audit)
                return FINAL["native_ledger"](EXE, generation=index+1), 3
            return (FINAL["counters"]() if name == "PendingIoFinalAudit" else FINAL["ledger"](count)), 3

        def reads(actual, *settings):
            self.assertIs(actual, suite)
            self.assertEqual(settings, (False, False, True, False, False, True, True))
            self.assertTrue(suite.loaded)
            unloaded[0] = True
            launch, self.schedulers[index] = fixture(path, index)
            if suite.page_audit:
                suite.page_headers = [audit.headers((path / (n + ".kniotrace")).read_bytes()) for n in NAMES]
                suite.page_peer_epoch = FINAL["PEER"]
            if bad_content:
                caller = path / "drained.kniocaller"
                batch = json.loads(caller.read_bytes())
                batch["trace_caller_replies"][0]["data_matches"] = False
                caller.write_bytes(encoded(batch))
                doc = json.loads(launch[0].read_bytes())
                doc["trace_launch_callers"][1] = sha(caller.read_bytes())
                launch[0].write_bytes(encoded(doc))
                launch = launch[0], sha(encoded(doc))
            return launch

        def acquire(directory, pending):
            _, launch = pending()
            note, content, *_ = self.schedulers[index]
            if lost:
                note["status"] = "partial"
                note["cleanup"]["events_lost"] = lost
                note["etl_sha256"] = None
            directory.mkdir()
            (directory / note["etl_file"]).write_bytes(content)
            (directory / "session.knioschedule").write_bytes(encoded(note))
            return dict(session_sha256=sha(encoded(note)), etl_sha256=note["etl_sha256"],
                        trace_launch_sha256=launch), int(bool(lost))

        unloaded = [False]
        suite.setup, suite.load, suite.unload, suite.run = setup, lambda: setattr(suite, "loaded", True), unload, run
        registry = SimpleNamespace(HKEY_LOCAL_MACHINE=0, OpenKey=lambda *_: nullcontext(None),
                                   QueryValueEx=query, REG_BINARY=3)
        capture = CAPTURE["main"]
        env = dict(c=SimpleNamespace(windll=SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda: True))),
                   race={"Suite": lambda _: suite}, winreg=registry, run_reads=reads,
                   runpy=SimpleNamespace(run_path=lambda _: dict(acquire=acquire)))
        start = (index + 1)*1000
        stop = start + (450, 470, 490, 480)[index]

        def window(slot):
            slot.record.update(trace_cost_qpc=list(map(str, (start-1, start, stop, stop+1))),
                               trace_cost_job=dict(controller=[11, str(20+index)], before=usage(),
                                                   after=usage(total=3, value=21+index), peak_win32=0,
                                                   peak_job_bytes="4096", begin_ns=str(start*100), end_ns=str(stop*100)))
            return nullcontext()

        argv = ["capture", "--cost-slot", str(self.root), str(index), self.tail, *extra]
        with patch.object(sys, "argv", argv), patch.object(cost.Slot, "window", window), \
                patch.dict(capture.__globals__, **env), patch.dict(driver.audit.__globals__, winreg=registry), \
                redirect_stdout(io.StringIO()) as output:
            capture()
        self.tail = sha((path / cost.SLOT).read_bytes())
        self.assertTrue(output.getvalue().endswith("cost.knioschedule SHA-256 " + self.tail + "\n"))

    def scheduler(self, args, **kwargs):
        index = int(Path(args[args.index("--read-run")+1]).parent.name)
        _, _, page, views, source = self.schedulers[index]
        receipts = []

        def observe(program, image, etl, pin, size, root, *rest, **kwargs):
            kwargs["disk_source"].update(source)
            return dict(deepcopy(views[root[1]-71]), gaps=[], qpc_hz="10000000", spans=[])

        main = FINAL["MEASURE"]["main"]
        with patch.object(sys, "argv", list(map(str, args[3:]))), patch.dict(
                main.__globals__, measure_thread=observe, write_result=lambda raw: receipts.append(raw)), \
                patch.object(clock, "run_reader", return_value=FINAL["ATTEMPT"](page)):
            rc = main()
        return SimpleNamespace(returncode=rc, stdout=receipts[0], stderr=b"")

    def replay(self, rc, *extra):
        return self.cli(["--replay", self.root, self.tail, *self.reader, "--details", *extra], rc)

    def edit(self, index, change):
        path = self.root / str(index) / cost.SLOT
        doc = json.loads(path.read_bytes())
        change(doc)
        path.write_bytes(encoded(doc))
        self.tail = sha(encoded(doc))

    def test_detailed_plan_checks_both_arms_and_refuses_downgrade(self):
        self.plan(detailed=True)
        for index in range(4):
            self.collect(index)
        result = self.replay(0)
        self.assertEqual(result["schema"], "kn.pending_read_cost_receipt.v2")
        self.assertEqual(result["report"]["schema"], "kn.pending_read_cost_report.v2")
        self.assertEqual(result["overall"]["compared"], 2)
        for pair in result["report"]["trace_cost_pairs"]:
            for name, arm in pair["attempts"].items():
                self.assertTrue(arm["trace_page_audit_verified"])
                self.assertEqual((arm["trace_page_replies_matched"], arm["trace_page_rejections_matched"]), (27, 6))
                if name == "candidate":
                    self.assertEqual(arm["scheduler"]["schema"], "kn.scheduler_wait_receipt.v33")
                    self.assertTrue(arm["scheduler"]["trace_page_audit_verified"])
        with self.assertRaises(ValueError):
            self.replay(0, "--page-audit")
        path = self.root / "3" / "result.json"
        note = json.loads(path.read_bytes())
        del note["trace_page_audit_hex"], note["trace_page_peer_epoch"]
        note["schema"] = "kn.pending_read_control.v1"
        path.write_bytes(encoded(note))
        self.edit(3, lambda r: r.update(trace_run_sha256=sha(encoded(note))))
        with self.assertRaisesRegex(ValueError, "different page audit mode"):
            self.replay(0)

    def test_changed_page_receipt_excludes_only_its_pair(self):
        self.plan(control=True, detailed=True)
        for index in range(4):
            self.collect(index)
        positive = self.replay(0)
        self.assertEqual(positive["overall"]["compared"], 2)
        command = [sys.executable, "-I", "-B", PROGRAM, "--replay", self.root, self.tail, "--details"]
        actual = subprocess.run(command, capture_output=True, timeout=60)
        self.assertEqual((actual.returncode, actual.stderr), (0, b""))
        self.assertEqual(json.loads(actual.stdout), positive)
        path = self.root / "3" / "result.json"
        note = json.loads(path.read_bytes())
        data = bytearray.fromhex(note["trace_page_audit_hex"])
        data[32+8*88+32] ^= 1
        note["trace_page_audit_hex"] = data.hex()
        path.write_bytes(encoded(note))
        self.edit(3, lambda r: r.update(trace_run_sha256=sha(encoded(note))))
        result = self.replay(1)
        self.assertEqual(result["overall"]["compared"], 1)
        left, right = result["report"]["trace_cost_pairs"]
        self.assertIsNotNone(left["delta"])
        self.assertIsNone(right["delta"])
        arm = right["attempts"]["baseline"]
        self.assertIsNone(arm["metrics"])
        self.assertEqual(arm["gaps"], ["page_receipt_mismatch"])
        self.assertFalse(arm["trace_page_audit_verified"])
        self.assertEqual(arm["trace_page_replies_matched"], 26)
        self.assertTrue(self.replay(1, "--check-report", result["trace_cost_sha256"])["matched"])

    def test_wrong_read_content_with_fresh_pins(self):
        self.plan(control=True)
        self.collect(0, bad_content=True)
        self.collect(1)
        result = self.replay(1)
        self.assertEqual(result["overall"]["compared"], 0)
        first = result["report"]["trace_cost_pairs"][0]["attempts"]["baseline"]
        self.assertIn("incomplete_read_evidence", first["gaps"])

    def test_scheduler_loss_survives_failed_capture(self):
        self.plan()
        self.collect(0)
        with self.assertRaises(AssertionError):
            self.collect(1, lost=7)
        self.tail = sha((self.root / "1" / cost.SLOT).read_bytes())
        result = self.replay(1)
        slot = result["report"]["trace_cost_pairs"][0]["attempts"]["candidate"]
        self.assertEqual(slot["gaps"], ["acquisition_failed"])
        self.assertEqual(slot["trace_cost_loss"]["events_lost"], 7)
        self.assertIsNone(slot["metrics"])
        note = self.schedulers[1][0]
        note["cleanup"].update(stop_win32=5, events_lost=0)
        raw = encoded(note)
        result = dict(note, trace_read_clock_sha256=sha(raw))
        self.assertIsNone(cost.session_loss(raw, result))
        (self.root / "1" / "scheduler" / "session.knioschedule").write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "different READ loss record"):
            self.replay(1)

    def test_exclusive_selection_prior_pin_and_mode(self):
        self.plan(control=True)
        with redirect_stderr(io.StringIO()):
            for extra in (["--cost-slot", "path", "0", self.tail], ["--scheduler-trace"], ["--read-timing"]):
                with self.assertRaises(SystemExit) as stop:
                    self.collect(0, extra=extra)
                self.assertEqual(stop.exception.code, 2)
        saved = self.tail
        self.tail = "f"*64
        with self.assertRaisesRegex(ValueError, "tail"):
            self.collect(0)
        self.assertFalse((self.root / "0").exists())
        self.tail = saved
        self.collect(0)
        self.edit(0, lambda r: r.update(traced=True))
        with self.assertRaisesRegex(ValueError, "different plan"):
            self.replay(1)

    def test_no_implicit_input_diagnostics_or_overwrite(self):
        self.plan(control=True)
        with self.assertRaises(FileExistsError):
            self.plan(control=True)
        alias = self.root / "also-plan"
        os.link(self.root / cost.PLAN, alias)
        for script, option in ((PROGRAM, "--replay"), (HERE / "run-pending-io-trace-e2e.py", "--cost-slot")):
            for flags in (["--help", option], [option, self.root, "bad"]):
                with alias.open("ab") as sink:
                    p = subprocess.run([sys.executable, "-I", "-B", script, *flags], timeout=30, stdout=sink, stderr=sink)
                self.assertEqual(p.returncode, 2)
                self.assertEqual(sha(alias.read_bytes()), self.tail)

    def test_real_job_with_two_short_lived_children(self):
        # The job owns its controller until exit, so keep it out of the test process.
        script = """
import json, subprocess, sys
sys.path.insert(0, sys.argv[1])
import pending_read_cost as cost
slot = cost.Slot.__new__(cost.Slot)
slot.record = dict(trace_cost_qpc=[], trace_cost_job={})
with slot.window():
    for _ in range(2):
        subprocess.run([sys._base_executable, '-I', '-B', '-c', 'pass'], timeout=15,
                       creationflags=subprocess.CREATE_NO_WINDOW, check=True)
print(json.dumps(dict(slot.record, hz=int(cost.Windows().tick(hz=True)))))
"""
        with subprocess.Popen([sys._base_executable, "-I", "-B", "-c", script, HERE], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            raw, err = child.communicate(timeout=60)
            self.assertEqual((child.returncode, err), (0, b""))
            result = json.loads(raw)
        job = result["trace_cost_job"]
        self.assertEqual(job["controller"][0], child.pid)
        self.assertEqual((job["before"]["total"], job["after"]["active"]), (1, 1))
        self.assertIn(job["after"]["total"], (3, 4, 5))
        a, b, c, d = map(int, result["trace_cost_qpc"])
        ns = int(job["end_ns"]) - int(job["begin_ns"])
        self.assertTrue(a <= b < c <= d and (c-b)*10**9 <= (ns+1)*result["hz"] <= (d-a)*10**9 + 2*result["hz"])
        self.assertIsNone(cost.resource_cost(job, workers=2)[1])

    def test_candidate_first_and_reader_pin(self):
        self.plan()
        plan = self.root / cost.PLAN
        original = json.loads(plan.read_bytes())
        with self.assertRaisesRegex(ValueError, "different or missing reader"):
            self.cli(["--replay", self.root, self.tail], 1)
        with self.assertRaisesRegex(ValueError, "reader SHA-256 mismatch"):
            self.cli(["--replay", self.root, self.tail, "--exe", PROGRAM, "--exe-sha256", self.pin], 1)
        for count in (2, 4, 6, 8):
            document = dict(original, pairs=count, trace_cost_id="1"*32)
            order = list(cost.schedule(document))
            self.assertEqual([row[2] for row in order], [True, False, False, True] * (count // 2))
        with self.assertRaises(ValueError):
            list(cost.schedule(dict(original, pairs=3)))
        self.assertEqual(sha(plan.read_bytes()), self.tail)

    def test_incomplete_study_and_tail_check(self):
        self.plan()
        self.collect(0)
        self.collect(1, count=32)
        partial = self.replay(1)
        self.assertEqual(partial["overall"]["compared"], 0)
        self.assertEqual(partial["overall"]["planned"], 2)
        first, second = partial["report"]["trace_cost_pairs"]
        self.assertIn("trace_message_count_mismatch", first["attempts"]["candidate"]["gaps"])
        self.assertEqual(second["attempts"]["baseline"]["gaps"], ["not_run"])
        self.assertTrue(self.replay(1, "--check-report", partial["trace_cost_sha256"])["matched"])
        self.tail = "1"*64
        with self.assertRaisesRegex(ValueError, "tail"):
            self.replay(1)

    def test_controller_order_environment_and_failed_cleanup(self):
        self.plan(control=True)
        with self.assertRaisesRegex(ValueError, "next eligible"):
            self.collect(1)
        with self.assertRaisesRegex(ValueError, "environment changed"), patch.object(cost, "FIXTURE", PROGRAM):
            self.collect(0)
        self.assertFalse((self.root / "0").exists())
        with self.assertRaisesRegex(RuntimeError, "service-cleanup"):
            self.collect(0, failure=True)
        self.tail = sha((self.root / "0" / cost.SLOT).read_bytes())
        first = self.replay(1)["report"]["trace_cost_pairs"][0]
        self.assertEqual(first["attempts"]["baseline"]["trace_run_cleanup_errors"], 1)
        with self.assertRaisesRegex(ValueError, "next eligible"):
            self.collect(1)
        self.assertFalse((self.root / "1").exists())

    def test_interrupted_slot_cannot_be_skipped_or_reused(self):
        self.plan(control=True)
        (self.root / "0").mkdir()
        first = self.replay(1)["report"]["trace_cost_pairs"][0]
        self.assertEqual(first["attempts"]["baseline"]["gaps"], ["interrupted"])
        with self.assertRaisesRegex(ValueError, "next eligible"):
            self.collect(0)
        (self.root / "2").mkdir()
        with self.assertRaisesRegex(ValueError, "after interruption"):
            self.replay(1)

    def test_all_off_control_and_digest_changes(self):
        self.plan(control=True)
        for index in range(4):
            self.collect(index)
        result = self.replay(0)
        self.assertEqual(result["overall"]["candidate_minus_baseline"]["etl_bytes"]["equal"], 2)
        args = [sys.executable, "-I", "-B", PROGRAM, "--replay", self.root, self.tail, "--details"]
        p = subprocess.run(args, capture_output=True, timeout=60)
        self.assertEqual((p.returncode, p.stderr), (0, b""))
        self.assertEqual(json.loads(p.stdout), result)
        for name in ("result.json", "launch.knioschedule", "drained.kniocaller", "first.kniotrace", cost.SLOT):
            path = self.root / "0" / name
            with self.subTest(name=name):
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.assertRaises(ValueError):
                    self.replay(1)
                path.write_bytes(original)
        (self.root / "1" / "scheduler").mkdir()
        with self.assertRaisesRegex(ValueError, "unexpected scheduler"):
            self.replay(1)

    def test_repeated_process_job_population_and_clock(self):
        self.plan(control=True)
        self.collect(0)
        self.collect(1)
        self.edit(1, lambda r: r["trace_cost_job"].update(controller=[11, "20"]))
        first = self.replay(1)["report"]["trace_cost_pairs"][0]
        for slot in first["attempts"].values():
            self.assertIsNone(slot["metrics"])
            self.assertEqual(slot["gaps"], ["repeated_process"])
        for counters, reason in ((usage(total=2), "unexpected_job_population"),
                                 (usage(total=3, active=2), "unexpected_job_population"),
                                 (dict(win32=5), "accounting_unavailable")):
            self.edit(1, lambda r: r["trace_cost_job"].update(controller=[11, "21"], after=counters))
            row = self.replay(1)["report"]["trace_cost_pairs"][0]
            self.assertEqual(row["attempts"]["candidate"]["gaps"], [reason])
            self.assertIsNone(row["delta"])
        self.edit(1, lambda r: r["trace_cost_job"].update(after=usage(total=4)))
        self.assertEqual(self.replay(1)["report"]["trace_cost_pairs"][0]["gap"], "different_job_population")
        self.edit(1, lambda r: r.update(trace_cost_qpc=["1000", "1001", "1471", "1472"]))
        with self.assertRaisesRegex(ValueError, "reordered"):
            self.replay(1)

    def test_partial_episode_and_etl_drift(self):
        self.plan()
        self.collect(0)
        self.collect(1)
        note, _, page, *_ = self.schedulers[1]
        page["markers"][0]["event"]["header_process_id"] += 1
        first = self.replay(1)["report"]["trace_cost_pairs"][0]
        self.assertIn("clock_unconfirmed", first["attempts"]["candidate"]["gaps"])
        self.assertIsNone(first["delta"])
        (self.root / "1" / "scheduler" / note["etl_file"]).write_bytes(b"other")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.replay(1)

    def test_both_orders_and_replay(self):
        self.plan()
        for index in range(4):
            self.collect(index)
        result = self.replay(0)
        self.assertEqual(result["overall"]["compared"], 2)
        pairs = result["report"]["trace_cost_pairs"]
        self.assertEqual([p["delta"]["capture_ticks"] for p in pairs], ["20", "10"])
        self.assertEqual([p["delta"]["cpu_100ns"] for p in pairs], ["2", "-2"])
        for pair in pairs:
            candidate = pair["attempts"]["candidate"]
            self.assertEqual(candidate["scheduler"]["matched_read_episodes"], 4)
            self.assertTrue(candidate["scheduler"]["trace_run_ledger_verified"])
            self.assertEqual(candidate["metrics"]["issuer_ticks"], "418")
            self.assertEqual(candidate["metrics"]["cancel_batch_ticks"], "178")
            self.assertEqual(candidate["metrics"]["drain_batch_ticks"], "189")
            self.assertEqual(pair["delta"]["etl_bytes"], "16")
        self.assertEqual(result["overall"]["candidate_minus_baseline"]["capture_ticks"],
                         dict(median_twice="30", lower=0, equal=0, higher=2))
        self.assertEqual(result["trace_cost_sha256"], sha(encoded(result["report"])))
        for pin, rc in ((result["trace_cost_sha256"], 0), ("f"*64, 1)):
            self.assertEqual(self.replay(rc, "--check-report", pin), dict(result, matched=rc == 0))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    args, rest = parser.parse_known_args()
    EXE = args.exe.resolve(strict=True)
    FIXTURE = runpy.run_path(str(HERE / "test-pending-io-trace.py"), init_globals={"EXE": EXE})
    VIEWS = runpy.run_path(str(HERE / "test-scheduler-pending-reads.py"), init_globals={"FIXTURE": FIXTURE})
    unittest.main(argv=[sys.argv[0], *rest], verbosity=2)
