"""Check paired acquisition and replay using real pipe operations without starting ETW."""
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import runpy
from statistics import median
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pipe_scheduler_cost as cost
from owned_module_benchmark import encoded, sha

PROGRAM = HERE / "measure-pipe-scheduler-cost.py"
CLI = runpy.run_path(str(PROGRAM))


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(*args, rc=0):
    p = subprocess.run([sys.executable, "-I", "-B", PROGRAM, *map(str, args)],
                       capture_output=True, timeout=300)
    if p.returncode != rc or (p.stderr and rc != 2) or (rc == 2 and p.stdout):
        raise AssertionError(f"pipe cost command returned {p.returncode}, expected {rc}")
    return json.loads(p.stdout) if rc != 2 else None


def independent(folder, doc):
    """Recompute counters, elapsed time and signed differences from original files."""
    report = doc["report"]
    plan = json.loads((folder / CLI["PLAN"]).read_bytes())
    study = json.loads((folder / CLI["STUDY"]).read_bytes())
    entries = study["trace_pipe_trials"]
    pairs = report["trace_pipe_cost_pairs"]
    n = plan["pairs"]
    assert len(pairs) == n == doc["overall"]["compared"] == doc["overall"]["planned"]
    assert len(entries) == 2*n and pin(folder / CLI["STUDY"]) == doc["trace_pipe_study_sha256"]
    assert pin(folder / CLI["PLAN"]) == study["trace_pipe_plan_sha256"]
    assert plan == report["plan"] and sha(encoded(report)) == doc["trace_pipe_cost_sha256"]
    assert report["overall"] == doc["overall"] and plan["control"] == doc["control"]
    seen, orders, changes = set(), [], []
    for i, row in enumerate(pairs):
        results = {}
        baseline_first = (int(plan["trace_pipe_study_id"][-1], 16) & 1) == (i & 1)
        labels = ["baseline", "candidate"] if baseline_first else ["candidate", "baseline"]
        orders.append(labels[0])
        assert row["first"] == labels[0] and row["pair"] == i
        for index, label in enumerate(labels, 2*i):
            directory = folder / str(index)
            slot = row["attempts"][label]
            entry = entries[index]
            data = entry["result"]
            assert slot["index"] == data["index"] == index and not slot["gaps"]
            assert slot["traced"] == data["traced"] == (label == "candidate" and not plan["control"])
            control = directory / CLI["RECORD"]
            raw = json.loads(control.read_bytes())
            assert pin(control) == slot["trace_pipe_sha256"] == data["trace_pipe_sha256"]
            assert data["trace_pipe_plan_sha256"] == pin(folder / CLI["PLAN"])
            assert raw["command_utf16le_sha256"] not in seen
            seen.add(raw["command_utf16le_sha256"])
            begin, end = map(int, data["trace_pipe_cost_qpc"])
            first, last = int(raw["before_qpc"]), int(raw["retired_by_qpc"])
            assert int(entry["begin_qpc"]) <= begin <= first < last <= end <= int(entry["end_qpc"])
            vals = dict(capture_ticks=end-begin, issuer_ticks=last-first, outside_issuer_ticks=end-begin-last+first,
                        reads_ticks=0, etl_bytes=0)
            for batch in raw["trace_pipe_rounds"]:
                cancel, done = batch["trace_caller_replies"]
                assert cancel["error"] == 995 and done["error"] == 0
                slot_no = cancel["slot"]
                vals[f"cancel_{slot_no}_ticks"] = batch["trace_pipe_cancel_qpc"][1]-batch["trace_pipe_cancel_qpc"][0]
                vals[f"write_{slot_no}_ticks"] = batch["trace_pipe_done_qpc"]-batch["trace_pipe_write_qpc"][0]
                vals["reads_ticks"] += batch["trace_pipe_done_qpc"]-batch["trace_send_qpc"][0]
            job = data["trace_pipe_job"]
            assert entry["controller"] == job["controller"] and job["after"]["active"] == 1
            for key in set(job["before"]) - {"win32", "active", "total"}:
                vals[key] = int(job["after"][key])-int(job["before"][key])
            vals["cpu_100ns"] = vals["user_100ns"] + vals["kernel_100ns"]
            vals["peak_job_bytes"] = int(job["peak_job_bytes"])
            if slot["traced"]:
                note = json.loads((directory / CLI["SESSION"]).read_bytes())
                assert pin(directory / CLI["SESSION"]) == data["trace_pipe_clock_sha256"]
                etl = directory / note["etl_file"]
                assert pin(etl) == data["etl_sha256"]
                vals["etl_bytes"] = etl.stat().st_size
            else:
                assert not (directory / CLI["SESSION"]).exists() and not list(directory.glob("*.etl"))
            assert vals == {k: int(v) for k, v in slot["metrics"].items()}
            results[label] = vals
        delta = {k: v - results["baseline"][k] for k, v in results["candidate"].items()}
        assert {k: int(v) for k, v in row["delta"].items()} == delta
        changes.append(delta)
    for order, stats in [(None, report["overall"]), *report["by_first"].items()]:
        rows = [item for item, first in zip(changes, orders) if order is None or first == order]
        assert stats["compared"] == stats["planned"] == len(rows) == (n if order is None else n//2)
        for key in rows[0]:
            seq = [r[key] for r in rows]
            assert stats["candidate_minus_baseline"][key] == dict(median_twice=str(int(2*median(seq))),
                lower=sum(x < 0 for x in seq), equal=seq.count(0), higher=sum(x > 0 for x in seq))
    return changes


class PipeCost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="pipe cost controls ")
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.folder = cls.root / "paired"
        cls.doc = invoke("--capture", cls.folder, "--control", "--pairs", 2, "--details")
        cls.inputs = json.loads((cls.folder / CLI["STUDY"]).read_bytes())["trace_pipe_trials"]
        cls.replay = ["--replay", cls.folder, cls.doc["trace_pipe_study_sha256"]]

    def setUp(self):
        self.plan = deepcopy(self.doc["report"]["plan"])
        self.entries = deepcopy(self.inputs)

    def evaluate(self, adjust=None):
        def source(index, attempt):
            observed, *_ = CLI["source"](CLI["WindowsFiles"](), self.folder, None, None, index, attempt)
            if adjust:
                adjust(observed, index)
            return observed, None, None, 0
        return cost.evaluate(self.plan, self.entries, source)

    def test_independent_accounting_and_replay(self):
        independent(self.folder, self.doc)
        self.assertEqual(invoke(*self.replay, "--details", "--check-report", self.doc["trace_pipe_cost_sha256"]),
                         dict(self.doc, matched=True))
        self.assertFalse(invoke(*self.replay, "--check-report", "0"*64, rc=1)["matched"])

    def test_plan_and_generation_checks(self):
        for update in (dict(control=False), dict(pairs=3), dict(trace_control_hz=1),
                       dict(trace_pipe_study_id="f"*32), dict(reader_sha256="0"*64)):
            with self.subTest(update=update), patch.dict(self.plan, update), self.assertRaises(ValueError):
                self.evaluate()
        first = self.entries[0]
        value = first["result"]
        for row, key, invalid in [(first, "end_qpc", first["begin_qpc"]), (first, "controller", self.entries[1]["controller"]),
                (value, "trace_pipe_cost_qpc", [first["end_qpc"]]*2), (value, "traced", 0), (value, "index", True),
                (value, "trace_pipe_sha256", self.entries[1]["result"]["trace_pipe_sha256"]),
                (value, "trace_pipe_clock_sha256", "0"*64), (value["trace_pipe_job"], "end_ns", "0")]:
            with self.subTest(key=key), patch.dict(row, {key: invalid}), self.assertRaises(ValueError):
                self.evaluate()
        self.entries.reverse()
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_accounting_failure_and_mismatched_jobs(self):
        job = self.entries[2]["result"]["trace_pipe_job"]
        after = job["after"]
        for update in (dict(peak_job_bytes=None, peak_win32=5), dict(before=dict(win32=5)),
                       dict(after=dict(after, active=2)), dict(after=dict(after, total=5)),
                       dict(after=dict(after, total=5-after["total"]))):
            with patch.dict(job, update):
                result = self.evaluate()
                self.assertEqual(result["status"], "partial")
                self.assertEqual(result["overall"]["compared"], 1)
                self.assertIsNone(result["trace_pipe_cost_pairs"][1]["delta"])
        with patch.dict(job["before"], written_bytes=str(int(after["written_bytes"])+1)), self.assertRaises(ValueError):
            self.evaluate()

    def test_repeated_identity_excludes_both_pairs(self):
        def adjust(control, index):
            if index in (0, 3):
                control["launch"]["command_utf16le_sha256"] = "1"*64
        result = self.evaluate(adjust)
        self.assertEqual(result["overall"], dict(planned=2, compared=0, candidate_minus_baseline=None))
        self.assertEqual(sum("repeated_command" in a["gaps"] for p in result["trace_pipe_cost_pairs"]
                             for a in p["attempts"].values()), 2)

    def test_interruption_keeps_denominator(self):
        self.entries[1]["result"] = None
        with self.assertRaises(ValueError):
            self.evaluate()
        self.entries[2:] = [None, None]
        result = self.evaluate()
        self.assertEqual(result["overall"], dict(planned=2, compared=0, candidate_minus_baseline=None))
        self.assertEqual(sorted(g for p in result["trace_pipe_cost_pairs"] for a in p["attempts"].values()
                                for g in a["gaps"]), ["acquisition_failed", "not_run", "not_run"])

    def test_command_contract_and_implicit_sibling_aliases(self):
        for command in [(*self.replay, "--control"), (*self.replay, "--pairs", 2),
                        (*self.replay, "--replay", self.folder, "0"*64),
                        ("--replay", self.folder, "0"*64), ("--capture", self.folder, "--control"),
                        ("--capture", self.root / "denied", "--control", "--pairs", 3)]:
            invoke(*command, rc=2)
        self.assertFalse((self.root / "denied").exists())
        for name in (CLI["PLAN"], CLI["STUDY"], "0/" + CLI["RECORD"]):
            src = self.folder / name
            alias = self.root / "copy"
            os.link(src, alias)
            try:
                before = pin(src)
                for dest in ("stdout", "stderr"):
                    with alias.open("ab", buffering=0) as out:
                        stdio = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        stdio[dest] = out
                        rc = subprocess.run([sys.executable, "-I", "-B", PROGRAM, *self.replay],
                                            timeout=60, **stdio)
                        self.assertEqual(rc.returncode, 2)
                        self.assertFalse(rc.stdout or rc.stderr)
                    self.assertEqual(pin(src), before)
            finally:
                alias.unlink()


if __name__ == "__main__":
    unittest.main(verbosity=2)
