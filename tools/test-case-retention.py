"""Compare case admission, plan retries and installed budgets with independent Windows originals."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
SOURCE = runpy.run_path(str(TOOLS / "test-case-acquisitions.py"))
CLI = TOOLS / "archive-case-inventory.py"
sha, encode, query, process, pin, tree = [SOURCE[k] for k in ("sha", "encode", "query", "process", "pin", "tree")]
FIRST, GAP, OTHER, ROUTINE = "first_observation", "observation_gap", "unclassified", "routine_only"


# Let the native reader finish. Change only the keeper reported for a
# duplicate. The totals, all file bytes and the apparent class still agree.
DISAGREE = r"""
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
app = runpy.run_path(sys.argv[1])
reader = app["Reader"]
original = reader.inventory
def disagree(self, *args, **kwargs):
    header, rows = original(self, *args, **kwargs)
    roots = header["collection_retention"]["roots"]
    ten, = [k for k in roots if k["collection_id"] == "10"]
    assert ten["source_copies"]["retained_collection_id"] == "2"
    ten["source_copies"]["retained_collection_id"] = "10"
    return header, rows
reader.inventory = disagree
sys.exit(app["main"](sys.argv[2:]))
"""


def usage(count, size):
    return dict(retention_paths=count, retention_named_bytes=size)


def summary(report, *, checked=False):
    value = report["case_retention"]
    assert report["case_retention_verified"] is checked
    assert report["case_retention_sha256"] == sha(encode(value))
    assert not any(k in encode(value) for k in (b"operation_id", b"requested_pid", b"source_id", b"closure_last_write"))
    return value


class Trial(SOURCE["Trial"]):
    def invoke(self, injection, archive, args, code):
        return process(sys.executable, "-B", "-c", injection, CLI, "--debugger", self.exe,
                       "--debugger-sha256", self.pin, "--archive", archive, *args, code=code)

    def package(self, folder):
        source = folder / "owned"
        subprocess.run([sys._base_executable, "-B", TOOLS / "test-image-source-receipts.py", "--exe", self.exe,
                        "--root", source], check=True, timeout=420, env=dict(os.environ, TEMP=str(folder), TMP=str(folder)))
        normal, other, late = [SOURCE["acquisition"](self.previous, source, name)
                               for name in ("normal", "second", "missing-reference")]
        assert normal[1][2] == other[1][2] and normal[1][1] != other[1][1]
        assert json.loads(late[1][0])["status"] == "failed"
        a, b, c = [self.efs / (name + ".kncasepack") for name in ("one", "two", "three")]
        snap = self.snapshot(folder, "cases", {"first.kncase": self.case, "closed.knledger": self.summary})
        self.call(a, "pack", *snap, "--recipe", *other[0][-2:], *late[0], *normal[0], state="packed")
        self.call(b, "pack", *normal[0], *late[0], state="packed")
        self.call(c, "pack", *(late[0] * 5), state="packed")
        archive = self.efs / "combined.kncasepack"
        self.call(archive, "combine", *SOURCE["GROUP"]["inputs"](a, b, c), state="packed")
        for item in (a, b, c):
            item.unlink()
        return archive, normal[1], other[1][1], late[1][0]

    def budgets(self, archive, normal, direct, failed):
        common = ["--archive-sha256", pin(archive)]
        original = tree(self.root)
        forecast = self.call(archive, "assess-retention", *common, state="retention_assessed")
        assert tree(self.root) == original and forecast["case_max_routine_bytes"] is None
        expected = summary(forecast)
        roots = expected["case_retention_roots"]
        assert [r["collection_id"] for r in roots] == list(map(str, range(1, 11)))
        assert [r["retention_priority"] for r in roots] == [OTHER, GAP, FIRST] + [ROUTINE] * 7
        assert "case_retained_collection_id" not in roots[0]
        for i in (2, 5, 6, 7, 8, 9, 10):
            assert roots[i-1]["case_retained_collection_id"] == "2" and roots[i-1]["case_active_copies"] == 7
        for i in (3, 4):
            assert roots[i-1]["case_retained_collection_id"] == "3" and roots[i-1]["case_active_copies"] == 2
        # One PE serves the direct, first and duplicate collections. Only
        # the first observation is charged for its restored path.
        allowed = sum(map(len, normal[:2])) + 6 * len(failed)
        assert expected["case_routine_bytes"] == allowed
        assert [r["case_exclusive_routine_bytes"] for r in roots] == [0, 0, 0, allowed - 6 * len(failed)] + [len(failed)] * 6
        lanes = [(FIRST, 3, sum(map(len, normal))), (GAP, 1, len(failed)), (OTHER, 1, len(direct)),
                 (ROUTINE, 8, allowed), ("empty", 0, 0)]
        assert expected["retention_classes"] == [dict(retention_priority=name, **usage(count, size))
                                                  for name, count, size in lanes]
        assert expected["case_legacy_cases"] == usage(1, len(self.case))
        assert expected["case_legacy_ledgers"] == usage(1, len(self.summary))

        target, plan = self.root / "restored", self.efs / "budget.kncaseplan"
        request = [*common, "--to", target]
        flags = [*request, "--plan", plan]
        low, exact = ["--max-routine-bytes", allowed - 1], ["--max-routine-bytes", allowed]
        for args in (["restore", *request], ["plan-restore", *flags]):
            self.call(archive, *args, *low, issue="case_routine_budget_exceeded")
            assert tree(self.root) == original and not target.exists() and not list(self.root.glob(".kncase-recovery-*"))
        created = self.call(archive, "plan-restore", *flags, *exact, state="restore_planned")
        assert summary(created) == expected
        saved = json.loads(plan.read_bytes())
        assert saved["schema"] == "kn.case_inventory_restore_plan.v2" and saved["case_max_routine_bytes"] == allowed
        assert saved["case_retention_sha256"] == forecast["case_retention_sha256"]
        assert created["case_restore_total_bytes"] == sum(r[2] for r in lanes) + len(self.case) + len(self.summary)
        print("[budget.admit] 10 collections, IDs 2 and 10, one reference, 8 routine paths, exact limit", allowed, flush=True)

        stage, = self.root.glob(".kncase-recovery-*")
        resume = ["restore", *flags, "--plan-sha256", pin(plan)]
        paused = self.call(archive, *resume, *exact, "--copy-bytes", 257, state="restore_paused")
        assert paused["case_restore_written_bytes"] == 257 and summary(paused) == expected
        partial = tree(self.root)
        inspect = ["inspect-restore", *resume[1:], *exact]
        measured = self.call(archive, *inspect, state="restore_inspected")
        assert summary(measured) == expected and measured["case_restore_reused_bytes"] == 257
        assert measured["case_restore_phase"] == "payload" and tree(self.root) == partial
        for change in ([], ["--retention"], ["--max-routine-bytes", allowed + 1]):
            self.call(archive, *resume, *change, issue="case_plan_mismatch")
            assert tree(self.root) == partial and not target.exists()
        assert not self.invoke(SOURCE["STOP"], archive, [*resume, *exact], 85)
        ledger, = stage.glob("image-captures/*.knsourceledger")
        committed = tree(stage / "collections/2")
        assert ledger.name == "session-2.knsourceledger" and not target.exists()
        stopped = tree(self.root)
        measured = self.call(archive, *inspect, state="restore_inspected")
        assert summary(measured) == expected and measured["case_restore_phase"] == "journals"
        assert measured["case_restore_complete_journals"] == 2 and measured["case_restore_total_journals"] == 10
        assert tree(self.root) == stopped
        refusal = json.loads(self.invoke(DISAGREE, archive, [*resume, *exact], 1))
        assert refusal["issue"] == "case_retention_root_changed" and "case_retention" not in refusal
        assert not target.exists() and tree(stage / "collections/2") == committed
        stopped = tree(self.root)
        refusal = json.loads(self.invoke(DISAGREE, archive, inspect, 1))
        assert refusal["issue"] == "case_retention_root_changed" and "case_restore_phase" not in refusal
        ready = self.call(archive, *inspect, state="restore_inspected")
        assert ready["case_restore_phase"] == "staged" and ready["case_restore_complete_journals"] == 10
        assert summary(ready) == expected and tree(self.root) == stopped and not target.exists()
        restored = self.call(archive, *resume, *exact, state="restored")
        assert restored["case_restore_written_bytes"] == 0 and summary(restored, checked=True) == expected
        assert not stage.exists() and tree(target / "collections/2") == committed
        retry = self.call(archive, *resume, *exact, state="verified")
        assert summary(retry, checked=True) == expected
        current = tree(target)
        published = self.call(archive, *inspect, state="verified")
        assert published["case_restore_phase"] == "published" and summary(published, checked=True) == expected
        self.call(archive, "verify", *request, *low, issue="case_routine_budget_exceeded")
        self.call(archive, *resume, issue="case_plan_mismatch")
        assert tree(target) == current
        verified = self.call(archive, "verify", *request, "--retention", state="verified")
        assert summary(verified, checked=True) == expected and verified["case_max_routine_bytes"] is None
        previous = query(self.previous, "store", target, "/retention")["collection_retention"]
        assert {r["collection_id"]: r["class"] for r in previous["roots"]} == {
            r["collection_id"]: r["retention_priority"] for r in roots}
        ledgers = list(target.glob("image-captures/*ledger"))
        assert len(ledgers) == 10
        assert expected["retention_failure_ledgers"] == usage(10, sum(p.stat().st_size for p in ledgers))
        members = [p for part in ("cases", "image-references", "image-captures") for p in (target / part).iterdir()]
        assert expected["case_retention_paths"] == len(members) == 25
        assert expected["case_retention_named_bytes"] == sum(p.stat().st_size for p in members)
        print("[budget.resume] 257 bytes, exit 85, native keeper disagreement blocked, retry verified 25 names", flush=True)

        # Input two contains one of each acquisition. Its first observations
        # must be recomputed without the first input's keepers.
        selected = [*common, "--input-number", 2]
        one = summary(self.call(archive, "assess-retention", *selected, state="retention_assessed"))
        assert one["case_routine_bytes"] == 0
        assert [r["case_retained_collection_id"] for r in one["case_retention_roots"]] == ["1", "2"]
        assert [r["retention_priority"] for r in one["case_retention_roots"]] == [FIRST, GAP]
        assert one["case_legacy_cases"] == one["case_legacy_ledgers"] == usage(0, 0)
        args = [*selected, "--to", self.root / "second", "--max-routine-bytes", 0]
        for verb, state in (("restore", "restored"), ("verify", "verified")):
            assert summary(self.call(archive, verb, *args, state=state), checked=True) == one
        print("[budget.select] recomputed keepers for one input with a zero routine allowance", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--exe", "--previous-cli", "--producer", "--fixtures"):
        parser.add_argument(arg, required=True, type=Path)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="case-budget-", dir=options.fixtures) as base:
        test = Trial(options, Path(base).resolve())
        with tempfile.TemporaryDirectory(dir=base) as raw:
            inputs = test.package(Path(raw).resolve())
        assert not Path(raw).exists()
        test.budgets(*inputs)
