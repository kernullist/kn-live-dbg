"""Exercise shared routine allowances on stopped Windows stores, through publication."""
import argparse
import json
import os
from pathlib import Path
import queue
import runpy
import subprocess
import sys
import tempfile
import threading


TOOLS = Path(__file__).resolve().parent
LOCAL = runpy.run_path(str(TOOLS / "test-case-retention.py"))
SOURCE = LOCAL["SOURCE"]
CLI, pin, encode, query, tree, summary = [LOCAL[name] for name in ("CLI", "pin", "encode", "query", "tree", "summary")]
SHIFT = runpy.run_path(str(TOOLS / "test-store-retention-recovery.py"))["shifted"]


# Pause only after observing the real publication boundary. Both the
# pre-rename and post-rename checks must exclude a second cooperating writer.
HOLD = r"""
import runpy, sys
from pathlib import Path
sys.argv = sys.argv[1:]
sys.path.insert(0, str(Path(sys.argv[0]).parent))
import case_inventory_restore as recovery
original = recovery.publish
def barrier(label):
    print(label, file=sys.stderr, flush=True)
    assert input() == "continue"
def publish(*args):
    barrier("before")
    original(*args)
    barrier("after")
recovery.publish = publish
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def arguments(roots):
    return [arg for root in roots for arg in ("--budget-store", root)]


def usage(reader, path):
    report = query(reader, "store", path, "/retention")
    routine, = [item for item in report["collection_retention"]["classes"] if item["class"] == "routine_only"]
    return int(routine["named_bytes"])


def terminal(folder, key):
    return max((folder / "collections" / str(key) / "journal-segments").glob("*.knjseg"))


class Trial(LOCAL["Trial"]):
    def originals(self, folder):
        source = folder / "owned"
        subprocess.run([sys._base_executable, "-B", TOOLS / "test-image-source-receipts.py", "--exe", self.exe,
                        "--root", source], check=True, timeout=420, env=dict(os.environ, TEMP=str(folder), TMP=str(folder)))
        first, failed = [SOURCE["acquisition"](self.previous, source, n) for n in ("normal", "missing-reference")]
        archive = self.efs / "cases.kncasepack"
        self.call(archive, "pack", *(2 * (first[0] + failed[0])), state="packed")
        # Per installation: one report and claim, one failed report. Neither
        # the shared PE nor any of the four new ledgers is a routine charge.
        return archive, sum(map(len, first[1][:2])), len(failed[1][0])

    def publish(self, archive, args, roots, target):
        command = [sys.executable, "-B", "-c", HOLD, CLI, "--debugger", self.exe,
                   "--debugger-sha256", self.pin, "--archive", archive, "restore", *args]
        with subprocess.Popen(list(map(str, command)), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                for marker in (b"before", b"after"):
                    signal = queue.Queue()
                    watch = threading.Thread(target=lambda: signal.put(child.stderr.readline()), daemon=True)
                    watch.start()
                    assert signal.get(timeout=420).strip() == marker
                    watch.join(timeout=10)
                    assert target.exists() == (marker == b"after")
                    for root in roots:
                        refused = query(self.previous, "store", root, "/retention", code=1)
                        assert refused["issue"] == "store_busy"
                    assert child.poll() is None
                    child.stdin.write(b"continue\n")
                    child.stdin.flush()
                result, errors = child.communicate(timeout=420)
                assert child.returncode == 0 and not errors
                return json.loads(result)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=30)

    def retire(self, root):
        inventory, policy = self.efs / "prior.json", self.efs / "retire.json"
        inventory.write_bytes(encode(query(self.exe, "store", root, "/retention")))
        subprocess.run([sys.executable, "-B", TOOLS / "new-evidence-gc-policy.py", "--inventory", inventory,
                        "--minimum-age-seconds", "0", "--reason", "owned retention trial", "--output", policy,
                        "--retire-collection", "3"], check=True, capture_output=True, timeout=120)
        reply = query(self.exe, "retire-collection", root, policy, "/apply")
        assert reply["status"] == "retired" and reply["deleted_this_call"] == "0"

    def exercise(self, archive, recorded, gap):
        common = ["--archive-sha256", pin(archive)]
        roots = [self.root / f"peer {i}" for i in range(1, 4)]
        for root in roots:
            self.call(archive, "restore", *common, "--to", root, state="restored")
            assert usage(self.previous, root) == recorded + gap
        self.retire(roots[2])
        assert usage(self.previous, roots[2]) == gap
        expected = [recorded + gap, recorded + gap, gap]
        amount = sum(expected) + recorded + gap
        peers = arguments(roots)
        saved = [tree(root) for root in roots]
        original = tree(self.root)
        forecast = self.call(archive, "assess-retention", *common, *peers, state="retention_assessed")
        view = summary(forecast)
        assert view["schema"] == "kn.case_restore_retention.v2"
        assert view["case_routine_bytes"] == recorded + gap and view["case_pool_routine_bytes"] == amount
        assert [x["case_routine_bytes"] for x in view["case_budget_stores"]] == expected
        assert len({x["case_store_retention_sha256"] for x in view["case_budget_stores"]}) == len(roots)
        assert b"peer " not in encode(forecast) and tree(self.root) == original

        target, plan = self.root / "destination", self.efs / "shared.kncaseplan"
        request = [*common, "--to", target]
        flags = [*request, "--plan", plan]
        low, exact = ["--max-routine-bytes", amount - 1], ["--max-routine-bytes", amount]
        for verb, opts in (("plan-restore", flags), ("restore", request)):
            self.call(archive, verb, *opts, *peers, *low, issue="case_routine_budget_exceeded")
        self.call(archive, "assess-retention", *common, *arguments(roots[:1] * 2), issue="overlapping_roots")
        self.call(archive, "restore", *common, "--to", roots[1] / "next", *peers, issue="overlapping_roots")
        self.call(archive, "plan-restore", *request, "--plan", roots[2] / plan.name, *peers, issue="overlapping_roots")
        self.call(archive, "assess-retention", *common, "--budget-store", self.efs, issue="overlapping_roots")
        assert tree(self.root) == original and not list(self.root.glob(".kncase-recovery-*")) and not target.exists()
        print("[pool.admit] three peers with repeat copies and one retirement, exact combined charge", amount, flush=True)

        created = self.call(archive, "plan-restore", *flags, *peers, *exact, state="restore_planned")
        assert summary(created) == view and json.loads(plan.read_bytes())["schema"] == "kn.case_inventory_restore_plan.v3"
        bound = [*flags, "--plan-sha256", pin(plan)]
        retry = [*bound, *peers, *exact]
        paused = self.call(archive, "restore", *retry, "--copy-bytes", 257, state="restore_paused")
        assert summary(paused) == view and paused["case_restore_written_bytes"] == 257
        partial = tree(self.root)
        for participants in ([], roots[:2], [roots[1], roots[0], roots[2]]):
            self.call(archive, "restore", *bound, *arguments(participants), *exact, issue="case_plan_mismatch")
        with SHIFT(terminal(roots[1], "2")):
            self.call(archive, "inspect-restore", *retry, issue="case_plan_mismatch")
            self.call(archive, "restore", *retry, issue="case_plan_mismatch")
        lock = roots[-1] / "store.knstorelock"
        backup = lock.with_suffix(".save")
        lock.rename(backup)
        try:
            self.call(archive, "restore", *retry, issue="missing_store_coordinator")
            assert not lock.exists()
        finally:
            backup.rename(lock)
        assert partial == tree(self.root) and not target.exists()
        progress = self.call(archive, "inspect-restore", *retry, state="restore_inspected")
        assert summary(progress) == view and progress["case_restore_reused_bytes"] == 257
        print("[pool.plan] v3 retry, order, omission, one tick, absent coordinator and private prefix checked", flush=True)

        result = self.publish(archive, retry, roots, target)
        assert result["case_pack_state"] == "restored" and summary(result, checked=True) == view
        assert result["case_restore_reused_bytes"] == 257
        assert sum(usage(self.previous, root) for root in [*roots, target]) == amount
        assert [tree(root) for root in roots] == saved
        before = tree(self.root)
        checked = self.call(archive, "inspect-restore", *retry, state="verified")
        assert checked["case_restore_phase"] == "published" and summary(checked, checked=True) == view
        self.call(archive, "verify", *request, *peers, *low, issue="case_routine_budget_exceeded")
        self.call(archive, "verify", *request, "--budget-store", target, issue="overlapping_roots")
        self.call(archive, "restore", *bound, *exact, issue="case_plan_mismatch")
        verified = self.call(archive, "verify", *request, *peers, *exact, state="verified")
        assert summary(verified, checked=True) == view and tree(self.root) == before
        print("[pool.publish] all three leases observed before and after rename, old reader and final verification",
              flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--exe", "--previous-cli", "--producer", "--fixtures"):
        parser.add_argument(option, required=True, type=Path)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="case-pool-", dir=options.fixtures) as base:
        trial = Trial(options, Path(base).resolve())
        with tempfile.TemporaryDirectory(dir=base) as work:
            inputs = trial.originals(Path(work).resolve())
        assert not Path(work).exists()
        trial.exercise(*inputs)
