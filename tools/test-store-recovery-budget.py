"""Charge verified Windows journal unions once and count explicitly retained stores separately."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
APP = TOOLS / "restore-evidence-store.py"
REHEARSE = TOOLS / "rehearse-store-recovery.py"
POOL = runpy.run_path(str(TOOLS / "test-store-pool.py"))
run, sizes, flags, build, shift = [POOL[k] for k in ("run", "sizes", "flags", "PREPARE", "shifted")]
PREPARED = runpy.run_path(str(TOOLS / "test-store-prepared.py"))
pin, tree, stop = [PREPARED[k] for k in ("pin", "files", "EXIT")]


# Observe actual old-reader attempts on both sides of publication while
# the installation still has to perform its final inventory checks.
WATCH = r"""
import json, runpy, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
app = runpy.run_path(sys.argv[1])
previous, *peers = sys.argv[2:6]
scope = app["finish"].__globals__
original = scope["publish"]
def blocked():
    for peer in peers:
        result = subprocess.run([previous, "--offline", "!kmon", "store", peer, "/retention", "/json"],
                                capture_output=True, timeout=120)
        assert result.returncode == 1 and json.loads(result.stdout)["issue"] == "store_busy"
def publish(files, stage, target, identity):
    assert stage.is_dir() and not target.exists()
    blocked()
    original(files, stage, target, identity)
    assert target.is_dir() and not stage.exists()
    blocked()
    publish.checked = True
scope["publish"] = publish
result = app["main"](sys.argv[6:])
assert publish.checked
sys.exit(result)
"""


def charge(previous, store):
    raw = run(previous, "--offline", "!kmon", "store", store, "/retention", "/json")
    classes = json.loads(raw)["collection_retention"]["classes"]
    routine, = [r for r in classes if r["class"] == "routine_only"]
    return int(routine["named_bytes"])


def exercise(args, work):
    a, b, c, d = [work / s for s in ("retained input", "second input", "routine peer", "protected peer")]
    run(args.producer, "--produce-collection", a, "12")
    build(a, "12", "image", "routine")
    shutil.copytree(a, b)
    run(args.producer, "--produce-collection", b, "27")
    build(b, "27", "image", "routine")
    for folder, key, kind in ((c, "7", "routine"), (d, "13", "gap")):
        run(args.producer, "--produce-irp", folder, key, "-")
        build(folder, key, "irp", kind)
    for folder in (a, b, c, d):
        (folder / "store.knstorelock").touch(exist_ok=True)
    # The second input contains the entire first input. Determine the
    # independent charge directly from source segment ownership.
    merged, exclusive = sizes(b, {"12", "27"})
    assert merged > sum(exclusive.values())
    peers = [a, c, d]
    charges = [sizes(a, {"12"})[0], sizes(c, {"7"})[0], 0]
    assert charges == [charge(args.previous_cli, p) for p in peers]
    assert merged == charge(args.previous_cli, b) and all(charges[:2])
    total = merged + sum(charges)
    records, target = work / "private records", work / "installation"
    run(args.exe, "--offline", "!kmon", "init-store", records, "/acl-only", "/json")
    checkpoint = records / "one.knstorecheckpoint"
    plan = checkpoint.with_suffix(".knstoreplan")
    debug = ("--debugger", args.exe, "--debugger-sha256", pin(args.exe))
    stores = flags([a, b], "--store")
    members = flags(peers, "--budget-store")
    common = ["--acl-only", *stores]
    control = ["--checkpoint", checkpoint]
    limit = ["--max-routine-bytes", total]
    shared = [*members, *limit]
    saved = [tree(p) for p in (a, b, c, d)]

    def invoke(*opts, status=None, issue=None, rehearsal=False, watch=False):
        tool = REHEARSE if rehearsal else APP
        prefix = ["-I", "-c", WATCH, tool, args.previous_cli, *peers] if watch else [tool]
        scratch = ["--private-workspace", records] if rehearsal else []
        data = run(sys.executable, "-B", *prefix, *debug, *scratch, *opts, code=int(issue is not None))
        doc = json.loads(data)
        assert doc["deletion_authorized"] is False and doc["power_loss_durability_established"] is False
        assert str(work).replace("\\", "\\\\").encode() not in data
        if issue:
            assert doc["status"] == "unavailable" and doc["issue"] == issue, doc.get("issue")
            assert not any(k.startswith(("installed_", "recovery_", "copy_", "recovered_")) for k in doc)
        else:
            assert doc["status"] == status, doc
        return doc

    def confirmed(row, complete=True):
        assert row["recovery_max_routine_bytes"] == total and row["recovery_budget_verified"] is complete
        observations = row["recovery_budget_stores"]
        assert [v["recovery_routine_bytes"] for v in observations] == charges
        assert len({v["recovery_store_retention_sha256"] for v in observations}) == 3
        if complete:
            assert row["recovery_pool_routine_bytes"] == total and row["recovery_routine_bytes"] == merged
        else:
            assert "recovery_pool_routine_bytes" not in row and "recovery_routine_bytes" not in row
        return observations

    original = tree(work)
    for amount in (-1, (8 << 30) + 1):
        invoke(*stores, "--max-routine-bytes", amount, rehearsal=True, issue="recovery_budget_limit")
    invoke(*stores, *members, "--budget-store", b, rehearsal=True, issue="recovery_budget_store_limit")
    invoke(*stores, *members, "--max-routine-bytes", (32 << 30) + 1, rehearsal=True, issue="recovery_budget_limit")
    invoke(*stores, "--budget-store", a, "--budget-store", a, rehearsal=True, issue="overlapping_roots")
    invoke(*stores, "--budget-store", records, rehearsal=True, issue="overlapping_roots")
    invoke(*common, "--install-to", c / "inside", *shared, issue="overlapping_roots")
    start = ["--plan-to", target, *common, *control]
    invoke(*start, *members, "--max-routine-bytes", sum(charges) - 1, issue="recovery_routine_budget_exceeded")
    assert original == tree(work)
    exact = invoke(*stores, "--max-routine-bytes", merged, rehearsal=True, status="journals_recovered")
    assert exact["recovery_routine_bytes"] == exact["recovery_pool_routine_bytes"] == merged
    assert sum(r["retention_named_bytes"] for origin in exact["source_retention"]
               for r in origin["retention_classes"] if r["retention_priority"] == "routine_only") > merged
    invoke(*stores, *members, "--max-routine-bytes", total - 1, rehearsal=True, issue="recovery_routine_budget_exceeded")
    accepted = invoke(*stores, *shared, rehearsal=True, status="journals_recovered")
    expected = confirmed(accepted)
    assert original == tree(work)
    print("[budget.union] duplicate and shared paths, independent merged charge", merged, "pool", total, flush=True)

    # The retained stores fit, but the union pushes the total over the
    # ceiling. Preserve all staged data without a checkpoint or publication.
    denied = work / "rejected"
    denied_record = records / "rejected.knstorecheckpoint"
    invoke(*common, "--prepare-to", denied, "--checkpoint", denied_record, *members,
           "--max-routine-bytes", total - 1, issue="recovery_routine_budget_exceeded")
    rejected, = work.glob(".knstore-recovery-*")
    assert not denied.exists() and not denied_record.exists() and list(rejected.rglob("*.knjseg"))
    retained = tree(rejected)
    direct = work / "direct"
    completed = invoke(*common, "--install-to", direct, *shared, watch=True, status="installed")
    assert confirmed(completed) == expected and charge(args.previous_cli, direct) == merged
    print("[budget.publish] one less refused, no checkpoint, old reader blocked on three stores across rename", flush=True)

    planned = invoke(*start, *shared, status="copy_planned")
    assert confirmed(planned, False) == expected and pin(plan) == planned["copy_plan_sha256"]
    assert json.loads(plan.read_bytes())["schema"] == "kn.evidence_store_copy_plan.v3"
    bound = [target, *common, *control, "--copy-plan-sha256", pin(plan)]
    prepare = ["--prepare-to", *bound]
    inspect = ["--inspect-copy-to", *bound, *shared]
    paused = invoke(*prepare, *shared, "--copy-bytes", 257, status="copy_paused")
    assert confirmed(paused, False) == expected and paused["copy_written_bytes"] == 257
    prefix = tree(work)
    for opts in (["--retention"], members, [*members, "--max-routine-bytes", total + 1],
                 [*flags([c, a, d], "--budget-store"), *limit]):
        invoke(*prepare, *opts, issue="copy_plan_mismatch")
    with shift(POOL["controls"]["terminal"](d, "13")):
        invoke(*inspect, issue="copy_plan_mismatch")
    progress = invoke(*inspect, status="copy_inspected")
    assert confirmed(progress, False) == expected and progress["copy_reused_bytes"] == 257
    assert tree(work) == prefix

    run(sys.executable, "-B", "-I", "-c", stop, APP, *debug, *prepare, *shared, code=84)
    assert checkpoint.exists() and not target.exists()
    assert json.loads(checkpoint.read_bytes())["schema"] == "kn.evidence_store_checkpoint.v3"
    ready = invoke("--recover-prepared-to", *bound, *shared, status="prepared")
    assert confirmed(ready) == expected and ready["install_checkpoint_recovered"]
    assert pin(checkpoint) == ready["install_checkpoint_sha256"]
    assert [tree(p) for p in (a, b, c, d)] == saved
    print("[budget.plan] v3, 257-byte prefix, order and limit binding, clock drift and exit 84", flush=True)

    # Move just the uncounted source to an unused sibling in this trial.
    # It must not participate in checks after preparation.
    b.rename(work / "offline")
    resume = ["--resume-to", target, *control, "--checkpoint-sha256", pin(checkpoint)]
    before = tree(work)
    invoke(*resume, "--retention", issue="checkpoint_binding_mismatch")
    invoke(*resume, *members, "--max-routine-bytes", total + 1, issue="checkpoint_binding_mismatch")
    with shift(POOL["controls"]["terminal"](a, "12")):
        invoke(*resume, *shared, issue="checkpoint_binding_mismatch")
    assert tree(work) == before
    installed = invoke(*resume, *shared, watch=True, status="installed")
    assert confirmed(installed) == expected and invoke(*resume, *shared, status="verified") == dict(installed, status="verified")
    verify = ["--verify-installed", target, "--snapshot-sha256", installed["installed_snapshot_sha256"]]
    invoke(*verify, *members, "--max-routine-bytes", total - 1, issue="recovery_routine_budget_exceeded")
    invoke(*verify, *members, "--max-routine-bytes", total + 1, issue="installed_snapshot_mismatch")
    invoke(*verify, "--budget-store", target, issue="overlapping_roots")
    assert confirmed(invoke(*verify, *shared, status="verified")) == expected
    assert [tree(p) for p in peers] == [saved[i] for i in (0, 2, 3)] and retained == tree(rejected)
    print("[budget.resume] retained input held through publication, digest and untouched rejected stage")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--previous-cli", "--producer", "--fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=options.fixtures, prefix="budget-") as folder:
        exercise(options, Path(folder).resolve(strict=True))
