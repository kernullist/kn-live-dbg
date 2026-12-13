"""Resume interrupted private store publications after removing disposable original stores."""
import argparse
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

TOOL = Path(__file__).with_name("restore-evidence-store.py").resolve()
base = runpy.run_path(str(TOOL.with_name("test-store-recovery.py")))
originals, pin, put, run, sha, snapshot = [base[k] for k in ("originals", "pin", "put", "run", "sha", "snapshot")]


# Stop the process at the actual handoff, bypassing Python unwinding.
INTERRUPT = """
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[2]).parent))
mod = runpy.run_path(sys.argv[2])
publish = mod["publish"]
def stop(*params):
    if sys.argv[1] == "before":
        os._exit(73)
    publish(*params)
    os._exit(74)
mod["run"].__globals__["publish"] = stop
sys.exit(mod["main"](sys.argv[3:]))
"""


def exercise(args, work):
    native = (args.exe, "--offline", "!kmon")
    program = (sys.executable, "-B", TOOL, "--debugger", args.exe, "--debugger-sha256", pin(args.exe))
    records, parent = work / "records", work / "target"
    parent.mkdir()
    target, receipt = parent / "new store", records / "plan.knstorecheckpoint"
    prepare = ("--prepare-to", target, "--checkpoint", receipt, "--acl-only")
    resume = ("--resume-to", target, "--checkpoint", receipt)
    run(*native, "init-store", records, "/acl-only", "/json")

    def invoke(*params, issue=None):
        raw = run(*program, *params, code=int(issue is not None))
        doc = json.loads(raw)
        assert doc["schema"] == "kn.evidence_store_install.v1"
        assert str(work).replace("\\", "\\\\").encode() not in raw
        assert all(doc[k] is False for k in ("collector_authenticated", "execution_observed",
                                             "power_loss_durability_established", "deletion_authorized"))
        if issue is not None:
            assert doc["status"] == "unavailable" and (issue == "*" or issue == doc["issue"]), doc.get("issue")
            assert not any(k.startswith(("recovered_", "installed_", "install_")) for k in doc)
        return doc

    def move(old, new):
        # Only rename known disposable objects inside this test's private scratch.
        assert old.resolve(strict=True) == old and new.parent.resolve(strict=True) == new.parent
        assert old.is_relative_to(work) and new.is_relative_to(work) and old != work and new != work
        assert not new.exists()
        old.rename(new)

    with tempfile.TemporaryDirectory(dir=work) as name:
        a, b = Path(name) / "a", Path(name) / "b"
        run(args.producer, "--produce-collection", a, "8")
        image = args.image_fixtures / "sweep_clean"
        positive = args.irp_fixtures / "positive.knirp"
        irp = put(b, f"irp-7-{pin(positive)}.knirp", positive.read_bytes())
        for blob in args.irp_fixtures.glob("irp-reference-*.knblob"):
            put(b, blob.name, blob.read_bytes())
        run(args.producer, "--commit-published-irp", b, "-", "2")
        sweep, recipe = "image-sweeps/sweep-7-1.knsweep", "image-reads/reads-7-1.knslice"
        put(a, sweep, (image / sweep).read_bytes())
        for n in (1, 2):
            for suffix in ("knreads", "knslice"):
                member = f"image-reads/reads-7-{n}.{suffix}"
                put(a, member, (image / member).read_bytes())
        blob, = (image / "image-references").glob("*.knblob")
        put(b, "image-references/" + blob.name, blob.read_bytes())
        run(*native, "replay-image", a / sweep, "/json", code=1)
        expected = [run(*native, "replay-image", image / p, "/json") for p in (sweep, recipe)]
        expected.append(run(*native, "replay-irp", positive, "/json"))
        selections = ("--replay", sweep, "--replay", recipe, "--replay", irp)
        inputs = ("--store", a, "--store", b)
        for folder in (a, b):
            (folder / "store.knstorelock").touch(exist_ok=True)
        before = [snapshot(a), snapshot(b)]
        invoke("--prepare-to", target, *inputs, issue="checkpoint_options")
        invoke("--prepare-to", target, "--checkpoint", receipt, *inputs, issue="checkpoint_requires_encryption")
        invoke("--prepare-to", records / "new", "--checkpoint", receipt, *inputs, issue="checkpoint_overlaps_target")
        invoke("--install-to", target, "--checkpoint", receipt, *inputs, issue="checkpoint_options")
        invoke("--prepare-to", target, "--checkpoint", records / "wrong.txt", *inputs, issue="checkpoint_name")
        assert not list(parent.iterdir()) and not receipt.exists()
        prepared = invoke(*prepare, *inputs, *selections, "--page-size", "2")
        assert prepared["status"] == "prepared" and "installed_snapshot_sha256" not in prepared
        assert prepared["recovery_input_status"] == "partial" and not target.exists()
        journals, counts, total = originals([a, b])
        assert prepared["recovered_journals"] == journals and prepared["recovered_counts"] == counts
        assert prepared["recovery_copy_bytes"] == total
        raw = receipt.read_bytes()
        checksum = prepared["install_checkpoint_sha256"]
        assert sha(raw) == checksum and str(work).replace("\\", "\\\\").encode() not in raw
        record = json.loads(raw)
        assert record["schema"] == "kn.evidence_store_checkpoint.v1"
        assert record["prepared_replay_paths"] == [sweep, recipe, irp]
        invoke(*prepare, *inputs, issue="checkpoint_exists")
        assert [snapshot(a), snapshot(b)] == before and receipt.read_bytes() == raw
    assert not Path(name).exists()

    stage, = parent.iterdir()
    assert stage.name == ".knstore-recovery-" + record["install_stage_id"]
    tree = snapshot(stage)
    check_pin = ("--checkpoint-sha256", checksum)
    invoke(*resume, issue="resume_options")
    invoke(*resume, *check_pin, "--store", work, issue="resume_options")
    invoke(*resume, *check_pin, "--replay", irp, issue="resume_options")
    invoke(*resume, *check_pin, "--acl-only", issue="resume_options")
    invoke(*resume, "--checkpoint-sha256", "f" * 64, issue="checkpoint_digest_mismatch")
    invoke("--resume-to", parent / "other", "--checkpoint", receipt, *check_pin, issue="checkpoint_binding_mismatch")

    # Even if a malformed document has a matching digest it is not a
    # canonical checkpoint. Never interpret its stage ID as a file path.
    for updated in (dict(install_stage_id="../old"), dict(unexpected=True), dict(prepared_replay_paths=[irp, irp]),
                    dict(debugger_sha256="0" * 64), dict(prepared_replay_paths=[irp, sweep, recipe])):
        receipt.write_bytes(json.dumps({**record, **updated}, separators=(",", ":")).encode())
        invoke(*resume, "--checkpoint-sha256", pin(receipt), issue="*")
    for invalid in (raw + b" ", b'{"schema":"other",' + raw[1:], b"x" * 131073):
        receipt.write_bytes(invalid)
        invoke(*resume, "--checkpoint-sha256", pin(receipt), issue="*")
    receipt.write_bytes(raw)
    assert snapshot(stage) == tree and not target.exists()

    # Use the identical path and original stage under a different parent.
    other = work / "old-parent"
    move(parent, other)
    parent.mkdir()
    move(other / stage.name, stage)
    invoke(*resume, *check_pin, issue="checkpoint_binding_mismatch")
    move(stage, other / stage.name)
    move(parent, work / "unused-parent")
    move(other, parent)
    move(stage, work / "held")
    invoke(*resume, *check_pin, issue="checkpoint_copy_missing")
    run(*native, "init-store", target, "/acl-only", "/json")
    competitor = snapshot(target)
    invoke(*resume, *check_pin, issue="checkpoint_store_mismatch")
    move(work / "held", stage)
    invoke(*resume, *check_pin, issue="checkpoint_copy_ambiguous")
    assert snapshot(target) == competitor
    move(target, work / "competitor")
    head = next(stage.glob("collections/8/indexes/heads/*.knjindex"))
    for path in (head, stage / recipe, stage / irp):
        old = path.read_bytes()
        path.write_bytes(bytes([old[0] ^ 1]) + old[1:])
        captured = snapshot(stage)
        invoke(*resume, *check_pin, issue="*")
        assert not target.exists() and snapshot(stage) == captured
        path.write_bytes(old)
    assert snapshot(stage) == tree and pin(receipt) == checksum

    def interrupt(when, code):
        command = [sys.executable, "-B", "-I", "-c", INTERRUPT, when, *program[2:], *resume, *check_pin]
        result = subprocess.run(command, capture_output=True, timeout=240)
        assert result.returncode == code and not result.stdout and not result.stderr, (
            result.returncode, result.stdout[:300], result.stderr[:300])

    interrupt("before", 73)
    assert not target.exists() and snapshot(stage) == tree and pin(receipt) == checksum
    interrupt("after", 74)
    assert not stage.exists() and snapshot(target) == tree and pin(receipt) == checksum
    verified = invoke(*resume, *check_pin, "--page-size", "1")
    assert verified["status"] == "verified" and verified["install_checkpoint_sha256"] == checksum
    assert verified["installed_snapshot_sha256"] == record["prepared_snapshot_sha256"]
    assert verified["recovered_replays"] == prepared["recovered_replays"]
    assert [r["recovered_replay_sha256"] for r in verified["recovered_replays"]] == [sha(r) for r in expected]
    assert verified["installed_index_entries"] == 9 and verified["installed_files"] == len(tree)
    plain = invoke("--verify-installed", target, "--snapshot-sha256", verified["installed_snapshot_sha256"], *selections)
    assert plain["status"] == "verified" and plain["recovered_replays"] == verified["recovered_replays"]
    assert invoke(*resume, *check_pin) == verified and snapshot(target) == tree

    # Repeat the transition in this fixture, first with a normal return
    # and then with another directory taking the old name after rename.
    move(target, stage)
    published = invoke(*resume, *check_pin)
    assert published == dict(verified, status="installed") and not stage.exists()
    move(target, stage)
    module = runpy.run_path(str(TOOL))
    publish = module["publish"]
    # Keep a descendant open at the native rename until the first actual
    # sharing failure. A retry must still use the same directory handle.
    from etl_reader_process import WindowsFiles
    from unittest.mock import patch
    identity = json.loads((stage / "store.knprivacy").read_bytes())["root_identity"]
    attempts, blocked = [], []
    rename = publish.__globals__["set_file_info"]

    def release(handle, kind, value):
        attempts.append(handle)
        try:
            return rename(handle, kind, value)
        except OSError as exc:
            assert exc.winerror in (5, 32)
            blocked.append(exc.winerror)
            lease.close()
            raise

    with (stage / "store.knprivacy").open("rb") as lease, patch.dict(publish.__globals__, set_file_info=release):
        publish(WindowsFiles(), stage, target, identity)
    assert blocked and len(attempts) > 1 and len(set(attempts)) == 1 and snapshot(target) == tree
    move(target, stage)
    with (stage / "store.knprivacy").open("rb"):
        try:
            publish(WindowsFiles(), stage, target, identity)
        except OSError as exc:
            assert exc.winerror in (5, 32)
        else:
            raise AssertionError("published while a descendant remained open")
    assert not target.exists() and snapshot(stage) == tree
    print("[store.checkpoint] transient reader released, persistent reader refused")


    def reclaim(*params):
        publish(*params)
        stage.mkdir()
        (stage / "other").write_bytes(b"leave here")

    module["run"].__globals__["publish"] = reclaim
    try:
        module["run"](argparse.Namespace(debugger=args.exe, debugger_sha256=pin(args.exe), install_to=None,
                                         verify_installed=None, prepare_to=None, resume_to=target, checkpoint=receipt,
                                         plan_to=None, recover_prepared_to=None, copy_plan_sha256=None, copy_bytes=None, retention=False,
                                         checkpoint_sha256=checksum, acl_only=False, snapshot_sha256=None,
                                         replay=[], store=[], page_size=4096))
    except ValueError as exc:
        assert str(exc) == "checkpoint_copy_ambiguous", exc
    else:
        raise AssertionError("accepted an ambiguous publication")
    assert snapshot(stage) == {"other": sha(b"leave here")} and snapshot(target) == tree
    move(stage, work / "new-writer")
    assert invoke(*resume, *check_pin) == verified
    head = target / head.relative_to(stage)
    head.write_bytes(b"damaged")
    invoke(*resume, *check_pin, issue="checkpoint_snapshot_mismatch")
    assert head.read_bytes() == b"damaged" and receipt.read_bytes() == raw and not stage.exists()
    assert snapshot(work / "competitor") == competitor
    print("[store.checkpoint] removed=2 replays=3 chunks_and_heads=9 stops=before,after retry=verified")
    print("[store.checkpoint] original and moved parents, competing target, malformed pins and changed files checked")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--producer", "--fixtures", "--irp-fixtures", "--image-fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="resume-", dir=options.fixtures) as folder:
        exercise(options, Path(folder).resolve(strict=True))
