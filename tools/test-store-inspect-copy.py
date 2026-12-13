"""Inspect interrupted Windows store copies and refuse damage before filling earlier holes."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
BASE = runpy.run_path(str(TOOLS / "test-store-copy.py"))
TOOL, originals, pin, put, run, sha = [BASE[k] for k in ("TOOL", "originals", "pin", "put", "run", "sha")]
RETENTION = runpy.run_path(str(TOOLS / "test-store-retention-recovery.py"))
state = runpy.run_path(str(TOOLS / "test-store-prepared.py"))["files"]


# Exit after complete journal and native index verification, immediately
# before writing the checkpoint. No preparation acknowledgement exists.
EXIT = """
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
from store_checkpoint import Checkpoint
def stop(*args):
    os._exit(86)
Checkpoint.save = stop
sys.exit(runpy.run_path(sys.argv[1])["main"](sys.argv[2:]))
"""


def exercise(args, work):
    records, target = work / "private records", work / "destination"
    checkpoint = records / "prepare.knstorecheckpoint"
    plan = checkpoint.with_suffix(".knstoreplan")
    run(args.exe, "--offline", "!kmon", "init-store", records, "/json")
    client = (sys.executable, "-B", TOOL, "--debugger", args.exe, "--debugger-sha256", pin(args.exe))

    def invoke(*options, status=None, issue=None):
        raw = run(*client, *options, code=int(issue is not None))
        assert str(work).replace("\\", "\\\\").encode() not in raw
        row = json.loads(raw)
        assert row["schema"] == "kn.evidence_store_install.v1" and row["deletion_authorized"] is False
        if issue:
            assert row["status"] == "unavailable" and row["issue"] == issue, row.get("issue")
            assert not any(key.startswith(("copy_", "install", "recovered_", "source_")) for key in row)
        else:
            assert row["status"] == status, row
        return row

    with tempfile.TemporaryDirectory(dir=work) as folder:
        loose, a, b = roots = [Path(folder) / key for key in ("first", "shared", "combined")]
        data = bytes(range(256)) * 47
        name = put(loose, f"image-references/{sha(data)}.knblob", data)
        run(args.producer, "--produce-collection", a, "12")
        RETENTION["PREPARE"](a, "12", "image", "routine")
        shutil.copytree(a, b)
        run(args.producer, "--produce-irp", b, "3", "-")
        RETENTION["PREPARE"](b, "3", "irp", "gap")
        for store in roots:
            (store / "store.knstorelock").touch(exist_ok=True)
        journals, counts, total = originals(roots)
        assert len(journals) == 2 and journals[0]["recovered_from_stores"] == [1, 2]
        index_count = len(journals) + counts["committed_segments"]
        file_count = counts["observed_artifact_files"] + index_count
        sources = state(Path(folder))
        flags = ("--retention", "--checkpoint", checkpoint)
        inputs = tuple(v for p in roots for v in ("--store", p))
        result = invoke("--plan-to", target, *flags, *inputs, status="copy_planned")
        saved = pin(plan)
        assert result["copy_plan_sha256"] == saved
        stage, = work.glob(".knstore-recovery-*")
        options = (target, *flags, "--copy-plan-sha256", saved, *inputs)
        inspect = ("--inspect-copy-to", *options)
        prepare = ("--prepare-to", *options)

        def check_progress(phase, complete, reused, parts, partial_bytes, indexes):
            before = state(work)
            row = invoke(*inspect, "--page-size", "2", status="copy_inspected")
            assert not any(k.startswith(("installed_", "recovered_", "install_", "source_")) for k in row)
            assert row["copy_phase"] == phase and row["copy_plan_sha256"] == saved
            assert row["copy_written_bytes"] == 0 and row["copy_total_bytes"] == total
            assert row["copy_total_files"] == file_count and row["copy_total_index_entries"] == index_count
            assert row["copy_reused_files"] == row["copy_completed_files"] == complete
            assert (row["copy_reused_bytes"], row["copy_partial_files"], row["copy_partial_bytes"],
                    row["copy_index_entries"]) == (reused, parts, partial_bytes, indexes)
            assert not target.exists() and not checkpoint.exists() and before == state(work)

        def refused(issue, *commands):
            before = state(work)
            for command in commands or (inspect, prepare):
                invoke(*command, issue=issue)
                assert state(work) == before

        check_progress("originals", 0, 0, 0, 0, 0)
        refused("copy_plan_pin_required", (*inspect[:5], *inputs))
        refused("copy_byte_limit", (*inspect, "--copy-bytes", "1"))
        refused("copy_plan_options", (*inspect, "--replay", name))
        refused("checkpoint_digest_mismatch", (*inspect[:6], "0" * 64, *inputs))
        refused("copy_plan_mismatch", (*inspect[:-4], *inputs[-2:], *inputs[-4:-2]))
        lock = loose / "store.knstorelock"
        backup = lock.with_suffix(".saved")
        lock.rename(backup)
        try:
            refused("missing_store_coordinator")
            assert not lock.exists()
        finally:
            backup.rename(lock)
        with RETENTION["shifted"](RETENTION["terminal"](b, "3")):
            refused("copy_plan_mismatch")
        pause = invoke(*prepare, "--copy-bytes", "257", status="copy_paused")
        assert pause["copy_written_bytes"] == 257
        pending, = stage.rglob("*.knstorepart")
        assert pending.read_bytes() == data[:257]
        check_progress("originals", 0, 257, 1, 257, 0)
        pending.write_bytes(data[:256] + b"!")
        refused("copy_prefix_mismatch")
        pending.write_bytes(data)
        check_progress("originals", 0, len(data), 1, len(data), 0)
        print("[copy.inspect] EFS, shared history, 100 ns drift, missing lock, 257 bytes and full unsealed prefix",
              flush=True)

        stop = subprocess.run([sys.executable, "-B", "-I", "-c", EXIT, *client[2:], *prepare],
                              capture_output=True, timeout=420)
        assert stop.returncode == 86 and not stop.stdout and not stop.stderr, (stop.returncode, stop.stdout[:280])
        assert not pending.exists() and (stage / name).read_bytes() == data
        check_progress("verification", file_count, total, 0, 0, index_count)

        # Remove an early derived entry. A later corrupt chunk or head
        # must be refused even if a native retry could fill this hole.
        indexes = stage / "collections" / "12" / "indexes"
        chunks = sorted((indexes / "chunks").glob("*.knjindex"),
                        key=lambda p: int(json.loads(p.read_bytes())["payload"]["sequence"]))
        assert len(chunks) >= 2
        first = chunks[0].read_bytes()
        chunks[0].unlink()
        check_progress("indexes", file_count, total, 0, 0, index_count - 1)
        head, = (indexes / "heads").glob("*.knjindex")
        for item, issue in ((chunks[-1], "prepared_chunk_changed"), (head, "prepared_head_changed")):
            raw = item.read_bytes()
            item.write_bytes(raw[:-1] + b"!")
            refused(issue)
            assert not chunks[0].exists()
            item.write_bytes(raw)
        print("[copy.indexes] missing first chunk preserved on later chunk and head conflicts", flush=True)

        (stage / name).unlink()
        complete = total - len(data)
        check_progress("originals", file_count - 1, complete, 0, 0, index_count - 1)
        journal = RETENTION["terminal"](stage, "3")
        segment = journal.read_bytes()
        journal.write_bytes(segment[:-1] + b"!")
        refused("journal_copy_mismatch")
        journal.write_bytes(segment)
        unexpected = stage / "empty"
        unexpected.mkdir()
        refused("unexpected_copy_layout")
        unexpected.rmdir()
        # Both a gap and a valid later prefix can survive a restart.
        key = journal.relative_to(stage).as_posix()
        tail = journal.with_name(sha(key.encode()) + ".knstorepart")
        journal.rename(tail)
        tail.write_bytes(segment[:83])
        reuse = complete - len(segment) + 83
        check_progress("originals", file_count - 2, reuse, 1, 83, index_count - 1)
        paused = invoke(*prepare, "--copy-bytes", "31", status="copy_paused")
        assert paused["copy_reused_bytes"] == reuse and paused["copy_written_bytes"] == 31
        assert paused["copy_reused_files"] == paused["copy_completed_files"] == file_count - 2
        check_progress("originals", file_count - 2, reuse + 31, 2, 114, index_count - 1)
        tail.write_bytes(segment[:82] + bytes([segment[82] ^ 1]))
        refused("copy_prefix_mismatch")
        assert pending.read_bytes() == data[:31]
        tail.write_bytes(segment[:83])
        ready = invoke(*prepare, status="prepared")
        assert ready["copy_reused_bytes"] == reuse + 31 and ready["copy_written_bytes"] == total - reuse - 31
        assert ready["recovery_copy_bytes"] == total and ready["recovered_counts"] == counts
        assert chunks[0].read_bytes() == first and journal.read_bytes() == segment
        assert not list(stage.rglob("*.knstorepart")) and pin(plan) == saved
        refused("checkpoint_exists", inspect)
        assert pin(checkpoint) == ready["install_checkpoint_sha256"] and state(Path(folder)) == sources

    assert not Path(folder).exists()
    publish = ("--resume-to", target, *flags, "--checkpoint-sha256", pin(checkpoint))
    installed = invoke(*publish, status="installed")
    assert not stage.exists() and (target / name).read_bytes() == data
    assert invoke(*publish, status="verified") == dict(installed, status="verified")
    print("[copy.sparse] two independent prefixes, exact counts, prepared boundary and source-free publication")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--producer", "--fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="inspect-copy-", dir=options.fixtures) as folder:
        exercise(options, Path(folder).resolve(strict=True))
