"""Verify byte-limited and interrupted original copying with private synthetic stores."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

TOOL = Path(__file__).with_name("restore-evidence-store.py").resolve()
base = runpy.run_path(str(TOOL.with_name("test-store-recovery.py")))
originals, pin, put, run, sha, snapshot = [base[key] for key in ("originals", "pin", "put", "run", "sha", "snapshot")]


# Exercise the real write, publication and native index paths before an
# immediate process exit. An exit code identifies the observed operation.
STOP = """
from contextlib import contextmanager
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[2]).parent))
import store_copy as cp
from store_recovery import Reader
module = runpy.run_path(sys.argv[2])
mode = sys.argv[1]
opener, seal, query = cp.private_archive_stream, cp.seal_archive, Reader.query
class Interrupted:
    def __init__(self, stream):
        self.stream = stream
    def __getattr__(self, key):
        return getattr(self.stream, key)
    def write(self, data):
        result = self.stream.write(data)
        assert result == len(data)
        self.stream.flush()
        os._exit(81)
@contextmanager
def opening(files, path, *params, **kw):
    with opener(files, path, *params, **kw) as stream:
        yield Interrupted(stream) if mode == "block" and path.suffix == ".knstorepart" else stream
def sealing(stream, path, checksum):
    seal(stream, path, checksum)
    if mode == "segment" and path.suffix == ".knjseg":
        os._exit(82)
def indexing(self, *params, **kw):
    result = query(self, *params, **kw)
    if mode == "index" and params[0] == "journal" and int(result["index_created"]) > 0:
        os._exit(83)
    return result
cp.private_archive_stream, cp.seal_archive, Reader.query = opening, sealing, indexing
sys.exit(module["main"](sys.argv[3:]))
"""


def identity(path):
    info = path.stat()
    return info.st_ino, info.st_mtime_ns, pin(path)


def exercise(args, work):
    native = (args.exe, "--offline", "!kmon")
    client = (sys.executable, "-B", TOOL, "--debugger", args.exe, "--debugger-sha256", pin(args.exe))
    records, target = work / "records", work / "destination"
    run(*native, "init-store", records, "/acl-only", "/json")
    checkpoint, plan = records / "resume.knstorecheckpoint", records / "resume.knstoreplan"
    image = args.image_fixtures / "sweep_clean"
    positive = args.irp_fixtures / "positive.knirp"

    def invoke(*options, issue=None):
        result = run(*client, *options, code=int(issue is not None))
        row = json.loads(result)
        assert row["schema"] == "kn.evidence_store_install.v1"
        assert str(work).replace("\\", "\\\\").encode() not in result
        assert all(row[key] is False for key in ("collector_authenticated", "power_loss_durability_established",
                                                 "execution_observed", "deletion_authorized"))
        if issue is not None:
            assert row["status"] == "unavailable" and (issue == "*" or row["issue"] == issue), row.get("issue")
            assert not any(key.startswith(("installed_", "recovered_", "copy_", "install_")) for key in row)
        if row["status"] in ("copy_planned", "copy_paused"):
            assert not target.exists() and not checkpoint.exists()
            assert not any(key.startswith(("installed_", "recovered_", "install_")) for key in row)
        return row

    with tempfile.TemporaryDirectory(dir=work) as tmp:
        loose, a, b = roots = [Path(tmp) / part for part in ("loose", "a", "b")]
        payload = bytes(range(256)) * 8704 + b"end"
        blob = put(loose, f"image-references/{sha(payload)}.knblob", payload)
        run(args.producer, "--produce-collection", a, "8")
        irp = put(b, f"irp-7-{pin(positive)}.knirp", positive.read_bytes())
        for ref in args.irp_fixtures.glob("irp-reference-*.knblob"):
            put(b, ref.name, ref.read_bytes())
        run(args.producer, "--commit-published-irp", b, "-", "2")
        sweep, recipe = "image-sweeps/sweep-7-1.knsweep", "image-reads/reads-7-1.knslice"
        put(a, sweep, (image / sweep).read_bytes())
        for n in (1, 2):
            for suffix in ("knreads", "knslice"):
                item = f"image-reads/reads-7-{n}.{suffix}"
                put(a, item, (image / item).read_bytes())
        ref, = (image / "image-references").glob("*.knblob")
        put(b, "image-references/" + ref.name, ref.read_bytes())
        originals_replayed = [run(*native, "replay-image", image / p, "/json") for p in (sweep, recipe)]
        originals_replayed.append(run(*native, "replay-irp", positive, "/json"))
        for root in roots:
            (root / "store.knstorelock").touch(exist_ok=True)
        histories, stats, total = originals(roots)
        original_files = [snapshot(root) for root in roots]
        flags = ("--acl-only", "--checkpoint", checkpoint)
        inputs = tuple(value for root in roots for value in ("--store", root))
        select = ("--replay", sweep, "--replay", recipe, "--replay", irp)
        begin = ("--plan-to", target, *flags, *inputs, *select)
        invoke(*begin, "--copy-bytes", "1", issue="copy_byte_limit")
        created = invoke(*begin)
        assert created["status"] == "copy_planned" and pin(plan) == created["copy_plan_sha256"]
        raw = plan.read_bytes()
        assert str(work).replace("\\", "\\\\").encode() not in raw
        record = json.loads(raw)
        assert record["schema"] == "kn.evidence_store_copy_plan.v1"
        stage = work / (".knstore-recovery-" + record["install_stage_id"])
        assert set(snapshot(stage)) == {"store.knprivacy"}
        write = ("--prepare-to", target, *flags)
        bound = (*write, "--copy-plan-sha256", pin(plan))
        prepare = (*bound, *inputs)
        invoke(*begin, issue="copy_plan_exists")
        invoke(*write, *inputs, issue="copy_plan_pin_required")
        invoke(*write, "--copy-plan-sha256", "f" * 64, *inputs, issue="checkpoint_digest_mismatch")
        invoke(*bound, *inputs[2:], *inputs[:2], issue="copy_plan_mismatch")
        invoke(*prepare, "--replay", irp, issue="copy_plan_options")
        for bad in ("0", "-1", str((8 << 30) + 1)):
            invoke(*prepare, "--copy-bytes", bad, issue="copy_byte_limit")
        assert set(snapshot(stage)) == {"store.knprivacy"}

        def stop(mode, expected):
            command = [sys.executable, "-B", "-I", "-c", STOP, mode, *client[2:], *prepare]
            r = subprocess.run(command, capture_output=True, timeout=300)
            assert r.returncode == expected and not r.stdout and not r.stderr, (r.returncode, r.stdout[:320], r.stderr[:200])
            assert not checkpoint.exists() and not target.exists() and plan.read_bytes() == raw

        def pause(limit):
            doc = invoke(*prepare, "--copy-bytes", str(limit))
            assert doc["status"] == "copy_paused" and doc["copy_written_bytes"] == limit
            assert doc["copy_plan_sha256"] == sha(raw)
            return doc

        first = pause(4097)
        assert first["copy_reused_bytes"] == first["copy_completed_files"] == 0
        part, = stage.rglob("*.knstorepart")
        object_id = part.stat().st_ino
        assert part.read_bytes() == payload[:4097] and not (stage / blob).exists()
        part.write_bytes(b"!" + payload[1:4097])
        damaged = snapshot(stage)
        invoke(*prepare, issue="copy_prefix_mismatch")
        assert snapshot(stage) == damaged
        part.write_bytes(payload[:4097])
        other = put(loose, "image-references/" + sha(b"another") + ".knblob", b"another")
        invoke(*prepare, issue="copy_plan_mismatch")
        (loose / other).unlink()
        assert part.read_bytes() == payload[:4097]
        stop("block", 81)
        offset = part.stat().st_size
        assert 4097 < offset < len(payload) and part.read_bytes() == payload[:offset]
        first_file = pause(len(payload) - offset)
        assert first_file["copy_completed_files"] == 1 and first_file["copy_reused_bytes"] == offset
        assert not part.exists() and (stage / blob).stat().st_ino == object_id
        assert (stage / blob).read_bytes() == payload
        blob_identity = identity(stage / blob)

        stop("segment", 82)
        committed, = stage.rglob("*.knjseg")
        segment = committed.read_bytes()
        committed.write_bytes(segment[:-1] + b"!")
        damaged = snapshot(stage)
        invoke(*prepare, issue="journal_copy_mismatch")
        assert snapshot(stage) == damaged and not checkpoint.exists()
        committed.write_bytes(segment)
        saved = identity(committed)
        stop("index", 83)
        assert identity(committed) == saved and identity(stage / blob) == blob_identity
        assert not list(stage.rglob("*.knstorepart"))
        chunks = sorted(stage.rglob("indexes/chunks/*.knjindex"))
        assert len(chunks) >= 2
        index = identity(chunks[0])
        removed = chunks[-1].read_bytes()
        chunks[-1].unlink()
        previous = [p for p in stage.rglob("*") if p.is_file() and
                    p.suffix not in (".knprivacy", ".knstorelock", ".knjlock", ".knjindex")]
        retained = {p: identity(p) for p in previous}
        old_size = sum(p.stat().st_size for p in previous)
        ready = invoke(*prepare, "--page-size", "2")
        assert ready["status"] == "prepared" and ready["copy_reused_bytes"] == old_size
        assert ready["copy_reused_files"] == len(previous) and ready["copy_written_bytes"] == total - old_size
        assert ready["copy_completed_files"] == stats["observed_artifact_files"] + len(histories) + stats["committed_segments"]
        assert ready["recovered_journals"] == histories and ready["recovered_counts"] == stats
        assert ready["recovery_copy_bytes"] == total
        assert all(identity(path) == saved_id for path, saved_id in retained.items())
        assert identity(chunks[0]) == index and chunks[-1].read_bytes() == removed
        assert pin(checkpoint) == ready["install_checkpoint_sha256"] and plan.read_bytes() == raw
        assert not target.exists() and not list(stage.rglob("*.knstorepart"))
        invoke(*prepare, issue="checkpoint_exists")
        assert [snapshot(root) for root in roots] == original_files
    assert not Path(tmp).exists()
    options = ("--resume-to", target, "--checkpoint", checkpoint, "--checkpoint-sha256", ready["install_checkpoint_sha256"])
    installed = invoke(*options)
    assert installed["status"] == "installed" and not stage.exists()
    assert installed["installed_index_entries"] == 9 and (target / blob).read_bytes() == payload
    assert [r["recovered_replay_sha256"] for r in installed["recovered_replays"]] == [sha(r) for r in originals_replayed]
    assert invoke(*options) == dict(installed, status="verified")
    print("[store.copy] exits=block,segment,index sources_removed=3 replays=3 index=9")
    print("[store.copy] prefix=%d reused=%d written=%d total=%d reused_files=%d" %
          (offset, old_size, total - old_size, total, len(previous)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--producer", "--fixtures", "--irp-fixtures", "--image-fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="copy-", dir=options.fixtures) as folder:
        exercise(options, Path(folder).resolve(strict=True))
