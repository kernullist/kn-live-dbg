"""Independently count retention classes and local closure times across Windows store recovery."""
import argparse
from collections import defaultdict
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parent
PREPARE = runpy.run_path(str(TOOLS / "test-collection-retention-budget.py"))["prepare_members"]
LANES = ("first_observation", "observation_gap", "unclassified", "routine_only", "empty")
EXPECTED = {"7": LANES[0], "8": LANES[3], "9": LANES[1], "10": LANES[2]}
EPOCH = 116444736000000000


def pin(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run(*args, code=0):
    result = subprocess.run([str(x) for x in args], capture_output=True, timeout=420)
    assert result.returncode == code, (result.returncode, result.stderr[:140], result.stdout[:250])
    return result.stdout


def state(root):
    return {p: (p.stat().st_mtime_ns, p.stat().st_ino, pin(p)) for p in root.rglob("*") if p.is_file()}


def terminal(root, key):
    return sorted((root / "collections" / key / "journal-segments").glob("*.knjseg"))[-1]


@contextmanager
def shifted(path):
    stamp, checksum = path.stat().st_mtime_ns, pin(path)
    # Just one 100 ns NTFS tick. Never change the file's bytes.
    os.utime(path, ns=(stamp, stamp + 100))
    try:
        assert path.stat().st_mtime_ns == stamp + 100 and pin(path) == checksum
        yield
    finally:
        os.utime(path, ns=(stamp, stamp))
    assert path.stat().st_mtime_ns == stamp and pin(path) == checksum


def expected(root):
    # Read each raw transaction and actual on-disk length. Do not take
    # counts, ledger labels, ownership or timestamps from the inventory.
    owners, records = defaultdict(set), []
    for folder in sorted((root / "collections").iterdir(), key=lambda p: int(p.name)):
        last = terminal(root, folder.name)
        records.append(dict(collection_id=folder.name, head_sha256=pin(last), retention_priority=EXPECTED[folder.name],
                            closure_last_write_filetime=str(last.stat().st_mtime_ns // 100 + EPOCH)))
        for segment in last.parent.glob("*.knjseg"):
            for m in json.loads(segment.read_bytes())["payload"]["transaction"]["members"]:
                assert pin(root / m["path"]) == m["sha256"]
                owners[m["path"]].add(folder.name)
    charged = {key: [] for key in (*LANES, "ledger")}
    for path, ids in owners.items():
        key = "ledger" if path.endswith("ledger") else min((EXPECTED[i] for i in ids), key=LANES.index)
        charged[key].append((root / path).stat().st_size)

    def usage(key):
        return dict(retention_paths=len(charged[key]), retention_named_bytes=sum(charged[key]))

    return dict(retention_roots=records, retention_classes=[dict(retention_priority=k, **usage(k)) for k in LANES],
                retention_failure_ledgers=usage("ledger"))


def exercise(args, work):
    target = work / "new store"
    checkpoint = work / "records" / "job.knstorecheckpoint"
    plan = checkpoint.with_suffix(".knstoreplan")
    run(args.exe, "--offline", "!kmon", "init-store", checkpoint.parent, "/acl-only", "/json")
    common = ("--debugger", args.exe, "--debugger-sha256", pin(args.exe))
    client = (sys.executable, "-B", TOOLS / "restore-evidence-store.py", *common)

    def command(*options, issue=None, retention=True):
        raw = run(*client, *(["--retention"] if retention else []), *options, code=int(issue is not None))
        row = json.loads(raw)
        assert row["schema"] == "kn.evidence_store_install.v1" and row["deletion_authorized"] is False
        assert str(work).replace("\\", "\\\\").encode() not in raw
        if issue:
            assert row["status"] == "unavailable" and row["issue"] == issue, row.get("issue")
            assert not any(k.startswith(("install", "source_", "recovered_", "copy_")) for k in row)
        return row

    with tempfile.TemporaryDirectory(dir=work) as folder:
        roots = [Path(folder) / str(i) for i in range(4)]
        for index, (family, kind) in enumerate((("image", "ticket_first"), ("irp", "routine"),
                                                ("irp", "gap"), ("irp", "legacy"))):
            root, key = roots[index], str(7 + index)
            if index == 1:
                # One shared journal, identical bytes but a different local file time.
                shutil.copytree(roots[0], root)
            if family == "image":
                run(args.producer, "--produce-collection", root, key)
            else:
                run(args.producer, "--produce-irp", root, key, "-")
            PREPARE(root, key, family, kind)
            (root / "store.knstorelock").touch(exist_ok=True)
            for collection in (root / "collections").iterdir():
                stamp = (int(time.time()) - 86400 * (index + 1)) * 1000000000 + 123456700
                os.utime(terminal(root, collection.name), ns=(stamp, stamp))
        (roots[0] / "image-references").mkdir(exist_ok=True)
        loose = b"loose original"
        (roots[0] / "image-references" / (hashlib.sha256(loose).hexdigest() + ".knblob")).write_bytes(loose)
        originals = [expected(root) for root in roots]
        assert originals[0]["retention_roots"][0]["head_sha256"] == originals[1]["retention_roots"][0]["head_sha256"]
        original_files = state(Path(folder))
        inputs = ("--acl-only", "--checkpoint", checkpoint, *[v for r in roots for v in ("--store", r)])
        planned = command("--plan-to", target, *inputs)
        assert planned["status"] == "copy_planned" and planned["copy_plan_sha256"] == pin(plan)
        assert json.loads(plan.read_bytes())["schema"] == "kn.evidence_store_copy_plan.v2"
        flags = (*inputs, "--copy-plan-sha256", planned["copy_plan_sha256"])
        prepare = ("--prepare-to", target, *flags)
        stage, = work.glob(".knstore-recovery-*")
        command(*prepare, retention=False, issue="copy_plan_mismatch")
        pause = command(*prepare, "--copy-bytes", "1")
        assert pause["status"] == "copy_paused" and "source_retention" not in pause
        saved = state(stage)
        with shifted(terminal(roots[1], "7")):
            command(*prepare, issue="copy_plan_mismatch")
        assert saved == state(stage) and not checkpoint.exists()
        ready = command(*prepare, "--page-size", "3")
        assert ready["status"] == "prepared" and ready["copy_reused_bytes"] == 1
        source = ready["source_retention"]
        assert source == [dict(directory_sha256=d["directory_sha256"], **v)
                          for d, v in zip(ready["comparison_sources"], originals)]
        copy = expected(stage)
        assert ready["recovered_retention"] == copy and len(copy["retention_roots"]) == 4
        assert len({r["closure_last_write_filetime"] for view in [*source, copy]
                    for r in view["retention_roots"] if r["collection_id"] == "7"}) == 3
        totals = [*copy["retention_classes"], copy["retention_failure_ledgers"]]
        size = sum(row["retention_named_bytes"] for row in totals)
        assert size == ready["recovered_counts"]["unique_path_bytes"]
        assert ready["recovered_counts"]["recovered_named_bytes"] == size + len(loose)
        assert all(row["retention_paths"] for row in totals if row.get("retention_priority") != "empty")
        assert state(Path(folder)) == original_files
        receipt = checkpoint.read_bytes()
        record = json.loads(receipt)
        assert record["schema"] == "kn.evidence_store_checkpoint.v2" and record["source_retention"] == source
        reply = ("--recover-prepared-to", target, *flags)
        with shifted(terminal(roots[0], "7")):
            command(*reply, issue="copy_plan_mismatch")
        recovered = command(*reply)
        assert recovered["install_checkpoint_recovered"] and recovered["install_checkpoint_sha256"] == pin(checkpoint)
        assert recovered["source_retention"] == source and recovered["recovered_retention"] == copy
        assert state(Path(folder)) == original_files
        print("[retention] 4 sources, 5 closure observations, 4 installed journals, protected bytes", size, flush=True)

    assert not Path(folder).exists()
    resume = ("--resume-to", target, "--checkpoint", checkpoint, "--checkpoint-sha256")
    saved_pin = ready["install_checkpoint_sha256"]
    command(*resume, saved_pin, retention=False, issue="checkpoint_retention_mode")
    record["source_retention"][0]["retention_roots"][0]["closure_last_write_filetime"] = "0"
    checkpoint.write_bytes(json.dumps(record, separators=(",", ":")).encode())
    command(*resume, saved_pin, issue="checkpoint_digest_mismatch")
    command(*resume, pin(checkpoint), issue="invalid_retention_number")
    checkpoint.write_bytes(receipt)
    before = state(stage)
    with shifted(terminal(stage, "8")):
        command(*resume, saved_pin, issue="checkpoint_snapshot_mismatch")
    assert state(stage) == before and not target.exists()
    installed = command(*resume, saved_pin)
    assert not stage.exists() and installed["status"] == "installed"
    assert installed["source_retention"] == source and installed["recovered_retention"] == copy == expected(target)
    assert command(*resume, saved_pin) == dict(installed, status="verified")
    verify = ("--verify-installed", target, "--snapshot-sha256", installed["installed_snapshot_sha256"])
    command(*verify, retention=False, issue="installed_snapshot_mismatch")
    with shifted(terminal(target, "8")):
        command(*verify, issue="installed_snapshot_mismatch")
        command(*resume, saved_pin, issue="checkpoint_snapshot_mismatch")
    result = command(*verify)
    assert result["status"] == "verified" and result["recovered_retention"] == copy and "source_retention" not in result
    assert checkpoint.read_bytes() == receipt
    print("[retention] source-free publish and verification, mode, digest and 100 ns drift checks passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--exe", "--producer", "--fixtures"):
        parser.add_argument(option, type=Path, required=True)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="retention-", dir=arguments.fixtures) as directory:
        exercise(arguments, Path(directory).resolve(strict=True))
