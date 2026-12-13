"""Recover a lost preparation response on disposable Windows evidence stores."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

TOOL = Path(__file__).resolve().with_name("restore-evidence-store.py")
base = runpy.run_path(str(TOOL.with_name("test-store-recovery.py")))
originals, pin, put, run, sha = [base[k] for k in ("originals", "pin", "put", "run", "sha")]


# Stop a real writer after sealing the record but before readback or a reply.
EXIT = """
import os, runpy, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]).parent))
from store_checkpoint import Checkpoint
write = Checkpoint.write_record
def stop(self, path, record):
    result = write(self, path, record)
    if path.suffix == ".knstorecheckpoint":
        os._exit(84)
    return result
Checkpoint.write_record = stop
sys.exit(runpy.run_path(sys.argv[1])["main"](sys.argv[2:]))
"""


def files(folder):
    return {p.relative_to(folder): (p.stat().st_ino, p.stat().st_mtime_ns, pin(p)) if p.is_file() else None
            for p in folder.rglob("*")}


def exercise(args, work):
    native = (args.exe, "--offline", "!kmon")
    client = (sys.executable, "-B", TOOL, "--debugger", args.exe, "--debugger-sha256", pin(args.exe))
    records, target = work / "private records", work / "installation"
    run(*native, "init-store", records, "/acl-only", "/json")
    path = records / "job.knstorecheckpoint"
    plan = path.with_suffix(".knstoreplan")

    def invoke(*options, issue=None):
        result = run(*client, *options, code=int(issue is not None))
        row = json.loads(result)
        assert row["schema"] == "kn.evidence_store_install.v1"
        assert str(work).replace("\\", "\\\\").encode() not in result
        assert all(row[k] is False for k in ("deletion_authorized", "execution_observed",
                                             "collector_authenticated", "power_loss_durability_established"))
        if issue:
            assert row["status"] == "unavailable" and (issue == "*" or row["issue"] == issue), row.get("issue")
            assert not any(k.startswith(("copy_", "install_", "installed_", "recovered_")) for k in row)
        return row

    with tempfile.TemporaryDirectory(dir=work) as tmp:
        a, b = roots = [Path(tmp) / name for name in ("images", "irp")]
        run(args.producer, "--produce-collection", a, "8")
        positive = args.irp_fixtures / "positive.knirp"
        irp = put(b, f"irp-7-{pin(positive)}.knirp", positive.read_bytes())
        for ref in args.irp_fixtures.glob("irp-reference-*.knblob"):
            put(b, ref.name, ref.read_bytes())
        run(args.producer, "--commit-published-irp", b, "-", "2")
        image = args.image_fixtures / "sweep_clean"
        sweep = "image-sweeps/sweep-7-1.knsweep"
        put(a, sweep, (image / sweep).read_bytes())
        for n in (1, 2):
            for suffix in ("knreads", "knslice"):
                name = f"image-reads/reads-7-{n}.{suffix}"
                put(a, name, (image / name).read_bytes())
        ref, = (image / "image-references").glob("*.knblob")
        put(b, "image-references/" + ref.name, ref.read_bytes())
        expected = [sha(run(*native, command, p, "/json")) for command, p in
                    (("replay-irp", positive), ("replay-image", image / sweep))]
        for root in roots:
            (root / "store.knstorelock").touch(exist_ok=True)
        journals, counts, total = originals(roots)
        original = files(Path(tmp))
        flags = ("--acl-only", "--checkpoint", path)
        inputs = ("--store", a, "--store", b)
        start = invoke("--plan-to", target, *flags, *inputs, "--replay", irp, "--replay", sweep)
        saved = start["copy_plan_sha256"]
        assert saved == pin(plan)
        stage, = work.glob(".knstore-recovery-*")
        prepare = ("--prepare-to", target, *flags, *inputs, "--copy-plan-sha256", saved)
        verify = ("--recover-prepared-to", target, *flags)
        pinned = (*verify, "--copy-plan-sha256", saved)
        recover = (*pinned, *inputs)
        invoke(*recover, issue="checkpoint_missing")
        p = subprocess.run([sys.executable, "-B", "-I", "-c", EXIT, *client[2:], *prepare],
                           timeout=300, capture_output=True)
        assert p.returncode == 84 and not p.stdout and not p.stderr
        assert path.is_file() and not target.exists() and pin(plan) == saved
        invoke(*prepare, issue="checkpoint_exists")
        print("[store.receipt] exit=84 no reply, ordinary preparation refused", flush=True)

        def refused(*options, issue):
            before = files(work)
            invoke(*options, issue=issue)
            assert files(work) == before

        refused(*verify, *inputs, issue="copy_plan_pin_required")
        refused(*verify, *inputs, "--copy-plan-sha256", "f" * 64, issue="checkpoint_digest_mismatch")
        refused(*recover, "--replay", sweep, issue="copy_plan_options")
        refused(*recover, "--copy-bytes", "1", issue="copy_byte_limit")
        refused(*recover, "--checkpoint-sha256", pin(path), issue="checkpoint_options")
        refused(*pinned, "--store", b, "--store", a, issue="copy_plan_mismatch")
        extra = put(a, "image-references/" + sha(b"extra") + ".knblob", b"extra")
        refused(*recover, issue="copy_plan_mismatch")
        (a / extra).unlink()
        target.mkdir()
        refused(*recover, issue="destination_exists")
        target.rmdir()

        # Even an intact, freshly hashed record is not a trust anchor.
        data = path.read_bytes()
        changed = json.loads(data)
        changed["prepared_replay_paths"].reverse()
        path.write_bytes(json.dumps(changed, separators=(",", ":")).encode())
        refused(*recover, issue="checkpoint_digest_mismatch")
        path.write_bytes(data)
        for pattern, issue in (("indexes/chunks/*.knjindex", "prepared_chunk_changed"),
                               ("indexes/heads/*.knjindex", "prepared_head_changed")):
            index = next(stage.rglob(pattern))
            saved_index = index.read_bytes()
            index.write_bytes(saved_index[:-1] + b"!")
            refused(*recover, issue=issue)
            index.write_bytes(saved_index)
        for missing in (index, stage / "store.knstorelock", next(stage.rglob("writer.knjlock"))):
            other = work / "withheld"
            missing.rename(other)
            refused(*recover, issue="*")
            other.rename(missing)
        member = stage / irp
        good = member.read_bytes()
        member.write_bytes(b"!" + good[1:])
        refused(*recover, issue="installed_artifact_changed")
        member.write_bytes(good)
        stream = Path(str(next(stage.rglob("*.knjseg"))) + ":extra")
        stream.write_bytes(b"unexpected")
        refused(*recover, issue="*")
        assert stream.read_bytes() == b"unexpected"
        stream.unlink()
        print("[store.receipt] changed inputs, record, names, indexes, locks, member and stream refused", flush=True)

        before = files(work)
        ready = invoke(*recover, "--page-size", "2")
        assert ready["status"] == "prepared" and ready["install_checkpoint_recovered"] is True
        assert ready["install_checkpoint_sha256"] == sha(data) and ready["copy_plan_sha256"] == saved
        assert ready["recovered_journals"] == journals and ready["recovered_counts"] == counts
        assert ready["recovery_copy_bytes"] == total and ready["recovered_local_links"] > 0
        assert [r["recovered_replay_sha256"] for r in ready["recovered_replays"]] == expected
        assert invoke(*recover) == ready and files(work) == before and files(Path(tmp)) == original
        assert not target.exists() and pin(plan) == saved
    assert not Path(tmp).exists()
    options = ("--resume-to", target, "--checkpoint", path,
               "--checkpoint-sha256", ready["install_checkpoint_sha256"])
    installed = invoke(*options)
    assert installed["status"] == "installed" and not stage.exists()
    assert installed["recovered_replays"] == ready["recovered_replays"] and installed["installed_index_entries"] == 9
    assert invoke(*options) == dict(installed, status="verified")
    print("[store.receipt] sources_removed=2 journals=%d bytes=%d files=%d index=9 replays=2" %
          (len(journals), total, counts["observed_artifact_files"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--producer", "--fixtures", "--irp-fixtures", "--image-fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="receipt-", dir=options.fixtures) as folder:
        exercise(options, Path(folder).resolve(strict=True))
