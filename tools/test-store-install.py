"""Check a persistent restore against the original files, then remove the disposable sources."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
from unittest.mock import patch

TOOL = Path(__file__).with_name("restore-evidence-store.py").resolve()
base = runpy.run_path(str(TOOL.with_name("test-store-recovery.py")))
originals, pin, put, run, sha, snapshot = [base[k] for k in ("originals", "pin", "put", "run", "sha", "snapshot")]
module = runpy.run_path(str(TOOL))


def exercise(args, work):
    exe, producer = args.exe, args.producer
    positive, image = args.irp_fixtures / "positive.knirp", args.image_fixtures / "sweep_clean"
    fingerprint = pin(exe)
    native = (exe, "--offline", "!kmon")
    program = (sys.executable, "-B", TOOL, "--debugger", exe, "--debugger-sha256", fingerprint)
    target = work / "new store"
    sweep, recipe = "image-sweeps/sweep-7-1.knsweep", "image-reads/reads-7-1.knslice"
    irp = f"irp-7-{pin(positive)}.knirp"
    choices = ("--replay", sweep, "--replay", recipe, "--replay", irp)

    def invoke(*params, issue=None):
        output = run(*program, *params, code=int(issue is not None))
        doc = json.loads(output)
        assert doc["schema"] == "kn.evidence_store_install.v1"
        assert str(work).replace("\\", "\\\\").encode() not in output
        assert all(doc[k] is False for k in ("execution_observed", "collector_authenticated",
                                            "power_loss_durability_established", "deletion_authorized"))
        if issue is not None:
            assert doc["status"] == "unavailable" and (issue == "*" or issue == doc["issue"]), doc.get("issue")
            assert not any(k.startswith(("recovered_", "installed_")) for k in doc)
        return doc

    with tempfile.TemporaryDirectory(dir=work) as source_dir:
        a, b, mirror = roots = [Path(source_dir) / x for x in ("a", "b", "mirror")]
        for folder in (a, mirror):
            run(producer, "--produce-collection", folder, "8")
        put(b, irp, positive.read_bytes())
        for blob in args.irp_fixtures.glob("irp-reference-*.knblob"):
            put(b, blob.name, blob.read_bytes())
        run(producer, "--commit-published-irp", b, "-", "2")
        for folder in roots:
            (folder / "store.knstorelock").touch(exist_ok=True)
        put(a, sweep, (image / sweep).read_bytes())
        for n in (1, 2):
            for suffix in ("knreads", "knslice"):
                name = f"image-reads/reads-7-{n}.{suffix}"
                put(a, name, (image / name).read_bytes())
        blob, = (image / "image-references").glob("*.knblob")
        put(b, "image-references/" + blob.name, blob.read_bytes())
        next(a.glob("collections/8/indexes/heads/*.knjindex")).write_bytes(b"old index")
        run(*native, "replay-image", a / sweep, "/json", code=1)
        expected = [run(*native, "replay-image", image / path, "/json") for path in (sweep, recipe)]
        expected.append(run(*native, "replay-irp", positive, "/json"))
        journals, stats, total = originals(roots)
        inputs = [snapshot(folder) for folder in roots]
        flags = [arg for folder in roots for arg in ("--store", folder)]
        install = ("--install-to", target, "--acl-only", *flags, *choices)
        invoke("--install-to", a / "nested", "--acl-only", *flags, issue="overlapping_roots")
        invoke(*install, "--snapshot-sha256", "1" * 64, issue="pin_only_for_verification")
        invoke(*install, "--replay", irp, issue="replay_selection_limit")
        assert not target.exists() and not list(work.glob(".knstore-recovery-*"))
        report = invoke(*install, "--page-size", "2")
        assert report["status"] == "installed" and report["recovery_input_status"] == "partial"
        assert report["recovered_journals"] == journals and report["recovered_counts"] == stats
        assert report["recovery_copy_bytes"] == total and report["installed_efs"] is False
        assert report["installed_index_entries"] == sum(j["recovered_index_entries"] for j in journals)
        assert report["installed_files"] == len(snapshot(target))
        assert report["recovered_local_links"] == 17 and report["debugger_sha256"] == fingerprint
        assert [r["recovered_replay_sha256"] for r in report["recovered_replays"]] == [sha(raw) for raw in expected]
        assert [r["recovered_journal_member"] for r in report["recovered_replays"]] == [False, False, True]
        assert not list(work.glob(".knstore-recovery-*"))
        installed = snapshot(target)
        invoke(*install, issue="destination_exists")
        assert [snapshot(folder) for folder in roots] == inputs and snapshot(target) == installed

    assert not Path(source_dir).exists()
    digest = report["installed_snapshot_sha256"]
    verify = ("--verify-installed", target, "--snapshot-sha256", digest)
    ok = invoke(*verify, *choices, "--page-size", "1")
    assert ok["status"] == "verified" and ok["installed_snapshot_sha256"] == digest
    assert all(report[k] == v for k, v in ok.items() if k != "status")
    for j in journals:
        folder = target / "collections" / j["recovered_collection_id"]
        output = json.loads(run(*native, "journal", folder, "/index", "/json"))
        assert output["head_sha256"] == j["head_sha256"] and output["index_created"] == "0"
        assert output["index_reused"] == str(j["recovered_index_entries"])
    for relative, raw in zip((sweep, recipe, irp), expected):
        command = "replay-irp" if relative == irp else "replay-image"
        assert run(*native, command, target / relative, "/json") == raw
    assert snapshot(target) == installed
    invoke("--verify-installed", target, issue="verification_options")
    invoke(*verify, *choices, "--store", target, issue="verification_options")
    invoke(*verify, issue="installed_snapshot_mismatch")
    invoke(*verify, *choices[2:], *choices[:2], issue="installed_snapshot_mismatch")
    invoke(*verify[:-1], "0" * 64, *choices, issue="installed_snapshot_mismatch")
    invoke(*verify, "--replay", "../extra.knsweep", issue="unsupported_replay_selection")
    with (work / "redirected").open("wb") as out:
        res = subprocess.run([*program, *verify, *choices], stdout=out, timeout=60)
        assert res.returncode == 2 and out.tell() == 0

    # Native /index can repair missing files. Reopening must preserve the
    # failed state so an operator can still diagnose it.
    head = next(target.glob("collections/8/indexes/heads/*.knjindex"))
    chunk = next(target.glob("collections/7/indexes/chunks/*.knjindex"))
    segment = next(target.glob("collections/8/journal-segments/*.knjseg"))
    for path in (head, chunk, segment, target / recipe, target / irp, target / "store.knprivacy",
                 target / "store.knstorelock", target / "collections/7/writer.knjlock"):
        saved = path.read_bytes()
        if saved:
            path.write_bytes(bytes([saved[0] ^ 1]) + saved[1:])
        else:
            path.unlink()
        changed = snapshot(target)
        invoke(*verify, *choices, issue="*")
        assert snapshot(target) == changed
        path.write_bytes(saved)
    chunk.unlink()
    invoke(*verify, *choices, issue="*")
    assert not chunk.exists()
    # Restore the derived chunk independently through the native writer.
    journal = target / "collections/7"
    repaired = json.loads(run(*native, "journal", journal, "/index", "/json"))
    assert repaired["index_created"] == "1" and snapshot(target) == installed
    extra = target / "unlisted.txt"
    extra.write_bytes(b"unexpected")
    invoke(*verify, *choices, issue="unexpected_install_layout")
    assert extra.read_bytes() == b"unexpected"
    extra.unlink()
    assert invoke(*verify, *choices)["status"] == "verified" and snapshot(target) == installed
    print("[store.install] sources=3 removed=True journals=%d segments=%d references=%d files=%d index=%d replays=3" %
          (len(journals), stats["committed_segments"], stats["member_references"], stats["observed_artifact_files"],
           report["installed_index_entries"]))


def publication(args, work):
    # Inject faults at the rename boundary, after the real native checks.
    source, empty = work / "source", work / "empty"
    run(args.producer, "--produce-collection", source, "8")
    empty.mkdir()
    (empty / "store.knstorelock").touch()
    baseline = [snapshot(source), snapshot(empty)]
    # A parent held against writes for the pinned executable cannot
    # accept the initialization rename. Reject before leaving scratch.
    program = work / "bin" / args.exe.name
    program.parent.mkdir()
    program.write_bytes(args.exe.read_bytes())
    assert pin(program) == pin(args.exe)
    failed = run(sys.executable, "-B", TOOL, "--debugger", program, "--debugger-sha256", pin(args.exe),
                 "--store", source, "--store", empty, "--install-to", work / "blocked", "--acl-only", code=1)
    assert json.loads(failed)["issue"] == "output_parent_holds_debugger" and not (work / "blocked").exists()
    assert not list(work.glob(".kn-private-*")) and not list(work.glob(".knstore-recovery-*"))

    operation, publish = module["run"], module["publish"]
    options = argparse.Namespace(debugger=args.exe, debugger_sha256=pin(args.exe), page_size=4096, replay=[],
                                 prepare_to=None, resume_to=None, checkpoint=None, checkpoint_sha256=None,
                                 plan_to=None, recover_prepared_to=None, copy_plan_sha256=None, copy_bytes=None, retention=False,
                                 install_to=None, store=[source, empty], acl_only=True, snapshot_sha256=None)

    def interrupt(files, stage, dest, identity):
        raise OSError("interrupted")

    def collide(files, stage, dest, identity):
        dest.mkdir()
        (dest / "original").write_bytes(b"keep")
        publish(files, stage, dest, identity)

    def swap(files, stage, dest, identity):
        assert stage.resolve(strict=True).parent == work.resolve(strict=True)
        stage.rename(work / "original-stage")
        stage.mkdir()
        publish(files, stage, dest, identity)

    def late_change(files, stage, dest, identity):
        publish(files, stage, dest, identity)
        (dest / "new file").write_bytes(b"keep")

    for action, reason in ((interrupt, "interrupted"), (collide, None), (swap, "stage_identity_changed"),
                           (late_change, "unexpected_install_layout")):
        destination = work / action.__name__
        options.install_to = destination
        with patch.dict(operation.__globals__, publish=action):
            try:
                operation(options)
            except (ValueError, OSError) as exc:
                assert (reason is None and isinstance(exc, OSError)) or str(exc) == reason, exc
            else:
                raise AssertionError(action)
        if action == collide:
            assert snapshot(destination) == {"original": sha(b"keep")}
        elif action == late_change:
            assert (destination / "new file").read_bytes() == b"keep"
        else:
            assert not destination.exists()
        assert [snapshot(source), snapshot(empty)] == baseline
    leftovers = {p: snapshot(p) for p in work.glob(".knstore-recovery-*")}
    assert len(leftovers) == 3
    options.install_to = work / "new"
    assert operation(options)["status"] == "installed"
    assert all(snapshot(p) == old for p, old in leftovers.items())
    print("[store.publish] interrupted conflict identity-replacement post-rename-drift retry passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--producer", "--fixtures", "--irp-fixtures", "--image-fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="install-", dir=args.fixtures) as folder:
        exercise(args, Path(folder))
        publication(args, Path(folder))
