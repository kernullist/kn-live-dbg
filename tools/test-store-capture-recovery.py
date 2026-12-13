"""Exercise managed image recovery on disposable Windows stores and synthetic direct recipes."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

from image_claim_oracle import check_original_claim, check_report, unpack_recipe


TOOLS = Path(__file__).resolve().parent
PREPARED = runpy.run_path(str(TOOLS / "test-store-prepared.py"))
EXIT, files, originals, pin, put, sha = [PREPARED[k] for k in ("EXIT", "files", "originals", "pin", "put", "sha")]
ARCHIVE = runpy.run_path(str(TOOLS / "test-case-image-archive.py"))
copy_input, encode, native, process, query = [ARCHIVE[k] for k in ("copy_input", "encode", "native", "process", "query")]


def inputs(*roots):
    return [v for p in roots for v in ("--store", p)]


def selected(*names):
    return [v for p in names for v in ("--replay", p)]


def direct(raw, blob, folder, previous, name, owners, references):
    # Derive pins from original bytes, independently reproduce the ranges
    # and compare the entire stdout against the prior installed reader.
    data = native(previous, "replay-image", folder)
    report, document = json.loads(data), json.loads(raw)
    recipe = unpack_recipe(document)
    check_original_claim(document, report)
    check_report(recipe, blob, report)
    assert report["result"] == recipe["payload"]["recorded_result"]
    claim = document["payload"].get("recorded_claim")
    return dict(recovered_replay_path=name, recovered_file_sha256=sha(raw),
                recovered_replay_schema="kn.image_replay.v1", recovered_replay_sha256=sha(data),
                recovered_journal_member=bool(owners), recovered_claim_status="reproduced" if claim else "not_recorded",
                recovered_recipe_sha256=sha(encode(recipe["payload"])), recovered_reference_sha256=sha(blob),
                recovered_publication_sha256=sha(encode(document["payload"])) if claim else None,
                recovered_assessment_sha256=sha(encode(claim)) if claim else None,
                recovered_capture_collections=owners, recovered_reference_collections=references)


class Recovery:
    def __init__(self, args, work):
        self.args, self.work, self.exe = args, work, args.exe
        self.records = self.initialize(work / "private records")
        self.options = ("--debugger", self.exe, "--debugger-sha256", pin(self.exe))
        self.client = (TOOLS / "restore-evidence-store.py", *self.options)

    def initialize(self, folder, encrypted=False):
        query(self.exe, "init-store", folder, *([] if encrypted else ["/acl-only"]))
        (folder / "store.knstorelock").touch(exist_ok=True)
        return folder

    def invoke(self, *args, issue=None, rehearsal=False):
        command = self.client
        if rehearsal:
            command = (TOOLS / "rehearse-store-recovery.py", *self.options, "--private-workspace", self.records)
        data = process(sys.executable, "-B", *command, *args, code=int(issue is not None))
        row = json.loads(data)
        assert str(self.work).replace("\\", "\\\\").encode() not in data
        assert b'"claim_assessment"' not in data and b'"read_set"' not in data
        assert all(row[k] is False for k in ("execution_observed", "collector_authenticated",
                                             "deletion_authorized", "power_loss_durability_established"))
        if rehearsal:
            assert not list(self.records.glob(".knstore-recovery-*"))
        if issue:
            assert row["status"] == "unavailable" and (issue == "*" or row["issue"] == issue), row.get("issue")
            assert not any(k.startswith(("recovered_", "install", "source_", "copy_")) for k in row)
        return row

    def loose(self, folder, title, key, bare=False):
        source = folder.parent / ("input-" + key)
        raw, blob = copy_input(self.args.images, title, source, bare=bare)
        name = put(folder, f"image-captures/capture-{key}-{sha(raw)}.kncapture", raw)
        return raw, blob, source, self.args.previous_cli, name

    def split(self):
        with tempfile.TemporaryDirectory(dir=self.work) as td:
            root = Path(td)
            source = root / "other"
            process(self.args.producer, "--produce-collection", source, "8")
            (source / "store.knstorelock").touch(exist_ok=True)
            a, b = self.initialize(root / "a"), self.initialize(root / "b")
            item = self.loose(a, "mapping-modified", "9")
            raw, blob, _, _, name = item
            ref = "image-references/" + sha(blob) + ".knblob"
            assert not (source / ref).exists()
            request = (*inputs(a, b, source), "--replay", name)
            self.invoke(*request, rehearsal=True, issue="path_inputs_unresolved")
            put(b, ref, bytes([blob[0] ^ 1]) + blob[1:])
            self.invoke(*request, rehearsal=True, issue="*")
            (b / ref).write_bytes(blob)
            native(self.exe, "replay-image", a / name, code=1)
            initial = files(root)
            expected = [direct(*item, [], [])]
            trial = self.invoke(*request, rehearsal=True)
            assert trial["recovery_input_status"] == "partial" and trial["recovered_replays"] == expected
            self.invoke(*request, "--replay", name, rehearsal=True, issue="replay_selection_limit")
            for alias in (name.upper(), "../" + name, name.replace("/", "\\"), ref):
                self.invoke(*inputs(a, b, source), "--replay", alias, rehearsal=True, issue="unsupported_replay_selection")
            target = self.work / "direct"
            result = self.invoke("--install-to", target, "--acl-only", *request)
            assert result["status"] == "installed" and result["recovered_replays"] == expected
            assert (target / name).read_bytes() == raw and (target / ref).read_bytes() == blob
            assert files(root) == initial
        assert not root.exists()
        verify = ("--verify-installed", target, "--snapshot-sha256", result["installed_snapshot_sha256"])
        assert self.invoke(*verify, "--replay", name)["recovered_replays"] == expected
        self.invoke(*verify, issue="installed_snapshot_mismatch")
        print("[capture.split] loose recipe v3 and reference in separate roots, aliases, gaps and v1 install", flush=True)

    def refused(self):
        with tempfile.TemporaryDirectory(dir=self.work) as td:
            root = Path(td)
            a, b = self.initialize(root / "a"), self.initialize(root / "b")
            folder = root / "altered"
            raw, _ = copy_input(self.args.images, "observed-modified", folder)
            document = json.loads(raw)
            document["payload"]["recorded_claim"]["claims"][1]["status"] = "unfulfilled"
            document["publication_sha256"] = sha(encode(document["payload"]))
            assert encode(document) != raw
            (folder / "recipe.knverify").write_bytes(encode(document))
            archive = query(self.exe, "journal-image", folder, a, "12")
            assert archive["closed"] and not archive["semantic_replay_established"]
            name = archive["capture_path"]
            assert query(self.exe, "replay-image", a / name, code=1)["status"] == "recorded_claim_assessment_mismatch"
            checkpoint, target = self.records / "refused.knstorecheckpoint", root / "target"
            stores = inputs(a, b)
            before = files(a), files(b)
            assert self.invoke(*stores, rehearsal=True)["status"] == "journals_recovered"
            self.invoke(*stores, "--replay", name, rehearsal=True, issue="selected_replay_failed")
            self.invoke("--prepare-to", target, "--acl-only", "--checkpoint", checkpoint,
                        *stores, "--replay", name, issue="selected_replay_failed")
            assert not checkpoint.exists() and not target.exists() and (files(a), files(b)) == before
            secure = self.initialize(root / "encrypted", encrypted=True)
            query(self.exe, "journal-image", self.args.images / "clean", secure, "13")
            self.invoke(*inputs(secure, b), rehearsal=True, issue="encryption_required")
        print("[capture.refuse] closed journal with unreproducible assessment, no checkpoint, EFS enforced", flush=True)

    def prepared(self):
        target = self.work / "from plan"
        checkpoint = self.records / "capture.knstorecheckpoint"
        plan = checkpoint.with_suffix(".knstoreplan")
        with tempfile.TemporaryDirectory(dir=self.work) as td:
            root = Path(td)
            a, b, c = roots = [self.initialize(root / x) for x in ("a", "b", "c")]
            shared = ["2", "10"]
            expected = []
            for key, title, holder in (("10", "observed-modified", a), ("2", "observed-budget", b)):
                folder = self.args.images / title
                row = query(self.exe, "journal-image", folder, holder, key)
                raw = (folder / "recipe.knverify").read_bytes()
                blob = next(folder.glob("*.knblob")).read_bytes()
                name = row["capture_path"]
                assert row["closed"] and (holder / name).read_bytes() == raw
                expected.append(direct(raw, blob, folder, self.args.previous_cli, name, [key], shared))
            # This original policy result has no compared bytes.
            partial = json.loads(raw)["payload"]["recipe"]["payload"]["recorded_result"]
            assert partial["compared_bytes"] == "0" and not partial["traversal_complete"]
            loose = self.loose(c, "modified", "5", bare=True)
            expected.insert(1, direct(*loose, [], shared))
            assert len({d["recovered_reference_sha256"] for d in expected}) == 1
            names = [d["recovered_replay_path"] for d in expected]
            journals, counts, total = originals(roots)
            assert counts["observed_artifact_files"] == 6 and counts["unattributed_files"] == 1
            before = files(root)
            stores = (*inputs(*roots), "--retention")
            trial = self.invoke(*stores, *selected(*names), rehearsal=True)
            assert trial["recovered_replays"] == expected and trial["recovered_counts"] == counts
            assert trial["recovered_local_links"] == 3
            options = (*stores, "--acl-only", "--checkpoint", checkpoint)
            planned = self.invoke("--plan-to", target, *options, *selected(*names))
            assert planned["copy_plan_sha256"] == pin(plan)
            assert json.loads(plan.read_bytes())["prepared_replay_paths"] == names
            pinned = (*options, "--copy-plan-sha256", pin(plan))
            prepare = ("--prepare-to", target, *pinned)
            self.invoke(*prepare, "--replay", names[1], issue="copy_plan_options")
            paused = self.invoke(*prepare, "--copy-bytes", "17")
            assert paused["status"] == "copy_paused" and paused["copy_written_bytes"] == 17
            assert "recovered_replays" not in paused and not checkpoint.exists()
            stage, = self.work.glob(".knstore-recovery-*")
            part, = stage.rglob("*.knstorepart")
            assert part.parent.name == "image-captures" and part.read_bytes() == (a / names[0]).read_bytes()[:17]
            stopped = subprocess.run([sys.executable, "-B", "-I", "-c", EXIT, *self.client, *prepare],
                                     timeout=420, capture_output=True)
            assert stopped.returncode == 84 and not stopped.stdout and not stopped.stderr
            assert checkpoint.is_file() and not target.exists() and not part.exists()
            record = json.loads(checkpoint.read_bytes())
            assert record["prepared_replay_paths"] == names and record["schema"] == "kn.evidence_store_checkpoint.v2"
            receipt = self.invoke("--recover-prepared-to", target, *pinned)
            assert receipt["install_checkpoint_recovered"] and receipt["install_checkpoint_sha256"] == pin(checkpoint)
            assert receipt["recovered_journals"] == journals and receipt["recovery_copy_bytes"] == total
            assert receipt["recovered_replays"] == expected and receipt["recovered_counts"] == counts
            assert receipt["source_retention"] == trial["source_retention"] == record["source_retention"]
            history = receipt["recovered_retention"]
            protected = [*history["retention_classes"], history["retention_failure_ledgers"]]
            assert sum(v["retention_named_bytes"] for v in protected) == counts["unique_path_bytes"]
            for item in history["retention_roots"]:
                last = max((stage / "collections" / item["collection_id"] / "journal-segments").glob("*.knjseg"))
                assert item["head_sha256"] == pin(last)
                assert int(item["closure_last_write_filetime"]) == last.stat().st_mtime_ns // 100 + 116444736000000000
            assert files(root) == before
        assert not root.exists()
        resume = ("--resume-to", target, "--retention", "--checkpoint", checkpoint, "--checkpoint-sha256")
        self.invoke(*resume, "0" * 64, issue="checkpoint_digest_mismatch")
        result = self.invoke(*resume, pin(checkpoint))
        assert result["status"] == "installed" and not stage.exists() and result["recovered_replays"] == expected
        assert result["installed_snapshot_sha256"] == record["prepared_snapshot_sha256"]
        assert self.invoke(*resume, pin(checkpoint)) == dict(result, status="verified")
        verify = ("--verify-installed", target, "--retention", "--snapshot-sha256", result["installed_snapshot_sha256"])
        for selection in (names[:-1], names[::-1]):
            self.invoke(*verify, *selected(*selection), issue="installed_snapshot_mismatch")
        full = (*verify, *selected(*names))
        assert self.invoke(*full, "--page-size", "1")["recovered_replays"] == expected
        reference = target / "image-references" / (sha(blob) + ".knblob")
        assert reference.read_bytes() == blob
        for path in (target / names[1], reference):
            data = path.read_bytes()
            path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            before = files(target)
            self.invoke(*full, issue="*")
            assert files(target) == before
            path.write_bytes(data)
        assert self.invoke(*full)["recovered_retention"] == history
        print("[capture.prepared] two journals, bare peer, shared reference, interrupted copy, exit 84, "
              "source-free resume, ordered verification and changed bytes refused", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--previous-cli", "--producer", "--fixtures", "--images"):
        parser.add_argument(flag, type=Path, required=True)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="capture-", dir=options.fixtures) as folder:
        recovery = Recovery(options, Path(folder).resolve(strict=True))
        recovery.split()
        recovery.refused()
        recovery.prepared()
