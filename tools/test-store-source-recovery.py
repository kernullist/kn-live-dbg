"""Recover owned Windows source reports with their recorded attempts and original claims."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
CAPTURES = runpy.run_path(str(TOOLS / "test-store-capture-recovery.py"))
EXIT, files, originals, pin, put, sha, encode, query, native, inputs, selected = [
    CAPTURES[k] for k in ("EXIT", "files", "originals", "pin", "put", "sha", "encode", "query", "native", "inputs", "selected")]
AUDIT = runpy.run_path(str(TOOLS / "validate-public-content.py"))["inspect"]


def receipt(previous, folder, name, key, owners, *, committed=True):
    """Use the separate, pre-journal originals and a prior reader as the oracle."""
    path = folder / (name + ".json")
    data = json.loads(path.read_bytes())
    companion = []
    if name == "normal":
        companion.append(next((folder / "image-captures").glob("*.kncapture")))
    if name == "second":
        companion.append(folder / name)
    replay = native(previous, "replay-image-source", path, pin(path), *companion)
    result = json.loads(replay)
    assert result["source_initialization"] == data["source_initialization"]
    assert result["original_claim_matched"] == bool(companion) and result["capture_status"] == data["status"]
    source = f"image-captures/source-{key}-{pin(path)}.knsource"
    row = dict(recovered_replay_path=source, recovered_file_sha256=pin(path),
               recovered_replay_schema="kn.image_source_replay.v1", recovered_replay_sha256=sha(replay),
               recovered_journal_member=committed, recovered_claim_status="not_recorded",
               recovered_capture_status=data["status"], recovered_source_status=data["source_initialization"]["status"],
               recovered_source_open_status=data["open_status"], recovered_original_claim_matched=bool(companion),
               recovered_source_collections=[key] if committed else [], recovered_source_ledger_sha256=None,
               recovered_claim_file_sha256=None, recovered_claim_replay_sha256=None, recovered_recipe_sha256=None,
               recovered_reference_sha256=None, recovered_publication_sha256=None, recovered_assessment_sha256=None,
               recovered_capture_collections=[], recovered_reference_collections=[])
    if companion:
        original = companion[0] if name == "normal" else companion[0] / "recipe.knverify"
        raw = original.read_bytes()
        body = json.loads(raw)["payload"]
        recipe = body["recipe"]["payload"]
        assert recipe["read_set"]["operation_id"] == data["operation_id"] and recipe["recorded_result"] == data["result"]
        assert sha(encode(recipe)) == data["recipe_sha256"]
        ref = folder / "image-references" / (data["reference_sha256"] + ".knblob")
        assert pin(ref) == data["reference_sha256"]
        report = native(previous, "replay-image", companion[0])
        assert json.loads(report)["claim_assessment"] == body["recorded_claim"]
        row.update(recovered_claim_status="reproduced", recovered_claim_file_sha256=sha(raw),
                   recovered_claim_replay_sha256=sha(report), recovered_recipe_sha256=sha(encode(recipe)),
                   recovered_reference_sha256=pin(ref), recovered_publication_sha256=sha(encode(body)),
                   recovered_assessment_sha256=sha(encode(body["recorded_claim"])),
                   recovered_capture_collections=[key] if committed else [], recovered_reference_collections=owners)
    return path, companion, row


def publish(exe, previous, folder, name, store, key, owners):
    path, companion, expected = receipt(previous, folder, name, key, owners)
    result = query(exe, "journal-image-source", path, pin(path), store, key, *companion)
    assert result["closed"] and result["report_path"] == expected["recovered_replay_path"]
    ledger = store / f"image-captures/session-{key}.knsourceledger"
    summary = json.loads(ledger.read_bytes())
    assert summary["archived_attempts"] == "1" and int(summary["archived_claims"]) == len(companion)
    assert summary["report_sha256"] == pin(path) and summary["capture_status"] == expected["recovered_capture_status"]
    assert summary["source_status"] == expected["recovered_source_status"]
    expected["recovered_source_ledger_sha256"] = pin(ledger)
    return expected


class Recovery(CAPTURES["Recovery"]):
    def check(self, row, expected, counts):
        assert row["recovered_replays"] == expected and row["recovered_source_coverage"] == counts
        saved = encode(row)
        assert not any(s in saved for s in (b"requested_pid", b"source_initialization", b"source_id",
                                             b"operation_id", b"handle_actions", b"primary_image_file", b"target_id"))
        assert "private-evidence-bundle" in {r["rule"] for r in AUDIT("copy.txt", saved)}

    def split(self, original):
        target = self.work / "standalone"
        with tempfile.TemporaryDirectory(dir=self.work) as tmp:
            left, right = [self.initialize(Path(tmp) / k) for k in ("reports", "peer")]
            report, companion, loose = receipt(self.args.previous_cli, original, "normal", "70", ["8"], committed=False)
            # Only the peer has the matching reference. It also owns a
            # different acquisition with the same target and reference.
            publish(self.exe, self.args.previous_cli, original, "second", right, "8", ["8"])
            name = loose["recovered_replay_path"]
            claim = f"image-captures/case-70-{pin(report)}.kncapture"
            put(left, name, report.read_bytes())
            put(left, claim, companion[0].read_bytes())
            options = inputs(left, right)
            request = (*options, *selected(name))
            expected = dict(recovered_source_paths=2, recovered_source_selected=1, recovered_source_unselected=1,
                            recovered_source_distinct=1, recovered_source_outcomes=dict(recorded=1, interrupted=0, failed=0),
                            recovered_distinct_outcomes=dict(recorded=1, interrupted=0, failed=0),
                            recovered_source_unattributed=1, recovered_archived_attempts=0, recovered_archived_claims=0)
            before = files(Path(tmp))
            trial = self.invoke(*request, rehearsal=True)
            self.check(trial, [loose], expected)
            assert trial["recovery_input_status"] == "partial"
            self.invoke(*request, *selected(name), rehearsal=True, issue="replay_selection_limit")
            for bad in (name.upper(), "../" + name):
                self.invoke(*options, *selected(bad), rehearsal=True, issue="unsupported_replay_selection")
            result = self.invoke("--install-to", target, "--acl-only", *request)
            self.check(result, [loose], expected)
            assert before == files(Path(tmp))
            # A second collection captured the same bytes, but the operation differs.
            (left / claim).write_bytes((original / "second/recipe.knverify").read_bytes())
            changed = files(Path(tmp))
            self.invoke(*request, rehearsal=True, issue="*")
            assert files(Path(tmp)) == changed
        verify = ("--verify-installed", target, "--snapshot-sha256", result["installed_snapshot_sha256"])
        self.check(self.invoke(*verify, *selected(name)), [loose], expected)
        self.invoke(*verify, issue="installed_snapshot_mismatch")
        print("[source.split] loose report and claim, remote reference with separate owner, operation mismatch refused",
              flush=True)

    def prepare(self, original, source):
        roots = a, b, c = [self.initialize(source / folder) for folder in ("one", "two", "three")]
        # Two identical report files with distinct owners count twice as
        # archived attempts and once as distinct content.
        owners = ["2", "3", "10"]
        specs = [(a, "denied", "4"), (a, "normal", "10"), (c, "missing-reference", "5"),
                 (b, "normal", "2"), (c, "wrong-generation", "17"), (b, "denied", "12"), (b, "second", "3")]
        rows = [publish(self.exe, self.args.previous_cli, original, name, folder, key, owners)
                for folder, name, key in specs]
        publish(self.exe, self.args.previous_cli, original, "missing-process", c, "18", owners)
        assert rows[0]["recovered_source_status"] == "open_failed" and rows[0]["recovered_source_open_status"] == 5
        assert rows[2]["recovered_source_status"] == "ready" and rows[2]["recovered_capture_status"] == "failed"
        assert rows[4]["recovered_source_status"] == "target_generation_mismatch"
        assert rows[1]["recovered_file_sha256"] == rows[3]["recovered_file_sha256"] != rows[6]["recovered_file_sha256"]
        expected = dict(recovered_source_paths=8, recovered_source_selected=7, recovered_source_unselected=1,
                        recovered_source_distinct=5, recovered_source_outcomes=dict(recorded=3, interrupted=0, failed=4),
                        recovered_distinct_outcomes=dict(recorded=2, interrupted=0, failed=3),
                        recovered_source_unattributed=0, recovered_archived_attempts=7, recovered_archived_claims=3)
        names = [r["recovered_replay_path"] for r in rows]
        self.records = self.initialize(self.work / "private EFS", encrypted=True)
        checkpoint = self.records / "source.knstorecheckpoint"
        plan = checkpoint.with_suffix(".knstoreplan")
        target = self.work / "installed EFS"
        journals, counts, total = originals(roots)
        saved = files(source)
        stores = (*inputs(*roots), "--retention")
        trial = self.invoke(*stores, *selected(*names), rehearsal=True)
        self.check(trial, rows, expected)
        assert trial["recovered_counts"] == counts and trial["recovered_journals"] == journals
        history = trial["recovered_retention"]
        priorities = {r["collection_id"]: r["retention_priority"] for r in history["retention_roots"]}
        assert priorities == {"2": "first_observation", "3": "first_observation", "10": "routine_only",
                              "4": "observation_gap", "5": "observation_gap", "12": "routine_only",
                              "17": "observation_gap", "18": "observation_gap"}
        ledgers = list(source.glob("*/image-captures/*.knsourceledger"))
        assert len(ledgers) == history["retention_failure_ledgers"]["retention_paths"] == 8
        assert sum(p.stat().st_size for p in ledgers) == history["retention_failure_ledgers"]["retention_named_bytes"]
        # None of the input stores has two copies of the same report.
        # Merging reclassifies 10 and 12, but the PE still has a first owner.
        claim, = (original / "image-captures").glob("*.kncapture")
        amount = sum(p.stat().st_size for p in (claim, original / "normal.json", original / "denied.json"))
        assert all(not row["retention_named_bytes"] for src in trial["source_retention"]
                   for row in src["retention_classes"] if row["retention_priority"] == "routine_only")
        self.invoke(*stores, "--max-routine-bytes", str(amount - 1), rehearsal=True,
                    issue="recovery_routine_budget_exceeded")
        bounded = self.invoke(*stores, "--max-routine-bytes", str(amount), rehearsal=True)
        assert bounded["recovery_budget_verified"] and bounded["recovery_routine_bytes"] == amount
        assert bounded["recovery_pool_routine_bytes"] == amount and bounded["recovery_budget_stores"] == []
        print("[source.budget] zero routine bytes at each source, merged reports and claim", amount, flush=True)
        options = (*stores, "--checkpoint", checkpoint)
        planned = self.invoke("--plan-to", target, *options, *selected(*names))
        assert planned["copy_plan_sha256"] == pin(plan) and json.loads(plan.read_bytes())["prepared_replay_paths"] == names
        pinned = (*options, "--copy-plan-sha256", pin(plan))
        prepare = ("--prepare-to", target, *pinned)
        cut = self.invoke(*prepare, "--copy-bytes", 257)
        assert cut["status"] == "copy_paused" and cut["copy_written_bytes"] == 257
        assert not checkpoint.exists() and not any(k.startswith("recovered_") for k in cut)
        child = subprocess.run([sys.executable, "-B", "-I", "-c", EXIT, *self.client, *prepare],
                               capture_output=True, timeout=540)
        assert child.returncode == 84 and not child.stdout and not child.stderr
        assert checkpoint.exists() and not target.exists()
        prepared = self.invoke("--recover-prepared-to", target, *pinned)
        assert prepared["install_checkpoint_recovered"] and prepared["install_checkpoint_sha256"] == pin(checkpoint)
        self.check(prepared, rows, expected)
        assert prepared["recovery_copy_bytes"] == total and prepared["recovered_counts"] == counts
        assert files(source) == saved
        print("[source.prepare] 8 journals, 7 selected paths, 5 different reports, 257 bytes then exit 84, "
              "lost reply recovered", flush=True)
        return target, checkpoint, names, rows, expected

    def finish(self, target, checkpoint, names, rows, expected):
        resume = ("--resume-to", target, "--retention", "--checkpoint", checkpoint, "--checkpoint-sha256", pin(checkpoint))
        installed = self.invoke(*resume)
        self.check(installed, rows, expected)
        assert installed["installed_efs"] and installed["status"] == "installed"
        assert self.invoke(*resume) == dict(installed, status="verified")
        verify = ("--verify-installed", target, "--retention", "--snapshot-sha256", installed["installed_snapshot_sha256"])
        for changed in (names[1:], names[::-1]):
            self.invoke(*verify, *selected(*changed), issue="installed_snapshot_mismatch")
        full = (*verify, *selected(*names))
        self.check(self.invoke(*full, "--page-size", 3), rows, expected)
        for path in [target / names[0], target / names[1], next(target.glob("image-captures/case-10-*.kncapture")),
                     next(target.glob("image-references/*.knblob")), target / "image-captures/session-4.knsourceledger"]:
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            altered = files(target)
            self.invoke(*full, issue="*")
            assert files(target) == altered
            path.write_bytes(raw)
        self.check(self.invoke(*full), rows, expected)
        print("[source.install] sources removed, EFS retry, ordered verification, changed reports, ledger, claim and PE refused")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("--exe", "--previous-cli", "--fixtures"):
        parser.add_argument(arg, required=True, type=Path)
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    with tempfile.TemporaryDirectory(dir=options.fixtures, prefix="source-recovery-") as directory:
        recovery = Recovery(options, Path(directory).resolve())
        with tempfile.TemporaryDirectory(dir=directory) as folder:
            root = Path(folder).resolve()
            original = root / "owned"
            # The observer must launch the actual interpreter, not a venv
            # redirector whose process ID differs from the fixture's PID.
            subprocess.run([sys._base_executable, "-B", TOOLS / "test-image-source-receipts.py", "--exe", options.exe,
                            "--root", original], timeout=420, check=True)
            recovery.split(original)
            prepared = recovery.prepare(original, root)
        assert not root.exists()
        recovery.finish(*prepared)
