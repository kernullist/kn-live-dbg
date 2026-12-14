"""Replay original typed IRP observations after Windows journal recovery, including source loss."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from irp_claim_oracle import validate as validate_claims


TOOLS = Path(__file__).resolve().parent
APP = TOOLS / "restore-evidence-store.py"
TRIAL = TOOLS / "rehearse-store-recovery.py"
BASE = runpy.run_path(str(TOOLS / "test-store-prepared.py"))
pin, tree, stop = [BASE[k] for k in ("pin", "files", "EXIT")]


def run(*args, code=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=1200)
    assert result.returncode == code, (result.returncode, result.stdout[-280:], result.stderr[-280:])
    return result.stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def packed(doc):
    return json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()


def exercise(args, work):
    native = (args.exe, "--offline", "!kmon")
    debug = ["--debugger", args.exe, "--debugger-sha256", pin(args.exe)]
    journal, loose, records = [work / name for name in ("closed", "second store", "private records")]
    journal.mkdir()
    loose.mkdir()
    run(*native, "init-store", records, "/json")
    trial = ["--private-workspace", records]
    stores = ["--store", journal, "--store", loose]
    blob, = args.irp_fixtures.glob("irp-reference-*.knblob")
    shutil.copyfile(blob, work / blob.name)
    raw = args.irp_fixtures / "case-1.knirp"
    wrapped = work / "recorded.knirp"
    run(args.publisher, "--publish-irp", raw, wrapped)
    paths = {}

    def put(root, key, source):
        name = f"irp-{key}-{pin(source)}.knirp"
        shutil.copyfile(source, root / name)
        paths[name] = source
        return name

    first = put(journal, 7, wrapped)
    run(args.producer, "--commit-published-irp", journal, "none", 4)
    repeated = put(loose, 8, raw)
    mismatch = put(loose, 9, args.irp_fixtures / "case-6.knirp")
    stopped = put(loose, 10, args.irp_fixtures / "case-10.knirp")
    again = put(loose, 11, wrapped)
    shutil.copyfile(blob, loose / blob.name)
    for folder in (journal, loose):
        (folder / "store.knstorelock").touch(exist_ok=True)
    order = [mismatch, first, repeated]
    explicit = [arg for name in order for arg in ("--replay", name)]
    selected, full = (["--irp-coverage", s] for s in ("selected", "all"))

    def invoke(*params, issue=None, rehearsal=False):
        tool = TRIAL if rehearsal else APP
        options = trial if rehearsal else []
        data = run(sys.executable, "-B", tool, *debug, *options, *params, code=int(issue is not None))
        assert str(work).replace("\\", "\\\\").encode() not in data
        result = json.loads(data)
        assert result["deletion_authorized"] is result["execution_observed"] is False
        if issue:
            assert result["status"] == "unavailable" and result["issue"] == issue, result.get("issue")
            assert not any(k.startswith(("recovered_", "recovery_", "copy_", "installed_")) for k in result)
        return result

    def audit(doc, names, mode):
        assert [r["recovered_replay_path"] for r in doc["recovered_replays"]] == names
        counts = doc["recovered_irp_coverage"]
        assert counts["recovered_irp_mode"] == mode and counts["recovered_irp_paths"] == len(paths)
        assert counts["recovered_irp_selected"] == len(names)
        assert counts["recovered_irp_unselected"] == len(paths) - len(names)
        assert counts["recovered_irp_references"] == 1 and counts["recovered_irp_reference_bytes"] == blob.stat().st_size
        assert counts["recovered_irp_unattributed"] == len(names) - int(first in names)
        assert counts["recovered_irp_recorded"] == sum(name in (first, again) for name in names)
        unique, totals, identities = {}, Counter(), set()
        for name, row in zip(names, doc["recovered_replays"], strict=True):
            source = paths[name]
            original = source.read_bytes()
            identities.add(original)
            capture = raw.read_bytes() if name in (first, again) else original
            # The older CLI reads original fixture paths independently of the installed tree.
            stdout = run(args.previous_cli, "--offline", "!kmon", "replay-irp", source, "/json")
            replay = json.loads(stdout)
            facts = json.loads(capture)
            validate_claims(capture, replay["claim_assessment"], replay=True)
            assert row["recovered_file_sha256"] == digest(original)
            assert row["recovered_irp_capture_sha256"] == digest(capture)
            assert row["recovered_replay_sha256"] == digest(stdout)
            assert row["recovered_irp_current_sha256"] == digest(packed(replay["claim_assessment"]))
            assert row["recovered_reference_sha256"] == pin(blob)
            assert row["recovered_capture_collections"] == (["7"] if name == first else [])
            assert row["recovered_reference_collections"] == []
            if name in (first, again):
                payload = json.loads(original)["payload"]
                assert row["recovered_publication_sha256"] == digest(packed(payload))
                assert row["recovered_irp_recorded_sha256"] == digest(packed(payload["recorded_claim"]))
            else:
                assert row["recovered_publication_sha256"] is row["recovered_irp_recorded_sha256"] is None
            q = facts["runtime_qualified"]
            n = len(facts["requests"])
            assert row["qualified_observation_reproduced"] is q and row["recovered_irp_unknown_outcomes"] == n
            assert all(req["outcome"] == "UnknownOutcome" for req in facts["requests"])
            values = Counter(qualified=int(q), unqualified=int(not q), incomplete=int(not facts["enumeration_complete"]),
                             incomplete_reads=int(not facts["readset_complete"]), cancelled_scans=int(facts["final_cancelled"]),
                             unknown_outcomes=n, qualified_requests=n if q else 0, inspected=int(facts["irps_inspected"]),
                             unstable=int(facts["unstable_observations"]),
                             claims_emitted=int(replay["claim_assessment"]["claims_emitted"]),
                             claims_omitted=int(replay["claim_assessment"]["claims_omitted"]))
            assert unique.setdefault(capture, values) == values
            totals.update(values)
        assert counts["recovered_irp_distinct_files"] == len(identities)
        assert counts["recovered_irp_distinct"] == len(unique)
        distinct = Counter()
        for value in unique.values():
            distinct.update(value)
        for key, values in (("path", totals), ("capture", distinct)):
            assert counts[f"recovered_irp_{key}_totals"] == {"recovered_irp_" + k: n for k, n in values.items()}

    target = work / "new private store"
    cp = records / "trial.knstorecheckpoint"
    plan = cp.with_suffix(".knstoreplan")
    control = ["--checkpoint", cp]
    pre = tree(work)
    invoke(*stores, *selected, rehearsal=True, issue="irp_selection_required")
    invoke(*stores, *full, "--replay", "irp-absent.knirp", rehearsal=True, issue="unsupported_replay_selection")
    assert tree(work) == pre
    current = invoke(*stores, *explicit, *selected, rehearsal=True)
    assert current["status"] == "replayed" and current["recovery_input_status"] == "partial"
    audit(current, order, "selected")
    assert "recovered_irp_coverage" not in invoke(*stores, *explicit, rehearsal=True)
    print("[irp.selection] path order, inner identity, missing local reference and original claims", flush=True)

    # A valid file inventory is not a successful replay. Give a loose
    # capture an internally inconsistent summary but the right file digest.
    invalid = work / "unreplayable.knirp"
    changed = json.loads(raw.read_bytes())
    assert changed["threads_visited"] != "0"
    changed["threads_visited"] = "0"
    invalid.write_bytes(packed(changed))
    bad = put(loose, 12, invalid)
    failed = json.loads(run(*native, "replay-irp", loose / bad, "/json", code=1))
    assert failed["summary_matched"] is False
    saved = tree(work)
    partial = invoke(*stores, *selected, "--replay", first, rehearsal=True)
    audit(partial, [first], "selected")
    assert partial["recovered_irp_coverage"]["recovered_irp_unselected"] == 5
    invoke(*stores, *full, rehearsal=True, issue="selected_replay_failed")
    invoke(*stores, *selected, "--replay", bad, rehearsal=True, issue="selected_replay_failed")
    assert tree(work) == saved
    assert digest(invalid.read_bytes()) == pin(loose / bad)
    (loose / bad).unlink()
    invalid.unlink()
    paths.pop(bad)
    assert tree(work) == pre
    print("[irp.gap] unselected inconsistent original counted, selected failure withheld all results", flush=True)

    # Check all supplied failure and cancellation outcomes against independent
    # native replay. Keep the later checkpoint exercise small.
    extras = []
    for k, source in enumerate(sorted(args.irp_fixtures.glob("case-*.knirp")), start=20):
        if source not in paths.values():
            extras.append(put(loose, k, source))
    broad = invoke(*stores, *full, rehearsal=True)
    audit(broad, sorted(paths), "all")
    totals = broad["recovered_irp_coverage"]["recovered_irp_capture_totals"]
    assert totals["recovered_irp_cancelled_scans"] and totals["recovered_irp_unstable"]
    print("[irp.all]", len(paths), "paths,", len(set(paths.values())), "file inputs,",
          totals["recovered_irp_unknown_outcomes"], "unknown outcomes", flush=True)
    for name in extras:
        assert pin(loose / name) == pin(paths.pop(name))
        (loose / name).unlink()
    assert tree(work) == pre

    # Expanding a single option must not bypass the normal combined limit.
    overflow = work / "too many"
    overflow.mkdir()
    for key in range(100, 229):
        shutil.copyfile(raw, overflow / f"irp-{key}-{pin(raw)}.knirp")
    invoke("--plan-to", target, *stores, "--store", overflow, *control, *full, issue="replay_selection_limit")
    assert not plan.exists() and not list(work.glob(".knstore-recovery-*"))
    print("[irp.bound] automatic selection refused above 128 before staging", flush=True)

    allowance = ["--max-routine-bytes", str(8 << 30)]
    planned = invoke("--plan-to", target, *control, *stores, *full, *explicit, *allowance)
    expected_order = order + sorted(paths.keys() - set(order))
    assert planned["status"] == "copy_planned" and "recovered_irp_coverage" not in planned
    assert planned["copy_plan_sha256"] == pin(plan)
    saved = json.loads(plan.read_bytes())
    assert saved["schema"] == "kn.evidence_store_copy_plan.v4" and saved["prepared_irp_coverage"] == "all"
    assert saved["prepared_replay_paths"] == expected_order
    options = [target, *control, *stores, "--copy-plan-sha256", pin(plan), *allowance]
    paused = invoke("--prepare-to", *options, *full, "--copy-bytes", 257)
    assert paused["status"] == "copy_paused" and "recovered_irp_coverage" not in paused
    prefix = tree(work)
    for mode in ([], selected):
        invoke("--prepare-to", *options, *mode, issue="copy_plan_mismatch")
    view = invoke("--inspect-copy-to", *options, *full)
    assert view["copy_reused_bytes"] == 257 and "recovered_irp_coverage" not in view
    assert prefix == tree(work)

    run(sys.executable, "-B", "-I", "-c", stop, APP, *debug, "--prepare-to", *options, *full, code=84)
    assert not target.exists() and cp.is_file()
    assert json.loads(cp.read_bytes())["schema"] == "kn.evidence_store_checkpoint.v4"
    ready = invoke("--recover-prepared-to", *options, *full)
    assert ready["install_checkpoint_recovered"] and ready["install_checkpoint_sha256"] == pin(cp)
    audit(ready, expected_order, "all")
    print("[irp.plan] partial results withheld, 257 bytes, order bound, exit 84 and lost reply", flush=True)
    # Only move the disposable inputs, retaining a separately saved truth set.
    journal.rename(work / "offline one")
    loose.rename(work / "offline two")
    resume = ["--resume-to", target, *control, "--checkpoint-sha256", pin(cp), *allowance]
    prepared = tree(work)
    for mode in ([], selected):
        invoke(*resume, *mode, issue="checkpoint_binding_mismatch")
    assert prepared == tree(work)
    installed = invoke(*resume, *full)
    assert installed["status"] == "installed" and installed["installed_efs"] and installed["recovery_budget_verified"]
    assert installed["recovered_irp_coverage"] == ready["recovered_irp_coverage"]
    assert installed["recovered_replays"] == ready["recovered_replays"]
    assert invoke(*resume, *full) == dict(installed, status="verified")
    verify = ["--verify-installed", target, "--snapshot-sha256", installed["installed_snapshot_sha256"], *allowance]
    before = tree(work)
    same_names = [arg for name in expected_order for arg in ("--replay", name)]
    invoke(*verify, *same_names, *selected, issue="installed_snapshot_mismatch")
    invoke(*verify, *full, issue="installed_snapshot_mismatch")
    checked = invoke(*verify, *explicit, *full)
    assert checked["recovered_replays"] == ready["recovered_replays"] and tree(work) == before
    print("[irp.resume] EFS, sources offline, same paths changed mode and changed order refused", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--exe", "--previous-cli", "--publisher", "--producer", "--irp-fixtures", "--fixtures"):
        parser.add_argument(option, type=Path, required=True)
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=options.fixtures, prefix="irp-recovery-") as folder:
        exercise(options, Path(folder).resolve(strict=True))
