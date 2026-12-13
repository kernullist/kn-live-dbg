"""Check recovery against source segments and independent native replay stdout on disposable stores."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import queue
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
from unittest.mock import patch

TOOL = Path(__file__).with_name("rehearse-store-recovery.py").resolve()
GAPS = runpy.run_path(str(TOOL.with_name("test-store-gaps.py")))
encoded, put, run, sha, snapshot = [GAPS[k] for k in ("encoded", "put", "run", "sha", "snapshot")]


def pin(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def originals(roots):
    # Count only original session and segment records and the explicitly
    # assembled fixture files. Include duplicate owners once per collection.
    names, histories, records, transactions = {}, {}, {}, []
    for number, root in enumerate(roots):
        for path in root.rglob("*"):
            name = path.relative_to(root).as_posix()
            if not path.is_file() or name in ("store.knstorelock", "store.knprivacy") or name.startswith("collections/"):
                continue
            data = path.read_bytes()
            assert names.setdefault(name, data) == data
        for file in root.glob("collections/*/session.knsession"):
            key = file.parent.name
            segments = sorted((file.parent / "journal-segments").glob("*.knjseg"))
            sequence = [file.read_bytes(), *(p.read_bytes() for p in segments)]
            assert records.setdefault(key, sequence) == sequence
            if key not in histories:
                for before, after in zip(sequence, sequence[1:]):
                    body = json.loads(after)["payload"]
                    assert body["previous_sha256"] == sha(before)
                    transactions.append((key, body["transaction"]["members"]))
                histories[key] = dict(recovered_collection_id=key, recovered_from_stores=[], session_sha256=sha(sequence[0]),
                                      head_sha256=sha(sequence[-1]), recovered_index_entries=len(sequence))
            histories[key]["recovered_from_stores"].append(number)
    owners, refs = set(), Counter()
    for key, members in transactions:
        for member in members:
            path = member["path"]
            assert member["sha256"] == sha(names[path]) and int(member["bytes"]) == len(names[path])
            owners.add((key, path))
            refs[path] += 1
    stats = dict(member_references=sum(refs.values()), committed_segments=len(transactions),
                 collection_path_references=len(owners), logical_reference_bytes=sum(len(names[p]) * n for p, n in refs.items()),
                 collection_path_bytes=sum(len(names[p]) for _, p in owners), unique_path_bytes=sum(len(names[p]) for p in refs),
                 unique_content_bytes=sum(map(len, {names[p] for p in refs})), unattributed_files=len(names) - len(refs),
                 observed_artifact_files=len(names), recovered_named_bytes=sum(map(len, names.values())))
    copied = sum(map(len, names.values())) + sum(len(r) for journal in records.values() for r in journal)
    return [histories[k] for k in sorted(histories)], stats, copied


def exercise(args, work):
    producer, exe = args.producer, args.exe
    image = args.image_fixtures / "sweep_clean"
    positive = args.irp_fixtures / "positive.knirp"
    fingerprint = pin(exe)
    native = (exe, "--offline", "!kmon")
    workspace = work / "private workspace"
    assert json.loads(run(*native, "init-store", workspace, "/acl-only", "/json"))["status"] == "ready"
    fresh = snapshot(workspace)

    def command(stores, *more, workspace=workspace, digest=fingerprint):
        flags = [arg for r in stores for arg in ("--store", r)]
        return [sys.executable, "-B", TOOL, "--debugger", exe, "--debugger-sha256", digest,
                "--private-workspace", workspace, *flags, *more]

    def check(stores, *more, issue=None, **options):
        before = [snapshot(root) for root in stores]
        output = run(*command(stores, *more, **options), code=int(issue is not None))
        doc = json.loads(output)
        assert doc["schema"] == "kn.evidence_store_recovery.v1"
        assert all(doc[k] is False for k in ("deletion_authorized", "collector_authenticated",
                                             "power_loss_durability_established", "execution_observed"))
        assert all(str(root).replace("\\", "\\\\").encode() not in output for root in [workspace, *stores])
        assert [snapshot(root) for root in stores] == before and snapshot(workspace) == fresh
        assert not list(workspace.glob(".knstore-recovery-*"))
        if issue is not None:
            assert doc["status"] == "unavailable" and doc["issue"] == issue, doc.get("issue")
            assert not any(k.startswith("recovered_") for k in doc)
        else:
            journals, stats, total = originals(stores)
            assert doc["recovered_journals"] == journals and doc["recovered_counts"] == stats
            assert doc["recovery_copy_bytes"] == total and doc["debugger_sha256"] == fingerprint
        return doc

    first, second, irps, mirror = roots = [work / k for k in ("one", "two", "three", "four")]
    for root, key in ((first, "8"), (second, "9"), (mirror, "8")):
        run(producer, "--produce-collection", root, key)
    irp = put(irps, f"irp-7-{pin(positive)}.knirp", positive.read_bytes())
    for blob in args.irp_fixtures.glob("irp-reference-*.knblob"):
        put(irps, blob.name, blob.read_bytes())
    run(producer, "--commit-published-irp", irps, "-", "2")

    # The sweep, its slices and the image reference live in different
    # stores. The ordinary journal index in the first store is stale.
    sweep = "image-sweeps/sweep-7-1.knsweep"
    recipe = "image-reads/reads-7-1.knslice"
    put(first, sweep, (image / sweep).read_bytes())
    for ordinal in (1, 2):
        for suffix in ("knreads", "knslice"):
            path = f"image-reads/reads-7-{ordinal}.{suffix}"
            put(second, path, (image / path).read_bytes())
    references = list((image / "image-references").glob("*.knblob"))
    assert len(references) == 1
    reference = put(mirror, "image-references/" + references[0].name, references[0].read_bytes())
    head = next(first.glob("collections/8/indexes/heads/*.knjindex"))
    head.write_bytes(b"stale derived index")
    run(*native, "journal", first / "collections/8", "/index", "/json", code=1)
    run(*native, "replay-image", first / sweep, "/json", code=1)
    run(*native, "replay-image", second / recipe, "/json", code=1)
    expected = [run(*native, "replay-image", image / name, "/json") for name in (sweep, recipe)]
    expected.append(run(*native, "replay-irp", positive, "/json"))
    options = ("--replay", sweep, "--replay", recipe, "--replay", irp)
    report = check(roots, *options)
    assert report["status"] == "replayed" and report["recovery_input_status"] == "partial"
    # Seven links for each of the two unique image journals, one IRP
    # reference, five dependencies from the sweep and four from its inputs.
    assert report["recovered_local_links"] == 24
    assert report["recovered_journals"][1]["recovered_from_stores"] == [0, 3]
    replies = report["recovered_replays"]
    assert [r["recovered_replay_sha256"] for r in replies] == [sha(data) for data in expected]
    assert [r["recovered_journal_member"] for r in replies] == [False, False, True]
    assert replies[0]["recovered_sweep_complete"] and replies[2]["qualified_observation_reproduced"]
    assert [r["recovered_claim_status"] for r in replies] == [json.loads(s)["original_claim_replay"]["status"] for s in expected]
    assert check(roots, *options, "--page-size", "2") == report
    assert check([first, mirror, second])["status"] == "journals_recovered"
    assert head.read_bytes() == b"stale derived index"

    bad_history, empty = work / "different", work / "empty"
    run(producer, "--produce-irp", bad_history, "8", "-")
    empty.mkdir()
    run(*native, "store", empty)
    # Both inputs use ID 8 and agree at every shared physical path.
    result = json.loads(run(*native, "store", bad_history, "/compare", mirror, "/paths"))
    assert result["status"] == "verified"
    check([bad_history, mirror], issue="collection_history_conflict")
    check([empty, mirror], "--replay", "../input.knirp", issue="unsupported_replay_selection")
    check([empty, mirror], "--replay", "image-reads/reads-8-1.knslice", issue="selected_replay_failed")
    check(roots, issue="debugger_pin_mismatch", digest="0" * 64)
    check([empty, mirror], issue="overlapping_roots", workspace=empty)
    check([empty, empty], issue="overlapping_roots")
    check([empty, mirror], issue="privacy_unavailable", workspace=first)
    check([empty, mirror], "--page-size", "0", issue="store_or_page_limit")
    check([empty, mirror], "--replay", recipe, "--replay", recipe, issue="replay_selection_limit")
    other = work / "other empty"
    other.mkdir()
    run(*native, "store", other)
    check([empty, other], issue="no_closed_journal")
    incomplete = work / "unfinished"
    run(producer, "--produce-collection", incomplete, "11")
    (incomplete / "collections/11/journal-segments/00000000000000000004.knjseg").unlink()
    check([incomplete, empty], issue="store_unavailable")
    check([first, second], issue="path_inputs_unresolved")
    extra = put(first, recipe, (second / recipe).read_bytes() + b"\n")
    check(roots, issue="multiple_file_variants")
    (first / extra).unlink()
    pending = mirror / "collections/8/journal-segments/00000000000000000005.knjseg.pending-test"
    pending.write_bytes(b"not committed")
    check([empty, mirror], issue="collection_not_final")
    pending.unlink()
    broken = put(first, "image-sweeps/wrong.knsweep", (first / sweep).read_bytes())
    check(roots, issue="store_unavailable")
    (first / broken).unlink()

    # Do not write a result or even a help message to a redirected file
    # which may be an input via an unrelated name.
    for stream in ("stdout", "stderr"):
        with head.open("ab") as sink:
            run_args = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            run_args[stream] = sink
            assert subprocess.run(command(roots), timeout=30, **run_args).returncode == 2
        assert head.read_bytes() == b"stale derived index"

    # Observe the real native lease, then interrupt it and rerun.
    original_files = [snapshot(root) for root in roots]
    with subprocess.Popen([producer, "--hold-scan", first, "/compare", mirror, "/paths"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        marker = queue.Queue()
        thread = threading.Thread(target=lambda: marker.put(child.stdout.readline()), daemon=True)
        thread.start()
        try:
            assert marker.get(timeout=60).strip() == b"[journal.stage] store_comparison_held"
            thread.join(timeout=10)
            blocked = json.loads(run(*command(roots), code=1))
            assert blocked["status"] == "unavailable" and blocked["issue"] == "store_unavailable"
            assert not any(k.startswith("recovered_") for k in blocked)
            assert snapshot(workspace) == fresh and not list(workspace.glob(".knstore-recovery-*"))
            assert child.poll() is None
            out, errors = child.communicate(b"interrupt\n", timeout=30)
            assert child.returncode == 91 and not out and not errors
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=30)
            thread.join(timeout=10)
    assert [snapshot(root) for root in roots] == original_files
    assert check(roots, *options) == report

    # At the copy boundary exercise drift, interruption and a damaged
    # derived head before the second real native reader opens it.
    mod = runpy.run_path(str(TOOL))
    options_in_process = argparse.Namespace(debugger=exe, debugger_sha256=fingerprint, private_workspace=workspace, retention=False,
                                            store=[empty, mirror], page_size=4096, replay=[])
    restore, reader = mod["Restore"], mod["Reader"]
    normal_copy, normal_query = restore.copy, reader.query
    state = {}

    def interrupt(self, *params):
        normal_copy(self, *params)
        state["scratch"] = self.root
        raise OSError("controlled interruption")

    def damage(self, *params, **kw):
        reply = normal_query(self, *params, **kw)
        if params[0] == "journal" and reply["index_created"] != "0":
            derived = next(params[1].glob("indexes/heads/*.knjindex"))
            state["scratch"] = params[1].parent.parent
            derived.write_bytes(b"fixture change")
        return reply

    def change(self, *params, **kw):
        reply = normal_query(self, *params, **kw)
        if params[0] == "journal" and reply["index_reused"] != "0":
            put(empty, reference, (mirror / reference).read_bytes())
        return reply

    for cls, method, action, issue in ((restore, "copy", interrupt, "controlled interruption"),
                                       (reader, "query", damage, "journal_unavailable"),
                                       (reader, "query", change, "source_changed")):
        state.clear()
        with patch.object(cls, method, action):
            try:
                mod["recover"](options_in_process)
            except (OSError, ValueError) as exc:
                assert str(exc) == issue, exc
            else:
                raise AssertionError(issue)
        assert snapshot(workspace) == fresh and not list(workspace.glob(".knstore-recovery-*"))
        if action == change:
            (empty / reference).unlink()
        else:
            assert not state["scratch"].exists()
    assert check(roots, *options) == report

    impact = json.loads(run(*native, "store", mirror, "/impact", "8"))
    policy = work / "retirement"
    policy.write_bytes(encoded(dict(schema="kn.evidence_retirement_policy.v1", collection_id="8",
                                    session_sha256=impact["session_sha256"], head_sha256=impact["head_sha256"],
                                    reason="Synthetic recovery review", minimum_age_seconds="0", exclusive_byte_limit="134217728")))
    assert json.loads(run(producer, "--retire-collection", mirror, policy, "apply"))["status"] == "retired"
    check(roots, issue="inactive_or_open_collection")
    assert fingerprint == pin(exe)
    print("[store.recovery] stores=4 journals=3 replays=3 links=%d files=%d segments=%d references=%d" %
          (report["recovered_local_links"], report["recovered_counts"]["observed_artifact_files"],
           report["recovered_counts"]["committed_segments"], report["recovered_counts"]["member_references"]))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("--exe", "--producer", "--fixtures", "--irp-fixtures", "--image-fixtures"):
        parser.add_argument(flag, type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the recovery oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="recovery-", dir=args.fixtures) as folder:
        exercise(args, Path(folder))
