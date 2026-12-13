"""Exercise peer retention with private, disposable stopped stores only."""
import argparse
import json
import os
from pathlib import Path
import queue
import runpy
import subprocess
import sys
import tempfile
import threading
import time

fixtures = runpy.run_path(str(Path(__file__).with_name("test-store-gaps.py")))
encoded, sha, run, snapshot, put, approvals = [fixtures[k] for k in ("encoded", "sha", "run", "snapshot", "put", "approvals")]
helper = Path(__file__).with_name("new-evidence-gc-policy.py")


def peers(roots, flag="/peer"):
    return [arg for root in roots for arg in (flag, root)]


def exercise(args, work):
    producer = args.producer or args.exe
    consumer = [args.exe, "--offline", "!kmon"] if args.producer else []

    def command(action, target, policy, operation="-", *options):
        assert target.resolve().parent == work and target.is_dir()
        if consumer:
            apply = [] if operation == "-" else ["/apply", *([operation] if action == "gc" else [])]
            return [*consumer, action, target, policy, *options, *apply, "/json"]
        return [args.exe, "--" + action, target, policy, operation, *options, "/json"]

    def inspect(target, *options, code=0):
        prefix = [*consumer, "store"] if consumer else [args.exe, "--store"]
        return json.loads(run(*prefix, target, *options, "/json", code=code))

    def gc(roots, policy, state, operation="-", *options, issue=None):
        before = [snapshot(r) for r in roots]
        ok = state in ("planned", "completed")
        report = json.loads(run(*command("gc", roots[0], policy, operation, *peers(roots[1:]), *options), code=int(not ok)))
        assert report["status"] == state and (issue is None or report["issue"] == issue), (report["status"], report["issue"])
        assert report["schema"] == "kn.evidence_gc_result.v1" and report["deletion_authority_after_return"] is False
        assert report["policy_sha256"] == sha(policy.read_bytes())
        if state != "completed":
            assert report["deleted_this_call"] == "0" and before[0] == snapshot(roots[0])
        assert before[1:] == [snapshot(r) for r in roots[1:]]
        return report

    def prepare(roots, label, selection, *, guard=True):
        inventory, report, policy = [work / (label + suffix) for suffix in (".inventory", ".comparison", ".policy")]
        inventory.write_bytes(encoded(inspect(roots[0], "/artifacts")))
        compare = inspect(roots[0], *peers(roots[1:], "/compare"), "/limit", "1")
        report.write_bytes(encoded(compare))
        make = [sys.executable, helper, "--inventory", inventory, "--reason", "Synthetic peer check", "--minimum-age-seconds", "0",
                *selection, *(["--guard-stores", report] if guard else [])]
        run(*make, "--output", policy)
        document = json.loads(policy.read_bytes())
        assert encoded(document) == policy.read_bytes()
        if guard:
            ids = [dict(directory_sha256=s["directory_sha256"]) for s in compare["comparison_sources"]]
            assert document == dict(schema="kn.evidence_gc_policy.v3", policy="kn.gc_preserve_peer_inputs.v1",
                                    guarded_stores=ids, selection=document["selection"])
        return policy, compare, make

    def holds(roots, policy, protected, operation="-"):
        result = gc(roots, policy, "denied", operation, issue="gc_selection_not_eligible")
        for entry in result["entries"]:
            if entry["artifact"]["path"] in protected:
                assert entry["issue"] == "gc_peer_input_protected" and entry["state"] == "denied", entry
            else:
                assert entry["state"] == "eligible", entry
        assert protected == {e["artifact"]["path"] for e in result["entries"] if e["issue"]}
        return result

    base, target, first, second, third = [work / name for name in ("seed", "local", "first peer", "second", "third")]
    run(producer, "--produce-collection", base, "7")
    run(producer, "--produce-irp", base, "9", "-")
    roots = [target, first, second, third]
    for folder in roots:
        folder.mkdir()
    ref = next((base / "image-references").iterdir()).relative_to(base).as_posix()
    blob = next(base.glob("irp-reference-*.knblob")).name
    capture = next(base.glob("*.knirp")).name
    raw = (base / ref).read_bytes()
    assert raw == (base / blob).read_bytes() and len(raw) == 5
    sweep, read, recipe = "image-sweeps/sweep-7-1.knsweep", "image-reads/reads-7-1.knreads", "image-reads/reads-7-1.knslice"
    other = "image-reads/reads-7-2.knreads"
    for name in (ref, blob):
        put(target, name, raw)
    put(third, ref, raw)
    select = ["--path", ref, "--path", blob]
    local = prepare(roots, "local-only", select, guard=False)[0]
    policy, comparison, make = prepare(roots, "guarded", select)
    assert json.loads(policy.read_bytes())["selection"] == json.loads(local.read_bytes())
    assert "gc_peer_inventories" not in gc([target], local, "planned")
    planned = gc(roots, policy, "planned")
    scan = inspect(target, "/scan-catalog")["scan_receipt"]
    files = inspect(target, "/scan-files")["file_receipt"]
    gc(roots, policy, "planned", "-", "/scan-receipt", scan, "/file-receipt", files)
    assert len(planned["gc_peer_inventories"]) == 3
    assert not (target / "retention").exists()

    # Missing arguments, duplicate/changed identities, and unguarded policies
    # supplied with peers cannot fall back to local collection.
    gc(roots[:-1], policy, "denied", "1", issue="gc_peer_set_mismatch")
    gc(roots, local, "denied", "1", issue="gc_peer_set_mismatch")
    gc([target, second, first, third], policy, "denied", "1", issue="gc_peer_identity_mismatch")
    gc([target, first, first, third], policy, "denied", "1", issue="gc_peer_inventory_unavailable")
    gc([target, first, second, work / "missing"], policy, "denied", "1", issue="gc_peer_inventory_unavailable")
    assert not (work / "missing").exists()
    clone = work / "clone"
    clone.mkdir()
    for name in (ref, blob):
        put(clone, name, raw)
    inspect(clone)
    gc([clone, *roots[1:]], policy, "denied", "1", issue="gc_target_identity_mismatch")
    gc([target, first, second, clone], policy, "denied", "1", issue="gc_peer_identity_mismatch")
    changed, _, _ = prepare([target, base], "peer-journal", select)
    (base / ref).unlink()
    gc([target, base], changed, "denied", "1", issue="gc_peer_inventory_unavailable")
    put(base, ref, raw)
    gc([target, base], changed, "planned")
    for invalid in (["/peer"], ["/peer", "/apply"], peers([*roots[1:], third])):
        run(*command("gc", target, policy, "-", *invalid), code=2)
    run(*command("retire-collection", target, policy, "-", "/peer", first), code=2)
    bad = work / "invalid"
    doc = json.loads(policy.read_bytes())
    ids = doc["guarded_stores"]
    for change in (dict(guarded_stores=ids[:1]), dict(guarded_stores=ids + [ids[0]]),
                   dict(guarded_stores=[ids[0], ids[0]]), dict(guarded_stores=[ids[0], dict(directory_sha256="A"*64)]),
                   dict(selection=doc), dict(policy="unrecognized"), dict(ignored=True)):
        bad.write_bytes(encoded({**doc, **change}))
        gc(roots, bad, "unavailable", "1", issue="invalid_gc_policy")
    report = Path(make[-1])
    original = policy.read_bytes()
    run(*make, "--output", policy, code=1)
    assert policy.read_bytes() == original
    out = work / "rejected"
    sources = comparison["comparison_sources"]
    for change in (dict(status="partial"), dict(schema="kn.evidence_store_gaps.v1"), dict(deletion_authorized=True),
                   dict(comparison_sources=[sources[0], sources[0]]), dict(comparison_sources=sources[::-1]),
                   dict(comparison_sources=[sources[0], {**sources[1], "directory_sha256": "bad"}]),
                   dict(comparison_sources=[{**sources[0], "artifact_count": "9"}, sources[1]])):
        report.write_bytes(encoded({**comparison, **change}))
        run(*make, "--output", out, code=1)
        assert not out.exists()
    report.write_bytes(encoded(comparison))

    # A new need in any peer blocks the whole batch before an operation
    # exists, even with a second matching copy at another peer.
    put(first, other, (base / other).read_bytes())
    gc([target], local, "planned")
    holds(roots, policy, {ref})
    holds(roots, policy, {ref}, "1")
    put(second, capture, (base / capture).read_bytes())
    holds(roots, policy, {ref, blob}, "1")
    (first / other).unlink()
    holds(roots, policy, {blob})
    (second / capture).unlink()
    assert not (target / "retention").exists()

    # An unreadable catalog prevents planning. No byte identity can be
    # inferred from a recorded absence or a different recorded length.
    put(first, sweep, encoded(dict(schema="kn.image_sweep.v1")))
    gc(roots, policy, "denied", "1", issue="gc_peer_inputs_unresolved")
    (first / sweep).unlink()
    for key, amount in (("10", "0"), ("11", "6")):
        item = json.loads((base / capture).read_bytes()) if amount != "0" else dict(schema="kn.irp_capture.v2")
        item["reference_captured_bytes"] = amount
        data = encoded(item)
        put(first, f"irp-{key}-{sha(data)}.knirp", data)
    gc(roots, policy, "planned")
    assert not (target / "retention").exists()

    def interrupt(stage):
        cmd = [producer, "--gc", target, policy, "2", stage, *peers(roots[1:])]
        with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            signal = queue.Queue()
            thread = threading.Thread(target=lambda: signal.put(child.stdout.readline()), daemon=True)
            thread.start()
            try:
                assert signal.get(timeout=60).strip() == b"[journal.stage] " + stage.encode()
                thread.join(timeout=10)
                for folder in roots:
                    assert inspect(folder, code=1)["issue"] == "store_busy"
                assert child.poll() is None
                data, errors = child.communicate(b"interrupt\n", timeout=30)
                assert child.returncode == 91 and not data and not errors
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait(timeout=30)
                thread.join(timeout=10)

    def proofs():
        rows = []
        for identity, folder in zip(ids[1:], roots[1:]):
            table = inspect(folder, "/artifacts")
            rows.append(dict(**identity, catalog_sha256=sha(encoded(table["collections"])),
                             artifacts_sha256=sha(encoded(table["artifacts"]))))
        return rows

    def record(path):
        raw = path.read_bytes()
        doc = json.loads(raw)
        assert raw == encoded(doc) and sha(encoded(doc["payload"])) == doc["payload_sha256"]
        return doc["payload"]

    def corrupt(path, key, value, issue):
        raw = path.read_bytes()
        altered = json.loads(raw)
        altered["payload"]["gc_peer_inventories"][0][key] = value
        altered["payload_sha256"] = sha(encoded(altered["payload"]))
        path.write_bytes(encoded(altered))
        gc(roots, policy, "incomplete", "2", issue=issue)
        path.write_bytes(raw)

    interrupt("gc_preflight")
    assert not (target / "retention").exists()
    at_intent = proofs()
    interrupt("gc_intent")
    audit = target / "retention/2"
    intent, receipt = audit / "1.kngcintent", audit / "1.kngcreceipt"
    assert record(audit / "operation.kngc")["policy"] == doc
    assert record(intent)["gc_peer_inventories"] == at_intent
    assert not receipt.exists() and (target / ref).read_bytes() == raw
    gc([target], local, "incomplete", "2", issue="gc_operation_collision_or_policy_mismatch")
    corrupt(intent, "directory_sha256", ids[0]["directory_sha256"], "gc_intent_invalid")
    put(first, other, (base / other).read_bytes())
    holds(roots, policy, {ref}, "2")
    assert not receipt.exists()
    put(first, ref, raw)
    at_receipt = proofs()
    assert at_intent != at_receipt
    interrupt("gc_receipt")
    assert record(receipt)["gc_peer_inventories"] == at_receipt
    assert record(receipt)["intent_sha256"] == sha(intent.read_bytes())
    assert not (target / ref).exists() and (target / blob).read_bytes() == raw
    corrupt(receipt, "catalog_sha256", "invalid", "gc_receipt_invalid_or_unbound")
    put(second, capture, (base / capture).read_bytes())
    retry = gc(roots, policy, "denied", "2", issue="gc_selection_not_eligible")
    assert retry["entries"][0]["reused_receipt"] and retry["entries"][1]["issue"] == "gc_peer_input_protected"
    put(second, blob, raw)
    final = gc(roots, policy, "completed", "2")
    assert final["deleted_this_call"] == "1" and final["deleted_named_bytes_this_call"] == "5"
    assert final["gc_peer_inventories"] == proofs() == record(audit / "2.kngcreceipt")["gc_peer_inventories"]
    assert not (target / blob).exists()
    before = snapshot(target)
    assert gc(roots, policy, "completed", "2")["deleted_this_call"] == "0"
    assert before == snapshot(target)

    # Cross-store payload matching must survive a different outer encoding,
    # including a mismatched publication input already present at the peer.
    source, reader = work / "payload", work / "reader"
    put(source, read, (base / read).read_bytes() + b"\n")
    put(reader, sweep, (base / sweep).read_bytes())
    put(reader, read, (base / other).read_bytes())
    pair = [source, reader]
    payload_policy, page, _ = prepare(pair, "payload", ["--path", read])
    assert page["next_comparison_cursor"] and page["comparison_sources"][1]["mismatched_inputs"] == "1"
    holds(pair, payload_policy, {read}, "3")
    (reader / sweep).unlink()
    gc(pair, payload_policy, "planned")

    files, publications = work / "inputs", work / "approval"
    declarations = approvals(publications, files, ref, (base / recipe).read_bytes())
    paths = {need["path"] for _, _, _, need in declarations if (files / need["path"]).exists()}
    assert len(paths) == 3
    pair = [files, publications]
    inputs = prepare(pair, "approval", [arg for path in sorted(paths) for arg in ("--path", path)])[0]
    holds(pair, inputs, paths, "4")
    # The remaining declarations for the same scope file have the right
    # digest but either the wrong schema or the wrong length.
    (publications / "image-approvals/scope-assessment-78.knscopeapproval").unlink()
    holds(pair, inputs, {p for p in paths if not p.endswith(".knscopeblob")}, "4")

    # A retired original must also be protected. Remove the retired sweep
    # from this disposable store so its two original inputs become selectable.
    retired, neighbor = work / "retired", work / "neighbor"
    run(producer, "--produce-collection", retired, "7")
    last = fixtures["common"]["prepare"](retired, "7", "image", "routine")
    past = int(time.time()) - 7200
    os.utime(last, (past, past))
    put(neighbor, sweep, (retired / sweep).read_bytes())
    table = work / "before.inventory"
    table.write_bytes(encoded(inspect(retired, "/retention")))
    retire = work / "retire.policy"
    request = [sys.executable, helper, "--inventory", table, "--retire-excess-routine", "0",
               "--reason", "Synthetic retirement", "--minimum-age-seconds", "0", "--output", retire]
    run(*request, "--guard-stores", report, code=1)
    assert not retire.exists()
    run(*request)
    assert json.loads(run(*command("retire-collection", retired, retire, "apply")))["status"] == "retired"
    (retired / sweep).unlink()
    pair = [retired, neighbor]
    selection = ["--from-retired-collection", "7", "--path", read, "--path", recipe]
    guarded = prepare(pair, "retired-guard", selection)[0]
    legacy = prepare(pair, "retired-legacy", selection, guard=False)[0]
    assert json.loads(guarded.read_bytes())["selection"] == json.loads(legacy.read_bytes())
    gc([retired], legacy, "planned")
    holds(pair, guarded, {read, recipe}, "5")
    routine = prepare(pair, "routine", ["--gc-retired-routine", retired / "collections/7/retirement.knretirement"])[0]
    assert len(json.loads(routine.read_bytes())["selection"]["members"]) > 2
    holds(pair, routine, {read, recipe}, "6")
    (neighbor / sweep).unlink()
    assert gc(pair, guarded, "completed", "5")["deleted_this_call"] == "2"
    assert gc(pair, guarded, "completed", "5")["deleted_this_call"] == "0"
    print("[store.peer.guard] stores=4 policies=2 interruptions=3 families=3 mode=%s" %
          ("cli" if args.producer else "harness"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--producer", type=Path)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(dir=args.fixtures, prefix="peer-guard-") as tmp:
        exercise(args, Path(tmp).resolve())
