"""Independent pooled retention selection and receipt checks on disposable Windows stores."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import queue
import runpy
import shutil
import subprocess
import sys
import tempfile
import threading
import time


TOOLS = Path(__file__).resolve().parent
PREPARE = runpy.run_path(str(TOOLS / "test-collection-retention-budget.py"))["prepare_members"]
controls = runpy.run_path(str(TOOLS / "test-store-retention-recovery.py"))
state, shifted = controls["state"], controls["shifted"]


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def run(*args, code=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=120)
    assert result.returncode == code, (args[1:3], result.returncode, result.stdout[-500:], result.stderr[:250])
    return result.stdout


def flags(roots, name):
    return [v for folder in roots for v in (name, folder)]


def sizes(root, routine):
    # Only the test fixture knows which histories were assigned each class.
    # Count named originals by journal membership, without using either report.
    owners = defaultdict(set)
    for path in root.glob("collections/*/journal-segments/*.knjseg"):
        for member in json.loads(path.read_bytes())["payload"]["transaction"]["members"]:
            if not member["path"].endswith("ledger"):
                owners[member["path"]].add(path.parents[1].name)
    exclusive = defaultdict(int)
    size = 0
    for path, keys in owners.items():
        if keys <= routine:
            size += (root / path).stat().st_size
            if len(keys) == 1:
                exclusive[next(iter(keys))] += (root / path).stat().st_size
    return size, exclusive


def interrupt(command, roots, read, stage):
    with subprocess.Popen([*command[:5], stage, *command[5:]], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        signal = queue.Queue()
        thread = threading.Thread(target=lambda: signal.put(child.stdout.readline()), daemon=True)
        thread.start()
        try:
            assert signal.get(timeout=90).strip() == b"[journal.stage] " + stage.encode()
            for root in roots:
                assert read(root, code=1)["issue"] == "store_busy"
            assert child.poll() is None
            data, errors = child.communicate(b"interrupt\n", timeout=30)
            assert child.returncode == 91 and not data and not errors
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=30)
            thread.join(timeout=10)


def exercise(args, work):
    producer = args.producer or args.exe
    cli = [args.exe, "--offline", "!kmon"] if args.producer else []
    helper = [sys.executable, TOOLS / "new-evidence-gc-policy.py"]

    def read(root, *options, code=0):
        cmd = [*cli, "store"] if cli else [args.exe, "--store"]
        return json.loads(run(*cmd, root, *options, "/json", code=code))

    def retire(stores, file, *, apply=False, issue=None, extra=()):
        before = [state(p) for p in roots]
        extras = flags(stores[1:], "/pool") + list(extra)
        if cli:
            cmd = [*cli, "retire-collection", stores[0], file, *extras, *(["/apply"] if apply else [])]
        else:
            cmd = [args.exe, "--retire-collection", stores[0], file, "apply" if apply else "-", *extras]
        result = json.loads(run(*cmd, "/json", code=int(issue is not None)))
        assert result["deleted_this_call"] == "0" and result["policy_sha256"] == digest(file.read_bytes())
        assert result["issue"] == (issue or ""), (result["issue"], issue)
        if issue:
            assert result["status"] not in ("planned", "retired") and not result["receipt_sha256"]
        else:
            assert result["status"] == ("retired" if apply or result["reused_receipt"] else "planned")
        if issue or not apply or result["reused_receipt"]:
            assert before == [state(p) for p in roots]
        return result

    roots = [work / name for name in ("first", "selected store", "third", "last")]
    primary, selected, other, protected = roots
    epoch = int(time.time()) - 7200
    times = {}

    def add(folder, key, family, variant, offset):
        options = ["--produce-irp", folder, key, "-"] if family == "irp" else ["--produce-collection", folder, key]
        run(producer, *options)
        terminal = PREPARE(folder, key, family, variant)
        os.utime(terminal, (epoch + offset, epoch + offset))
        times[folder, key] = terminal

    add(primary, "12", "image", "routine", 0)
    add(primary, "27", "image", "routine", 60)
    add(selected, "7", "irp", "routine", 0)
    add(other, "8", "irp", "routine", 60)
    add(protected, "2", "irp", "first", -50)
    add(protected, "3", "irp", "gap", -50)
    add(protected, "4", "irp", "legacy", -50)
    amounts, exclusive = zip(*(sizes(folder, routine) for folder, routine in zip(
        roots, [{"12", "27"}, {"7"}, {"8"}, set()])))
    total, debit = sum(amounts), exclusive[1]["7"]
    assert 0 < debit == amounts[1] and amounts[3] == 0 and amounts[0] > sum(exclusive[0].values())
    assert max(amounts) < total - 1

    def reports(stores):
        paths = [work / ("inventory-" + str(i)) for i in range(len(stores))]
        documents = []
        for folder, path in zip(stores, paths):
            document = read(folder, "/retention")
            path.write_bytes(encoded(document))
            documents.append(document)
        report = read(stores[0], *flags(stores[1:], "/compare"), "/limit", "1")
        comparison = work / "comparison"
        comparison.write_bytes(encoded(report))
        return paths, documents, comparison, report["comparison_sources"]

    paths, docs, comparison, sources = reports(roots)
    base = [*helper, "--inventory", paths[0], "--reason", "routine pool", "--minimum-age-seconds", "1"]
    make = [*base, "--pool-stores", comparison, *flags(paths[1:], "--pool-inventory")]
    policy, bad = work / "policy", work / "bad"
    opts = ["--retire-excess-routine", total - 1]
    # The old, local selection alone cannot detect the excess.
    for command in ([*base, *opts], [*make, "--retire-excess-routine", total], [*make, *opts, "--byte-limit", "1"],
                    [*make, *opts, "--minimum-age-seconds", "9000"], [*make[:-2], *opts], [*make, "--retire-collection", "12"],
                    [*base, "--pool-stores", comparison, *opts], [*make, *opts, "--pool-inventory", paths[-1]]):
        run(*command, "--output", bad, code=1)
        assert not bad.exists()
    for change in (dict(status="partial"), dict(membership_complete=False),
                   dict(catalog_sha256="a" * 64), dict(collection_retention=dict(docs[2]["collection_retention"], roots=[]))):
        paths[2].write_bytes(encoded({**docs[2], **change}))
        run(*make, *opts, "--output", bad, code=1)
        assert not bad.exists()
    report = docs[2]["collection_retention"]
    lane = report["classes"][3]
    for wrong in (dict(failure_ledgers=dict(report["failure_ledgers"], named_bytes="0")),
                  dict(classes=[*report["classes"][:3], dict(lane, named_bytes="0"), report["classes"][-1]]),
                  dict(roots=[dict(report["roots"][0], exclusive_routine_bytes=str(int(lane["named_bytes"]) + 1))]),
                  dict(roots=[{**report["roots"][0], "class": "unsupported"}])):
        paths[2].write_bytes(encoded(dict(docs[2], collection_retention={**report, **wrong})))
        run(*make, *opts, "--output", bad, code=1)
        assert not bad.exists()
    paths[2].write_bytes(encoded(docs[2]))
    assert b"comparison store 2 " in run(*make, *opts, "--output", policy)
    raw = policy.read_bytes()
    rule = json.loads(raw)
    run(*make, *opts, "--output", policy, code=1)
    assert policy.read_bytes() == raw == encoded(rule)
    assert rule["schema"] == "kn.evidence_retirement_policy.v3" and rule["collection_id"] == "7"
    assert rule["pooled_routine_named_byte_target"] == str(total - 1)
    group = [selected, primary, other, protected]
    expected = []
    for index in (1, 0, 2, 3):
        src = sources[index]
        expected.append(dict(directory_sha256=src["directory_sha256"], catalog_sha256=src["catalog_sha256"],
                             artifacts_sha256=src["artifacts_sha256"],
                             retention_sha256=digest(encoded(dict(docs[index]["collection_retention"], observed_filetime="0"))),
                             routine_named_bytes=str(amounts[index])))
    assert rule["routine_stores"] == expected
    # V3 cannot silently become a local policy or accept a different store.
    retire(group[:-1], policy, issue="routine_pool_set_mismatch", apply=True)
    retire([selected, other, primary, protected], policy, issue="routine_pool_peer_mismatch", apply=True)
    retire([selected, primary, primary, protected], policy, issue="routine_pool_peer_unavailable", apply=True)
    if args.previous_cli:
        old = [args.previous_cli, "--offline", "!kmon", "retire-collection", selected, policy]
        assert json.loads(run(*old, code=1))["issue"] == "invalid_retirement_policy"
    clone = work / "clone"
    shutil.copytree(selected, clone)
    retire([clone, *group[1:]], policy, issue="routine_pool_target_mismatch", apply=True)
    for rows in ([expected[0]], expected + [expected[0]], [expected[0], expected[0]],
                 [dict(expected[0], routine_named_bytes="0"), *expected[1:]]):
        bad.write_bytes(encoded(dict(rule, routine_stores=rows)))
        retire(group, bad, issue="invalid_retirement_policy", apply=True)
    # A valid candidate in a different store still loses the numeric ID tie.
    twelve = next(r for r in docs[0]["collections"] if r["id"] == "12")
    bad.write_bytes(encoded(dict(rule, collection_id="12", session_sha256=twelve["session_sha256"],
                                 head_sha256=twelve["head_sha256"], routine_stores=[expected[1], expected[0], *expected[2:]])))
    retire(roots, bad, issue="routine_pool_earlier_candidate", apply=True)
    for fields, issue in ((dict(minimum_age_seconds="9000"), "routine_pool_candidate_changed_or_ineligible"),
                          (dict(exclusive_byte_limit=str(debit - 1)), "routine_pool_candidate_changed_or_ineligible"),
                          (dict(pooled_routine_named_byte_target=str(total)), "invalid_retirement_policy"),
                          (dict(routine_stores=[*expected[:-1], dict(expected[-1], routine_named_bytes="1")]),
                           "routine_pool_inventory_changed")):
        bad.write_bytes(encoded({**rule, **fields}))
        retire(group, bad, issue=issue, apply=True)
    bad.unlink()
    for name in ("retire-collection", "gc"):
        extra = ["/pool"] if name == "retire-collection" else ["/pool", primary]
        cmd = [*cli, name, selected, policy] if cli else [args.exe, "--" + name, selected, policy, "-"]
        run(*cmd, *extra, code=2)
    for root, key in ((selected, "7"), (primary, "12"), (protected, "2")):
        with shifted(times[root, key]):
            retire(group, policy, issue="routine_pool_inventory_changed", apply=True)
    segment = times[other, "8"]
    saved = segment.with_suffix(".hidden")
    segment.rename(saved)
    try:
        retire(group, policy, issue="routine_pool_peer_unavailable", apply=True)
    finally:
        saved.rename(segment)

    scan = read(selected, "/scan-catalog")["scan_receipt"]
    files = read(selected, "/scan-files")["file_receipt"]
    planned = retire(group, policy, extra=("/scan-receipt", scan, "/file-receipt", files))["record"]
    assert planned["schema"] == "kn.evidence_retirement.v3" and planned["payload"]["policy"] == rule
    receipt = selected / "collections/7/retirement.knretirement"
    assert not receipt.exists()
    original = [state(root) for root in roots]
    operation = [producer, "--retire-collection", selected, policy, "apply", *flags(group[1:], "/pool")]
    interrupt(operation, roots, read, "retire_preflight")
    assert original == [state(root) for root in roots] and not receipt.exists()
    interrupt(operation, roots, read, "retire_published")
    assert receipt.is_file()
    for folder, before in zip(roots, original):
        now = state(folder)
        if folder == selected:
            del now[receipt]
        assert now == before
    data = receipt.read_bytes()
    record = json.loads(data)
    body = record["payload"]
    assert record["payload_sha256"] == digest(encoded(body)) and body["policy"] == rule
    assert int(body["exclusive_nonledger"]["named_bytes"]) == debit and int(body["failure_ledgers"]["paths"]) > 0
    assert (int(body["pooled_routine_named_bytes_before"]), int(body["pooled_routine_named_bytes_after"])) == (total, total - debit)
    assert sum(int(read(r, "/retention")["collection_retention"]["classes"][3]["named_bytes"]) for r in roots) == total - debit
    retry = retire(group, policy, apply=True)
    assert retry["reused_receipt"] and retry["record"] == record and retry["receipt_sha256"] == digest(data)
    retire(group[:-1], policy, apply=True, issue="routine_pool_set_mismatch")
    bad.write_bytes(encoded(dict(rule, reason="other reason")))
    retire(group, bad, issue="collection_retirement_policy_conflict", apply=True)
    bad.unlink()
    if args.previous_cli:
        old_report = json.loads(run(args.previous_cli, "--offline", "!kmon", "store", selected, code=1))
        assert old_report["status"] != "verified"
    # A recomputed envelope is insufficient if the pooled debit disagrees.
    for field in ("pooled_routine_named_bytes_before", "pooled_routine_named_bytes_after"):
        changed = dict(body, **{field: str(int(body[field]) + 1)})
        receipt.write_bytes(encoded(dict(record, payload=changed, payload_sha256=digest(encoded(changed)))))
        try:
            assert read(selected, code=1)["status"] != "verified"
        finally:
            receipt.write_bytes(data)
    assert read(selected)["status"] == "verified"

    # File cleanup is a distinct policy with a current, ordered guard.
    paths[0].write_bytes(encoded(read(selected, "/artifacts")))
    cleanup = [*base, "--gc-retired-routine", receipt, "--output", bad]
    run(*cleanup, code=1)
    run(*cleanup, "--guard-stores", comparison, code=1)
    assert not bad.exists()
    comparison.write_bytes(encoded(read(selected, *flags(group[1:], "/compare"))))
    run(*cleanup, "--guard-stores", comparison)
    proposed = json.loads(bad.read_bytes())
    assert proposed["guarded_stores"] == [dict(directory_sha256=r["directory_sha256"]) for r in expected]
    cmd = [*cli, "gc", selected, bad] if cli else [args.exe, "--gc", selected, bad, "-"]
    check = json.loads(run(*cmd, *flags(group[1:], "/peer")))
    assert check["status"] == "planned" and check["deleted_this_call"] == "0"
    bad.unlink()

    # A fresh decision excludes the withdrawn owner and still counts the
    # shared path once. No policy can reuse the earlier target as active.
    reports(roots)
    run(*make, "--retire-excess-routine", total - debit - 1, "--output", bad)
    next_plan = retire(roots, bad)["record"]["payload"]
    assert next_plan["policy"]["collection_id"] == "12"
    assert int(next_plan["pooled_routine_named_bytes_before"]) == total - debit
    assert int(next_plan["pooled_routine_named_bytes_after"]) == total - debit - exclusive[0]["12"]
    bad.unlink()

    # Identical histories at the same time are still charged once per
    # directory. Resolve the final tie by directory key, in either input order.
    copy = work / "other copy"
    shutil.copytree(clone, copy)
    winner = None
    for pair in ([clone, copy], [copy, clone]):
        paths, _, comparison, ids = reports(pair)
        run(*helper, "--inventory", paths[0], "--pool-stores", comparison, "--pool-inventory", paths[1],
            "--retire-excess-routine", debit, "--minimum-age-seconds", "0", "--byte-limit", debit,
            "--reason", "tie", "--output", bad)
        order = sorted(range(2), key=lambda n: ids[n]["directory_sha256"])
        ordered = [pair[i] for i in order]
        assert winner is None or winner == ordered[0]
        winner = ordered[0]
        probe = retire(ordered, bad)["record"]["payload"]
        assert probe["pooled_routine_named_bytes_before"] == str(2 * debit)
        bad.unlink()
    run(*helper, "--inventory", paths[0], "--pool-stores", comparison, "--pool-inventory", paths[1],
        "--retire-excess-routine", debit, "--minimum-age-seconds", "0", "--reason", "tie", "--output", bad)
    applied = retire(ordered, bad, apply=True)
    assert not applied["reused_receipt"] and applied["record"]["payload"]["pooled_routine_named_bytes_after"] == str(debit)
    add(ordered[1], "99", "irp", "first", -10)
    assert retire(ordered, bad, apply=True)["reused_receipt"]
    print(f"[retention.pool] stores=4 protected=3 total={total} debit={debit} remaining={total - debit} "
          f"interruptions=2 tie=both-orders controls=passed mode={'cli' if cli else 'harness'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--producer", type=Path)
    parser.add_argument("--previous-cli", type=Path)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    with tempfile.TemporaryDirectory(dir=args.fixtures, prefix="pool-") as folder:
        exercise(args, Path(folder).resolve())
