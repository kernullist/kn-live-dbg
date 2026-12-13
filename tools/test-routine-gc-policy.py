"""Exercise receipt-bound routine selection on disposable, native image and IRP stores."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time


fixtures = runpy.run_path(str(Path(__file__).with_name("test-collection-retention-budget.py")))
encoded, sha, seal = (fixtures[key] for key in ("encoded", "sha", "seal"))
helper = Path(__file__).with_name("new-evidence-gc-policy.py")


def run(*args, code=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=120)
    if result.returncode != code:
        raise AssertionError((args[1:5], code, result.returncode, result.stdout[-300:], result.stderr[-300:]))
    return result.stdout


def originals(folder):
    return {p.relative_to(folder).as_posix(): sha(p.read_bytes()) for p in folder.rglob("*") if p.is_file()}


def many_reads(root, number):
    """Expand the owned two-batch journal while retaining the first sweep's exact inputs."""
    segments = root / "collections/7/journal-segments"
    files = sorted(segments.glob("*.knjseg"))
    first, second, sweep, closure = [json.loads(f.read_bytes()) for f in files]
    transactions = [first, second]
    for key in range(3, number + 1):
        entry = deepcopy(second)
        transaction = entry["payload"]["transaction"]
        transaction["id"] = str(key)
        for member in transaction["members"]:
            if member["path"].startswith("image-reads/"):
                src = root / member["path"]
                member["path"] = member["path"].replace("reads-7-2.", f"reads-7-{key}.")
                (root / member["path"]).write_bytes(src.read_bytes())
        transactions.append(entry)
    ledger = closure["payload"]["transaction"]["members"][0]
    data = encoded(fixtures["ledger"]("7", False, (0, 0, number), 1))
    (root / ledger["path"]).write_bytes(data)
    ledger.update(sha256=sha(data), bytes=str(len(data)))
    previous = first["payload"]["previous_sha256"]
    for index, entry in enumerate([*transactions, sweep, closure], 1):
        entry["payload"].update(sequence=str(index), previous_sha256=previous)
        data = seal(entry, "payload_sha256")
        (segments / f"{index:020}.knjseg").write_bytes(data)
        previous = sha(data)


def exercise(args, work):
    producer = args.producer or args.exe
    count = 0

    def command(action, root, *options, code=0):
        assert root.resolve().parent == work and root.is_dir()
        if args.producer:
            cmd = [args.exe, "--offline", "!kmon", action, root, *options]
        elif action == "store":
            cmd = [producer, "--store", root, *options]
        else:
            mode = "-" if len(options) == 1 else ("apply" if action == "retire-collection" else options[-1])
            cmd = [producer, "--" + action, root, options[0], mode]
        return json.loads(run(*cmd, code=code))

    def create(root, key, family="image"):
        extra = ["--produce-irp", root, key, "-"] if family == "irp" else ["--produce-collection", root, key]
        run(producer, *extra)
        last = fixtures["prepare_members"](root, key, family, "routine")
        when = int(time.time()) - 7200 + int(key)
        os.utime(last, (when, when))

    def pages(root, limit="4096"):
        result = []
        flags = []
        while True:
            doc = command("store", root, "/artifacts", "/limit", limit, *flags)
            result.append(doc)
            if doc["artifact_page_status"] == "complete":
                return result
            assert doc["artifact_page_status"] == "more" and doc["next_artifact_cursor"] and len(result) < 128
            flags = ["/cursor", doc["next_artifact_cursor"]]

    def prepare(reports, receipts, *extra, code=0, cap=128 * 1024**2, age=0):
        nonlocal count
        count += 1
        dest = work / f"selection-{count}.json"
        flags = []
        for i, report in enumerate(reports):
            file = work / f"page-{i}.json"
            file.write_bytes(report if isinstance(report, bytes) else encoded(report))
            flags.extend(["--inventory-page" if i else "--inventory", file])
        for receipt in receipts:
            flags.extend(["--gc-retired-routine", receipt])
        stdout = run(sys.executable, "-B", helper, *flags, *extra, "--minimum-age-seconds", age,
                     "--byte-limit", cap, "--reason", "반복 관측 정리", "--output", dest, code=code)
        if code:
            assert not dest.exists()
        else:
            assert dest.is_file()
            if receipts:
                assert b"--offline !kmon gc." in stdout
        return dest

    def retire(root, key, manual=False):
        request = ("--retire-collection", key) if manual else ("--retire-excess-routine", 0)
        policy = prepare([command("store", root, "/retention")], [], *request)
        assert json.loads(policy.read_bytes())["collection_id"] == key
        result = command("retire-collection", root, policy, "/apply")
        receipt = root / "collections" / key / "retirement.knretirement"
        assert result["status"] == "retired" and result["receipt_sha256"] == sha(receipt.read_bytes())
        return receipt

    def members(path):
        return [m["path"] for m in json.loads(path.read_bytes())["members"]]

    def apply(root, policy, operation, expected):
        rule = json.loads(policy.read_bytes())
        assert rule["schema"] == "kn.evidence_gc_policy.v2" and rule["policy"] == "kn.gc_explicit_retired.v1"
        assert members(policy) == sorted(expected)
        before = originals(root)
        for item in rule["members"]:
            path = item["path"]
            assert before[path] == item["sha256"] and int(item["bytes"]) == (root / path).stat().st_size
        preview = command("gc", root, policy)
        assert preview["status"] == "planned" and before == originals(root)
        result = command("gc", root, policy, "/apply", operation)
        assert result["status"] == "completed" and int(result["deleted_this_call"]) == len(expected)
        assert result["retirement_sha256"] == rule["retirement_sha256"]
        assert result["policy_sha256"] == sha(policy.read_bytes()) and result["disk_reclamation_established"] is False
        after = originals(root)
        assert set(before) - set(after) == set(expected)
        assert all(after[name] == before[name] for name in before.keys() & after.keys())
        retry = command("gc", root, policy, "/apply", operation)
        assert retry["status"] == "completed" and retry["deleted_this_call"] == "0" and after == originals(root)

    root = work / "image"
    create(root, "7")
    receipt = retire(root, "7")
    before = originals(root)
    full = pages(root)[0]
    multi = pages(root, "2")
    assert len(multi) == 4
    sweep = "image-sweeps/sweep-7-1.knsweep"
    reads = "image-reads/reads-7-2.knreads"
    slice_file = "image-reads/reads-7-2.knslice"
    batch = [sweep, reads, slice_file]
    first = prepare(multi, [receipt])
    explicit = prepare([full], [], "--from-retired-collection", "7", "--path", sweep, "--path", reads, "--path", slice_file)
    assert first.read_bytes() == explicit.read_bytes() == prepare([b"\xef\xbb\xbf" + encoded(full)], [receipt]).read_bytes()
    assert members(prepare(multi, [receipt], cap=(root / reads).stat().st_size)) == [reads]
    prepare(multi, [receipt], cap=1, code=1)
    prepare(multi, [receipt], "--from-retired-collection", "7", code=1)
    prepare(multi, [receipt, receipt], code=1)
    prepare(multi, [], "--path", sweep, code=1)
    prepare(multi, [receipt], "--path", sweep, code=2)
    too_young = prepare(multi, [receipt], age=86400)
    assert command("gc", root, too_young, code=1)["status"] == "denied"
    for field in ("retired_unobserved_paths", "open_collections", "unresolved_collections", "unverified_artifact_files",
                  "observed_artifact_files", "retired_collections", "collections_observed", "retired_only_named_bytes",
                  "retired_only_files", "retired_declared_paths", "retired_changed_paths", "retired_absent_paths"):
        prepare([dict(full, **{field: str(int(full[field]) + 1)})], [receipt], code=1)
    for incomplete in (multi[:-1], multi[1:], multi[::-1], [multi[0], *multi], [multi[0], *multi[2:]]):
        prepare(incomplete, [receipt], code=1)
    for field, value in (("artifact_rows_remaining", "0"), ("artifact_row_offset", "0"),
                         ("next_artifact_cursor", ""), ("artifact_inventory_complete", False)):
        broken = deepcopy(multi)
        broken[1][field] = value
        prepare(broken, [receipt], code=1)
    broken = deepcopy(multi)
    broken[-1]["artifacts"][0]["artifact"]["bytes"] = "1"
    prepare(broken, [receipt], code=1)
    altered = work / "changed.knretirement"
    altered.write_bytes(receipt.read_bytes() + b"\n")
    prepare([full], [altered], code=1)
    # A file and inventory with new hashes still need consistent accounting.
    changed = json.loads(receipt.read_bytes())
    changed["payload"]["routine_named_bytes_after"] = changed["payload"]["routine_named_bytes_before"]
    altered.write_bytes(seal(changed, "payload_sha256"))
    wrong = deepcopy(full)
    wrong["collections"][0]["retirement_sha256"] = sha(altered.read_bytes())
    wrong["catalog_sha256"] = sha(encoded(wrong["collections"]))
    prepare([wrong], [altered], code=1)
    for field, value in (("collections", ["7"]), ("retired_original_matched", False), ("journal_references", "1"),
                         ("uncommitted_image_referrers", [{}])):
        contradictory = deepcopy(full)
        next(a for a in contradictory["artifacts"] if a["artifact"]["path"] == sweep)[field] = value
        contradictory["artifacts_sha256"] = sha(encoded(contradictory["artifacts"]))
        prepare([contradictory], [receipt], code=1)
    prepare([b'{"status":"partial",' + encoded(full)[1:]], [receipt], code=1)
    # Preserve existing and interrupted policy files, even on a valid selection.
    inventory = work / "reviewed.json"
    inventory.write_bytes(encoded(full))
    for data in (first.read_bytes(), first.read_bytes()[:-1]):
        existing = work / "occupied.json"
        existing.write_bytes(data)
        run(sys.executable, "-B", helper, "--inventory", inventory, "--gc-retired-routine", receipt,
            "--reason", "collision", "--output", existing, code=1)
        assert existing.read_bytes() == data
    assert command("gc", root, existing, code=1)["status"] != "planned"
    assert before == originals(root)

    # An additional declaration arrives after review. The consumer must deny
    # the entire batch even though the receipt and selected bytes still match.
    new = root / "image-sweeps/sweep-7-9.knsweep"
    archive = json.loads((root / sweep).read_bytes())
    archive["payload"]["sweep"]["sweep_id"] = "7-9"
    archive["payload"]["slices"][0].update(read_set_id="2",
        raw_payload_sha256=json.loads((root / reads).read_bytes())["payload_sha256"],
        recipe_sha256=json.loads((root / slice_file).read_bytes())["recipe_sha256"])
    new.write_bytes(seal(archive, "manifest_sha256"))
    pending = originals(root)
    denied = command("gc", root, first, "/apply", "9", code=1)
    assert denied["status"] == "denied" and denied["deleted_this_call"] == "0" and pending == originals(root)
    assert members(prepare(pages(root), [receipt])) == [sweep]
    new.unlink()
    apply(root, first, "10", batch)
    after = pages(root)
    second = prepare(after, [receipt])
    apply(root, second, "11", [s.replace("-2.", "-1.") for s in (reads, slice_file)])
    last = prepare(pages(root), [receipt])
    apply(root, last, "12", [next(p for p in before if p.endswith(".knblob"))])
    prepare(pages(root), [receipt], code=1)
    assert all(p.endswith("ledger") for p in before if p.startswith("image-") and (root / p).is_file())

    pair = work / "pair"
    for key in ("7", "12"):
        create(pair, key, "irp")
    ref = next(pair.glob("*.knblob")).name
    one = retire(pair, "7")
    partial = pages(pair)
    two = retire(pair, "12")
    shared = pages(pair)
    older = prepare(shared, [two, one])
    assert older.read_bytes() == prepare(shared, [one, two]).read_bytes()
    assert json.loads(older.read_bytes())["retired_collection_id"] == "7"
    prepare(partial, [one, two], code=1)
    apply(pair, older, "20", [next(pair.glob("irp-7-*.knirp")).name])
    apply(pair, prepare(pages(pair), [one, two]), "21", [next(pair.glob("irp-12-*.knirp")).name])
    remaining = pages(pair)
    for rule in (one, two):
        prepare(remaining, [rule], code=1)
    apply(pair, prepare(remaining, [two, one]), "22", [ref])

    manual = work / "manual"
    create(manual, "7")
    v1 = retire(manual, "7", manual=True)
    prepare(pages(manual), [v1], code=1)

    wide = work / "wide"
    create(wide, "7")
    many_reads(wide, 66)
    source = retire(wide, "7")
    bounds = pages(wide, "37")
    choice = prepare(bounds, [source])
    expected = [p for p in originals(wide) if p.startswith(("image-reads/reads-", "image-sweeps/")) and "-7-1." not in p]
    expected.append(sweep)
    assert len(expected) == 131
    expected.sort(key=lambda name: (-(wide / name).stat().st_size, name))
    assert members(choice) == sorted(expected[:128]) and command("gc", wide, choice)["status"] == "planned"
    print(f"[routine.gc] helper_calls={count} applied_batches=6 candidates=131 limit=128 mode=" +
          ("cli" if args.producer else "harness"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--fixtures", required=True, type=Path)
    parser.add_argument("--producer", type=Path, help="journal test binary when --exe is the offline CLI")
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="routine-", dir=options.fixtures.resolve()) as folder:
        exercise(options, Path(folder).resolve())
