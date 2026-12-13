"""Cross-check stopped store comparison against named bytes and local inventories."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import queue
import runpy
import shutil
import subprocess
import tempfile
import threading

prepare = runpy.run_path(str(Path(__file__).with_name("test-collection-retention-budget.py")))["prepare_members"]
classes = ("first_observation", "observation_gap", "unclassified", "routine_only", "empty", "none")


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def run(*command, code=0):
    result = subprocess.run(command, capture_output=True, timeout=150)
    if result.returncode != code:
        raise AssertionError((command, result.returncode, result.stdout[:450], result.stderr[:300]))
    return result.stdout


def snapshot(root):
    return {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in root.rglob("*") if p.is_file()}


def verify(roots, reports, comparison):
    # Walk the actual files first. No contribution from the journal, index or lock.
    by_bytes = defaultdict(lambda: defaultdict(list))
    local = []
    sources = comparison["comparison_sources"]
    assert len(sources) == len(roots) == len({s["directory_sha256"] for s in sources})
    for i, root in enumerate(roots):
        files = {name: (root / name).read_bytes() for name in snapshot(root)
                 if name != "store.knstorelock" and not name.startswith("collections/")}
        local.append(files)
        for name, value in files.items():
            by_bytes[value][i].append(name)
        inventory = reports[i]
        source = sources[i]
        for field in ("catalog_sha256", "artifacts_sha256"):
            assert source[field] == inventory[field]
        assert sha(encoded(inventory["artifacts"])) == source["artifacts_sha256"]
        assert source["artifact_count"] == str(len(files)) and len(files) == len(inventory["artifacts"])
        assert sorted(files) == [r["artifact"]["path"] for r in inventory["artifacts"]]
        for stem, suffix in (("unreadable", "catalogs"), ("missing", "inputs"), ("mismatched", "inputs")):
            fields = ["approval_" + suffix, "image_" + suffix, "irp_catalogs" if suffix == "catalogs" else "irp_references"]
            assert source[stem + "_" + suffix] == str(sum(int(inventory[stem + "_" + f]) for f in fields))

    rows = comparison["comparison_rows"]
    assert [r["content_sha256"] for r in rows] == sorted(sha(raw) for raw in by_bytes)
    assert comparison["comparison_rows_sha256"] == sha(encoded(rows))
    named = sum(len(raw) for files in local for raw in files.values())
    per_store = sum(sum(map(len, set(files.values()))) for files in local)
    unique = sum(map(len, by_bytes))
    totals = dict(named_paths=sum(map(len, local)), named_bytes=named, distinct_contents=len(by_bytes),
                  distinct_bytes=unique, shared_contents=sum(len(names) > 1 for names in by_bytes.values()),
                  repeated_within_store_bytes=named - per_store, repeated_across_stores_bytes=per_store - unique)
    assert comparison["comparison_totals"] == {k: str(v) for k, v in totals.items()}

    for row, raw in zip(rows, sorted(by_bytes, key=sha)):
        members, paths, owners = [], [], []
        for index, names in by_bytes[raw].items():
            indices = [sorted(local[index]).index(name) for name in sorted(names)]
            members.append(dict(store_index=str(index), artifact_rows=list(map(str, indices))))
            priority = {r["collection_id"]: r["class"] for r in reports[index]["collection_retention"]["roots"]}
            for position in indices:
                entry = reports[index]["artifacts"][position]
                paths.append(entry)
                owners.extend(priority[key] for key in entry["collections"])
        assert row["members"] == members
        assert row["strongest_active_class"] == min(owners, default="none", key=classes.index)
        active = sum(bool(r["collections"]) for r in paths)
        retired = sum(not r["collections"] and r.get("retired_original_matched", False) for r in paths)
        refs = ("uncommitted_approval_referrers", "uncommitted_image_referrers", "irp_referrers")
        expected = dict(bytes=len(raw), active_paths=active, retired_only_paths=retired,
                        unattributed_paths=len(paths) - active - retired,
                        failure_ledger_paths=sum(r["artifact"]["path"].endswith(("knirpledger", "knreadledger")) for r in paths),
                        journal_references=sum(int(r["journal_references"]) for r in paths),
                        catalog_referrers=sum(len(r.get(k, [])) for r in paths for k in refs),
                        unresolved_hold_paths=sum(r["retention"].startswith("unresolved_") for r in paths))
        assert all(row[k] == str(v) for k, v in expected.items()), (row, expected)


def flags(roots):
    return [item for root in roots[1:] for item in ("/compare", root)]


def overlap(producer, roots, inventory, compare):
    # Use the native observer to witness the point where all four leases overlap.
    with subprocess.Popen([producer, "--hold-scan", roots[0], *flags(roots), "/limit", "1"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as held:
        events = queue.Queue()
        thread = threading.Thread(target=lambda: events.put(held.stdout.readline()), daemon=True)
        thread.start()
        try:
            assert events.get(timeout=30).strip() == b"[journal.stage] store_comparison_held"
            thread.join(timeout=10)
            for root in roots:
                assert inventory(root, code=1)["issue"] == "store_busy"
            assert compare(roots[::-1], code=1)["issue"] == "store_busy"
            assert held.poll() is None
            output, errors = held.communicate(input=b"continue\n", timeout=30)
            assert held.returncode == 0 and json.loads(output)["status"] == "verified", (output[:200], errors)
        finally:
            if held.poll() is None:
                held.kill()
                held.wait(timeout=30)
            thread.join(timeout=10)
    for root in roots:
        assert inventory(root)["status"] == "verified"


def exercise(args, work):
    producer = args.producer or args.exe
    prefix = [args.exe, "--offline", "!kmon", "store"] if args.producer else [args.exe, "--store"]

    def inventory(root, *, code=0):
        return json.loads(run(*prefix, root, "/retention", "/artifacts", "/json", code=code))

    def compare(roots, *options, code=0):
        body = run(*prefix, roots[0], *flags(roots), *options, "/json", code=code)
        report = json.loads(body)
        assert report["schema"] == "kn.evidence_store_comparison.v1"
        assert report["status"] == ("unavailable" if code else "verified"), report["issue"]
        for field in ("deletion_authorized", "disk_allocation_established", "cross_store_replay_established",
                      "independent_replicas_established"):
            assert report[field] is False
        if code:
            assert report["issue"] and not report["next_comparison_cursor"] and report["comparison_rows"] == []
            assert all(k not in report for k in ("comparison_totals", "comparison_sources", "comparison_rows_sha256"))
        return report

    def check(roots):
        inventories = [inventory(root) for root in roots]
        before = [snapshot(r) for r in roots]
        whole = compare(roots)
        verify(roots, inventories, whole)
        assert before == [snapshot(r) for r in roots]
        return whole

    def stale(roots, token):
        assert compare(roots, "/cursor", token, code=1)["issue"] == "comparison_cursor_mismatch"

    empty, blank = work / "empty", work / "blank"
    empty.mkdir()
    blank.mkdir()
    assert check([empty, blank])["comparison_rows"] == []
    first, routine, mixed, copy = [work / name for name in ("first images", "routine", "mixed", "copy")]
    run(producer, "--produce-collection", first, "7")
    run(producer, "--produce-irp", routine, "9", "-")
    prepare(first, "7", "image", "ticket_first")
    prepare(routine, "9", "irp", "routine")
    pair = check([first, routine])
    shared = [row for row in pair["comparison_rows"] if len(row["members"]) > 1]
    assert len(shared) == 1 and shared[0]["bytes"] == "5" and shared[0]["strongest_active_class"] == "first_observation"
    assert pair["comparison_totals"]["repeated_across_stores_bytes"] == "5"

    shutil.copytree(first, mixed)
    run(producer, "--produce-irp", mixed, "9", "-")
    prepare(mixed, "7", "image", "open_sweep")
    prepare(mixed, "9", "irp", "routine")
    shutil.copytree(first, copy)
    roots = [first, routine, mixed, copy]
    before = [snapshot(r) for r in roots]
    whole = check(roots)
    rows = whole["comparison_rows"]
    assert whole["comparison_totals"]["repeated_within_store_bytes"] == "5"
    common = next(r for r in rows if r["content_sha256"] == shared[0]["content_sha256"])
    assert common["active_paths"] == "5" and len(common["members"]) == 4
    assert any(r["strongest_active_class"] == "observation_gap" for r in rows)
    assert any(r["strongest_active_class"] == "routine_only" for r in rows)
    joined, cursors = [], []
    while True:
        options = ("/cursor", cursors[-1]) if cursors else ()
        page = compare(roots, "/limit", "2", *options)
        for field in ("comparison_sources", "comparison_totals", "comparison_rows_sha256"):
            assert page[field] == whole[field]
        assert int(page["comparison_offset"]) == len(joined)
        assert 0 < len(page["comparison_rows"]) <= 2
        joined.extend(page["comparison_rows"])
        assert int(page["comparison_rows_remaining"]) == len(rows) - len(joined)
        token = page["next_comparison_cursor"]
        if not token:
            break
        source = encoded(whole["comparison_sources"])
        seal = sha(b"kn.store_comparison_cursor.v1|" + source + b"|" + sha(encoded(rows)).encode() + b"|" +
                   str(len(joined)).encode())
        assert token == "knx1." + str(len(joined)) + "." + seal
        cursors.append(token)
    assert joined == rows and cursors
    token = cursors[0]
    for invalid in [token[:-1] + ("0" if token[-1] != "0" else "1"), token.replace(".2.", ".02."), "knx1.0.x",
                    "knx1.999999.x", "knx1.1000000.x", "knx1.bad", "knx1..x", "kni1." + token[5:]]:
        stale(roots, invalid)
    stale([copy, routine, mixed, first], token)  # identical catalog and content, exchanged root identities
    stale(roots[:-1], token)
    another = Path(shutil.copytree(copy, work / "replacement"))
    stale([first, routine, mixed, another], token)
    prepare(another, "7", "image", "ticket_conflict")
    for selection, expected in (([routine, another], "unclassified"), ([routine, mixed, another], "observation_gap")):
        result = check(selection)
        repeated = next(r for r in result["comparison_rows"] if r["content_sha256"] == common["content_sha256"])
        assert repeated["strongest_active_class"] == expected
    assert compare([first, first], code=1)["issue"] == "store_busy"
    assert compare([first, str(first) + "\\."], code=1)["issue"] == "store_busy"
    assert compare([first, routine, mixed, routine], code=1)["issue"] == "store_busy"
    absent = work / "absent"
    compare([first, absent], code=1)
    assert not absent.exists()
    for extra in ([], ["/json"], [routine, "/artifacts"], [routine, "/impact", "7"], [routine, "/retention"],
                  [routine, "/scan-catalog"], [routine, "/scan-files"], [routine, "/scan-receipt", "bad"],
                  [routine, "/file-receipt", "bad"], [routine, "/limit", "0"], [routine, "/limit", "4097"],
                  [routine, "/cursor", token, "/cursor", token], [routine, "/compare", copy, "/compare", mixed, "/compare", empty]):
        run(*prefix, first, "/compare", *extra, code=2)
    overlap(producer, roots, inventory, compare)
    assert before == [snapshot(r) for r in roots]

    # Retire an exact fixture copy. Its bytes are unchanged and the other
    # copies are still active. Test local reference counts after retirement.
    impact = json.loads(run(*prefix, copy, "/impact", "7", "/json"))
    policy = work / "policy.json"
    policy.write_bytes(encoded(dict(schema="kn.evidence_retirement_policy.v1", collection_id="7",
                                    session_sha256=impact["session_sha256"], head_sha256=impact["head_sha256"],
                                    reason="comparison fixture", minimum_age_seconds="0", exclusive_byte_limit="134217728")))
    assert json.loads(run(producer, "--retire-collection", copy, policy, "apply"))["status"] == "retired"
    stale(roots, token)
    retired = check(roots)
    assert retired["comparison_totals"] == whole["comparison_totals"]
    assert sum(int(r["retired_only_paths"]) for r in retired["comparison_rows"]) == 7
    assert any(r["retired_only_paths"] != "0" and r["active_paths"] != "0" and int(r["catalog_referrers"])
               for r in retired["comparison_rows"])

    loose = work / "loose"
    shutil.copytree(first / "image-reads", loose / "image-reads")
    three = [routine, copy, loose]
    loose_report = check(three)
    assert sum(int(r["unattributed_paths"]) for r in loose_report["comparison_rows"]) == 5
    assert any(r["strongest_active_class"] == "none" for r in loose_report["comparison_rows"])
    assert int(loose_report["comparison_sources"][-1]["missing_inputs"]) > 0
    previous = compare(three, "/limit", "1")["next_comparison_cursor"]
    ledger = next(loose.rglob("*.knreadledger"))
    raw = ledger.read_bytes()
    edited = raw.replace(b'"attempted":"2"', b'"attempted":"3"', 1)
    assert raw != edited and len(raw) == len(edited)
    ledger.write_bytes(edited)
    stale(three, previous)
    check(three)
    sweep = loose / "image-sweeps/sweep-7-1.knsweep"
    sweep.parent.mkdir()
    payload = json.loads((first / sweep.relative_to(loose)).read_bytes())
    payload["payload"]["slices"][0]["raw_payload_sha256"] = "0" * 64
    payload["manifest_sha256"] = sha(encoded(payload["payload"]))
    sweep.write_bytes(encoded(payload))
    assert int(check(three)["comparison_sources"][-1]["mismatched_inputs"]) > 0
    sweep.write_bytes(encoded(dict(schema="kn.image_sweep.v1")))
    unresolved = check(three)
    assert unresolved["comparison_sources"][-1]["unreadable_catalogs"] == "1"
    assert sum(int(r["unresolved_hold_paths"]) for r in unresolved["comparison_rows"]) == 4

    # A matching file elsewhere never repairs a missing or corrupt committed member.
    blob = next((mixed / "image-references").iterdir())
    original = blob.read_bytes()
    blob.write_bytes(b"wrong")
    compare(roots, code=1)
    blob.unlink()
    compare(roots, code=1)
    blob.write_bytes(original)
    assert check(roots) == retired
    print("[store.comparison] stores=4 rows=%d pages=%d held=4 retired=7 loose=5 mode=%s" %
          (len(rows), len(cursors) + 1, "cli" if args.producer else "harness"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--producer", type=Path, help="journal test binary when --exe is the offline CLI")
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="compare-", dir=options.fixtures) as temp:
        exercise(options, Path(temp))
