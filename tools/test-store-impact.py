"""Compare read-only retirement impact with original bytes and disposable retired copies."""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import shutil
import subprocess
import tempfile
import threading


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(base):
    return {p.relative_to(base): sha(p.read_bytes()) for p in base.rglob("*") if p.is_file()}


def run(*command, code=0):
    result = subprocess.run(command, capture_output=True, timeout=120)
    if result.returncode != code:
        raise AssertionError((command, result.returncode, result.stdout[:300], result.stderr[:300]))
    return result.stdout


def members(base, key, report):
    source = base / "collections" / key
    previous = sha((source / "session.knsession").read_bytes())
    assert previous == report["session_sha256"]
    paths = {}
    for number, path in enumerate(sorted((source / "journal-segments").glob("*.knjseg")), 1):
        data = path.read_bytes()
        envelope = json.loads(data)
        body = envelope["payload"]
        assert envelope["payload_sha256"] == sha(encoded(body))
        assert (body["collection_id"], body["sequence"], body["previous_sha256"]) == (key, str(number), previous)
        previous = sha(data)
        for member in body["transaction"]["members"]:
            name = member["path"]
            assert paths.setdefault(name, member) == member
            original = (base / name).read_bytes()
            assert (sha(original), str(len(original))) == (member["sha256"], member["bytes"])
    assert previous == report["head_sha256"]
    return paths


def validate(base, key, inventory, report):
    for digest in ("catalog_sha256", "artifacts_sha256"):
        assert inventory[digest] == report[digest]
    paths = members(base, key, report)
    rows = report["impact_rows"]
    assert report["collection_id"] == key and report["impact_rows_sha256"] == sha(encoded(rows))
    assert len(rows) == len(paths) and {r["artifact"]["path"]: r["artifact"] for r in rows} == paths
    for row in rows:
        assert row["artifact"] == inventory["artifacts"][int(row["artifact_row"])]["artifact"]
    totals = report["impact_totals"]
    assert set(totals) == {"all", "no_declared_referrer", "internal_referrers", "unresolved_catalog",
                           "shared_owner", "external_referrer", "retained_chain", "failure_ledger", "cycle_or_downstream"}
    for reason, counts in totals.items():
        subset = [r for r in rows if reason == "all" or r["impact_reason"] == reason]
        assert counts == {"paths": str(len(subset)), "named_bytes": str(sum(int(r["artifact"]["bytes"]) for r in subset))}


def compare_retired(producer, query, work, base, key):
    copy = Path(shutil.copytree(base, work / ("copy-" + key)))
    inventory = query(copy, "/artifacts")
    forecast = query(copy, "/impact", key)
    validate(copy, key, inventory, forecast)
    rows = forecast["impact_rows"]
    assert sorted(r["declaration_depth"] or "-" for r in rows) == (
        ["-", "0", "0", "0", "1", "1", "2"] if key == "7" else ["-", "-", "0", "1"])
    policy = work / ("policy-" + key + ".json")
    policy.write_bytes(encoded(dict(schema="kn.evidence_retirement_policy.v1", collection_id=key,
                                    session_sha256=forecast["session_sha256"], head_sha256=forecast["head_sha256"],
                                    reason="fixture retirement", minimum_age_seconds="0", exclusive_byte_limit="134217728")))
    for action, status in (("-", "planned"), ("apply", "retired")):
        assert json.loads(run(producer, "--retire-collection", copy, policy, action))["status"] == status
    after = {r["artifact"]["path"]: r for r in query(copy, "/artifacts")["artifacts"]}
    for row in rows:
        original = row["artifact"]
        actual = after[original["path"]]
        assert actual["artifact"] == original and key in actual["retired_collections"]
        expected = [inventory["artifacts"][int(i)]["artifact"] for i in row["matched_referrer_rows"]]
        observed = actual.get("uncommitted_image_referrers", []) + actual.get("irp_referrers", [])
        assert sorted((a["path"], a["sha256"]) for a in expected) == sorted((a["path"], a["sha256"]) for a in observed)
        assert all(a["input_matched"] for a in observed) and row["mismatched_referrer_rows"] == []
        assert row["unknown_referrer_possible"] is False
        retention = actual["retention"]
        if retention == "failure_ledger_protected":
            assert row["impact_reason"] == "failure_ledger" and row["declaration_depth"] is None
        elif observed:
            assert row["impact_reason"] == "internal_referrers" and int(row["declaration_depth"]) > 0
        else:
            assert retention == "retired_requires_policy"
            assert row["impact_reason"] == "no_declared_referrer" and row["declaration_depth"] == "0"
    assert query(copy, "/impact", key, status="unavailable")["issue"] == "active_closed_collection_required"


def busy(producer, query, base):
    with subprocess.Popen([producer, "--store-hold", base, "exclusive"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as holder:
        events = queue.Queue()
        thread = threading.Thread(target=lambda: events.put(holder.stdout.readline()), daemon=True)
        thread.start()
        try:
            assert events.get(timeout=30).strip() == b"[journal.stage] store_held"
            query(base, "/impact", "7", status="unavailable")
            assert holder.poll() is None
            holder.stdin.write(b"continue\n")
            holder.stdin.flush()
            assert holder.wait(timeout=30) == 0
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=30)
            thread.join(timeout=10)


def exercise(args, work):
    producer = args.producer or args.exe
    prefix = [args.exe, "--offline", "!kmon", "store"] if args.producer else [args.exe, "--store"]

    def query(base, *options, status=None):
        report = json.loads(run(*prefix, base, *options, code=int(status in ("partial", "unavailable"))))
        if "/impact" in options:
            assert report["schema"] == "kn.evidence_retirement_impact.v1"
            assert report["status"] == (status or "evaluated"), (report["status"], report["issue"])
            for flag in ("retirement_authorized", "deletion_authorized", "disk_allocation_established",
                         "uncommitted_dependents_resolved"):
                assert report[flag] is False
            if status == "unavailable":
                assert report["issue"] and report["impact_totals"] is None and report["impact_rows"] == []
                assert report["next_impact_cursor"] == "" and "impact_rows_sha256" not in report
        return report

    base = work / "owned"
    run(producer, "--produce-collection", base, "7")
    run(producer, "--produce-irp", base, "9", "-")
    before = snapshot(base)
    for key in ("7", "9"):
        compare_retired(producer, query, work, base, key)
    busy(producer, query, base)
    inventory = query(base, "/artifacts")
    report = query(base, "/impact", "7")
    validate(base, "7", inventory, report)
    assert query(base, "/impact", "77", status="unavailable")["issue"] == "collection_not_found"
    scan = query(base, "/scan-catalog")["scan_receipt"]
    files = query(base, "/scan-files")["file_receipt"]
    assert scan and files
    receipts = ["/scan-receipt", scan, "/file-receipt", files]
    cursors, joined = [], []
    while True:
        flags = ["/cursor", cursors[-1]] if cursors else []
        page = query(base, "/impact", "7", *receipts, "/limit", "2", *flags, "/json")
        assert page["impact_rows_sha256"] == report["impact_rows_sha256"] and page["impact_totals"] == report["impact_totals"]
        assert int(page["impact_offset"]) == len(joined) and 0 < len(page["impact_rows"]) <= 2
        joined.extend(page["impact_rows"])
        assert len(joined) + int(page["impact_rows_remaining"]) == len(report["impact_rows"])
        if not page["next_impact_cursor"]:
            break
        cursors.append(page["next_impact_cursor"])
    assert joined == report["impact_rows"] and len(cursors) == 3
    cursor = cursors[0]
    changed = cursor[:-1] + ("0" if cursor[-1] != "0" else "1")
    other = query(base, "/artifacts", "/limit", "2")["next_artifact_cursor"]
    for key, token in (("9", cursor), ("7", changed), ("7", other)):
        assert query(base, "/impact", key, "/cursor", token, status="unavailable")["issue"] == "impact_cursor_mismatch"
    for flags in ([], ["07"], ["7", "/limit", "4097"], ["7", "/impact", "9"], ["7", "/artifacts"],
                  ["7", "/retention"], ["7", "/scan-catalog"], ["7", "/scan-files"]):
        run(*prefix, base, "/impact", *flags, code=2)
    assert before == snapshot(base)

    loose = base / "image-sweeps/sweep-7-2.knsweep"
    sweep = json.loads((base / "image-sweeps/sweep-7-1.knsweep").read_bytes())
    payload = sweep["payload"]
    payload["sweep"]["sweep_id"] = "7-2"
    step = payload["slices"][0]
    step.update(reference_written=False, reference_sha256="", recipe_written=False, recipe_sha256="")
    for mismatch in (False, True):
        if mismatch:
            step["raw_payload_sha256"] = "0" * 64
        sweep["manifest_sha256"] = sha(encoded(payload))
        loose.write_bytes(encoded(sweep))
        report = query(base, "/impact", "7", status="partial" if mismatch else "evaluated")
        inventory = query(base, "/artifacts")
        validate(base, "7", inventory, report)
        index = next(str(i) for i, a in enumerate(inventory["artifacts"]) if a["artifact"]["path"] == loose.relative_to(base).as_posix())
        blocked = {row["impact_reason"]: row for row in report["impact_rows"] if row["declaration_depth"] is None}
        assert blocked["retained_chain"]["artifact"]["path"].endswith(".knblob")
        direct = blocked["external_referrer"]
        assert direct["artifact"]["path"].endswith("reads-7-1.knreads")
        assert index in direct["mismatched_referrer_rows" if mismatch else "matched_referrer_rows"]
    loose.write_bytes(encoded(dict(schema="kn.image_sweep.v1")))
    partial = query(base, "/impact", "7", status="partial")
    assert partial["impact_totals"]["unresolved_catalog"]["paths"] == "5"
    for row in partial["impact_rows"]:
        assert row["unknown_referrer_possible"] == (row["impact_reason"] == "unresolved_catalog")
    query(base, "/impact", "9")
    loose.unlink()

    # An approval outside both journals retains the reference even when
    # unrelated inputs of that approval are missing from this store.
    reference = next((base / "image-references").glob("*.knblob"))
    common = dict(reference_sha256=sha(reference.read_bytes()), policy_sha256="a" * 64, manifest_sha256="b" * 64)
    assessment = dict(schema="kn.image_change_assessment.v1", policy_anchor_sha256=common["policy_sha256"], **common)
    payload = dict(collection_id="77", capture_sha256="c" * 64, assessment=assessment, **common)
    approval = base / "image-approvals/assessment-77.knapprovalcase"
    approval.parent.mkdir(exist_ok=True)
    approval.write_bytes(encoded(dict(schema="kn.image_approval_publication.v1",
                                      publication_sha256=sha(encoded(payload)), payload=payload)))
    table = query(base, "/artifacts")
    assert table["missing_approval_inputs"] == "3"
    report = query(base, "/impact", "7")
    validate(base, "7", table, report)
    held = next(r for r in report["impact_rows"] if r["impact_reason"] == "external_referrer")
    assert held["artifact"]["path"] == reference.relative_to(base).as_posix()
    assert approval.relative_to(base).as_posix() in {
        table["artifacts"][int(i)]["artifact"]["path"] for i in held["matched_referrer_rows"]}
    approval.unlink()

    run(producer, "--produce-collection", base, "8")
    for stale in (["/cursor", cursor], receipts[:2], receipts[2:]):
        query(base, "/impact", "7", *stale, status="unavailable")
    shared = query(base, "/impact", "7")
    assert shared["impact_totals"]["shared_owner"] == {"paths": "1", "named_bytes": "5"}
    blob = next(r for r in shared["impact_rows"] if r["impact_reason"] == "shared_owner")
    assert len(blob["matched_referrer_rows"]) == 10 and blob["declaration_depth"] is None
    (base / blob["artifact"]["path"]).write_bytes(b"wrong")
    query(base, "/impact", "7", status="unavailable")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    parser.add_argument("--producer", type=Path, help="journal test binary when --exe is the offline CLI")
    options = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run the oracle with Python assertions enabled")
    with tempfile.TemporaryDirectory(prefix="impact-", dir=options.fixtures) as temp:
        exercise(options, Path(temp))
    print("[store.impact] retired_copies=2 image_paths=7 irp_paths=4 pages=4 mode=" +
          ("cli" if options.producer else "harness"))
