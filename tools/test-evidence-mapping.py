"""Compare catalog receipts with native allocation observations and the original case bytes."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


def run(args, expected=0):
    result = subprocess.run([str(arg) for arg in args], capture_output=True, timeout=45)
    assert result.returncode == expected, (args[1:3], result.returncode, result.stderr[:300])
    return result.stdout


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def exercise(cli, fixture, root, previous):
    readings = {}
    for line in run([fixture, "--write-mappings", root]).decode().splitlines():
        label, allocation, page, catalog, generation, size = line.split()
        readings[int(label)] = (int(allocation), int(page), catalog, int(generation), int(size))
    assert set(readings) == set(range(1, 12))
    allocation, page, catalog, _, _ = readings[1]
    assert allocation < page and readings[2][:4] == (allocation, page, catalog, 1)
    assert readings[3][:4] == (page, page, catalog, 2)
    assert readings[4][:2] == (page, page) and readings[4][2] != catalog and readings[4][3] == 1
    paths = {i: root / "cases" / f"{i}.kncase" for i in readings}
    receipts = root / "case-mapping-generations"
    windows = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))
    protection = windows["Protection"]()
    boot = windows["os_boot_guid"]()

    def receipt(i):
        return receipts / (paths[i].name + ".knmapping")

    def command(labels):
        return [cli, "--offline", "!kmon", "relate", *(paths[i] for i in labels)]

    def query(labels, *options, expected=0):
        return json.loads(run([*command(labels), "/mapping-generations", receipts, *options, "/json"], expected))

    def pair(left, right):
        return query([left, right])["decisions"][0]

    def observations(report):
        return {int(Path(row["source_path"]).stem): row for row in report["observations"]}

    real = [i for i in readings if i != 9]
    report = query(real)
    rows = observations(report)
    assert report["status"] == "ok" and not report["mapping_lifetime_bound"]
    for i, row in rows.items():
        raw = paths[i].read_bytes()
        original = json.loads(raw)["payload"]
        assert original["receipt"]["reference"] == row["reference"] and b"mapping_catalog_scope" not in raw
        if i in (5, 6):
            assert not receipt(i).exists() and readings[i][4] == 0
            assert row["mapping_receipt_status"] == "receipt_unavailable" and row["catalog_assignment"] is None
            continue
        data = receipt(i).read_bytes()
        doc = json.loads(data)
        statement = row["catalog_assignment"]
        facts = statement["assignment"]
        assert not row["mapping_key_conflict"] and row["mapping_receipt_status"] == "bound"
        assert row["mapping_receipt_sha256"] == hashlib.sha256(data).hexdigest() and readings[i][4] == len(data)
        assert statement == doc["statement"] and statement["original_bytes_sha256"] == hashlib.sha256(raw).hexdigest()
        assert facts["catalog_scope"] == readings[i][2] == row["origin"]["collector_scope"]
        assert facts["capture_id"] == row["origin"]["capture_id"] and row["origin"]["local_boot_id"] == boot
        assert int(facts["range_base"]) == readings[i][1] and int(facts["range_size"]) == 4096
        assert int(facts["generation"]) == int(row["reference"]["mapping_generation"]) == readings[i][3]
        assert int(facts["reference_address"]) == readings[i][1] + i
        assert facts["observed_tick"] == row["event_tick"] and facts["observed_filetime"] == row["event_filetime"]
        assert facts["page_sha256"] == hashlib.sha256(bytes(range(256)) * 16).hexdigest()
        assert protection.decode(bytes.fromhex(doc["local_protection"])) == (
            "LOCAL=userANDLOCAL=machine", b"kn.evidence_mapping.v1:" + compact(statement))
    for a, b, expected in ((1, 2, "same_observed_generation"), (1, 3, "different_observed_generations"),
                           (1, 4, "different_catalogs"), (3, 4, "different_catalogs"),
                           (4, 5, "unestablished"), (5, 6, "unestablished"), (1, 7, "different_ranges"),
                           (3, 8, "process_assertions_differ"), (3, 10, "different_source_context"),
                           (3, 11, "address_contract_unconfirmed")):
        edge = pair(a, b)
        assert edge["mapping_comparison"] == expected and not edge["mapping_lifetime_bound"], (a, b, edge)
    assert pair(1, 4)["similarity_only"]["same_mapping_generation_label"]
    conflict = query([1, 2, 3, 9], "/limit", "1")
    assert {i for i, row in observations(conflict).items() if row["mapping_key_conflict"]} == {1, 2, 9}
    assert all(edge["mapping_comparison"] == "conflicting_catalog_records" for edge in query([9, 3, 2, 1])["decisions"])

    few = [1, 2, 3]
    legacy = [*command(few), "/limit", "1", "/json"]
    old = run(legacy)
    assert b"mapping_comparison" not in old and b"catalog_assignment" not in old
    if previous:
        assert run([previous, *legacy[1:]]) == old
        for options in ([], ["/publication-times", receipts, "/arrival-times", receipts, "/event-times", receipts, "/etw-deliveries"]):
            mixed = [*command([4, 5, 6]), *options, "/json"]
            assert run([previous, *mixed[1:]]) == run(mixed)
    cursor = query(few, "/limit", "1")["next_cursor"]
    assert query(few[::-1], "/limit", "1", "/cursor", cursor)["offset"] == "1"
    assert query(few, "/limit", "1", "/cursor", json.loads(old)["next_cursor"], expected=1)["status"] == "stale_or_invalid_cursor"
    sealed = receipt(1).read_bytes()
    original = paths[1].read_bytes()

    def check_unknown(status):
        result = query(few, "/page-content")
        row = observations(result)[1]
        assert row["mapping_receipt_status"] == status and not row["catalog_assignment"]
        assert all(edge["mapping_comparison"] == "unestablished" and edge["page_content"] is None for edge in result["decisions"]
                   if row["id"] in (edge["left"], edge["right"]))
        assert query(few, "/limit", "1", "/cursor", cursor, expected=1)["status"] == "stale_or_invalid_cursor"

    def changed(field, value, rule=None):
        doc = json.loads(sealed)
        doc["statement"]["assignment"][field] = value
        if rule:
            doc["local_protection"] = protection.alternate_policy(b"kn.evidence_mapping.v1:" + compact(doc["statement"]), rule).hex()
        return compact(doc)

    receipt(1).unlink()
    check_unknown("receipt_unavailable")
    for data, status in ((receipt(2).read_bytes(), "original_bytes_mismatch"),
                         (changed("generation", "2"), "local_protection_unverified"),
                         (changed("generation", "2", "LOCAL=user AND LOCAL=machine"), "mapping_fields_mismatch"),
                         (changed("generation", "1", "LOCAL=user"), "local_protection_unverified"),
                         (b"\xef\xbb\xbf" + sealed, "invalid_receipt"), (b"x" * 12289, "receipt_unavailable")):
        receipt(1).write_bytes(data)
        check_unknown(status)
    receipt(1).write_bytes(sealed)
    paths[1].write_bytes(b"\xef\xbb\xbf" + original)
    check_unknown("original_bytes_mismatch")
    paths[1].write_bytes(original)
    assert query(few, "/limit", "1", "/cursor", cursor)["offset"] == "1"
    # A locally protected statement and a matching full page still cannot
    # reconcile a second successful read with different bytes at the same VA.
    bundle = json.loads(original)
    payload = bundle["payload"]
    payload["spans"].append(dict(address=str(readings[1][1] + 1), requested="1", role="target_head", state="valid",
                                 sha256=hashlib.sha256(b"\xff").hexdigest(), bytes_hex="ff"))
    payload["span_count"] = "2"
    payload["read_set_complete"] = False
    bundle["payload_sha256"] = hashlib.sha256(compact(payload)).hexdigest()
    conflicting = compact(bundle)
    paths[1].write_bytes(conflicting)
    doc = json.loads(sealed)
    doc["statement"]["original_bytes_sha256"] = hashlib.sha256(conflicting).hexdigest()
    message = b"kn.evidence_mapping.v1:" + compact(doc["statement"])
    doc["local_protection"] = protection.alternate_policy(message, "LOCAL=user AND LOCAL=machine").hex()
    receipt(1).write_bytes(compact(doc))
    check_unknown("mapping_fields_mismatch")
    receipt(1).write_bytes(sealed)
    paths[1].write_bytes(original)
    alias = root / "output-alias"
    os.link(receipt(1), alias)
    for stream, extra in (("stdout", []), ("stderr", ["/invalid"])):
        with alias.open("r+b") as sink:
            result = subprocess.run([*command(few), *extra, "/mapping-generations", receipts], timeout=30,
                                    **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink})
        assert result.returncode == 2 and not result.stdout and not result.stderr and receipt(1).read_bytes() == sealed
    for options in (["/mapping-generations"], ["/mapping-generations", "/json"],
                    ["/mapping-generations", receipts, "/mapping-generations", receipts]):
        run([*command(few), *options], 2)
    assert not list(root.rglob("*.pending-*"))
    print("Owned same-address remap, two catalog runs, 11 originals, exact local protection, ambiguous assignments, "
          "legacy compatibility, cursor changes and both output aliases passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--previous-cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kmon-mapping-") as folder:
        exercise(args.cli.resolve(), args.fixture.resolve(), Path(folder), args.previous_cli)
