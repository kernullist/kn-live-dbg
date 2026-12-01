"""Check read assignments across a real release and recommit at the same Windows page."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import tempfile


allocation_checks = runpy.run_path(str(Path(__file__).with_name("test-evidence-allocation.py")))
compact, run = allocation_checks["compact"], allocation_checks["run"]
POLICY = "kn.allocation_read_assignment.v3"


def file_hashes(root):
    return {p: hashlib.sha256(p.read_bytes()).digest() for p in root.rglob("*") if p.is_file()}


def check_previous_captures(cli, previous, previous_fixture, root):
    native = {}
    for line in run([previous_fixture, "--write-allocation-bases", root]).decode().splitlines():
        label, _, _, _, generation, *_ = line.split()
        native[int(label)] = int(generation)
    assert set(native) == set(range(1, 22))
    originals = file_hashes(root)
    labels = (1, 2, 3, 19, 20, 21)
    paths = [root / "cases" / f"{i}.kncase" for i in labels]
    mapping = ["/mapping-generations", root / "case-mapping-generations"]
    command = ["--offline", "!kmon", "relate", *paths]
    for options in ([], mapping, [*mapping, "/page-content"]):
        args = [*command, *options, "/json"]
        assert run([cli, *args]) == run([previous, *args])
    allocation_args = [*command, *mapping, "/allocation-bases", "/json"]
    for reader in (previous, cli):
        report = json.loads(run([reader, *allocation_args]))
        assignments = {int(Path(row["source_path"]).stem): int(row["catalog_assignment"]["assignment"]["generation"])
                       for row in report["observations"]}
        assert assignments == {label: native[label] for label in labels}
    assert file_hashes(root) == originals
    print("Replayed six assignments from the previous collector, with identical default, mapping and page-content output.")


def exercise(exe, fixture, previous, root):
    truth = {}
    for line in run([fixture, "--write-allocation-order", root]).decode().splitlines():
        (label, query_base, page, _, generation, _, _, _, state, begin, end, status, _,
         windows_read_base, asserted, assigned, read_tick, active, field_end, field_begin, field_filetime) = line.split()
        assert status == "recorded" and int(state) == 0x1000
        truth[int(label)] = dict(page=int(page), query_base=int(query_base), read_base=int(windows_read_base),
                                 asserted=int(asserted), assigned=int(assigned), generation=int(generation),
                                 read_tick=int(read_tick), begin=int(begin), end=int(end), active=bool(int(active)),
                                 field_begin=int(field_begin), field_end=int(field_end), field_filetime=int(field_filetime))
    assert set(truth) == {19, 20, 21, 23, 24, 25}
    old, changed, fresh = (truth[i] for i in (19, 20, 21))
    assert len({r["page"] for r in truth.values()}) == 1
    assert old["read_base"] == old["query_base"] == changed["read_base"] < changed["query_base"] == fresh["read_base"] == fresh["page"]
    assert old["generation"] == changed["generation"] != fresh["generation"]
    assert old["active"] and not changed["active"] and fresh["active"]
    assert old["end"] < changed["read_tick"] < changed["begin"] <= changed["end"] < fresh["read_tick"]
    for i, row in truth.items():
        assert row["read_tick"] < row["begin"] <= row["end"]
        assert row["asserted"] == row["assigned"] == (row["read_base"] if i in (23, 24) else 0)
        source = old if i == 20 else row
        assert (row["field_begin"], row["field_end"], row["field_filetime"]) == (source["begin"], source["end"], 0)

    paths = {i: root / "cases" / (str(i) + ".kncase") for i in truth}
    expected_page = bytes(range(256)) * 16
    for i, path in paths.items():
        payload = json.loads(path.read_bytes())["payload"]
        span, = (span for span in payload["spans"] if span["role"] == "target_page")
        assert int(span["address"]) == truth[i]["page"] and bytes.fromhex(span["bytes_hex"]) == expected_page
        assert span["sha256"] == hashlib.sha256(expected_page).hexdigest()
        assert int(payload["allocation_base"]) == truth[i]["asserted"]
    receipts = root / "case-mapping-generations"
    children = {i: receipts / (file.name + ".knallocation") for i, file in paths.items()}
    originals = file_hashes(root)
    def query(labels, *, product=exe, bases=True, options=(), expected=0):
        args = [product, "--offline", "!kmon", "relate", *(paths[i] for i in labels), "/mapping-generations", receipts]
        return run([*args, *(["/allocation-bases"] if bases else []), *options, "/json"], expected=expected)

    def check_pair(labels, expected_conflict):
        result = json.loads(query(labels, options=["/page-content"]))
        assert result["allocation_assignment_policy"] == POLICY
        assert all(row["mapping_key_conflict"] == expected_conflict for row in result["observations"])
        edge, = result["decisions"]
        assert not edge["mapping_lifetime_bound"] and not edge["continuous_observation_established"]
        if expected_conflict:
            assert edge["mapping_comparison"] == "conflicting_catalog_records" and edge["page_content"] is None
        return result, edge

    result, edge = check_pair([19, 20], False)
    assert edge["mapping_comparison"] == "same_observed_generation" and edge["allocation_comparison"] == "different_observed_allocation_bases"
    assert edge["page_content"] is not None
    for row in result["observations"]:
        assert row["allocation_receipt_status"] == "bound" and row["reference_allocation_base"] is None
    _, edge = check_pair([20, 21], False)
    assert edge["mapping_comparison"] == "different_observed_generations" and edge["allocation_comparison"] == "same_observed_allocation_base"
    # Include a later read that claims the same key. Both different native bases now fall strictly between read endpoints.
    group = [19, 20, 25]
    interior = json.loads(query(group))
    assert all(row["mapping_key_conflict"] for row in interior["observations"])
    assert all(edge["mapping_comparison"] == "conflicting_catalog_records" for edge in interior["decisions"])
    token = json.loads(query(group, options=["/limit", "1"]))["next_cursor"]
    assert token and json.loads(query(group[::-1], options=["/limit", "1", "/cursor", token]))["offset"] == "1"

    # Controlled timing variant of a valid native receipt. A tied endpoint cannot order this query.
    native_receipt = children[19].read_bytes()
    doc = json.loads(native_receipt)
    statement = doc["statement"]
    statement["begin_tick"] = str(old["read_tick"])
    protect = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))["Protection"]()
    def seal(document):
        message = document["schema"].encode("ascii") + b":" + compact(document["statement"])
        document["local_protection"] = protect.alternate_policy(message, "LOCAL=user AND LOCAL=machine").hex()
        return compact(document)
    children[19].write_bytes(seal(doc))
    boundary = json.loads(query(group))
    assert all(row["allocation_receipt_status"] == "bound" and not row["mapping_key_conflict"] for row in boundary["observations"])
    assert json.loads(query(group, options=["/limit", "1", "/cursor", token], expected=1))["status"] == "stale_or_invalid_cursor"
    children[19].write_bytes(native_receipt)

    # A verified read tick follows its byte read. A capture that already started
    # when the query finished cannot prove its bytes were read after that query.
    bundle = json.loads(paths[25].read_bytes())
    parent = json.loads((receipts / (paths[25].name + ".knmapping")).read_bytes())
    payload = bundle["payload"]
    payload["capture_started_ms"] = parent["statement"]["assignment"]["capture_begin_tick"] = str(changed["end"])
    bundle["payload_sha256"] = hashlib.sha256(compact(payload)).hexdigest()
    extra = compact(bundle)
    paths[26] = root / "cases" / "26.kncase"
    paths[26].write_bytes(extra)
    parent["statement"]["original_bytes_sha256"] = hashlib.sha256(extra).hexdigest()
    extra_parent = receipts / (paths[26].name + ".knmapping")
    extra_parent.write_bytes(seal(parent))
    overlap = json.loads(query([19, 20, 26]))
    assert all(row["mapping_receipt_status"] == "bound" and not row["capture_identity_conflict"] for row in overlap["observations"])
    assert not any(row["mapping_key_conflict"] for row in overlap["observations"]), "overlapping read session used as a later endpoint"
    # With both parents present, their incompatible clocks also disqualify the capture.
    disputed = json.loads(query([*group, 26]))
    capture_status = {int(Path(row["source_path"]).stem): (row["mapping_receipt_status"], row["mapping_key_conflict"],
                                                          row["capture_identity_conflict"]) for row in disputed["observations"]}
    assert capture_status == {i: ("bound", False, i in (25, 26)) for i in (*group, 26)}, capture_status
    extra_parent.unlink()
    paths.pop(26).unlink()

    if previous:
        old_result = json.loads(query([19, 20], product=previous))
        assert all(row["mapping_key_conflict"] for row in old_result["observations"])
        for labels in ([19, 20], group):
            assert query(labels, bases=False, options=["/page-content"]) == query(labels, product=previous, bases=False, options=["/page-content"])
        prior = json.loads(query(group, product=previous, options=["/limit", "1"]))["next_cursor"]
        for product, cursor in ((exe, prior), (previous, token)):
            assert json.loads(query(group, product=product, options=["/limit", "1", "/cursor", cursor], expected=1))["status"] == "stale_or_invalid_cursor"
    stored = {i: children[i].read_bytes() for i in (23, 24)}
    for missing in ((), (23,), (24,), (23, 24)):
        for i in stored:
            if i in missing:
                children[i].unlink(missing_ok=True)
            else:
                children[i].write_bytes(stored[i])
        result, _ = check_pair([23, 24], True)
        assert {int(row["reference_allocation_base"]) for row in result["observations"]} == {old["read_base"], fresh["read_base"]}
        assert sum(row["allocation_receipt_status"] == "bound" for row in result["observations"]) == 2 - len(missing)
        if previous and len(missing) == 2:
            legacy = json.loads(query([23, 24], product=previous))
            assert not any(row["mapping_key_conflict"] for row in legacy["observations"])
    for i, data in stored.items():
        children[i].write_bytes(data)
    assert file_hashes(root) == originals
    print(f"Six native reads, one release/recommit, independent query brackets, four receipt combinations and "
          f"{len(originals)} pristine originals verified. Previous reader={bool(previous)}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cli", "fixture", "previous", "previous-fixture"):
        parser.add_argument("--" + name, type=Path, required=name in ("cli", "fixture"))
    args = parser.parse_args()
    if args.previous_fixture and not args.previous:
        parser.error("--previous-fixture requires --previous")
    cli = args.cli.resolve(strict=True)
    previous = args.previous.resolve(strict=True) if args.previous else None
    with tempfile.TemporaryDirectory() as tmp:
        exercise(cli, args.fixture.resolve(strict=True), previous, Path(tmp))
    if args.previous_fixture:
        with tempfile.TemporaryDirectory() as tmp:
            check_previous_captures(cli, previous, args.previous_fixture.resolve(strict=True), Path(tmp))
