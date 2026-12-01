"""Check retained catalog allocation observations against native Windows measurements."""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


def run(args, expected=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=60)
    assert result.returncode == expected, (args[1:3], result.returncode, result.stderr[:200])
    return result.stdout


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def exercise(cli, fixture, previous, root):
    native = {}
    for line in run([fixture, "--write-allocation-bases", root]).decode().splitlines():
        label, base, page, catalog, generation, parent_bytes, region, size, state, begin, end, status, written = line.split()
        native[int(label)] = dict(base=int(base), page=int(page), catalog=catalog, generation=int(generation), parent_bytes=int(parent_bytes),
                                  region=int(region), size=int(size), state=int(state), begin=int(begin), end=int(end), status=status, written=int(written))
    assert set(native) == set(range(1, 22))
    assert native[1]["base"] < native[1]["page"] == native[3]["page"] == native[3]["base"]
    assert (native[1]["generation"], native[3]["generation"]) == (1, 2)
    assert [native[i]["state"] for i in (12, 14, 15, 16)] == [0x1000, 0x2000, 0x10000, 0x1000]
    assert native[12]["base"] == native[14]["base"] == native[16]["base"] and native[15]["base"] == 0
    assert native[12]["end"] < native[14]["begin"] <= native[14]["end"] < native[15]["begin"] <= native[15]["end"] < native[16]["begin"]
    assert native[18]["state"] == 0x2000 and native[18]["base"] == native[3]["base"] != native[1]["base"]
    assert native[2]["end"] < native[18]["begin"] <= native[18]["end"] < native[3]["begin"]
    assert native[18]["generation"] == native[1]["generation"]
    assert native[12]["generation"] == native[14]["generation"]
    assert len({native[i]["generation"] for i in (14, 15, 16)}) == 3
    assert native[19]["page"] == native[20]["page"] == native[21]["page"]
    assert native[19]["base"] < native[20]["base"] == native[21]["base"] == native[20]["page"]
    assert native[19]["generation"] == native[20]["generation"] != native[21]["generation"]
    assert native[19]["end"] < native[20]["begin"] <= native[20]["end"] < native[21]["begin"]
    files = {i: root / "cases" / f"{i}.kncase" for i in native}
    receipts = root / "case-mapping-generations"
    parents = {i: receipts / (file.name + ".knmapping") for i, file in files.items()}
    children = {i: receipts / (file.name + ".knallocation") for i, file in files.items()}
    seal = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))["Protection"]()
    policy = "LOCAL=user AND LOCAL=machine"
    prefix = b"kn.evidence_allocation.v1:"

    def command(labels):
        return [cli, "--offline", "!kmon", "relate", *(files[i] for i in labels)]

    def query(labels, *options, enabled=True, expected=0):
        select = ["/allocation-bases"] if enabled else []
        return json.loads(run([*command(labels), "/mapping-generations", receipts, *select, *options, "/json"], expected))

    def rows(report):
        return {int(Path(row["source_path"]).stem): row for row in report["observations"]}

    labels = sorted(set(native) - {9})
    report = query(labels, "/page-content", "/limit", "128")
    observed = rows(report)
    assert set(observed) == set(labels)
    for i, row in observed.items():
        truth = native[i]
        original = files[i].read_bytes()
        payload = json.loads(original)["payload"]
        ref = payload["receipt"]["reference"]
        page, = (span for span in payload["spans"] if span["role"] == "target_page")
        raw_page = bytes.fromhex(page["bytes_hex"])
        assert raw_page == bytes(range(256)) * 16 and int(page["address"]) == truth["page"]
        assert hashlib.sha256(raw_page).hexdigest() == page["sha256"]
        assert row["reference_allocation_base"] == (payload["allocation_base"] if int(payload["allocation_base"]) else None)
        if i in (5, 6, 13, 17):
            assert truth["status"] == {5: "mapping_receipt_unavailable", 6: "mapping_receipt_unavailable",
                                       13: "no_matching_allocation_query", 17: "receipt_budget_exhausted"}[i]
            assert truth["written"] == 0 and not children[i].exists()
            assert row["allocation_receipt_status"] == "receipt_unavailable" and row["allocation_observation"] is None
            assert (row["mapping_receipt_status"] == "bound") == (i in (13, 17))
            continue
        parent = parents[i].read_bytes()
        child = children[i].read_bytes()
        doc = json.loads(child)
        s = row["allocation_observation"]
        assert truth["status"] == "recorded" and len(parent) == truth["parent_bytes"] and len(child) == truth["written"]
        assert doc["schema"] == "kn.evidence_allocation.v1" and doc["statement"] == s and row["allocation_receipt_status"] == "bound"
        assert row["allocation_receipt_sha256"] == hashlib.sha256(child).hexdigest()
        assert (s["method"], s["clock"]) == ("VirtualQueryEx", "GetTickCount64")
        assert seal.decode(bytes.fromhex(doc["local_protection"])) == ("LOCAL=userANDLOCAL=machine", prefix + compact(s))
        assert s["mapping_receipt_sha256"] == hashlib.sha256(parent).hexdigest() == row["mapping_receipt_sha256"]
        assert s["original_bytes_sha256"] == hashlib.sha256(original).hexdigest()
        assert s["process_id"] == str(ref["pid"]) and s["process_create_time"] == ref["create_time"]
        assert [int(s[key]) for key in ("query_address", "region_base", "region_bytes", "state", "begin_tick", "end_tick")] == [
            truth[key] for key in ("page", "region", "size", "state", "begin", "end")]
        assert s["allocation_base"] == (str(truth["base"]) if truth["state"] != 0x10000 else None)
        assert row["catalog_assignment"]["assignment"]["generation"] == str(truth["generation"])
        if i in (14, 15, 18, 20):
            assert int(row["catalog_assignment"]["assignment"]["observed_tick"]) < truth["begin"]
            earlier = {14: 12, 15: 12, 18: 1, 20: 19}[i]
            assert row["reference_allocation_base"] == str(native[earlier]["base"])
        assert not row["mapping_key_conflict"]
    assert observed[14]["reference_allocation_base"] == observed[14]["allocation_observation"]["allocation_base"]
    assert observed[15]["reference_allocation_base"] == str(native[12]["base"]) and observed[15]["allocation_observation"]["allocation_base"] is None
    reserved = children[14].read_bytes()
    children[14].unlink()
    sparse = rows(query([14, 16]))[14]
    assert sparse["reference_allocation_base"] == str(native[12]["base"]) and sparse["allocation_observation"] is None
    children[14].write_bytes(reserved)

    ids = {row["id"]: i for i, row in observed.items()}
    seen = set()
    assert int(report["total_pairs"]) == 190 and len(report["decisions"]) == 128 and report["next_cursor"]
    tail = query(labels[::-1], "/page-content", "/limit", "128", "/cursor", report["next_cursor"])
    assert not tail["next_cursor"] and len(tail["decisions"]) == 62
    for edge in report["decisions"] + tail["decisions"]:
        a, b = sorted((ids[edge["left"]], ids[edge["right"]]))
        seen.add((a, b))
        expected = "unestablished"
        if (native[a]["catalog"] == native[b]["catalog"] and native[a]["page"] == native[b]["page"] and
                not {a, b}.intersection((5, 6, 8, 10, 11, 13, 17))):
            if 15 in (a, b):
                expected = "free_region_observed"
            else:
                expected = "same_observed_allocation_base" if native[a]["base"] == native[b]["base"] else "different_observed_allocation_bases"
        assert edge["allocation_comparison"] == expected and not edge["mapping_lifetime_bound"], (a, b, expected, edge)
        if expected != "unestablished":
            same = native[a]["generation"] == native[b]["generation"]
            assert edge["mapping_comparison"] == ("same_observed_generation" if same else "different_observed_generations")
        assert not any(edge[k] for k in ("continuous_observation_established", "execution_established", "write_established"))
    assert seen == set(itertools.combinations(labels, 2))
    few = [1, 2, 3]
    assert json.loads(run([fixture, "--read-allocation-bases", receipts, *(files[i] for i in few)])) == query(few)
    assert json.loads(run([fixture, "--read-allocation-bases", "", *(files[i] for i in few)], 1))["status"] == "invalid_input_scope"
    old = query(few, "/limit", "1", enabled=False)
    token = query(few, "/limit", "1")["next_cursor"]
    assert query(few[::-1], "/limit", "1", "/cursor", token)["offset"] == "1"
    for enabled, cursor in ((False, token), (True, old["next_cursor"])):
        assert query(few, "/limit", "1", "/cursor", cursor, enabled=enabled, expected=1)["status"] == "stale_or_invalid_cursor"
    assert query(few, "/budget-ms", "0", expected=1)["status"] == "query_budget_deferred"
    separated = query([1, 3], "/gap-ms", "0")["decisions"][0]
    assert separated["status"] == "contradicted" and separated["allocation_comparison"] == "different_observed_allocation_bases"
    if previous:
        for options in ([], ["/mapping-generations", receipts], ["/mapping-generations", receipts, "/page-content"]):
            args = [*command(few), *options, "/limit", "1", "/json"]
            assert run(args) == run([previous, *args[1:]])

    original = children[1].read_bytes()
    parent = parents[1].read_bytes()

    def encode(doc, domain=prefix, rule=policy):
        doc["local_protection"] = seal.alternate_policy(domain + compact(doc["statement"]), rule).hex()
        return compact(doc)

    free = children[15].read_bytes()
    bad_free = json.loads(free)
    bad_free["statement"]["allocation_base"] = "0"
    children[15].write_bytes(encode(bad_free))
    assert rows(query([15, 16]))[15]["allocation_receipt_status"] == "invalid_receipt"
    children[15].write_bytes(free)

    def invalid(status, parent_status="bound"):
        result = query(few, "/page-content")
        row = rows(result)[1]
        assert row["allocation_receipt_status"] == status and row["allocation_observation"] is None
        assert row["mapping_receipt_status"] == parent_status and all(e["allocation_comparison"] == "unestablished"
            for e in result["decisions"] if row["id"] in (e["left"], e["right"]))
        assert query(few, "/limit", "1", "/cursor", token, expected=1)["status"] == "stale_or_invalid_cursor"

    children[1].unlink()
    invalid("receipt_unavailable")
    assert query(few, "/limit", "1", "/cursor", old["next_cursor"], enabled=False)["offset"] == "1"
    for bad, status in ((children[2].read_bytes(), "original_bytes_mismatch"), (b" " + original, "invalid_receipt"),
                        (b"x" * 12289, "receipt_unavailable"), (encode(json.loads(original), rule="LOCAL=user"), "local_protection_unverified"),
                        (encode(json.loads(original), b"kn.evidence_mapping.v1:"), "local_protection_unverified")):
        children[1].write_bytes(bad)
        invalid(status)
    for key, value in (("process_id", "0"), ("process_create_time", "1"), ("query_address", str(native[1]["page"] + 4096)),
                       ("begin_tick", "0"), ("end_tick", str(2**64 - 1)), ("region_bytes", "4095"),
                       ("region_base", str(2**64 - 4096)), ("allocation_base", str(native[1]["page"] + 4096)),
                       ("allocation_base", "0"), ("state", "7")):
        doc = json.loads(original)
        doc["statement"][key] = value
        children[1].write_bytes(encode(doc))
        invalid("allocation_fields_mismatch")
    doc = json.loads(original)
    doc["statement"]["allocation_base"] = str(native[1]["base"] - 65536)
    children[1].write_bytes(compact(doc))
    invalid("local_protection_unverified")
    children[1].write_bytes(original)
    parents[1].unlink()
    invalid("mapping_receipt_unverified", "receipt_unavailable")
    parents[1].write_bytes(encode(json.loads(parent), b"kn.evidence_mapping.v1:"))
    invalid("mapping_receipt_bytes_mismatch")
    parents[1].write_bytes(parent)
    assert query(few, "/limit", "1", "/cursor", token)["offset"] == "1"

    # A sparse row in one catalog generation cannot bridge two incompatible
    # positive observations. The input-wide conflict precedes pagination.
    saved = children[3].read_bytes()
    doc = json.loads(saved)
    doc["statement"]["allocation_base"] = str(native[3]["base"] - 65536)
    children[3].write_bytes(encode(doc))
    group = [3, 12, 13, 14]
    conflict = query(group, "/limit", "1")
    assert all(row["mapping_key_conflict"] for row in conflict["observations"]) and conflict["next_cursor"]
    assert all(e["mapping_comparison"] == "conflicting_catalog_records" and e["allocation_comparison"] == "unestablished"
               and e["page_content"] is None for e in query(group, "/page-content")["decisions"])
    assert not any(row["mapping_key_conflict"] for row in query(group, enabled=False)["observations"])
    assert not rows(query(group + [16]))[16]["mapping_key_conflict"]
    children[3].write_bytes(saved)
    for options in (["/allocation-bases"], ["/mapping-generations", receipts, "/allocation-bases", "/allocation-bases"]):
        run([*command(few), *options], 2)
    alias = root / "alias"
    os.link(children[1], alias)
    for stream, extra in (("stdout", ["/allocation-bases"]), ("stderr", ["/invalid", "/allocation-bases"])):
        with alias.open("r+b") as output:
            result = subprocess.run([*command(few), *extra, "/mapping-generations", receipts], timeout=30,
                                    **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: output})
        assert result.returncode == 2 and not result.stderr and not result.stdout and children[1].read_bytes() == original
    # A mapping-only report has no dependency on the optional sibling's lifetime.
    children[1].unlink()
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_TEMPORARY | os.O_BINARY
    with os.fdopen(os.open(children[1], flags), "w+b") as locked:
        locked.write(original)
        locked.flush()
        target = root / "mapping-only.json"
        with target.open("wb") as output:
            result = subprocess.run([*command(few), "/mapping-generations", receipts, "/json"], stdout=output, stderr=subprocess.PIPE, timeout=30)
        assert result.returncode == 0 and json.loads(target.read_bytes()) == query(few, enabled=False)
    children[1].write_bytes(original)
    assert not list(root.rglob("*.pending-*"))

    maximum = root / "maximum"
    full = run([fixture, "--write-page-content", maximum]).decode().splitlines()[11:]
    full_paths = [maximum / "cases" / (row.split()[0] + ".kncase") for row in full]
    bases = {row.split()[1] for row in full}
    assert len(full_paths) == 32 and len(bases) == 1
    captures, calls = {}, {}
    for path in full_paths:
        payload = json.loads(path.read_bytes())["payload"]
        captures[path.name] = tuple(int(payload[key]) for key in ("capture_started_ms", "capture_ended_ms"))
        child = (maximum / "case-mapping-generations" / (path.name + ".knallocation")).read_bytes()
        statement = json.loads(child)["statement"]
        calls[path.name] = (int(statement["begin_tick"]), int(statement["end_tick"]), hashlib.sha256(child).hexdigest())
    cursor, covered = "", set()
    count = 0
    while True:
        ordered = full_paths[::-1] if cursor else full_paths
        resume = ["/cursor", cursor] if cursor else []
        result = json.loads(run([cli, "--offline", "!kmon", "relate", *ordered, "/mapping-generations", maximum / "case-mapping-generations",
                                 "/allocation-bases", "/limit", "128", "/budget-ms", "5000", *resume, "/json"]))
        names = {row["id"]: Path(row["source_path"]).name for row in result["observations"]}
        assert all(row["allocation_observation"]["allocation_base"] in bases for row in result["observations"])
        for edge in result["decisions"]:
            pair = frozenset((names[edge["left"]], names[edge["right"]]))
            assert pair not in covered and edge["allocation_comparison"] == "same_observed_allocation_base"
            covered.add(pair)
            early, late = sorted(pair, key=captures.get)
            expected = sorted((begin, end, digest) for begin, end, digest in calls.values()
                              if captures[early][1] < begin <= end < captures[late][0])
            history = edge["mapping_history"]
            actual = [(int(q["begin_tick"]), int(q["end_tick"]), q["allocation_receipt_sha256"]) for q in history["queries"]]
            assert actual == expected and history["status"] == ("committed_observed" if expected else "no_qualifying_query")
            assert history["continuous_commitment_contradicted"] is None and history["continuous_reservation_contradicted"] is None
            count += len(actual)
        cursor = result["next_cursor"]
        if not cursor:
            break
    assert covered == {frozenset((a.name, b.name)) for a, b in itertools.combinations(full_paths, 2)}
    assert count == 4960
    print("21 native cases, 190 allocation comparisons, earlier assignments across decommit/free/reuse and changed reserved or committed bases, "
          "native time brackets and raw hashes, "
          "separate reference values, budget, scope, conflict, stale cursors, output handles and 496 paginated pairs with 4,960 intermediate citations passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--previous-cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kmon-alloc-") as folder:
        exercise(args.cli.resolve(), args.fixture.resolve(), args.previous_cli, Path(folder))
