"""Check offline mapping histories against retained originals and native query results."""

import argparse
import hashlib
import itertools
import json
from pathlib import Path
import runpy
import tempfile


allocation_checks = runpy.run_path(str(Path(__file__).with_name("test-evidence-allocation.py")))
compact, run = allocation_checks["compact"], allocation_checks["run"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def endpoint_scope(payload):
    origin = payload.get("origin")
    r = payload["receipt"]["reference"]
    if not origin or r["address_space"]["legacy_assumed"]:
        return None
    return (origin["collector_scope"], origin["local_boot_id"], origin["native_epoch"], payload["collection_id"],
            r["boot_id"], r["pid"], r["create_time"], r["eprocess"], r["session_known"], r["session_id"], r["address_space"])


def exercise(cli, fixture, previous, root):
    lines = run([fixture, "--write-mapping-history", root]).decode().splitlines()
    native = {}
    for line in lines:
        label, _, page, _, _, _, base, size, state, begin, end, _, _ = line.split()
        native[int(label)] = tuple(map(int, (page, base, size, state, begin, end)))
    assert set(native) == set(range(1, 23))
    files = {i: root / "cases" / f"{i}.kncase" for i in native}
    directory = root / "case-mapping-generations"
    parents = {i: directory / (path.name + ".knmapping") for i, path in files.items()}
    children = {i: directory / (path.name + ".knallocation") for i, path in files.items()}
    originals = {i: json.loads(path.read_bytes())["payload"] for i, path in files.items()}
    scopes = {i: endpoint_scope(p) for i, p in originals.items()}

    def query(labels, *options, expected=0):
        return json.loads(run([cli, "--offline", "!kmon", "relate", *(files[i] for i in labels),
                               "/mapping-generations", directory, "/allocation-bases", *options, "/json"], expected))

    def rows(report):
        return {int(Path(row["source_path"]).stem): row for row in report["observations"]}

    def pair(report, a, b):
        observations = rows(report)
        ids = {observations[a]["id"], observations[b]["id"]}
        edge, = (e for e in report["decisions"] if {e["left"], e["right"]} == ids)
        return edge

    def history(labels, a, b):
        return pair(query(labels), a, b)["mapping_history"]

    def expected_history(status, queries=()):
        states = {int(q["state"]) for q in queries}
        return dict(policy="kn.intervening_allocation.v1", status=status, queries=list(queries),
                    continuous_commitment_contradicted=True if states & {0x10000, 0x2000} else None,
                    continuous_reservation_contradicted=True if 0x10000 in states else None)

    # Label 9 intentionally collides with a catalog assignment, tested separately.
    labels = sorted(set(native) - {9})
    first = query(labels, "/page-content", "/limit", "128")
    second = query(labels[::-1], "/page-content", "/limit", "128", "/cursor", first["next_cursor"])
    assert first["status"] == second["status"] == "ok" and second["next_cursor"] == ""
    observed = rows(first)
    assert set(observed) == set(labels) and first["observations"] == second["observations"]
    known = {}
    for i, row in observed.items():
        assert row["evidence_id"] == "bundle_payload:" + sha(compact(originals[i]))
        assert bool(row["catalog_assignment"]) == parents[i].exists()
        assert not row["capture_identity_conflict"] and not row["mapping_key_conflict"]
        if not children[i].exists():
            continue
        doc = json.loads(children[i].read_bytes())
        statement = doc["statement"]
        assert row["allocation_observation"] == statement
        assert row["allocation_receipt_sha256"] == sha(children[i].read_bytes())
        assert statement["original_bytes_sha256"] == sha(files[i].read_bytes())
        assert statement["mapping_receipt_sha256"] == sha(parents[i].read_bytes())
        assert tuple(int(statement[k]) for k in ("query_address", "region_base", "region_bytes", "state", "begin_tick", "end_tick")) == native[i]
        known[i] = row["allocation_receipt_sha256"]

    seen = set()
    numbers = {r["id"]: i for i, r in observed.items()}
    for edge in first["decisions"] + second["decisions"]:
        a, b = numbers[edge["left"]], numbers[edge["right"]]
        seen.add(tuple(sorted((a, b))))
        assert not any(edge[k] for k in ("mapping_lifetime_bound", "execution_established", "write_established",
                                         "continuous_observation_established", "causality_established"))
        if not (parents[a].exists() and parents[b].exists() and scopes[a] and scopes[a] == scopes[b] and native[a][0] == native[b][0]):
            expected = expected_history("endpoints_unqualified")
        else:
            early, late = sorted((a, b), key=lambda i: int(originals[i]["capture_started_ms"]))
            lo, hi = int(originals[early]["capture_ended_ms"]), int(originals[late]["capture_started_ms"])
            assert lo < hi
            address = native[a][0]
            witnesses = []
            for i, digest in known.items():
                _, base, size, state, begin, end = native[i]
                if scopes[i] == scopes[a] and base <= address and address + 4096 <= base + size and lo < begin <= end < hi:
                    witnesses.append(dict(observation_id=observed[i]["id"], allocation_receipt_sha256=digest,
                                          receipt_pointer="/statement", begin_tick=str(begin), end_tick=str(end), state=str(state),
                                          overlap_base=str(address), overlap_bytes="4096"))
            witnesses.sort(key=lambda q: (int(q["begin_tick"]), int(q["end_tick"]), q["observation_id"]))
            status = "no_qualifying_query"
            if witnesses:
                status = "interruption_observed" if any(q["state"] != "4096" for q in witnesses) else "committed_observed"
            expected = expected_history(status, witnesses)
        assert edge["mapping_history"] == expected, (a, b, edge["mapping_history"], expected)
    assert seen == set(itertools.combinations(labels, 2))

    assert history([1, 2, 3], 1, 3)["status"] == "committed_observed"
    assert history([7, 14, 22], 7, 22) == expected_history("no_qualifying_query")
    neighbor = history([7, 15, 22], 7, 22)
    assert native[7][0] == native[15][0] + 4096 == native[22][0]
    assert neighbor["continuous_reservation_contradicted"] and neighbor["queries"][0]["overlap_base"] == str(native[7][0])
    assert history([13, 15, 17], 13, 17)["continuous_reservation_contradicted"]
    sample = [12, 14, 15, 16]
    report = query(sample)
    locked = json.loads(run([fixture, "--read-locked-allocation-bases", directory, *(files[i] for i in sample)]))
    assert locked == report
    evidence = pair(report, 12, 16)["mapping_history"]
    assert [q["state"] for q in evidence["queries"]] == ["8192", "65536"]
    gap = pair(query(sample, "/gap-ms", "0"), 12, 16)
    assert gap["status"] == "contradicted" and gap["mapping_history"] == evidence
    assert history([12, 14, 16], 12, 16)["continuous_reservation_contradicted"] is None
    assert pair(query([7, 9, 22, 1, 15]), 7, 22)["mapping_history"] == neighbor

    if previous:
        base_args = ["--offline", "!kmon", "relate", *(files[i] for i in sample)]
        for flags in ([], ["/mapping-generations", directory], ["/mapping-generations", directory, "/page-content"]):
            args = [*base_args, *flags, "/limit", "1", "/json"]
            assert run([previous, *args]) == run([cli, *args])
        old = json.loads(run([previous, *base_args, "/mapping-generations", directory, "/allocation-bases", "/limit", "1", "/json"]))
        assert old["store_digest"] == query(sample, "/limit", "1")["store_digest"]
        assert query(sample, "/limit", "1", "/cursor", old["next_cursor"], expected=1)["status"] == "stale_or_invalid_cursor"

    # Model boundary and identity counterexamples in the private fixture only.
    # Keep the full case and both independent local receipt bindings valid.
    protection = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))["Protection"]()
    original_bytes = {i: (files[i].read_bytes(), parents[i].read_bytes(), children[i].read_bytes()) for i in sample}

    def seal(doc):
        message = doc["schema"].encode("ascii") + b":" + compact(doc["statement"])
        doc["local_protection"] = protection.alternate_policy(message, "LOCAL=user AND LOCAL=machine").hex()
        return compact(doc)

    def revise(i, start=None, end=None, capture=None, interval=None, assertions=None):
        bundle, parent, child = (json.loads(data) for data in original_bytes[i])
        payload = bundle["payload"]
        assignment = parent["statement"]["assignment"]
        if start is not None:
            payload["capture_started_ms"] = assignment["capture_begin_tick"] = str(start)
        if end is not None:
            payload["capture_ended_ms"] = assignment["capture_end_tick"] = str(end)
        if capture is not None:
            payload["origin"]["capture_id"] = assignment["capture_id"] = capture
        if interval is not None:
            child["statement"]["begin_tick"], child["statement"]["end_tick"] = map(str, interval)
        if assertions:
            ref = payload["receipt"]["reference"]
            ref.update(assertions)
            child["statement"]["process_create_time"] = ref["create_time"]
            child["statement"]["process_id"] = str(ref["pid"])
        bundle["payload_sha256"] = sha(compact(payload))
        data = compact(bundle)
        files[i].write_bytes(data)
        parent["statement"]["original_bytes_sha256"] = child["statement"]["original_bytes_sha256"] = sha(data)
        data = seal(parent)
        parents[i].write_bytes(data)
        child["statement"]["mapping_receipt_sha256"] = sha(data)
        children[i].write_bytes(seal(child))

    def restore(i):
        for path, data in zip((files[i], parents[i], children[i]), original_bytes[i]):
            path.write_bytes(data)

    trio = [12, 15, 16]
    cursor = query(trio, "/limit", "1")["next_cursor"]
    children[15].write_bytes(original_bytes[14][2])
    current = query(trio)
    assert rows(current)[15]["allocation_receipt_status"] == "original_bytes_mismatch"
    assert pair(current, 12, 16)["mapping_history"] == expected_history("no_qualifying_query")
    assert query(trio, "/limit", "1", "/cursor", cursor, expected=1)["status"] == "stale_or_invalid_cursor"
    restore(15)
    lo, hi = int(originals[12]["capture_ended_ms"]), int(originals[16]["capture_started_ms"])
    for interval, status in (((lo, lo + 1), "no_qualifying_query"), ((hi - 1, hi), "no_qualifying_query"),
                             ((lo, hi), "no_qualifying_query"), ((lo + 1, hi - 1), "interruption_observed")):
        revise(15, start=lo, end=hi, interval=interval)
        current = query(trio)
        assert rows(current)[15]["allocation_receipt_status"] == "bound"
        assert pair(current, 12, 16)["mapping_history"]["status"] == status
    restore(15)
    revise(12, end=hi)
    assert history(trio, 12, 16) == expected_history("endpoint_order_unresolved")
    restore(12)
    ref = originals[15]["receipt"]["reference"]
    changed_session = {"session_id": ref["session_id"] + 1}
    for assertions in (changed_session, {"create_time": str(int(ref["create_time"]) + 1)}, {"eprocess": "4096"},
                       {"address_space": dict(ref["address_space"], virtual_bits="57")}):
        revise(15, assertions=assertions)
        current = query(trio)
        assert rows(current)[15]["allocation_receipt_status"] == "bound"
        assert pair(current, 12, 16)["mapping_history"] == expected_history("no_qualifying_query")
    restore(15)

    shared = originals[15]["origin"]["capture_id"]
    revise(14, capture=shared)
    conflict = query(sample, "/limit", "1")
    assert {i for i, row in rows(conflict).items() if row["capture_identity_conflict"]} == {14, 15}
    assert pair(query(sample), 12, 16)["mapping_history"] == expected_history("no_qualifying_query")
    assert pair(query(sample), 12, 15)["mapping_history"] == expected_history("conflicting_capture_records")
    parents[14].unlink()
    assert pair(query(sample), 12, 16)["mapping_history"]["continuous_reservation_contradicted"]
    start, end = int(originals[14]["capture_started_ms"]), int(originals[15]["capture_ended_ms"])
    # Two valid hops can share a capture. Identical native time bounds retain
    # both originals in deterministic ID order and do not order the calls.
    tick = native[15][-1]
    revise(14, start=start, end=end, capture=shared, interval=(tick, tick))
    revise(15, start=start, end=end)
    current = query(sample)
    assert not any(row["capture_identity_conflict"] for row in rows(current).values())
    retained = pair(current, 12, 16)["mapping_history"]["queries"]
    assert [q["observation_id"] for q in retained] == sorted(rows(current)[i]["id"] for i in (14, 15))
    # Change the member with its own catalog generation so this probes the
    # capture key independently of the existing catalog-key conflict rule.
    revise(15, start=start, end=end, assertions=changed_session)
    current = query(sample)
    assert not any(row["mapping_key_conflict"] for row in rows(current).values())
    assert all(rows(current)[i]["capture_identity_conflict"] for i in (14, 15))
    assert pair(current, 12, 16)["mapping_history"] == expected_history("no_qualifying_query")
    end = int(originals[16]["capture_ended_ms"])
    revise(14, start=start, end=end, capture=shared)
    revise(15, start=start, end=end, assertions=changed_session)
    revise(16, start=start, end=end, capture=shared, assertions={"session_known": False, "session_id": 0})
    group = rows(query(sample, "/limit", "1"))
    assert not any(row["mapping_key_conflict"] for row in group.values())
    assert {i for i, row in group.items() if row["capture_identity_conflict"]} == {14, 15, 16}
    print("22 native cases, 210 pair histories, neighbor-page coverage, locked originals, strict clock boundaries, "
          "conflicting and shared capture IDs passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--cli", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--previous-cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kmon-history-") as folder:
        exercise(args.cli.resolve(), args.fixture.resolve(), args.previous_cli, Path(folder))
