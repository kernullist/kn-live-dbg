"""Check original temporal bundle and companion reads against private Windows fixtures."""
import argparse
import ctypes
from ctypes import wintypes
import hashlib
import itertools
import json
from pathlib import Path
import runpy
import tempfile


SUPPORT = runpy.run_path(str(Path(__file__).with_name("test-evidence-event-time.py")))
run = SUPPORT["run"]
EXT = dict(publication=".knpubtime", arrival=".knarrival", event_clock=".kneventtime",
           etw_delivery=".knetwdelivery", mapping=".knmapping", allocation=".knallocation")
ROLES = ("bundle", *EXT)
POLICIES = dict(publication="kn.evidence_publication.v1", arrival="kn.evidence_arrival.v1",
                event_clock="kn.evidence_event_time.v1", etw_delivery="kn.evidence_etw_delivery.v1",
                mapping="kn.evidence_mapping.v1", allocation="kn.evidence_allocation.v1:kn.allocation_read_assignment.v3")
LIMIT = 12 * 1024


def distinct(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("duplicate key")
    return obj


def decoded(raw):
    return json.loads(raw, object_pairs_hook=distinct)


def same(a, b):
    if json.dumps(a, sort_keys=True, allow_nan=False) != json.dumps(b, sort_keys=True, allow_nan=False):
        raise AssertionError("temporal input mismatch")


def expected(role, data=None, *, status="complete", size=None, error=None):
    limit = 2 * 1024 * 1024 if role == "bundle" else LIMIT
    if data is not None:
        size = len(data)
    return dict(status=status, limit_bytes=str(limit), file_bytes=None if size is None else str(size),
                bytes_read=str(len(data) if data else 0), win32_error=str(error) if error else None,
                bytes_sha256=hashlib.sha256(data).hexdigest() if data is not None else None)


def exercise(cli, fixture, recorder, root, previous):
    counts = dict(queries=0, records=0, pairs=0, locked=0, legacy=0, bindings=0)

    def query(files, *opts, status=0, details=True, program=cli):
        counts["queries"] += 1
        args = [program, "--offline", "!kmon", "relate", *files, *opts, "/json"]
        return decoded(run([*args, "/input-reads"] if details else args, status))

    def check(report, files, truth, limit=64):
        same(report["input_reads"], dict(schema="kn.temporal_input_reads.v1", scope="bundles_and_companions",
                                         inputs=truth))
        counts["records"] += sum(v is not None for row in truth for v in row.values())
        same(report["requested_inputs"], str(len(files)))
        indices = set()
        selected = [key for key in POLICIES if truth[0][key] is not None]
        identity = "kn.local_temporal_candidate.v1:kn.temporal_input_reads.v1:"
        identity += "".join(POLICIES[key] + ":" for key in selected)
        members = {}
        for row in report["observations"]:
            index = int(row["input_index"])
            assert index not in indices and 0 <= index < len(files)
            indices.add(index)
            same(row["input_index"], str(index))
            same(row["source_path"], str(files[index]))
            # The fixture writes canonical UTF-8 bundles. Only the byte
            # observation, not the normalized observation ID, includes a BOM.
            raw = files[index].read_bytes().removeprefix(b"\xef\xbb\xbf")
            key = "observation:" + hashlib.sha256(raw).hexdigest()
            same(row["id"], key)
            payload = decoded(raw)["payload_sha256"]
            same(row["evidence_id"], "bundle_payload:" + payload)
            reads = {role: truth[index][role] for role in ROLES}
            member = key + ":" + payload + ";" + json.dumps(reads, separators=(",", ":")) + ";"
            for role in selected:
                pin = reads[role]["bytes_sha256"]
                same(row[role + "_receipt_sha256"], pin)
                member += row[role + "_receipt_status"] + ":" + (pin or "") + ";"
            members[key] = member
        same(len(indices), int(report["accepted_inputs"]))
        assert not indices or indices == set(range(len(files)))
        if indices:
            same(len(members), len(files))
            identity += "".join(members[k] for k in sorted(members))
            store = hashlib.sha256(identity.encode()).hexdigest()
            same(report["store_digest"], store)
            binding = ":kn.intervening_allocation.v1" if "allocation" in selected else ""
            same(report["query_digest"], hashlib.sha256(f"{store}:30000:{limit}{binding}".encode()).hexdigest())
            counts["bindings"] += 1
        else:
            assert not any(report[k] for k in ("store_digest", "query_digest", "next_cursor", "decisions"))

    def compare(files, opts, truth):
        new = query(files, *opts)
        check(new, files, truth)
        old = query(files, *opts, details=False)
        if previous:
            same(old, query(files, *opts, program=previous, details=False))
            counts["legacy"] += 1
        assert "input_reads" not in old and new["store_digest"] != old["store_digest"]
        assert len(old["observations"]) == len(new["observations"]) == len(files)
        for row, original in zip(new["observations"], old["observations"]):
            same({k: v for k, v in row.items() if k != "input_index"}, original)
        assert len(new["decisions"]) == len(old["decisions"]) > 0
        for edge, other in zip(new["decisions"], old["decisions"]):
            counts["pairs"] += 1
            for report, item in ((old, other), (new, edge)):
                text = ":".join((report["policy"], report["query_digest"], item["left"], item["right"]))
                same(item["id"], "relation:" + hashlib.sha256(text.encode()).hexdigest())
            same({k: v for k, v in edge.items() if k != "id"}, {k: v for k, v in other.items() if k != "id"})
        return new

    def inputs(files, directories):
        return [{role: expected(role, path.read_bytes()) if role == "bundle" else
                 expected(role, (directories[role] / (path.name + EXT[role])).read_bytes()) if role in directories
                 else None for role in ROLES} for path in files]

    def pathset(folder):
        return [folder / f"{i}.kncase" for i in (3, 1, 2)]

    cases = root / "cases"
    cases.mkdir()
    publication = root / "case-publication-times"
    run([fixture, "--publish-times", cases, publication, LIMIT])
    files = pathset(cases)
    compare(files, [], inputs(files, {}))
    compare(files, ["/publication-times", publication], inputs(files, dict(publication=publication)))
    arrivals = root / "incoming"
    arrivals.mkdir()
    arrival = root / "case-arrival-times"
    run([fixture, "--write-arrivals", arrivals, arrival])
    compare(pathset(arrivals), ["/arrival-times", arrival], inputs(pathset(arrivals), dict(arrival=arrival)))

    # Fill all 224 slots. Rotate the arguments on every page while
    # preserving one cursor chain and an independently enumerated pair set.
    absent = root / "absent"
    absent.mkdir()
    maximum = [arrivals / f"{i}.kncase" for i in range(1, 33)]
    wanted = inputs(maximum, dict(arrival=arrival))
    for item in wanted:
        for role in EXT:
            if role != "arrival":
                item[role] = expected(role, status="attributes_failed", error=2)
    maximum_options = ["/arrival-times", arrival, "/publication-times", absent, "/event-times", absent,
                       "/etw-deliveries", "/mapping-generations", absent, "/allocation-bases", "/limit", 128]
    cursor = None
    pairs = []
    for page in range(4):
        current = query(maximum, *maximum_options, *(["/cursor", cursor] if page else []))
        check(current, maximum, wanted, 128)
        if page == 0:
            digest = current["query_digest"]
            ids = sorted(row["id"] for row in current["observations"])
        same(current["query_digest"], digest)
        same(current["offset"], str(len(pairs)))
        same(current["total_pairs"], "496")
        pairs.extend((edge["left"], edge["right"]) for edge in current["decisions"])
        cursor = current["next_cursor"]
        assert bool(cursor) == (page < 3)
        maximum = maximum[1:] + maximum[:1]
        wanted = wanted[1:] + wanted[:1]
    same(pairs, list(itertools.combinations(ids, 2)))
    counts["paged_pairs"] = len(pairs)

    mapped = root / "mapped"
    mapped.mkdir()
    run([fixture, "--write-allocation-bases", mapped])
    mapping = mapped / "case-mapping-generations"
    group = pathset(mapped / "cases")
    intact = compare(group, ["/mapping-generations", mapping, "/allocation-bases"],
                     inputs(group, dict(mapping=mapping, allocation=mapping)))
    # The fixture takes exclusive locks after loading. Fresh opens must fail.
    same(decoded(run([fixture, "--read-locked-inputs", mapping, *group])), intact)

    etw = root / "etw"
    etw.mkdir()
    etl, headers = SUPPORT["capture"](recorder, etw / "recording", "--delivery-markers")
    assert sorted(int(h["event_id"]) for h in headers) == [4101, 4102, 4103]
    run([fixture, "--write-etw-deliveries", etw, *etl])
    event = etw / "case-event-times"
    group = [etw / "cases" / f"{i}.kncase" for i in (9, 1, 2, 3, 7, 11, 12)]
    opts = ["/event-times", event, "/etw-deliveries"]
    truth = inputs(group, dict(event_clock=event, etw_delivery=event))
    full = compare(group, opts, truth)
    relations = [edge["etw_delivery_relation"] for edge in full["decisions"]]
    assert {r["identity"] for r in relations} == {"same_ring_record", "distinct_ring_records",
                                                  "different_subscription_generation", "different_ring_epoch"}
    for r in relations:
        if r["identity"].startswith("different_"):
            assert r["ring_order"] == "unestablished" and r["intervening_sequence_positions"] is None
    first = query(group, *opts, "/limit", 1)
    cursor = first["next_cursor"]
    assert cursor
    other = query(group[::-1], *opts, "/limit", 1, "/cursor", cursor)
    check(other, group[::-1], truth[::-1], 1)
    same(other["store_digest"], first["store_digest"])
    same(other["offset"], "1")
    assert query(group, *opts, "/limit", 1, "/cursor", cursor, details=False, status=1)["status"] == "stale_or_invalid_cursor"
    parent = event / (group[0].name + EXT["event_clock"])
    saved = parent.read_bytes()
    try:
        parent.write_bytes(b"")
        missing_clock = query(group, *opts, "/limit", 1, "/cursor", cursor, status=1)
        assert missing_clock["status"] == "stale_or_invalid_cursor" and not missing_clock["decisions"]
        same(missing_clock["input_reads"]["inputs"][0]["event_clock"], expected("event_clock", b"", status="empty_file"))
        row, = [r for r in missing_clock["observations"] if r["input_index"] == "0"]
        assert row["event_clocks"] is None and row["etw_delivery_receipt_status"] == "event_clock_unverified"
        assert row["etw_delivery"] is None
    finally:
        parent.write_bytes(saved)
    same(query(group, *opts), full)

    # Mixed failures are diagnostics. Only a parsed and bound receipt
    # can supply timing or identity evidence.
    mixed = root / "companions"
    mixed.mkdir()
    target = files[0]
    names = {key: mixed / (target.name + ext) for key, ext in EXT.items()}
    options = ["/publication-times", mixed, "/arrival-times", mixed, "/event-times", mixed,
               "/etw-deliveries", "/mapping-generations", mixed, "/allocation-bases"]
    names["publication"].write_bytes(b"")
    names["arrival"].write_bytes(b"{")
    names["event_clock"].write_bytes(b"x" * (LIMIT + 1))
    names["etw_delivery"].mkdir()
    names["mapping"].write_bytes(b"\xff")
    missing = lambda role: expected(role, status="attributes_failed", error=2)
    truth = [dict(bundle=expected("bundle", p.read_bytes()), **{k: missing(k) for k in EXT}) for p in files]
    truth[0].update(publication=expected("publication", b"", status="empty_file"), arrival=expected("arrival", b"{"),
                    event_clock=expected("event_clock", status="size_limit_exceeded", size=LIMIT + 1),
                    etw_delivery=expected("etw_delivery", status="directory_rejected"), mapping=expected("mapping", b"\xff"))
    failed = query(files, *options)
    check(failed, files, truth)
    for obs in failed["observations"]:
        assert all(obs[name + "_receipt_status"] != "bound" for name in EXT)
    for decision in failed["decisions"]:
        assert decision["etw_delivery_relation"]["identity"] == "unestablished"
        assert decision["event_clock_order"]["source_event_order"] == "unestablished"

    # Identical validation status and no digest. The failed read stage
    # still participates in the new cursor binding.
    start = query(files, *options, "/limit", 1)
    names["event_clock"].unlink()
    stale = query(files, *options, "/limit", 1, "/cursor", start["next_cursor"], status=1)
    assert stale["status"] == "stale_or_invalid_cursor" and stale["store_digest"] != start["store_digest"]
    truth[0]["event_clock"] = missing("event_clock")
    check(stale, files, truth, 1)
    # A byte change that preserves the normalized payload must also
    # invalidate the read cursor when no companions were requested.
    prior = query(files, "/limit", 1)
    raw = target.read_bytes()
    try:
        target.write_bytes(b"\xef\xbb\xbf" + raw)
        stale = query(files, "/limit", 1, "/cursor", prior["next_cursor"], status=1)
        assert stale["status"] == "stale_or_invalid_cursor"
        check(stale, files, inputs(files, {}), 1)
    finally:
        target.write_bytes(raw)

    # Reject the whole observation set, but keep attempted input
    # records and the unattempted suffix, including requested companions.
    def unfinished():
        return {role: expected(role, status="not_attempted") for role in ROLES}

    bad = root / "unavailable.kncase"
    partial = [target, bad, files[2]]
    for data, result in ((None, missing("bundle")), (b"", expected("bundle", b"", status="empty_file")),
                         (b"{", expected("bundle", b"{")), (b"x" * (2**21 + 1),
                          expected("bundle", status="size_limit_exceeded", size=2**21 + 1))):
        if data is not None:
            bad.write_bytes(data)
        report = query(partial, *options, status=1)
        assert report["status"] == "input_unavailable_or_corrupt" and report["issue"] == "input:1"
        assert not report["observations"] and not report["decisions"]
        check(report, partial, [truth[0], dict(unfinished(), bundle=result), unfinished()])
    duplicate = [target, target, files[1]]
    report = query(duplicate, *options, status=1)
    assert report["status"] == "duplicate_observation"
    check(report, duplicate, [truth[0], dict(unfinished(), bundle=truth[0]["bundle"]), unfinished()])
    for mode, status in (("--cancel-inputs", "cancelled"), ("--zero-inputs", "input_budget_deferred")):
        report = decoded(run([fixture, mode, *files]))
        same(report["status"], status)
        check(report, files, [dict.fromkeys(EXT) | {"bundle": expected("bundle", status="not_attempted")} for _ in files])

    # Deny opening one real Windows file at a time. Keep every other
    # companion readable and compare all slots, including unread ones.
    win = ctypes.WinDLL("kernel32", use_last_error=True)
    win.CreateFileW.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                                wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    win.CreateFileW.restype = wintypes.HANDLE
    win.CloseHandle.argtypes = (wintypes.HANDLE,)
    names["etw_delivery"].rmdir()
    for p in names.values():
        p.write_bytes(b"{}")
    truth[0] = dict(bundle=expected("bundle", raw), **{k: expected(k, b"{}") for k in EXT})
    for role, path in dict(bundle=target, **names).items():
        handle = win.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)
        if handle == wintypes.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            result = expected(role, status="open_failed", error=32)
            if role == "bundle":
                wanted = [dict(unfinished(), bundle=result), unfinished(), unfinished()]
            else:
                wanted = [dict(truth[0], **{role: result}), *truth[1:]]
            check(query(files, *options, status=int(role == "bundle")), files, wanted)
            counts["locked"] += 1
        finally:
            assert win.CloseHandle(handle)
    check(query(files, *options), files, truth)
    assert not run([cli, "--offline", "!kmon", "relate", *files, "/input-reads", "/INPUT-READS"], 2)
    print("Temporal input reads passed", counts)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser()
    for name in ("cli", "fixture", "recorder", "previous-cli"):
        parser.add_argument("--" + name, type=Path, required=name != "previous-cli")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-temporal-inputs-") as directory:
        exercise(args.cli.resolve(), args.fixture.resolve(), args.recorder.resolve(), Path(directory),
                 args.previous_cli.resolve() if args.previous_cli else None)
