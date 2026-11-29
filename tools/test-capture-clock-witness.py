"""Check offline capture order against original bundles, native QPC and an independent ES256 signer."""
import argparse
import copy
import ctypes
import hashlib
import itertools
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import uuid


SCHEMA = "kn.capture_clock_witness.v1"
HEADER = {"alg": "ES256", "typ": SCHEMA + "+jws"}
SIGNING = runpy.run_path(str(Path(__file__).with_name("test-etl-capture-statement.py")))


def invoke(args, expected=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=30)
    assert result.returncode == expected, (result.returncode, expected, result.stderr[:200], result.stdout[:300])
    return result.stdout


def counter(name="QueryPerformanceCounter"):
    n = ctypes.c_int64()
    assert getattr(ctypes.windll.kernel32, name)(ctypes.byref(n)) and n.value >= 0
    return n.value


def exchange(cli):
    request = uuid.uuid4().hex
    send = counter()
    output = invoke([cli, "--capture-clock-sample", request])
    receive = counter()
    sample = json.loads(output)
    assert send <= receive and sample["schema"] == "kn.capture_clock_sample.v1" and sample["status"] == "sampled"
    assert sample["request_id"] == request and sample["clock_domain"] == "win32_GetTickCount64_ms"
    return sample["local_boot_id"], dict(request_id=request, send_qpc=str(send), receive_qpc=str(receive), source_ms=sample["source_ms"])


def captures(cli, fixture, folder):
    names, members, measurements = [], [], {}
    # The first capture completes before the others begin. The two later request
    # windows overlap although the owned memory reads themselves run sequentially.
    for count in (1, 2):
        starts = [exchange(cli) for _ in range(count)]
        pending = []
        for boot, before in starts:
            path = folder / f"owned-{len(names)}.kncase"
            lo, hi = map(int, invoke([fixture, "--clock-capture", path, before["source_ms"]]).split())
            data = json.loads(path.read_bytes())
            original = data["payload"]
            assert bytes.fromhex(original["spans"][0]["bytes_hex"]) == bytes(range(32))
            origin = original["origin"]
            assert origin["local_boot_id"] == boot and int(before["source_ms"]) < int(original["capture_started_ms"])
            digest = data["payload_sha256"]
            measurements[digest] = lo, hi
            names.append(path)
            pending.append((digest, original, before))
        for digest, original, before in pending:
            for _ in range(20):
                boot, after = exchange(cli)
                if int(after["source_ms"]) > int(original["capture_ended_ms"]):
                    break
            else:
                raise AssertionError("no later native tick observed")
            origin = original["origin"]
            assert origin["local_boot_id"] == boot
            members.append(dict(payload_sha256=digest, before=before, after=after,
                                **{k: origin[k] for k in ("collector_scope", "local_boot_id", "native_epoch")}))
    assert len({m["collector_scope"] for m in members}) == 3
    return names, members, measurements


def bounds(member):
    return max(0, int(member["before"]["send_qpc"]) - 1), int(member["after"]["receive_qpc"]) + 1


def check_page(page, members, truth=None):
    assert page["status"] == "ok" and page["clock_witness"]["all_captures_bound"]
    assert page["clock_witness"]["scope"] == "capture_intervals_only"
    assert not page["collector_authenticated"] and not page["causality_established"]
    nodes = {}
    for node in page["observations"]:
        pin = node["evidence_id"].removeprefix("bundle_payload:")
        lo, hi = bounds(members[pin])
        interval = node["capture_witness_interval"]
        assert (int(interval["earliest_qpc"]), int(interval["latest_qpc"])) == (lo, hi)
        if truth:
            assert lo <= truth[pin][0] <= truth[pin][1] <= hi
        nodes[node["id"]] = pin
    orders = []
    for row in page["decisions"]:
        a, b = nodes[row["left"]], nodes[row["right"]]
        lo, hi = bounds(members[a])
        start, stop = bounds(members[b])
        edge = row["witnessed_capture_order"]
        if hi < start or stop < lo:
            first = hi < start
            expected = (start - hi, stop - lo) if first else (lo - stop, hi - start)
            assert edge["order"] == ("left_before_right" if first else "right_before_left")
            assert (int(edge["minimum_gap_qpc"]), int(edge["maximum_gap_qpc"])) == expected
            if truth:
                earlier, later = (a, b) if first else (b, a)
                assert expected[0] <= truth[later][0] - truth[earlier][1] <= expected[1]
        else:
            assert edge == dict(order="unresolved", minimum_gap_qpc=None, maximum_gap_qpc=None)
        assert not row["causality_established"] and not row["mapping_lifetime_bound"]
        orders.append(edge["order"])
    return orders


def exercise(cli, fixture, openssl, root):
    point_owner = SIGNING["Signer"](openssl, root / "signer")
    for invalid in ([], ["0" * 32], ["A" * 32], [uuid.uuid4().hex, "extra"]):
        invoke([cli, "--capture-clock-sample", *invalid], expected=2)
    names, members, real = captures(cli, fixture, root)
    originals = [p.read_bytes() for p in names]
    docs = [json.loads(b) for b in originals]
    source = root / "capture-clock.jws"
    claims = dict(schema=SCHEMA, role="capture_controller", reference_epoch=uuid.uuid4().hex,
                  qpc_frequency=str(counter("QueryPerformanceFrequency")), members=members)

    def sign(body, header=HEADER):
        source.write_bytes(point_owner.token(body, header))

    def query(files, *options, expected=0, witnessed=True, point=None):
        args = [cli, "--offline", "!kmon", "relate", *files]
        if witnessed:
            args += ["/clock-witness", source, point or point_owner.point]
        return json.loads(invoke([*args, *options, "/json"], expected))

    def index(rows):
        return {r["payload_sha256"]: r for r in rows}

    sign(claims)
    raw_token = source.read_bytes()
    legacy = query(names, witnessed=False)
    actual = query(names)
    assert actual["clock_witness"]["claims"] == claims and actual["clock_witness"]["signature_verified"]
    assert actual["clock_witness"]["statement_sha256"] == hashlib.sha256(raw_token).hexdigest()
    assert actual["clock_witness"]["trusted_key_sha256"] == hashlib.sha256(bytes.fromhex(point_owner.point)).hexdigest()
    assert actual["store_digest"] == legacy["store_digest"] and actual["query_digest"] != legacy["query_digest"]
    assert actual == query(names[::-1])
    assert all(r["recorded_order"] == "unestablished" and r["status"] == "contradicted" for r in actual["decisions"])
    orders = check_page(actual, index(members), real)
    assert len(orders) == 3 and orders.count("unresolved") == 1
    both = query(names, "/publication-times", root / "receipts")
    assert check_page(both, index(members), real) == orders
    assert all(n["publication_receipt_status"] == "bound" for n in both["observations"])
    assert all(d["publication_order"] == "different_publisher_clock" for d in both["decisions"])
    arrivals = query(names, "/publication-times", root / "receipts", "/arrival-times", root / "receipts",
                     "/event-times", root / "receipts")
    assert check_page(arrivals, index(members), real) == orders
    assert all(n["arrival_basis"] == "supplied_tick" and n["arrival_time"] is None for n in arrivals["observations"])
    assert all(d["arrival_order"]["index_order"] == "unestablished" for d in arrivals["decisions"])
    assert all(n["event_clocks"] is None and n["event_clock_receipt_status"] == "receipt_unavailable"
               for n in arrivals["observations"])
    assert all(d["event_clock_order"]["source_event_order"] == "unestablished" for d in arrivals["decisions"])
    for new, old in zip(actual["decisions"], legacy["decisions"]):
        assert {k: v for k, v in new.items() if k not in ("id", "witnessed_capture_order")} == {k: v for k, v in old.items() if k != "id"}
    assert "clock_witness" not in legacy and all("capture_witness_interval" not in n for n in legacy["observations"])
    page1 = query(names, "/limit", "1")
    cursor = page1["next_cursor"]
    assert query(names, "/limit", "1", "/cursor", cursor, witnessed=False, expected=1)["status"] == "stale_or_invalid_cursor"
    source.write_bytes(raw_token + b"\r\n")
    assert query(names, "/limit", "1", "/cursor", cursor, expected=1)["status"] == "stale_or_invalid_cursor"
    source.write_bytes(raw_token)
    assert query(names, "/limit", "1", "/cursor", cursor)["query_digest"] == page1["query_digest"]
    assert query(names, "/budget-ms", "0", expected=1)["status"] == "query_budget_deferred"

    def rejected(body, status, detail=None, files=names, header=HEADER):
        sign(body, header)
        result = query(files, expected=1)
        assert result["status"] == status, (result["status"], result["clock_witness"]["status"], status, detail)
        assert len(result["observations"]) == len(files) and not result["decisions"] and not result["next_cursor"]
        assert not result["clock_witness"]["all_captures_bound"]
        if detail:
            assert result["clock_witness"]["status"] == detail

    for key, value in (("local_boot_id", "2" * 32), ("collector_scope", "1" * 32), ("native_epoch", "8"),
                       ("payload_sha256", "4" * 64)):
        altered = copy.deepcopy(claims)
        altered["members"][0][key] = value
        rejected(altered, "clock_witness_membership_mismatch" if key == "payload_sha256" else "clock_witness_source_mismatch")
    rejected(dict(claims, members=members[:2]), "clock_witness_membership_mismatch")
    for side, field in (("before", "capture_started_ms"), ("after", "capture_ended_ms")):
        altered = copy.deepcopy(claims)
        altered["members"][0][side]["source_ms"] = docs[0]["payload"][field]
        rejected(altered, "capture_outside_clock_bracket")
    for field, value in (("role", "archive_witness"), ("qpc_frequency", "0"), ("qpc_frequency", str(2**63)),
                         ("reference_epoch", "0" * 32), ("members", [members[0], members[0]])):
        rejected(dict(claims, **{field: value}), "clock_witness_rejected", "invalid_clock_claims")
    altered = copy.deepcopy(claims)
    altered["members"][2]["after"]["request_id"] = altered["members"][0]["before"]["request_id"]
    rejected(altered, "clock_witness_rejected", "invalid_clock_claims")
    altered = copy.deepcopy(claims)
    altered["members"][0]["before"]["receive_qpc"] = str(2**63)
    rejected(altered, "clock_witness_rejected", "invalid_clock_claims")
    rejected(claims, "clock_witness_rejected", "invalid_jws", header={"alg": "ES256", "typ": "kn.etl_capture_statement.v1+jws"})
    repeated = SIGNING["compact"](claims).replace(b'{"schema":', b'{"role":"capture_controller","schema":', 1)
    rejected(repeated, "clock_witness_rejected", "invalid_clock_claims")
    sign(claims)
    other = SIGNING["Signer"](openssl, root / "other-signer")
    assert query(names, expected=1, point=other.point)["clock_witness"]["status"] == "signature_rejected"
    source.write_bytes(b"x" * 32769)
    assert query(names, expected=1)["clock_witness"]["status"] == "statement_unavailable"
    source.unlink()
    missing = query(names, expected=1)
    assert missing["status"] == "clock_witness_rejected" and missing["clock_witness"]["signature_verified"] is None
    assert len(missing["observations"]) == 3 and not missing["decisions"]

    # Model distinct source clocks with reversed raw magnitudes. Use the same
    # canonical bundle writer format as the native source, including the pin.
    def model(i, started):
        doc = copy.deepcopy(docs[0])
        payload = doc["payload"]
        boot, scope = f"{i + 1:032x}", f"{i + 400:032x}"
        payload.update(capture_started_ms=str(started), capture_ended_ms=str(started + 1))
        payload["origin"].update(local_boot_id=boot, collector_scope=scope, capture_id=uuid.uuid4().hex)
        payload["receipt"]["reference"].update(boot_id=boot, observed_ms=started, arrival_ms=str(started + 1))
        digest = hashlib.sha256(SIGNING["compact"](payload)).hexdigest()
        doc["payload_sha256"] = digest
        file = root / f"model-{i}.kncase"
        file.write_bytes(SIGNING["compact"](doc))
        start = 100 + i * 12
        before = dict(request_id=uuid.uuid4().hex, source_ms=str(started - 1), send_qpc=str(start), receive_qpc=str(start + 1))
        after = dict(request_id=uuid.uuid4().hex, source_ms=str(started + 2), send_qpc=str(start + 15), receive_qpc=str(start + 16))
        return file, dict(payload_sha256=digest, collector_scope=scope, local_boot_id=boot, native_epoch="0", before=before, after=after)

    generated = [model(i, 2**64 - 16 - 5 * i) for i in range(32)]
    files, rows = map(list, zip(*generated))
    sign(dict(claims, members=rows))
    assert query(files)["clock_witness"]["signature_verified"] and len(source.read_bytes()) <= 32768
    seen = set()
    token = ""
    for _ in range(5):
        options = ["/limit", "128"] + (["/cursor", token] if token else [])
        page = query(files, *options)
        check_page(page, index(rows))
        pairs = [(d["left"], d["right"]) for d in page["decisions"]]
        assert len(set(pairs)) == len(pairs) and not seen.intersection(pairs)
        seen.update(pairs)
        token = page["next_cursor"]
        if not token:
            break
    assert not token and len(seen) == len(list(itertools.combinations(files, 2))) == 496
    for gap in (0, 1, 2, 3):
        two = copy.deepcopy(rows[:2])
        # Exercise both ends of the native QPC range without signed overflow.
        for shift in (0, 2**63 - 33 - gap):
            for row, start, end in ((two[0], 0, 20), (two[1], 20 + gap, 32 + gap)):
                row["before"].update(send_qpc=str(shift + start), receive_qpc=str(shift + start + 1))
                row["after"].update(send_qpc=str(shift + end - 1), receive_qpc=str(shift + end))
            sign(dict(claims, members=two))
            edge = check_page(query(files[:2]), index(two))[0]
            assert (edge == "unresolved") == (gap <= 2)
    contradictory = copy.deepcopy(rows[:2])
    contradictory[1].update(collector_scope=contradictory[0]["collector_scope"], local_boot_id=contradictory[0]["local_boot_id"])
    contradictory[1]["before"]["source_ms"] = "1"
    contradictory[1]["after"]["source_ms"] = "2"
    for side in ("before", "after"):
        for k in ("send_qpc", "receive_qpc"):
            contradictory[1][side][k] = str(int(contradictory[1][side][k]) + 1000)
    rejected(dict(claims, members=contradictory), "clock_witness_rejected", "source_clock_conflict", files=files[:2])

    sign(claims)
    for artifact in (source, *names):
        original = artifact.read_bytes()
        alias = root / "alias"
        os.link(artifact, alias)
        for stream, extra in (("stdout", []), ("stderr", ["/unknown"])):
            with alias.open("r+b") as sink:
                result = subprocess.run([cli, "--offline", "!kmon", "relate", *names, "/clock-witness",
                                         source, point_owner.point, *extra], timeout=30,
                                        **{"stderr": subprocess.PIPE, "stdout": subprocess.PIPE, stream: sink})
            assert result.returncode == 2 and not result.stdout and not result.stderr and artifact.read_bytes() == original
        with alias.open("r+b") as sink:
            denied = subprocess.run([cli, "--mode", "offline", "--offline", "!kmon", "relate", *names,
                                     "/clock-witness", source, point_owner.point], stdout=sink, stderr=subprocess.PIPE, timeout=30)
        assert denied.returncode and not denied.stderr and artifact.read_bytes() == original
        alias.unlink()
    assert [p.read_bytes() for p in names] == originals
    print("3 native process captures: 2 ordered pairs and 1 unresolved pair; independent QPC measurements enclosed")
    print("496 distinct-clock modeled pairs checked; touching bounds, key, signature, membership, scope, cursors and output aliases checked")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("exe", "fixture", "openssl"):
        parser.add_argument("--" + option, required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-clock-witness-") as folder:
        exercise(args.exe.resolve(strict=True), args.fixture.resolve(strict=True), args.openssl.resolve(strict=True), Path(folder))


if __name__ == "__main__":
    main()
