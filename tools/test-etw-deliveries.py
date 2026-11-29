"""Check retained ETW ring identities against known callback admissions and an independent Windows ETL reader."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import uuid
import _winapi


support = runpy.run_path(str(Path(__file__).with_name("test-evidence-event-time.py")))
run, compact = support["run"], support["compact"]


def exercise(cli, fixture, recorder, root, previous):
    etl, headers = support["capture"](recorder, root / "recording", "--delivery-markers")
    assert sorted(int(h["event_id"]) for h in headers) == [4101, 4102, 4103]
    assert len(run([fixture, "--write-etw-deliveries", root, *etl]).splitlines()) == 32
    files = [root / "cases" / f"{i}.kncase" for i in range(1, 33)]
    directory = root / "case-event-times"
    maximum = (1 << 64) - 1
    # Native marker callback ordinal, subscriber epoch, subscription generation and assigned sequence.
    expected = [(0, "A", 1, 1), (0, "A", 1, 1), (1, "A", 1, 2), (2, "A", 1, 3),
                (0, "A", 1, 4), (2, "A", 1, 6), (0, "B", 1, 1), (1, "B", 1, 2),
                (0, "A", 2, 7), (1, "A", 2, 8), (0, "C", 1, maximum), (1, "D", 1, 1),
                (2, "D", 1, 2), (0, None, 1, 1), (None, None, None, None), (None, None, None, None)] * 2
    protection = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))["Protection"]()

    def clock(path):
        return directory / (path.name + ".kneventtime")

    def proof(path):
        return directory / (path.name + ".knetwdelivery")

    def query(paths, *options, receipts=directory, code=0):
        return json.loads(run([cli, "--offline", "!kmon", "relate", *paths, "/event-times", receipts, "/etw-deliveries", *options, "/json"], code))

    def rows(report):
        return {Path(row["source_path"]): row for row in report["observations"]}

    def signed(raw, value, policy="LOCAL=user AND LOCAL=machine"):
        doc = json.loads(raw)
        message = doc["schema"].encode() + b":" + compact(value)
        doc.update(statement=value, local_protection=protection.alternate_policy(message, policy).hex())
        return compact(doc)

    def relation(a, b):
        _, x, g, s = a
        _, y, h, t = b
        order, gap = "unestablished", None
        if x is None or y is None:
            identity = "unestablished"
        elif x != y:
            identity = "different_ring_epoch"
        elif g != h:
            identity = "different_subscription_generation"
        elif s == t:
            identity, order = "same_ring_record", "same_position"
        else:
            identity, order = "distinct_ring_records", "left_before_right" if s < t else "right_before_left"
            gap = str(abs(s - t) - 1)
        return dict(identity=identity, ring_order=order, intervening_sequence_positions=gap)

    page = query(files, "/limit", "128")
    labels, epochs, total = {}, {}, 0
    for path, row in rows(page).items():
        i = int(path.stem) - 1
        labels[row["id"]] = i
        source, delivery = row["event_clocks"]["source_event_clock"], row["etw_delivery"]
        event, epoch, generation, sequence = expected[i]
        assert row["etw_delivery_key_conflict"] is False
        if event is not None:
            assert all(source[k] == v for k, v in headers[event].items())
            assert (int(source["subscriber_generation"]), int(source["ring_sequence"])) == (generation, sequence)
        else:
            assert source is None
        if epoch is None:
            assert row["etw_delivery_receipt_status"] == "receipt_unavailable" and delivery is None and not proof(path).exists()
            continue
        total += 1
        raw = proof(path).read_bytes()
        doc = json.loads(raw)
        assert delivery == doc["statement"] and row["etw_delivery_receipt_status"] == "bound"
        assert hashlib.sha256(raw).hexdigest() == row["etw_delivery_receipt_sha256"]
        assert delivery["original_bytes_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert delivery["event_clock_receipt_sha256"] == hashlib.sha256(clock(path).read_bytes()).hexdigest()
        assert (int(delivery["subscriber_generation"]), int(delivery["ring_sequence"])) == (generation, sequence)
        assert protection.decode(bytes.fromhex(doc["local_protection"])) == (
            "LOCAL=userANDLOCAL=machine", b"kn.evidence_etw_delivery.v1:" + compact(delivery))
        scope = delivery["subscriber_ring_epoch"]
        assert uuid.UUID(scope).int and scope == epochs.setdefault(epoch, scope)
    assert total == 26 and len(set(epochs.values())) == 4
    pairs = set()
    while True:
        for edge in page["decisions"]:
            a, b = labels[edge["left"]], labels[edge["right"]]
            assert edge["etw_delivery_relation"] == relation(expected[a], expected[b])
            assert edge["event_clock_order"]["source_event_order"] == "unestablished"
            pair = tuple(sorted((a, b)))
            assert pair not in pairs
            pairs.add(pair)
        if not page["next_cursor"]:
            break
        page = query(files[::-1], "/limit", "128", "/cursor", page["next_cursor"])
    assert len(pairs) == 496

    few, target, peer = files[:5], files[0], files[2]
    assert query(few) == json.loads(run([fixture, "--read-etw-deliveries", directory, *few]))
    parent_modes = ([], ["/event-times", directory], ["/event-times", directory, "/arrival-times", root / "case-arrival-times",
                                                    "/publication-times", root / "case-publication-times"])
    for opts in parent_modes:
        cmd = ["--offline", "!kmon", "relate", *few, *opts, "/json"]
        output = run([cli, *cmd])
        assert all("etw_delivery" not in row for row in json.loads(output)["observations"])
        if previous:
            assert output == run([previous, *cmd])
    mixed = query(few, *parent_modes[-1][2:])
    assert all(row["arrival_receipt_status"] == row["publication_receipt_status"] == "bound" for row in mixed["observations"]
               if Path(row["source_path"]) in files[:3])
    cursor = query(few, "/limit", "1")["next_cursor"]
    legacy_cmd = [cli, "--offline", "!kmon", "relate", *few, "/event-times", directory, "/limit", "1", "/json"]
    legacy_cursor = json.loads(run(legacy_cmd))["next_cursor"]
    sealed, original, clock_bytes = proof(target).read_bytes(), target.read_bytes(), clock(target).read_bytes()
    claim = json.loads(sealed)["statement"]

    def unknown(status, receipts=directory):
        report = query(few, receipts=receipts)
        row = rows(report)[target]
        assert row["etw_delivery_receipt_status"] == status and row["etw_delivery"] is None, row["etw_delivery_receipt_status"]
        assert all(e["etw_delivery_relation"]["identity"] == "unestablished" for e in report["decisions"] if row["id"] in (e["left"], e["right"]))

    proof(target).unlink()
    unknown("receipt_unavailable")
    assert query(few, "/limit", "1", "/cursor", cursor, code=1)["status"] == "stale_or_invalid_cursor"
    assert json.loads(run([*legacy_cmd, "/cursor", legacy_cursor]))["offset"] == "1"
    for data, status in (
        (b"x" * 12289, "receipt_unavailable"), (b"\xef\xbb\xbf" + sealed, "invalid_receipt"),
        (compact(dict(json.loads(sealed), extra=0)), "invalid_receipt"),
        (signed(sealed, dict(claim, subscriber_ring_epoch="{" + str(uuid.UUID(int=0)) + "}")), "invalid_receipt"),
        (signed(sealed, dict(claim, ring_sequence="0")), "invalid_receipt"),
        (signed(sealed, dict(claim, subscriber_generation=str(1 << 64))), "invalid_receipt"),
        (compact(dict(json.loads(sealed), statement=dict(claim, ring_sequence="2"))), "local_protection_unverified"),
        (signed(sealed, claim, "LOCAL=user"), "local_protection_unverified"),
        (proof(peer).read_bytes(), "original_bytes_mismatch"),
        (signed(sealed, dict(claim, event_clock_receipt_sha256="f" * 64)), "event_clock_bytes_mismatch"),
        (signed(sealed, dict(claim, ring_sequence="2")), "event_fields_mismatch"),
    ):
        proof(target).write_bytes(data)
        unknown(status)
    proof(target).write_bytes(sealed)
    target.write_bytes(b"\xef\xbb\xbf" + original)
    unknown("original_bytes_mismatch")
    target.write_bytes(original)
    clock(target).unlink()
    unknown("event_clock_unverified")
    clock_statement = json.loads(clock_bytes)["statement"]
    repacked = signed(clock_bytes, clock_statement)
    assert repacked != clock_bytes
    clock(target).write_bytes(repacked)
    unknown("event_clock_bytes_mismatch")
    clock(target).write_bytes(clock_bytes)
    assert query(few, "/limit", "1", "/cursor", cursor)["offset"] == "1"
    supplied = files[14]
    proof(supplied).write_bytes(signed(sealed, dict(claim,
        original_bytes_sha256=hashlib.sha256(supplied.read_bytes()).hexdigest(),
        event_clock_receipt_sha256=hashlib.sha256(clock(supplied).read_bytes()).hexdigest())))
    supplied_row = rows(query([target, supplied]))[supplied]
    assert supplied_row["etw_delivery_receipt_status"] == "event_fields_mismatch" and supplied_row["etw_delivery"] is None
    proof(supplied).unlink()
    copied = root / target.name
    copied.write_bytes(original)
    assert rows(query([copied, peer]))[copied]["etw_delivery"] == claim

    # A contradictory member on another page disqualifies every occurrence of
    # its key in this input. The original reference and its own clock still verify.
    outlier = files[11]
    prior = proof(outlier).read_bytes()
    changed = dict(json.loads(prior)["statement"], subscriber_ring_epoch=epochs["A"])
    proof(outlier).write_bytes(signed(prior, changed))
    page = query(files, "/limit", "37")
    flagged = {r["id"] for r in page["observations"] if r["etw_delivery_key_conflict"]}
    assert {labels[i] + 1 for i in flagged} == {1, 2, 12, 17, 18}
    while True:
        for edge in page["decisions"]:
            result = edge["etw_delivery_relation"]
            a, b = labels[edge["left"]], labels[edge["right"]]
            if {edge["left"], edge["right"]} & flagged and expected[a][1] and expected[b][1]:
                assert result == dict(identity="conflicting_delivery_evidence", ring_order="unestablished", intervening_sequence_positions=None)
            else:
                assert result == relation(expected[a], expected[b])
        if not page["next_cursor"]:
            break
        page = query(files, "/limit", "37", "/cursor", page["next_cursor"])
    assert query(files[:2])["decisions"][0]["etw_delivery_relation"]["identity"] == "same_ring_record"
    proof(outlier).write_bytes(prior)
    boundary = files[10]
    high = proof(boundary).read_bytes()
    proof(boundary).write_bytes(signed(high, dict(json.loads(high)["statement"], subscriber_ring_epoch=epochs["D"])))
    assert query([boundary, outlier])["decisions"][0]["etw_delivery_relation"]["intervening_sequence_positions"] == str(maximum - 2)
    proof(boundary).write_bytes(high)
    # Delivery order also holds when a collector QPC read is unavailable.
    without_qpc = dict(clock_statement,
        source_event_clock=dict(clock_statement["source_event_clock"], latest_collector_qpc=None),
        reference_queue_clock=dict(clock_statement["reference_queue_clock"], qpc_interval=None),
        verifier_clock_read=dict(clock_statement["verifier_clock_read"], qpc_interval=None))
    repacked = signed(clock_bytes, without_qpc)
    clock(target).write_bytes(repacked)
    proof(target).write_bytes(signed(sealed, dict(claim, event_clock_receipt_sha256=hashlib.sha256(repacked).hexdigest())))
    edge = query([target, peer])["decisions"][0]
    assert edge["etw_delivery_relation"]["identity"] == "distinct_ring_records" and edge["event_clock_order"]["queue_sample_order"] == "unestablished"
    clock(target).write_bytes(clock_bytes)
    proof(target).write_bytes(sealed)
    independent = root / "second-process"
    independent.mkdir()
    run([fixture, "--write-etw-deliveries", independent, *etl])
    renamed = root / "new-reader.kncase"
    renamed.write_bytes((independent / "cases" / target.name).read_bytes())
    for loc in (clock, proof):
        loc(renamed).write_bytes((independent / directory.name / loc(target).name).read_bytes())
    assert query([renamed, target])["decisions"][0]["etw_delivery_relation"]["identity"] == "different_collector"
    junction = root / "junction"
    _winapi.CreateJunction(str(directory), str(junction))
    try:
        unknown("receipt_unavailable", junction)
    finally:
        junction.rmdir()
    alias = root / "aliased-output"
    os.link(proof(target), alias)
    for stream, extra in (("stdout", []), ("stderr", ["/invalid"])):
        with alias.open("r+b") as sink:
            streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            streams[stream] = sink
            result = subprocess.run([cli, "--offline", "!kmon", "relate", *few, *extra, "/etw-deliveries", "/event-times", directory],
                                    **streams, timeout=30)
        assert result.returncode == 2 and not result.stdout and not result.stderr and proof(target).read_bytes() == sealed
    for opts in (["/etw-deliveries"], ["/etw-deliveries", "/etw-deliveries", "/event-times", directory]):
        run([cli, "--offline", "!kmon", "relate", *few, *opts], 2)
    assert not list(root.rglob("*.pending-*"))
    print("Three native ETW markers in five callback passes, 26 bound references, 496 pair decisions, "
          "header conflicts across pages, rollover, restart, CNG, parent clocks and output guards passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cli", "fixture", "recorder", "previous-cli"):
        parser.add_argument("--" + name, type=Path, required=name != "previous-cli")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-etw-delivery-") as directory:
        exercise(args.cli.resolve(), args.fixture.resolve(), args.recorder.resolve(), Path(directory), args.previous_cli)
