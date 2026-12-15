"""Reconstruct FileIo and DiskIo endpoint nesting independently on the pinned TaskbarLatency ETL."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

PIN = "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5"
# A write encloses two disk requests. One of them falls inside a second write too.
SELECTIONS = ((86029, 86040), (86029, 86081), (86038, 86040), (87737, 87770),
              (373168, 373169), (373244, 373246), (397441, 397446), (398318, 398322),
              (418377, 418378), (452060, 452067))


def run(args, expected=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=120)
    if result.returncode != expected or result.stderr:
        raise AssertionError((args[1], args[6:10], result.returncode, expected))
    return result.stdout


def oracle(program, path, *args):
    *rows, footer = map(json.loads, run([program, path, *args]).splitlines())
    assert footer["records_seen"] == 1093447 and footer["frequency"] == 10000000
    return rows


def disk_history(program, path):
    by_key = defaultdict(list)
    rows = oracle(program, path, "--disk-requests")
    assert len(rows) == 241
    for event in rows:
        by_key[event["packet_first_ordinal"]].append(event)
    assert len(by_key) == 23
    requests = {}
    for events in by_key.values():
        for i in range(0, len(events)-1, 2):
            a, b = events[i:i+2]
            assert a["opcode"] == {10: 12, 11: 13, 14: 15}[b["opcode"]]
            assert a["issuing_tid"] == b["issuing_tid"]
            requests[a["record_ordinal"]] = (a, b, events[i-1] if i else None,
                                              events[i+2] if i+2 < len(events) else None)
        if len(events) % 2:
            assert events[-1]["record_ordinal"] == 1091129
    assert len(requests) == 120
    return requests


def check_relation(program, path, body, start, disk, history):
    init, done, previous, following = history[disk]
    row = body["file_disk_lifetime"]
    edge = row["file_disk_candidate"]
    assert body["schema"] == "kn.etl_file_disk_lifetime.v1" and body["source_sha256"] == PIN
    assert body["source_status"] == "read" and row["relation_status"] == "temporal_candidate"
    assert row["disk_provider_guid"] == "3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c"
    assert row["thread_provider_guid"] == "3d6fa8d1-fe05-11d0-9dda-00c04fd7ba7c"
    assert row["requested_disk_init"] == disk and row["disk_packet_status"] == "completed"
    assert not row["unplaced_disk_records"] and row["first_disk_conflict"] is None
    assert not row["same_request_established"] and not row["cause_established"]
    assert body["io_completion"]["packet_status"] == "completed" and body["wait_cause"] is None
    phases = body["lifetime_passes"]
    assert [p["pass"] for p in phases] == ["operation", "boundaries", "packets"]
    assert all(p["coverage"] == phases[0]["coverage"] for p in phases)
    assert phases[0]["coverage"]["records_seen"] == 1093447
    assert row["disk_number"] == done["disk"] and row["disk_response_ticks"] == done["response_ticks"]
    for key, event in (("disk_init", init), ("disk_candidate_end", done),
                       ("same_value_previous_end", previous), ("same_value_next_init", following)):
        if event is None:
            assert row[key] is None
        else:
            assert all(row[key][k] == event[k] for k in ("record_ordinal", "raw_timestamp", "opcode", "version",
                                                         "pointer_bytes", "issuing_tid", "logger_id"))
            assert len(bytes.fromhex(row[key]["payload_sha256"])) == 32
    if done["opcode"] != 14:
        assert int(row["disk_candidate_end"]["transferred_bytes"]) == done["bytes"]
    # Find the next matching OpEnd without reading either reported endpoint.
    events = oracle(program, path, "--file-window", start, done["record_ordinal"]+128)
    original = {r["record"]: r for r in events}
    a = original[start]
    b = next(e for e in events if e["record"] > start and e["packet"] == a["packet"])
    assert b["op"] == 76 and a["packet"] and b["status"] == body["io_completion"]["candidate_end"]["ntstatus"]
    x, y = original[disk], original[done["record_ordinal"]]
    assert x["packet"] == y["packet"] != 0 and x["tid"] == y["tid"] == a["tid"] == row["disk_init"]["issuing_tid"]
    assert x["op"] == {67: 12, 68: 13, 73: 15}[a["op"]]
    assert row["thread_bracket"] in ("start_end", "rundown_bracket") and row["issuing_pid"]
    assert row["issuer_before"]["record_ordinal"] < start < disk < y["record"] < b["record"] < row["issuer_after"]["record_ordinal"]
    assert int(row["issuer_before"]["raw_timestamp"]) < a["tick"] < x["tick"] < y["tick"] < b["tick"] < int(row["issuer_after"]["raw_timestamp"])
    assert [edge[k] for k in ("file_start_record", "disk_init_record", "disk_completion_record", "file_end_record")] == [
        start, disk, y["record"], b["record"]]
    assert [int(edge[k]) for k in ("before_disk_ticks", "disk_elapsed_ticks", "after_disk_ticks")] == [
        x["tick"] - a["tick"], y["tick"] - x["tick"], b["tick"] - y["tick"]]
    for key, peer, prop in (("packet_value", x, "packet"), ("file_object_value", y, "object")):
        assert edge[key] == ("unreported" if not a[prop] or not peer[prop] else "equal" if a[prop] == peer[prop] else "different")
    if a["op"] == 67:
        assert edge["file_key_to_disk_object"] == "equal"
        assert edge["packet_value"] == edge["file_object_value"] == "different"
    return b["record"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--exe", "--etl", "--oracle"):
        parser.add_argument(option, type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("requires assertions")
    exe, etl, program = (p.resolve(strict=True) for p in (args.exe, args.etl, args.oracle))
    data = etl.read_bytes()
    assert sha256(data).hexdigest() == PIN
    history = disk_history(program, etl)
    cli = [exe, "--etl-file-lifetime", etl, "--sha256", PIN]

    def inspect(query, rc, status, replay=False):
        raw = run(query, rc)
        body = json.loads(raw)
        row = body["file_disk_lifetime"]
        assert row["relation_status"] == status, (query[6:9], row["relation_status"])
        assert (row["file_disk_candidate"] is not None) == (rc == 0)
        if replay:
            proof = sha256(raw).hexdigest()
            for pin, code in ((proof, rc), ("0"*64, 1)):
                receipt = json.loads(run([*query, "--check-page", pin], code))
                assert receipt["schema"] == "kn.etl_file_disk_lifetime_replay.v1"
                assert receipt["relation_status"] == status and receipt["page_sha256"] == proof
                assert receipt["status"] == ("matched" if proof == pin else "mismatch")
        return body

    for start, disk in SELECTIONS:
        body = inspect([*cli, "--record", start, "--disk-init", disk], 0, "temporal_candidate", start == 373168)
        end = check_relation(program, etl, body, start, disk, history)
        print("checked", start, disk, history[disk][1]["record_ordinal"], end)
    for start, disk, issue in ((86038, 86081, "containment_unconfirmed"), (373168, 373246, "containment_unconfirmed"),
                               (373168, 86040, "operation_conflict"), (373168, 373206, "disk_completion_unconfirmed"),
                               (373168, 1091129, "disk_completion_unconfirmed"), (1, 86040, "file_completion_unconfirmed")):
        body = inspect([*cli, "--record", start, "--disk-init", disk], 1, issue, disk == 373246)
        if disk in (373206, 1091129):
            expected = "other_event" if disk == 373206 else "completion_unobserved"
            assert body["file_disk_lifetime"]["disk_packet_status"] == expected
        if start == 1:
            assert len(body["lifetime_passes"]) == 1
            assert body["file_disk_lifetime"]["disk_packet_status"] == "history_not_scanned"
    for opts in (["--directory-record", 373168], ["--typed-directory-record", 373168], ["--record", 373169]):
        assert not run([*cli, *opts, "--disk-init", 373169], 2)
    for tail in ([0], [2000001], ["-2"], [373169, "--disk-init", 373169], [373169, "--check-page", "bad"]):
        assert not run([*cli, "--record", 373168, "--disk-init", *tail], 2)
    selector = ["--record", 373168, "--disk-init", 373169]
    inspect([*cli[:4], "b"*64, *selector], 1, "source_incomplete")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "private.etl"
        other = path.with_name("alias.etl")
        # The pinned trace carries TRACE_LOGFILE_HEADER at offset 104.
        damaged = bytearray(data)
        assert struct.unpack_from("<4I", damaged, 104+36) == (115, 1, 8, 0)
        struct.pack_into("<I", damaged, 104+48, 1)
        path.write_bytes(damaged)
        pin = sha256(damaged).hexdigest()
        query = list(map(str, [exe, cli[1], path, "--sha256", pin, *selector]))
        body = inspect(query, 1, "source_incomplete", True)
        assert body["source_status"] == "partial" and body["file_disk_lifetime"]["disk_packet_status"] == "source_incomplete"
        os.link(path, other)
        for target in (path, other):
            with target.open("ab") as stream:
                assert subprocess.run(query, stdout=stream, stderr=subprocess.PIPE, timeout=60).returncode == 2
            assert sha256(path.read_bytes()).hexdigest() == pin
    print("Nested reads, writes and flush, generation boundaries, missing records, loss and replay passed.")


if __name__ == "__main__":
    main()
