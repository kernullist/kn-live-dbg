"""Compare a pinned saved Windows ETL with native TDH and typed TraceEvent reads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile


PIN = "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5"
BRACKETED = (
    (127290, 127291, 127317, 127318, 127321, 217547),
    (239882, 239883, 239923, 239924, 257817, 257819),
    (321695, 321696, 321728, 321729, 337465, 337467),
)
WITHOUT_BOUNDARIES = {373168: 373213, 373244: 373280, 397441: 398307,
                      398318: 398374, 418377: 418388, 452060: 452134}


def run(args, expected):
    result = subprocess.run(args, capture_output=True, timeout=120)
    assert result.returncode == expected, (args[1], result.returncode, expected)
    return result.stdout


def independent(reader, etl, report, *, include_issuer=False):
    selected = report["file_start"]
    selector = str(selected["opcode"]) + "@" + selected["raw_timestamp"]
    if include_issuer:
        selector += "@" + str(selected["issuing_tid"])
    rows = [json.loads(line) for line in run([reader, etl, "--file-lifetime", selector], 0).splitlines()]
    keys = ("opcode", "raw_timestamp", "pointer_bytes", "payload_bytes", "payload_sha256")

    def same(native, other):
        assert all(native[k] == other[k] for k in keys), native["record_ordinal"]

    def witness(role):
        row, = (r for r in rows if r["lifetime_witness"] == role)
        return row

    same(selected, witness("io"))
    boundaries = [r for r in rows if r["lifetime_witness"] == "boundary"]
    assert len(boundaries) == report["matching_boundaries"]
    for native, row in zip(report["boundary_records"], boundaries[:128], strict=True):
        same(native, row)
        if native["record_ordinal"] == report["create_record"] and report["open_path_status"] == "observed":
            assert hashlib.sha256(bytes.fromhex(report["open_path_utf16le"])).hexdigest() == row["open_path_sha256"]
    for key, role in (("io_completion", "io_end"), ("open_completion", "create_end")):
        item = report[key]
        if item["packet_status"] != "completed":
            continue
        native, other = item["candidate_end"], witness(role)
        same(native, other)
        assert native["ntstatus"] == other["ntstatus"]
        if key == "io_completion" and selected["opcode"] in (67, 68):
            assert int(native["transferred_bytes"]) == other["extra"] <= selected["requested_bytes"]
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--etl", type=Path, required=True)
    parser.add_argument("--traceevent", type=Path, required=True)
    args = parser.parse_args()
    exe, etl, reader = (p.resolve(strict=True) for p in (args.exe, args.etl, args.traceevent))
    data = etl.read_bytes()
    assert hashlib.sha256(data).hexdigest() == PIN
    command = [exe, "--etl-file-lifetime", etl, "--sha256", PIN, "--record"]

    def check(n, status, receipt=False):
        code = 0 if status == "bracketed" else 1
        request = [*command, str(n)]
        raw = run(request, code)
        report = json.loads(raw)
        assert report["schema"] == "kn.etl_file_lifetime.v1" and report["source_sha256"] == PIN
        assert report["source_status"] == "read" and report["source_bytes"] == len(data)
        assert report["lifetime_status"] == status and report["requested_file_start"] == n, n
        assert report["path_at_io"] is None and report["wait_cause"] is None
        passes = report["lifetime_passes"]
        full = report["selection_status"] == "selected"
        assert [p["pass"] for p in passes] == (["operation", "boundaries", "packets"] if full else ["operation"])
        coverage = passes[0]["coverage"]
        assert all(p["coverage"] == coverage for p in passes)
        assert coverage["records_seen"] == 1093447 and coverage["buffers_written"] == coverage["buffers_processed"] == 115
        assert coverage["buffer_comparison"] == "matched" and coverage["header_perf_frequency"] == "10000000"
        assert coverage["clock_type"] == 1 and not any(coverage[k] for k in ("events_lost", "buffers_lost", "loss_marker_records"))
        if full:
            assert report["file_start"]["record_ordinal"] == n and report["opaque_file_records"] == 990
            assert report["unplaced_boundaries"] == report["unplaced_packet_records"] == 0
            independent(reader, etl, report)
        if receipt:
            digest = hashlib.sha256(raw).hexdigest()
            r = json.loads(run([*request, "--check-page", digest], code))
            assert r["schema"] == "kn.etl_file_lifetime_replay.v1" and r["status"] == "matched"
            assert r["page_sha256"] == r["expected_page_sha256"] == digest and r["lifetime_status"] == status
            r = json.loads(run([*request, "--check-page", "0"*64], 1))
            assert r["status"] == "mismatch" and r["page_sha256"] == digest
        return report

    for i, (start, opened, io, done, cleanup, close) in enumerate(BRACKETED):
        r = check(io, "bracketed", i == 0)
        assert (r["create_record"], r["cleanup_record"], r["close_record"]) == (start, cleanup, close)
        assert r["open_completion"]["candidate_end"]["record_ordinal"] == opened
        assert r["io_completion"]["candidate_end"]["record_ordinal"] == done
        assert all(r[k]["packet_status"] == "completed" and r[k]["candidate_end"]["ntstatus"] == 0
                   for k in ("open_completion", "io_completion"))
        assert r["cleanup_position"] == "after_io" and r["open_path_status"] == "observed"
        assert len(bytes.fromhex(r["open_path_utf16le"])) == (230 if i == 0 else 282)
        assert sum(x["opcode"] == 64 for x in r["boundary_records"]) > 1
    for io, done in WITHOUT_BOUNDARIES.items():
        r = check(io, "boundaries_unobserved", io == 373168)
        assert r["matching_boundaries"] == 0 and r["create_record"] is r["open_path_utf16le"] is None
        assert r["io_completion"]["packet_status"] == "completed" and r["io_completion"]["candidate_end"]["record_ordinal"] == done
    r = check(176104, "conflicting_boundaries")
    assert r["matching_boundaries"] == 42 and r["create_record"] is r["close_record"] is None
    r = check(590633, "boundary_limit")
    assert r["matching_boundaries"] > 128 and len(r["boundary_records"]) == 128
    r = check(86029, "close_not_observed")
    assert r["file_start"]["opcode"] == 68 and r["close_record"] is None
    r = check(87737, "boundaries_unobserved")
    assert r["file_start"]["opcode"] == 73 and r["io_completion"]["candidate_end"]["transferred_bytes"] is None
    check(1, "other_event")
    check(2000000, "record_not_observed")
    for tail in (["0"], ["2000001"], ["-1"], ["1", "--check-page", "invalid"], ["3", "--other"]):
        assert not run([*command, *tail], 2)
    assert json.loads(run([*command[:4], "0"*64, "--record", "127317"], 1))["source_status"] == "digest_mismatch"
    for mode in ("offline", "observe"):
        result = subprocess.run([exe, "--mode", mode, *command[1:], "127317"], capture_output=True, timeout=30)
        assert result.returncode != 0 and b"kn.etl_file_lifetime.v1" not in result.stdout
    with subprocess.Popen([*command, "127317"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        child.stdout.close()
        assert child.wait(timeout=120) == 2
    with tempfile.TemporaryDirectory() as work:
        private = Path(work) / "input.etl"
        args = [exe, "--etl-file-lifetime", private, *command[3:], "127317"]
        assert json.loads(run(args, 1))["source_status"] == "source_unavailable"
        private.write_bytes(data)
        alias = private.with_name("same.etl")
        os.link(private, alias)
        for target in (private, alias):
            with target.open("ab") as output:
                result = subprocess.run(args, stdout=output, stderr=subprocess.PIPE, timeout=120)
                assert result.returncode != 0
            assert hashlib.sha256(private.read_bytes()).hexdigest() == PIN
        # In this pinned ETL the first system record carries TRACE_LOGFILE_HEADER at byte 104.
        header = 104
        damaged = bytearray(data)
        assert struct.unpack_from("<4I", damaged, header+36) == (115, 1, 8, 0)
        struct.pack_into("<I", damaged, header+48, 1)
        private.write_bytes(damaged)
        args[4] = hashlib.sha256(damaged).hexdigest()
        r = json.loads(run(args, 1))
        assert r["source_status"] == "partial" and r["lifetime_status"] == "source_incomplete"
        assert len(r["lifetime_passes"]) == 3 and all(p["coverage"]["events_lost"] == 1 for p in r["lifetime_passes"])
        for key in ("io_completion", "open_completion"):
            assert r[key]["packet_status"] == "source_incomplete" and r[key]["candidate_end"]["ntstatus"] == 0
    print("Three bracketed reads, six reads without object boundaries, conflicts, limits, write, flush and replay passed.")


if __name__ == "__main__":
    main()
