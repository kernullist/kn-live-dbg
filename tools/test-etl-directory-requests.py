"""Compare directory I/O and scheduler records from the pinned ETWAnalyzer recording."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile


PIN = "b4cf77219bacbe8b7ed9467e2b499962cc679373cf141eaae8c25c23bdc7fb23"
shared = runpy.run_path(str(Path(__file__).with_name("test-etl-file-lifetime.py")))
run, independent = shared["run"], shared["independent"]


def compare_dispatch(dispatch, proof):
    tick = lambda row: int(row["raw_timestamp"])
    out, ready, incoming = (dispatch[key] for key in ("switch_out", "last_ready", "switch_in"))
    source = dispatch["completion_context"]
    assert dispatch["recorded_tid_interval"] == "off_cpu" and dispatch["dispatch_relation"] == "waiting_ready_switch_in"
    assert dispatch["issuer_interval"] == "thread_bracket_unqualified" and dispatch["completion_before_issuer_ready"] is None
    assert dispatch["completion_before_ready_record"] is True and dispatch["ready_records"] == 1
    assert [row["record_ordinal"] for row in (out, ready, incoming)] == [549894, 550099, 550103]
    assert proof["priorIssuer"] == tick(out) and proof["nextIssuer"] == tick(incoming)
    assert proof["priorState"] == out["old_state"] == 5 and proof["priorReason"] == out["old_wait_reason"]
    assert proof["readyTick"] == tick(ready) and proof["readyCpu"] == ready["cpu"] == source["processor"]
    assert int(dispatch["completion_to_ready_ticks"]) == proof["readyTick"] - proof["completion_qpc"] == 20
    assert int(dispatch["ready_to_dispatch_ticks"]) == proof["nextIssuer"] - proof["readyTick"] == 102
    assert source["same_scheduled_thread_context"] is True and source["cpu_interval"] == "running_on_cpu"
    assert proof["cpuInAtReady"] == proof["priorCpu"] == tick(source["cpu_switch_in"])
    assert proof["nextCpu"] == tick(source["cpu_switch_out"])
    assert proof["previousTid"] == proof["nextOldTid"] == proof["completion_header_tid"] == source["completion_header_tid"]
    assert proof["completion_header_pid"] == source["completion_header_pid"]
    assert source["ready_header_pid"] == source["ready_header_tid"] == 0xffffffff
    assert source["ready_after_completion"] == ready
    a, b = dispatch["thread_evidence"], source["thread_evidence"]
    assert a["relation"] == "one_boundary" and a["before"] is a["paired_record_pid"] is None
    assert b["relation"] == "rundown_bracket" and b["paired_record_pid"] == source["completion_header_pid"]
    for row in (a["after"], b["before"], b["after"]):
        fields = dict(tick=tick(row), tid=row["payload_tid"], pid=row["payload_pid"], opcode=row["opcode"])
        assert fields in proof["lifetime"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "etl", "traceevent"):
        parser.add_argument("--"+key, type=Path, required=True)
    args = parser.parse_args()
    exe, etl, reader = (p.resolve(strict=True) for p in (args.exe, args.etl, args.traceevent))
    data = etl.read_bytes()
    assert hashlib.sha256(data).hexdigest() == PIN
    command = [exe, "--etl-file-lifetime", etl, "--sha256", PIN, "--directory-record"]
    # Selected record, kind, terminal candidate, first conflicting record, object lifetime.
    cases = ((549878, 77, 550098, None, "boundaries_unobserved"),
             (550117, 77, 559150, 550542, "boundaries_unobserved"),
             (559161, 77, 608643, 559945, "boundaries_unobserved"),
             (608669, 77, 856463, 608818, "boundaries_unobserved"),
             (856501, 77, None, 857645, "boundaries_unobserved"),
             (460322, 77, None, 80298, "conflicting_boundaries"),
             (2371, 72, 2374, None, "bracketed"), (1690, 72, 1693, 1691, "boundary_limit"))
    for n, op, end, conflict, lifetime in cases:
        qualified = end is not None and conflict is None
        code = 0 if qualified else 1
        query = [*command, str(n)]
        page = run(query, code)
        r = json.loads(page)
        assert r["schema"] == "kn.etl_directory_request.v1" and r["source_sha256"] == PIN
        assert r["source_bytes"] == len(data) and r["source_status"] == "read" and r["requested_file_start"] == n
        assert r["directory_request_kind"] == ("directory_notification" if op == 77 else "directory_enumeration")
        assert r["lifetime_status"] == lifetime and r["request_completion_observed"] is qualified
        assert r["wait_cause"] is r["path_at_io"] is None
        passes = r["lifetime_passes"]
        assert [p["pass"] for p in passes] == ["operation","boundaries","packets"] + (["dispatch"] if qualified else [])
        coverage = passes[0]["coverage"]
        assert all(p["coverage"] == coverage for p in passes) and coverage["records_seen"] == 877318
        assert coverage["buffers_processed"] == coverage["buffers_written"] == 181 and coverage["buffer_comparison"] == "matched"
        assert int(coverage["header_perf_frequency"]) > 0 and not any(coverage[k] for k in ("events_lost","buffers_lost","loss_marker_records"))
        rows = independent(reader, etl, r)
        counts, = (item for item in rows if item["lifetime_witness"] == "directory_counts")
        assert (counts["enumerations"], counts["notifications"]) == (1040, 6)
        start, = (item for item in rows if item["lifetime_witness"] == "io")
        assert (start["query_length"],start["dir_info_class"],start["dir_file_index"],start["issuing_tid"]) == (
            r["file_start"]["requested_bytes"],r["directory_info_class"],r["directory_file_index"],r["file_start"]["issuing_tid"])
        assert r["pattern_status"] == "observed" and hashlib.sha256(bytes.fromhex(r["pattern_utf16le"])).hexdigest() == start["pattern_sha256"]
        assert bool(r["pattern_utf16le"]) == (op == 72)
        packet = r["io_completion"]
        assert packet["first_conflict_record"] == conflict and packet["packet_status"] == ("completed" if qualified else "packet_conflict")
        witness = [item for item in rows if item["lifetime_witness"] == "io_end"]
        if end is None:
            assert packet["candidate_end"] is None and not witness
        else:
            native, (other,) = packet["candidate_end"], witness
            assert native["record_ordinal"] == end and native["transferred_bytes"] is None
            for key in ("raw_timestamp","opcode","pointer_bytes","payload_bytes","payload_sha256","ntstatus"):
                assert native[key] == other[key], (n,key)
            assert other["ntstatus"] == (0 if op == 77 else 0xc000000f)
        if qualified:
            assert int(r["completion_extra_info"]) == other["extra"]
            assert int(r["request_elapsed_qpc"]) == int(other["raw_timestamp"]) - int(start["raw_timestamp"])
            if op == 77:
                proof, = (item for item in rows if item["lifetime_witness"] == "directory_dispatch")
                compare_dispatch(r["issuer_dispatch"], proof)
            else:
                assert (r["create_record"], r["open_completion"]["candidate_end"]["record_ordinal"],
                        r["cleanup_record"], r["close_record"]) == (2369,2370,2375,2378)
                assert r["issuer_dispatch"]["completion_before_issuer_ready"] is None
        else:
            assert r["issuer_dispatch"] is r["request_elapsed_qpc"] is r["completion_extra_info"] is None
        if n in (549878, 550117):
            digest = hashlib.sha256(page).hexdigest()
            replay = json.loads(run([*query, "--check-page", digest], code))
            assert replay["schema"] == "kn.etl_directory_request_replay.v1" and replay["status"] == "matched"
            assert replay["page_sha256"] == digest and replay["lifetime_status"] == lifetime
            assert json.loads(run([*query, "--check-page", "0"*64], 1))["status"] == "mismatch"

    assert json.loads(run([*command[:-1], "--record", "549878"], 1))["selection_status"] == "other_event"
    assert json.loads(run([*command, "1"], 1))["selection_status"] == "other_event"
    assert json.loads(run([*command, "2000000"], 1))["selection_status"] == "record_not_observed"
    for arg in ("0","-1","2000001"):
        assert not run([*command, arg], 2)
    assert json.loads(run([*command[:4], "0"*64, "--directory-record", "549878"], 1))["source_status"] == "digest_mismatch"
    with tempfile.TemporaryDirectory() as work:
        copy = Path(work)/"source.etl"
        copy.write_bytes(data)
        alias = copy.with_name("alias.etl")
        os.link(copy, alias)
        query = [exe, "--etl-file-lifetime", copy, *command[3:], "549878"]
        for path in (copy, alias):
            with path.open("ab") as sink:
                assert subprocess.run(query, stdout=sink, stderr=subprocess.PIPE, timeout=120).returncode != 0
            assert hashlib.sha256(copy.read_bytes()).hexdigest() == PIN
        damaged = bytearray(data)
        # This sequential source's first system record embeds TRACE_LOGFILE_HEADER at byte 104.
        assert struct.unpack_from("<I", damaged, 104+36)[0] == 181
        struct.pack_into("<I", damaged, 104+48, 1)
        copy.write_bytes(damaged)
        query[4] = hashlib.sha256(damaged).hexdigest()
        partial = json.loads(run(query, 1))
        assert partial["source_status"] == "partial" and partial["io_completion"]["packet_status"] == "source_incomplete"
        assert partial["issuer_dispatch"] is partial["completion_extra_info"] is partial["request_elapsed_qpc"] is None
        assert not partial["request_completion_observed"] and len(partial["lifetime_passes"]) == 3
        truncated = data[:-524288]
        copy.write_bytes(truncated)
        query[4] = hashlib.sha256(truncated).hexdigest()
        partial = json.loads(run(query, 1))
        assert partial["source_status"] != "read" and not partial["request_completion_observed"]
        assert partial["lifetime_status"] == "source_incomplete" and partial["issuer_dispatch"] is None
    print("Six recorded notifications, two enumerations, typed scheduler witnesses, replay, loss and output controls passed.")


if __name__ == "__main__":
    main()
