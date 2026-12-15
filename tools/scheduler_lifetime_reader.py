"""Reconcile saved FileIo operation records with the native open and completion passes."""
import re

from etl_disk_waits import Unavailable
from etl_reader_process import reader_receipt, run_reader
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, decimal, fields, uint
from saved_etl_comparison import MIB, digest, original


def read(executable, image, args, directory, files, query, *, failure="file_lifetime_reader_unavailable"):
    # Exit 1 can be a complete answer about missing boundaries. Keep the native record in either case.
    attempt = run_reader(executable, list(map(str, args)), directory, 60000, 2*MIB, files, image)
    receipt = reader_receipt(attempt)
    query.update(reader=receipt, page=None)
    raw, intact = original(attempt["stdout"], 2*MIB)
    if (receipt["state"] != "exited" or receipt["exit_code"] not in (0, 1) or not raw or not intact or
            receipt["stderr_bytes"] or receipt["image_binding"] != dict(status="matched", win32_status=0)):
        raise Unavailable(failure)
    query["page"] = decode(raw)


def before(a, b):
    return a["record_ordinal"] < b["record_ordinal"] and tick(a["raw_timestamp"]) < tick(b["raw_timestamp"])


def coverage(page, common, *, file_disk=False):
    fields(page, "schema source_status source_sha256 expected_source_sha256 source_bytes win32_status requested_file_start "
           "file_provider_guid lifetime_passes lifetime_status selection_status file_start boundary_status matching_boundaries "
           "unplaced_boundaries unplaced_packet_records opaque_file_records boundary_records create_record cleanup_record "
           "close_record cleanup_position open_completion io_completion open_path_status open_path_utf16le path_at_io wait_cause" +
           (" file_disk_lifetime" if file_disk else ""),
           "file lifetime")
    schema = "kn.etl_file_disk_lifetime.v1" if file_disk else "kn.etl_file_lifetime.v1"
    check(page["schema"] == schema and
          page["file_provider_guid"] == "90cbdc39-4a3e-11d1-84f4-0000f80464e3" and
          page["expected_source_sha256"] == page["source_sha256"] == common["source_sha256"] and
          uint(page["source_bytes"]) == common["source_bytes"] and page["path_at_io"] is page["wait_cause"] is None,
          "different file lifetime source")
    if page["source_status"] != "read":
        raise Unavailable("file_lifetime_source_incomplete")
    passes = page["lifetime_passes"]
    check(uint(page["win32_status"]) == 0 and page["selection_status"] == "selected" and
          [p["pass"] for p in passes] == ["operation", "boundaries", "packets"], "incomplete file lifetime passes")
    clock = common["clock"]
    expected = dict(common["log_header"], clock_type=clock["raw_type"], header_perf_frequency=clock["header_perf_frequency"],
                    boot_filetime=passes[0]["coverage"]["boot_filetime"])
    decimal(expected["boot_filetime"])
    for key in ("records_seen", "buffers_processed", "buffer_comparison", "loss_marker_records"):
        expected[key] = common[key]
    for p in passes:
        fields(p, "pass coverage", "file lifetime pass")
        check(p["coverage"] == expected and all(type(p["coverage"][k]) is type(v) for k, v in expected.items()),
              "file lifetime coverage differs from scheduler")
    for k in ("unplaced_packet_records", "unplaced_boundaries", "opaque_file_records"):
        uint(page[k], common["records_seen"])
    return expected


def envelope(row, start, opcodes, count):
    fields(row, "record_ordinal raw_timestamp opcode version logger_id pointer_bytes payload_bytes payload_sha256 "
           "issuing_tid file_offset requested_bytes ntstatus transferred_bytes", "lifetime record")
    op = uint(row["opcode"])
    check(op in opcodes and uint(row["version"]) == 3 and uint(row["record_ordinal"], count) > 0 and
          uint(row["logger_id"]) == start["logger_id"] and uint(row["pointer_bytes"]) == start["pointer_bytes"] and
          uint(row["payload_bytes"], 65535) > 0, "incompatible file lifetime record")
    tick(row["raw_timestamp"])
    digest(row["payload_sha256"])
    return op


def validate_row(row, start, opcodes, count):
    op = envelope(row, start, opcodes, count)
    if op == 76:
        check(row["issuing_tid"] is None, "issuer on operation end")
    else:
        check(row["ntstatus"] is row["transferred_bytes"] is None, "completion fields on a file start")
        if row["issuing_tid"] is not None:
            uint(row["issuing_tid"], 0xffffffff)
    if op in (67, 68):
        decimal(row["file_offset"])
        uint(row["requested_bytes"], 0xffffffff)
    else:
        check(row["file_offset"] is row["requested_bytes"] is None, "unexpected file transfer fields")


def boundaries(page, start, count, operation_ordinals):
    history = page["boundary_records"]
    matches = uint(page["matching_boundaries"], count)
    check(type(history) is list and len(history) == min(matches, 128), "inconsistent boundary extent")
    last = 0
    for row in history:
        validate_row(row, start, (64, 65, 66), count)
        n = row["record_ordinal"]
        check(n > last and n not in operation_ordinals, "boundary reused another record")
        last = n
    missing = (None, None, None)
    if start["file_object_label"] is None:
        check(not matches, "unreported file object has boundaries")
        return "object_unreported", missing
    if page["unplaced_boundaries"]:
        return "boundary_unplaced", missing
    if matches > len(history):
        return "boundary_limit", missing
    if not history:
        return "boundaries_unobserved", missing
    events = sorted([*history, start], key=lambda r:r["record_ordinal"])
    if any(not before(a, b) for a, b in zip(events, events[1:])):
        return "boundary_order_unconfirmed", missing
    # Only the segment between adjacent closes can describe this operation.
    closes = [r for r in history if r["opcode"] == 66]
    left = max((r["record_ordinal"] for r in closes if before(r, start)), default=0)
    close = next((r for r in closes if before(start, r)), None)
    right = close["record_ordinal"] if close else count+1
    segment = [r for r in history if left < r["record_ordinal"] < right]
    if [r["opcode"] for r in segment] not in ([], [64], [65], [64, 65]):
        return "conflicting_boundaries", missing
    opened = next((r for r in segment if r["opcode"] == 64), None)
    cleanup = next((r for r in segment if r["opcode"] == 65), None)
    if opened and not before(opened, start):
        return "outside_recorded_open", missing
    status = "create_not_observed" if not opened else "close_not_observed" if not close else "candidate_interval"
    return status, (opened, cleanup, close)

def completed(packet, begin, start, count, unplaced):
    fields(packet, "packet_status start_record first_conflict_record candidate_end", "packet completion")
    status, end = packet["packet_status"], packet["candidate_end"]
    if begin is None:
        check(status == "not_selected" and packet["start_record"] is end is packet["first_conflict_record"] is None,
              "unexpected open packet")
        return None
    check(uint(packet["start_record"]) == begin["record_ordinal"] and (status == "packet_unplaced") == bool(unplaced),
          "different packet start or coverage")
    if status != "completed":
        check(status in ("packet_unplaced", "packet_unreported", "start_not_reproduced", "packet_conflict", "end_not_observed",
                         "clock_order_unconfirmed", "end_unreadable", "status_pending", "transfer_size_unconfirmed"),
              "unknown packet result")
        return None
    validate_row(end, start, (76,), count)
    check(packet["first_conflict_record"] is None and before(begin, end) and uint(end["ntstatus"], 0xffffffff) != 0x103,
          "inconsistent packet completion")
    if begin["opcode"] in (67, 68):
        check(decimal(end["transferred_bytes"]) <= begin["requested_bytes"], "file transfer exceeds request")
    else:
        check(end["transferred_bytes"] is None, "transfer on open or flush")
    return end


def cleanup_position(cleanup, opened, close, start, end, unplaced):
    if not cleanup:
        return "unobserved"
    if opened and close and not unplaced:
        if before(cleanup, start):
            return "before_io"
        if end and before(start, cleanup) and before(cleanup, end):
            return "during_io"
        if end and before(end, cleanup):
            return "after_io"
    return "unconfirmed"


def outcome(state, unplaced, open_end, start, end, cleanup, close):
    if state != "candidate_interval":
        return state
    if unplaced:
        return "packet_unplaced"
    if not open_end:
        return "open_completion_unconfirmed"
    if open_end["ntstatus"] != 0:
        return "open_success_unconfirmed"
    if not end:
        return "io_completion_unconfirmed"
    if not before(open_end, start) or not before(end, close) or (cleanup and not before(open_end, cleanup)):
        return "lifetime_order_unconfirmed"
    return "bracketed"


def validate(query, common, start, end, operation_ordinals, *, file_disk=False):
    page = query["page"]
    header = coverage(page, common, file_disk=file_disk)
    count = common["records_seen"]
    source = page["file_start"]
    validate_row(source, start, (67, 68, 73), count)
    shape = ("record_ordinal", "opcode", "raw_timestamp", "issuing_tid", "file_offset")
    requested = decimal(start["requested_bytes"]) if start["opcode"] in (67, 68) else None
    check(uint(page["requested_file_start"]) == start["record_ordinal"] and all(source[k] == start[k] for k in shape) and
          source["requested_bytes"] == requested, "lifetime file selection differs")
    state, (opened, cleanup, close) = boundaries(page, start, count, operation_ordinals)
    check(state == page["boundary_status"], "wrong file generation status")
    for key, row in zip(("create_record", "cleanup_record", "close_record"), (opened, cleanup, close)):
        check((uint(page[key]) == row["record_ordinal"]) if row else page[key] is None, "wrong file generation endpoint")
    status, spelling = page["open_path_status"], page["open_path_utf16le"]
    if status == "observed":
        check(opened and type(spelling) is str and len(spelling) <= 16384 and len(spelling) % 4 == 0
              and re.fullmatch("[0-9a-f]*", spelling) and all(spelling[i:i+4] != "0000" for i in range(0, len(spelling), 4))
              and opened["payload_bytes"] >= len(spelling)//2+2*opened["pointer_bytes"]+18, "invalid recorded open spelling")
    else:
        check(spelling is None and status in ("unavailable", "byte_limit", "not_observed"), "invalid open spelling status")
    unplaced = page["unplaced_packet_records"]
    open_end = completed(page["open_completion"], opened, start, count, unplaced)
    io_end = completed(page["io_completion"], source, start, count, unplaced)
    if io_end:
        check(all(io_end[k] == end[k] for k in ("record_ordinal", "raw_timestamp", "ntstatus")) and
              (requested is None or io_end["transferred_bytes"] == end["extra_info"]), "lifetime file completion differs")
    if open_end:
        check(open_end["record_ordinal"] not in operation_ordinals and
              all(open_end["record_ordinal"] != r["record_ordinal"] for r in page["boundary_records"]),
              "open completion overlaps another record")
    position = cleanup_position(cleanup, opened, close, start, io_end, unplaced)
    expected = outcome(state, unplaced, open_end, start, io_end, cleanup, close)
    qualified = page["file_disk_lifetime"]["relation_status"] == "temporal_candidate" if file_disk else expected == "bracketed"
    check(page["lifetime_status"] == expected and page["cleanup_position"] == position and
          uint(query["reader"]["exit_code"]) == int(not qualified), "inconsistent lifetime qualification")
    return header
