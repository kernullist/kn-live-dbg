"""Validate a bounded sequence of original process and transfer events from a single ETL."""
from etl_disk_waits import Unavailable
from owned_module_benchmark import check, decimal, fields, uint
from scheduler_lifetime_reader import read


PAGE = 1024
MAX_RECORDS = 2_000_000
HEADER = ("schema status source_sha256 source_bytes tcp_provider udp_provider process_provider clock_type frequency "
          "pointer_bytes processors start_filetime end_filetime log_mode events_lost buffers_lost buffers_written "
          "records_seen buffers_processed buffer_comparison loss_marker_records process_marks transfer_marks "
          "unsupported_process_marks unsupported_transfer_marks")
LOG = "pointer_bytes processors start_filetime end_filetime log_mode events_lost buffers_lost buffers_written"
COMMON = "source_sha256 source_bytes records_seen buffers_processed buffer_comparison loss_marker_records"
ROW = "stream record_ordinal raw_timestamp logger_id pid opcode version pointer_bytes payload_bytes "


def coverage(page, report):
    header = {k:page[k] for k in HEADER.split()}
    check(header["schema"] == "kn.etl_transfer_records.v1" and header["source_sha256"] == report["etl_sha256"]
          and uint(header["source_bytes"]) == report["etl_bytes"]
          and header["tcp_provider"] == "9a280ac0-c8e0-11d1-84e2-00c04fb998a2"
          and header["udp_provider"] == "bf3a50c5-a9c9-4988-a005-2df0b7c80f80"
          and header["process_provider"] == "3d6fa8d0-fe05-11d0-9dda-00c04fd7ba7c", "different transfer source")
    for k in ("clock_type", "processors", "log_mode", "events_lost", "buffers_lost", "buffers_written", "buffers_processed"):
        uint(header[k], 0xffffffff)
    count = uint(header["records_seen"], MAX_RECORDS)
    counts = ("process_marks", "transfer_marks", "unsupported_process_marks", "unsupported_transfer_marks", "loss_marker_records")
    check(sum(uint(header[k], count) for k in counts) <= count and header["process_marks"] <= 65536,
          "inconsistent transfer input counts")
    mode, written, processed = (header[k] for k in ("log_mode", "buffers_written", "buffers_processed"))
    comparison = "not_comparable"
    if written and mode & 1 and not mode & (2 | 8):
        comparison = "matched" if written == processed else "fewer_than_declared" if processed < written else "more_than_declared"
    check(header["buffer_comparison"] == comparison, "different transfer buffer coverage")
    gaps = set()
    if comparison != "matched" or any(header[k] for k in ("loss_marker_records", "events_lost", "buffers_lost")):
        gaps.add("transfer_trace_incomplete")
    if header["unsupported_process_marks"] or header["unsupported_transfer_marks"]:
        gaps.add("transfer_format_unavailable")
    if header["clock_type"] != 1 or not 0 < decimal(header["frequency"]) < 1 << 63:
        gaps.add("transfer_clock_unqualified")
    check(header["status"] == ("partial" if gaps else "read"), "transfer status disagrees with source")
    if uint(header["pointer_bytes"]) not in (4, 8) or not header["processors"] or not (
            0 < decimal(header["start_filetime"]) <= decimal(header["end_filetime"])):
        gaps.add("transfer_header_unqualified")
    return header, gaps


def scheduler_source(header, common):
    check(all(header[k] == common[k] for k in COMMON.split()) and
          {k:header[k] for k in LOG.split()} == common["log_header"] and
          common["clock"] == dict(raw_type=header["clock_type"], kind="qpc", header_perf_frequency=header["frequency"]),
          "transfer and scheduler traversals differ")


def validate_marks(header, marks):
    last = previous = processes = 0
    labels = {}
    for row in marks:
        process = row["stream"] == "process"
        fields(row, ROW+("key_record" if process else "transfer_bytes"), "network activity mark")
        n = uint(row["record_ordinal"], header["records_seen"])
        pid, logger = uint(row["pid"], 0xffffffff), uint(row["logger_id"], 65535)
        at, width, size = decimal(row["raw_timestamp"]), uint(row["pointer_bytes"]), uint(row["payload_bytes"], 65535)
        op, version = uint(row["opcode"]), uint(row["version"])
        check(n > last and width in (4, 8) and size and at < 1 << 63, "invalid transfer record coordinates")
        if not at or at < previous:
            raise Unavailable("transfer_clock_order_unqualified")
        last, previous = n, at
        if process:
            processes += 1
            check(op in (1, 2, 3, 4, 39) and 2 <= version <= (5 if op == 39 else 4), "invalid process mark")
            # Fixed fields, shortest SID encoding, image terminator and the required UTF-16 terminators.
            fixed = width+16+(width if version >= 3 else 0)+(4 if version >= 4 else 0)
            minimum = fixed+5+(6 if version >= 4 else 2)+(8 if version == 5 else 0)
            check(size >= minimum, "truncated process mark")
            label = row["key_record"]
            if label is not None:
                check(0 < uint(label) <= n and (label == n or labels.get(label) == (logger, pid)),
                      "unknown process key record")
                if label == n:
                    labels[n] = (logger, pid)
        else:
            tcp = row["stream"] == "tcp"
            base = 24 + (24 if op >= 26 else 0) + (8 if tcp and op in (10, 26) else 0)
            check((tcp or row["stream"] == "udp") and op in (10, 11, 26, 27) and version == 2
                  and size in (base+4, base+width), "invalid transfer event shape")
            uint(row["transfer_bytes"], 0xffffffff)
    check(processes == header["process_marks"] and len(marks)-processes == header["transfer_marks"],
          "different process and transfer counts")


def collect(result, report, reader, common, limit):
    program, binary, etl, folder, files = reader
    marks = []
    for n in range(limit):
        after = PAGE*n
        item = dict(after=after)
        result["queries"].append(item)
        read(program, binary, [etl, report["etl_sha256"], after], folder, files, item, failure="transfer_reader_unavailable")
        page = item["page"]
        fields(page, HEADER+" after next_after activity_marks", "transfer page")
        header, gaps = coverage(page, report)
        check(item["reader"]["exit_code"] == int(header["status"] == "partial"), "different transfer exit status")
        if n == 0:
            result["source"] = header
        check(result["source"] == header and uint(page["after"]) == after, "changed transfer page")
        total = header["process_marks"]+header["transfer_marks"]
        rows = page["activity_marks"]
        check(type(rows) is list and len(rows) == min(PAGE, total-after), "incomplete transfer page")
        marks.extend(rows)
        more = total > len(marks)
        check((uint(page["next_after"]) == len(marks)) if more else page["next_after"] is None, "invalid transfer cursor")
        if gaps:
            result["scope_gaps"].update(gaps)
            return None
        if common is not None:
            if not common:
                raise Unavailable("transfer_scheduler_source_unavailable")
            scheduler_source(header, common)
        if not more:
            validate_marks(header, marks)
            return marks
    raise Unavailable("transfer_page_budget")
