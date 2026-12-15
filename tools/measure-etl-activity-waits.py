"""Account for the waits of one marked Windows thread in a saved ETL."""
import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
import runpy
import sys
import tempfile

from etl_activity_waits import ActivityWaits, MAX_RECORDS, candidate
import etl_disk_waits
import etl_fault_io
import etl_file_disk_lifetimes
import etl_file_names
import etl_file_operations
import etl_interrupt_overlap
import etl_wake_completions
import scheduler_interrupt_reader
from etl_ready_correspondence import TableBindings, correlate, key
from etl_reader_process import WindowsFiles, file_hash, reader_receipt, run_reader
import etl_traceprocessor
from owned_module_benchmark import check, decimal, encoded, publish_new, uint
from saved_etl_comparison import MAX_ETL, MIB, digest, local_path, original, outputs_safe, write_result

DECODE = runpy.run_path(str(Path(__file__).with_name("evaluate-corpus.py")))["decode_document"]
TRACE_FIELDS = ("source_sha256", "source_bytes", "clock", "log_header", "records_seen", "decoded_switches",
                "buffers_processed", "buffer_comparison", "loss_marker_records", "unsupported_switch_records")


def read(program, binary, flags, directory, timeout, files):
    attempt = run_reader(program, flags, directory, timeout, 2*MIB, files, binary)
    receipt = reader_receipt(attempt)
    query = dict(reader=receipt, page=None)
    if receipt["state"] == "exited" and receipt["image_binding"] == dict(status="matched", win32_status=0):
        raw, complete = original(attempt["stdout"], 2*MIB)
        if complete and raw:
            try:
                query["page"] = DECODE(raw)
            except (ValueError, RecursionError):
                pass
    return query


def sdk_query(runtime, path, pin, size, origins, directory, timeout, files, tables):
    program, binary, _ = runtime
    keys = list(dict.fromkeys(map(key, origins)))
    query = read(program, binary, [str(path), "--cpu-context", *keys], directory, timeout, files)
    matches = None
    if query["page"] is not None and query["reader"]["exit_code"] == 0:
        try:
            rows = correlate(query["page"], origins, pin, size)
            tables.check(query["page"], origins, rows)
            matches = rows
        except (KeyError, TypeError, ValueError, RecursionError):
            pass
    matched = matches is not None and all(m["status"] == "matched" for m in matches)
    return dict(status="matched" if matched else "unconfirmed", query=query, correspondence=matches)


def schedule_window(query, args, pin, size, after):
    page = query["page"]
    if page is None:
        return None, "schedule_reader_unavailable"
    check(page["schema"] == "kn.etl_switches.v4" and page["source_sha256"] == pin and
          uint(page["requested_start_record"]) == args.start and uint(page["requested_stop_record"]) == args.stop and
          uint(page["after"]) == after and uint(page["interval_page_limit"]) == args.page_size, "schedule selector mismatch")
    check(query["reader"]["exit_code"] == (0 if page["status"] == "read" else 1), "schedule exit mismatch")
    if page["status"] not in ("read", "partial"):
        return None, page["status"]
    check(uint(page["source_bytes"]) == size, "schedule size mismatch")
    window = page["activity_schedule"]
    if window["status"] != "covered":
        return None, window["status"]
    if page["status"] == "partial":
        return None, "partial_source"
    check(page["buffer_comparison"] == "matched" and 0 < uint(page["buffers_processed"]) == uint(page["log_header"]["buffers_written"]) and
          all(uint(page["log_header"][k]) == 0 for k in ("events_lost", "buffers_lost")) and
          uint(page["loss_marker_records"]) == uint(page["unsupported_switch_records"]) == 0 and
          page["clock"]["kind"] == "qpc" and uint(page["clock"]["raw_type"]) == 1 and decimal(page["clock"]["header_perf_frequency"]) > 0,
          "unqualified schedule coverage")
    count = uint(window["intersecting_intervals"], MAX_RECORDS)
    rows, following = window["intervals"], page["next_after"]
    check(type(rows) is list and len(rows) == min(args.page_size, count - after), "schedule page extent mismatch")
    end = after + len(rows)
    check((following is None and end == count) or (following is not None and uint(following) == end < count and end > after),
          "schedule cursor mismatch")
    return window, None


def origin_rows(query, selectors, common, window):
    b = query["page"]
    check(b["schema"] == "kn.etl_switches.v6" and b["requested_ready_records"] == selectors and
          {k: b[k] for k in TRACE_FIELDS} == common and b["status"] in ("read", "partial") and
          query["reader"]["exit_code"] == int(b["status"] == "partial"), "origin source or selector mismatch")
    for left, right in (("ready_records", "ready_records"), ("unsupported_ready_records", "unsupported_ready_records"),
                        ("unassigned_ready_records", "unassigned_ready_records"), ("thread_boundary_records", "thread_boundaries"),
                        ("unsupported_thread_boundaries", "unsupported_thread_boundaries")):
        check(uint(b[left]) == uint(window[right]), "inconsistent scheduler event coverage")
    rows = b["ready_origins"]
    check([r["selected_ready"]["record_ordinal"] for r in rows] == selectors, "missing or reordered ready events")
    if b["status"] == "partial":
        check(all(r["target_dispatch"]["switch_out_to_ready_ticks"] is None and r["target_dispatch"]["ready_to_switch_in_ticks"] is None
                  and r["relationship"]["readying_tid"] is None for r in rows), "attribution on a partial source")
    return dict(zip(selectors, rows, strict=True))


def interrupt_query(runtime, path, pin, size, window, frequency, running, directory, timeout, files):
    program, binary, _ = runtime
    a, b = window["start"], window["stop"]
    args = [str(path), "--interrupt-window", str(a["header_process_id"]), str(a["header_thread_id"]),
            a["raw_timestamp"], b["raw_timestamp"]]
    query = read(program, binary, args, directory, timeout, files)
    status, summary = "reader_unavailable", None
    if query["page"] is not None and query["reader"]["exit_code"] == 0:
        try:
            status, summary = etl_interrupt_overlap.correlate(query["page"], pin, size, window, frequency, running)
        except (KeyError, TypeError, ValueError, RecursionError):
            status = "inconsistent_interrupt_evidence"
    return dict(status=status, query=query, summary=summary)


def analyze(args, path, pin, size, reader, sdk, disk, directory, files, emit):
    prefix = ["--etl-switches", str(path), "--sha256", pin]

    def native(flags):
        return read(*reader, [*prefix, *flags], directory, args.timeout_ms, files)

    after, aggregate, metadata = 0, None, None
    sdk_counts = Counter()
    tables = TableBindings() if sdk else None
    running = []
    disk_result = dict(status="native_window_unavailable", sdk_query=None, native_pages=[], summary=None)
    disk_timeline = None
    episodes = {} if args.file_disk_lifetimes else None
    wakes = etl_wake_completions.Selection() if args.wake_completions else None
    reason = None
    while True:
        schedule = native(["--schedule-activity", str(args.start), str(args.stop), "--after", str(after), "--limit", str(args.page_size)])
        part = dict(after=after, schedule=schedule, origins=None, waits=None)
        if sdk:
            part["traceprocessor"] = None
        following = None
        try:
            window, reason = schedule_window(schedule, args, pin, size, after)
            if window is not None:
                page = schedule["page"]
                following = page["next_after"]
                common = {k: page[k] for k in TRACE_FIELDS}
                if aggregate is None:
                    metadata, aggregate = common, ActivityWaits(window)
                    if disk:
                        a, b = window["start"], window["stop"]
                        flags = [str(path), str(a["header_process_id"]), str(a["header_thread_id"]), a["raw_timestamp"], b["raw_timestamp"]]
                        disk_sdk = read(disk[0], disk[1], flags, directory, args.timeout_ms, files)

                        def disk_page(cursor, count):
                            flags = ["--etl-disk-io", str(path), "--sha256", pin, "--after", str(cursor), "--limit", str(count)]
                            return read(*reader, flags, directory, args.timeout_ms, files)

                        disk_result, disk_timeline = etl_disk_waits.prepare(disk_sdk, disk_page, common, window)
                check(common == metadata, "schedule coverage changed")
                selectors = [uint(r["record_ordinal"], MAX_RECORDS) for item in window["intervals"] if (r := candidate(item)) is not None]
                check(selectors == sorted(set(selectors)) and all(selectors), "ready selectors out of sequence")
                origins = {}
                if selectors:
                    batch = native(["--ready-origins", ",".join(map(str, selectors))])
                    part["origins"] = batch
                    if batch["page"] is None:
                        reason = "origin_reader_unavailable"
                    else:
                        origins = origin_rows(batch, selectors, common, window)
                if reason is None:
                    part["waits"] = aggregate.account(window, origins)
                    if wakes is not None:
                        wakes.account(window, part["waits"], origins)
                    if disk_timeline is not None:
                        try:
                            disk_timeline.account(window, part["waits"], episodes=episodes)
                        except etl_disk_waits.Unavailable as exc:
                            disk_result["status"], disk_timeline = str(exc), None
                        except (KeyError, TypeError, ValueError, StopIteration):
                            disk_result["status"], disk_timeline = "inconsistent_disk_evidence", None
                    if args.interrupt_overlap:
                        etl_interrupt_overlap.native_slices(window, running)
                    if sdk and origins:
                        result = sdk_query(sdk, path, pin, size, list(origins.values()), directory, args.timeout_ms, files, tables)
                        part["traceprocessor"] = result
                        if result["correspondence"] is None:
                            sdk_counts["unconfirmed"] += len(origins)
                        else:
                            sdk_counts.update(r["scope"] if r["status"] == "matched" else "unconfirmed" for r in result["correspondence"])
        except (KeyError, TypeError, ValueError, RecursionError):
            reason = "inconsistent_reader_evidence"
        emit((b"," if after else b"") + encoded(part).rstrip(b"\n"))
        if reason is not None or following is None:
            break
        after = following

    summary = None
    if reason is None:
        try:
            summary = aggregate.finish()
        except (KeyError, TypeError, ValueError, RecursionError):
            reason = "incomplete_activity_accounting"
    sdk_status = None
    if sdk:
        sdk_status = "unconfirmed" if reason is not None or sdk_counts["unconfirmed"] else "matched" if sdk_counts else "no_ready_records"
    result = dict(status="accounted" if summary is not None else "unavailable", reason=reason, summary=summary,
                  traceprocessor_status=sdk_status, traceprocessor_counts=dict(sorted(sdk_counts.items())) if sdk else None)
    if disk:
        if summary is None:
            disk_result["status"] = "native_window_unavailable"
        elif disk_timeline is not None:
            try:
                disk_result.update(status="measured", summary=disk_timeline.finish())
            except (KeyError, TypeError, ValueError):
                disk_result["status"] = "inconsistent_disk_evidence"
        result["disk_requests"] = disk_result
        if args.file_operations:
            def file_sdk():
                a, b = aggregate.header["start"], aggregate.header["stop"]
                flags = [str(path), "--file-operations", str(a["header_process_id"]), str(a["header_thread_id"]), a["raw_timestamp"], b["raw_timestamp"]]
                return read(disk[0], disk[1], flags, directory, args.timeout_ms, files)

            def file_records(records, *, faults=False, names=False):
                flags = [str(path), pin, ",".join(map(str, records)) or "-"]
                if faults:
                    flags.append("--include-hard-faults")
                if names:
                    flags.append("--file-names")
                return read(*disk[3], flags, directory, args.timeout_ms, files)

            result["file_operations"] = etl_file_operations.measure(file_sdk, file_records, metadata, disk_result, aggregate.header if aggregate else None)
            if args.fault_io:
                def fault_window():
                    flags = ["--etl-hard-faults", str(path), "--sha256", pin, "--activity-window", str(args.start), str(args.stop)]
                    return read(*reader, flags, directory, args.timeout_ms, files)

                result["fault_io"] = etl_fault_io.measure(fault_window, lambda ns: file_records(ns, faults=True), metadata,
                    aggregate.header if summary is not None else None, disk_result, result["file_operations"])
            if args.file_names:
                result["file_names"] = etl_file_names.measure(lambda ns: file_records(ns, names=True), metadata, result["file_operations"])
            if args.file_disk_lifetimes:
                def pair(start, init):
                    flags = ["--etl-file-lifetime", str(path), "--sha256", pin, "--record", str(start), "--disk-init", str(init)]
                    return read(*reader, flags, directory, args.timeout_ms, files)

                result["file_disk_lifetimes"] = etl_file_disk_lifetimes.measure(
                    pair, metadata, aggregate.header if aggregate else None, result, episodes)
    if wakes is not None:
        def interrupts(out):
            source = dict(etl_sha256=pin, etl_bytes=size, qpc_hz=metadata["clock"]["header_perf_frequency"])
            return scheduler_interrupt_reader.collect_pages(
                source, out, sdk, path, directory, files, etl_wake_completions.INTERRUPT_PAGES,
                aggregate.header["start"]["logger_id"], timeout=args.timeout_ms)

        result["wake_completions"] = etl_wake_completions.measure(
            wakes, metadata, aggregate.header if aggregate else None, result, native, interrupts)
    if args.interrupt_overlap:
        overlap = dict(status="native_window_unavailable", query=None, summary=None)
        if summary is not None:
            frequency = decimal(metadata["clock"]["header_perf_frequency"])
            overlap = interrupt_query(sdk, path, pin, size, aggregate.header, frequency, running, directory, args.timeout_ms, files)
        result["interrupt_overlap"] = overlap
    return result


def execute(args):
    check(os.name == "nt" and 1 <= args.timeout_ms <= 600000 and 1 <= args.page_size <= 128, "invalid Windows reader settings")
    check(not args.interrupt_overlap or args.traceprocessor, "--interrupt-overlap requires --traceprocessor")
    if args.fault_io:
        check(args.disk_requests, "--fault-io requires --disk-requests")
        args.file_operations = True
    if args.file_names:
        check(args.disk_requests, "--file-names requires --disk-requests")
        args.file_operations = True
    if args.wake_completions:
        check(args.traceprocessor and args.disk_requests, "--wake-completions requires --traceprocessor and --disk-requests")
        args.file_disk_lifetimes = True
    if args.file_disk_lifetimes:
        check(args.disk_requests, "--file-disk-lifetimes requires --disk-requests")
        args.file_operations = True
    check(not args.file_operations or args.disk_requests, "--file-operations requires --disk-requests")
    args.start, args.stop = decimal(args.start), decimal(args.stop)
    check(0 < args.start < args.stop <= MAX_RECORDS, "select two increasing original ETW record numbers")
    path, program = local_path(args.etl), local_path(args.exe)
    pin, expected = digest(args.sha256.lower()), digest(args.exe_sha256.lower())
    output = local_path(args.output) if args.output is not None else None
    expected_report = digest(args.check_report.lower()) if args.check_report is not None else None
    parent = output.parent if output else local_path(tempfile.gettempdir())
    files = WindowsFiles()
    with ExitStack() as stack:
        held = set()
        for folder in (parent, path.parent, program.parent):
            files.parents(stack, folder, held)
        if output:
            check(not os.path.lexists(output), "choose a new report path")
        source, binary = (stack.enter_context(files.hold(p)) for p in (path, program))
        size = os.fstat(source.fileno()).st_size
        check(0 < size <= MAX_ETL and not os.path.samestat(os.fstat(source.fileno()), os.fstat(binary.fileno())) and
              file_hash(source) == pin and program.suffix.lower() == ".exe" and file_hash(binary) == expected, "source or reader pin mismatch")
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=parent, prefix=".kn-etl-waits-")))
        files.parents(stack, directory, held)
        sdk = etl_traceprocessor.admit(args.traceprocessor, directory, files, stack, held, cpu=True) if args.traceprocessor else None
        disk = etl_traceprocessor.admit(args.disk_requests, directory, files, stack, held, disk=True, file_records=args.file_operations) if args.disk_requests else None
        header = dict(schema="kn.etl_activity_waits.v1", source_sha256=pin, source_bytes=size, reader_sha256=expected,
                      requested_start_record=args.start, requested_stop_record=args.stop, interval_page_limit=args.page_size,
                      timeout_ms=args.timeout_ms, traceprocessor=sdk[2] if sdk else None,
                      qualification=dict(scope="one_marked_thread", symbol_lookup="not_requested", wait_object=None,
                                         cause_of_wait=None, application_critical_path=None))
        if args.interrupt_overlap:
            header["schema"] = "kn.etl_activity_waits.v2"
            header["traceprocessor"]["tables"].extend(etl_interrupt_overlap.TABLES)
            header["qualification"].update(interrupt_scope="exclusive_sdk_fragments_during_thread_residency",
                                           interrupt_time_basis="trace_relative_nanoseconds")
        if disk:
            header.update(schema="kn.etl_activity_waits.v3", disk_traceprocessor=disk[2])
            header["qualification"].update(disk_scope="observed_requests_from_the_marked_thread", device_service_time=None)
        if args.file_operations:
            header["schema"] = "kn.etl_activity_waits.v4"
            header["disk_traceprocessor"]["tables"].extend(etl_file_operations.TABLES)
            header["qualification"]["file_scope"] = "same_issuer_and_operation_enclosing_the_full_disk_interval"
        if args.fault_io:
            header["schema"] = "kn.etl_activity_waits.v5"
            header["qualification"]["fault_io_scope"] = "recorded_thread_lifetime_disk_read_overlap_and_reported_read_fields"
        if args.file_names:
            header["schema"] = "kn.etl_activity_waits.v6"
            header["qualification"].update(file_name_scope="same_logger_and_width_key_at_each_recorded_name_event", path_at_io=None)
        if args.file_disk_lifetimes:
            header["schema"] = "kn.etl_activity_waits.v7"
            header["qualification"]["request_wait_scope"] = "file_and_disk_start_before_wait_disk_end_in_wait_file_end_after_dispatch"
        if args.wake_completions:
            header["schema"] = "kn.etl_activity_waits.v8"
            header["qualification"]["wake_completion_scope"] = "same_logger_disk_completions_during_the_ready_dpc"
        outcome = {}

        def render(emit):
            emit(encoded(header)[:-2] + b',"pages":[')
            outcome.update(analyze(args, path, pin, size, (program, binary), sdk, disk, directory, files, emit))
            emit(b'],"result":' + encoded(outcome).rstrip(b"\n") + b"}\n")

        if output:
            report_pin = publish_new(output, lambda stream: render(stream.write))
            result = "written"
        else:
            h = hashlib.sha256()
            render(h.update)
            report_pin = h.hexdigest()
            result = "matched" if report_pin == expected_report else "mismatch"
    receipt = dict(schema="kn.etl_activity_waits_receipt.v1", status=result, report_sha256=report_pin,
                   expected_report_sha256=expected_report, activity_waits_status=outcome["status"], traceprocessor_status=outcome["traceprocessor_status"])
    if args.interrupt_overlap:
        receipt.update(schema="kn.etl_activity_waits_receipt.v2", interrupt_overlap_status=outcome["interrupt_overlap"]["status"])
    if args.disk_requests:
        receipt.update(schema="kn.etl_activity_waits_receipt.v3", disk_requests_status=outcome["disk_requests"]["status"])
    if args.file_operations:
        receipt.update(schema="kn.etl_activity_waits_receipt.v4", file_operations_status=outcome["file_operations"]["status"])
    if args.fault_io:
        receipt.update(schema="kn.etl_activity_waits_receipt.v5", fault_io_status=outcome["fault_io"]["status"])
    if args.file_names:
        receipt.update(schema="kn.etl_activity_waits_receipt.v6", file_names_status=outcome["file_names"]["status"])
    if args.file_disk_lifetimes:
        receipt.update(schema="kn.etl_activity_waits_receipt.v7", file_disk_lifetimes_status=outcome["file_disk_lifetimes"]["status"])
    if args.wake_completions:
        receipt.update(schema="kn.etl_activity_waits_receipt.v8", wake_completions_status=outcome["wake_completions"]["status"])
    return receipt, int(result == "mismatch" or outcome["status"] != "accounted" or outcome["traceprocessor_status"] == "unconfirmed" or
                        (args.interrupt_overlap and receipt["interrupt_overlap_status"] != "measured") or
                        (args.disk_requests is not None and receipt["disk_requests_status"] != "measured") or
                        (args.file_operations and receipt["file_operations_status"] not in ("compared", "no_disk_requests")) or
                        (args.fault_io and receipt["fault_io_status"] != "compared") or
                        (args.file_names and receipt["file_names_status"] not in ("compared", "no_disk_requests")) or
                        (args.file_disk_lifetimes and receipt["file_disk_lifetimes_status"] not in ("compared", "no_disk_requests")) or
                        (args.wake_completions and receipt["wake_completions_status"] not in ("compared", "no_dpc_ready")))


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("exe", "exe-sha256", "etl", "sha256", "start", "stop"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--traceprocessor", nargs=2, metavar=("CPU_ADAPTER_ZIP", "SHA256"))
    p.add_argument("--interrupt-overlap", action="store_true", help="measure exclusive DPC/ISR fragments during the marked thread's CPU residency")
    p.add_argument("--disk-requests", nargs=2, metavar=("DISK_ADAPTER_ZIP", "SHA256"),
                   help="bind disk request endpoints and measure their overlap with the thread's scheduler states")
    p.add_argument("--file-operations", action="store_true", help="compare enclosing file operations with original FileIo and DiskIo records")
    p.add_argument("--file-disk-lifetimes", action="store_true",
                   help="verify file and disk generations and place completions around the issuing thread's waits")
    p.add_argument("--wake-completions", action="store_true",
                   help="check ReadyThread stacks and competing disk completions in the same DPC using both adapters")
    p.add_argument("--file-names", action="store_true", help="locate recorded names for the file key and disk completion object in the saved trace")
    p.add_argument("--fault-io", action="store_true", help="compare hard faults with disk and file reads and measure their overlap during scheduler waits")
    p.add_argument("--page-size", type=int, default=128)
    p.add_argument("--timeout-ms", type=int, default=240000)
    dest = p.add_mutually_exclusive_group(required=True)
    dest.add_argument("--output", help="write a new private evidence report")
    dest.add_argument("--check-report", help="repeat the query and verify the report SHA-256")
    args = p.parse_args()
    try:
        receipt, code = execute(args)
    except (OSError, ValueError) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"Activity wait measurement failed: {exc}", file=sys.stderr)
        return 2
    if not outputs_safe(sys.argv[1:]):
        return 2
    return write_result(encoded(receipt)) or code


if __name__ == "__main__":
    raise SystemExit(main())
