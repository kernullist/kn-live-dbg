"""Replay original hard-fault pages and bind selected faults to the same thread generation and switches."""
from bisect import bisect_left, bisect_right

from etl_reader_process import reader_receipt, run_reader
import etl_traceprocessor as sdk
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, decimal, fields, uint
from saved_etl_comparison import MIB, original
from scheduler_memory import corresponds


class Unavailable(Exception):
    """The reader cannot establish coverage for the requested trace."""


def query(report, reader, receipt, *options):
    program, image, etl, folder, files = reader
    argv = ["--etl-hard-faults", str(etl), "--sha256", report["etl_sha256"], *map(str, options)]
    result = run_reader(program, argv, folder, 30000, 2*MIB, files, image)
    status = reader_receipt(result)
    receipt["reader"] = status
    raw, intact = original(result["stdout"], 2*MIB)
    if (status["state"] != "exited" or status["exit_code"] not in (0, 1) or not raw or not intact or
            status["stderr_bytes"] or status["image_binding"] != dict(status="matched", win32_status=0)):
        raise Unavailable("fault_reader_unavailable")
    page = decode(raw)
    detail = options[0] == "--schedule-of"
    if page.get("schema") != ("kn.etl_hard_faults.v2" if detail else "kn.etl_hard_faults.v1"):
        raise Unavailable("fault_schema_unavailable")
    check(page["source_sha256"] == report["etl_sha256"] and uint(page["source_bytes"]) == report["etl_bytes"] and
          page["provider_guid"] == "3d6fa8d3-fe05-11d0-9dda-00c04fd7ba7c" and
          (page["event_id"], page["opcode"], page["version"]) == (0, 32, 2), "unexpected fault source")
    header, clock = page["log_header"], page["clock"]
    if (status["exit_code"] != 0 or page["status"] != "read" or page["buffer_comparison"] != "matched" or
            not 0 < uint(page["buffers_processed"]) == header["buffers_written"] or
            any(uint(v) for v in (header["events_lost"], header["buffers_lost"], page["loss_marker_records"],
                                  page["unsupported_hard_fault_records"])) or
            clock["kind"] != "qpc" or clock["raw_type"] != 1 or clock["header_perf_frequency"] != report["qpc_hz"] or
            any(actor["log_mode"] != header["log_mode"] for actor in report["actors"])):
        raise Unavailable("fault_source_unqualified")
    return page


def identity(page):
    return {k: page[k] for k in ("clock", "log_header", "records_seen", "decoded_hard_faults", "buffers_processed",
                                  "loss_marker_records", "unsupported_hard_fault_records", "buffer_comparison")}


def collect(report, reader, result, page_size, max_pages, limit):
    sides = {actor["tid"]: i for i, actor in enumerate(report["actors"])}
    after = last = 0
    for i in range(max_pages):
        receipt = dict(after=after, limit=page_size)
        result["pages"].append(receipt)
        page = query(report, reader, receipt, "--after", after, "--limit", page_size)
        if not i:
            result["source"] = identity(page)
        check(identity(page) == result["source"] and uint(page["after"]) == after, "fault page identity mismatch")
        total = uint(page["decoded_hard_faults"])
        rows = page["hard_faults"]
        check(len(rows) == min(total-after, page_size), "missing fault rows")
        for row in rows:
            after += 1
            check(uint(row["fault_ordinal"]) == after and last < uint(row["record_ordinal"]) <= page["records_seen"],
                  "fault ordinal mismatch")
            last = row["record_ordinal"]
            tid = uint(row["faulting_thread_id"], 0xffffffff)
            if tid not in sides:
                continue
            if len(result["selected"]) == limit:
                raise Unavailable("fault_schedule_budget")
            item = dict(fault=row, fault_page=i, actor=sides[tid], schedule_query=None, thread_evidence=None,
                        episode_intervals=[])
            result["selected"].append(item)
            if row["timing_status"] != "ordered_qpc":
                raise Unavailable("fault_duration_unqualified")
            start, end = tick(row["initial_time_raw"]), tick(row["raw_timestamp"])
            check(0 < end-start == decimal(row["elapsed_qpc_ticks"]) and row["pointer_bytes"] == page["log_header"]["pointer_bytes"],
                  "fault duration or width mismatch")
        if after == total:
            check(page["next_after"] is None, "unexpected fault continuation")
            return
        check(rows and uint(page["next_after"]) == after, "unexpected fault cursor")
    raise Unavailable("fault_page_budget")


def lifetime(view, row, evidence):
    before, after = evidence["before"], evidence["after"]
    bounds = [r for r in view["lifetimes"]["boundaries"] if r["payload_tid"] == view["tid"]]
    keys = ("record_ordinal", "raw_timestamp", "logger_id", "opcode", "payload_pid", "payload_tid")
    def same(a, b):
        return all(a[k] == b[k] for k in keys)
    relation = "start_end" if (before["opcode"], after["opcode"]) == (1, 2) else "rundown_bracket"
    if not (evidence["relation"] == relation and
            evidence["paired_record_pid"] == before["payload_pid"] == after["payload_pid"] == view["pid"] and
            before["logger_id"] == row["logger_id"] == after["logger_id"] == view["episodes"][0]["switch_in"]["logger_id"] and
            before["opcode"] in (1, 3) and after["opcode"] in (2, 4) and
            before["record_ordinal"] < row["record_ordinal"] < after["record_ordinal"] and
            tick(before["raw_timestamp"]) < tick(row["initial_time_raw"]) < tick(row["raw_timestamp"]) < tick(after["raw_timestamp"]) and
            any(same(a, before) and same(b, after) for a, b in zip(bounds, bounds[1:]))):
        raise Unavailable("fault_thread_generation_unconfirmed")
    return [before["record_ordinal"], after["record_ordinal"]]


def bind(view, item, schedule, starts, ends):
    row = item["fault"]
    check(uint(schedule["requested_fault_ordinal"]) == row["fault_ordinal"] and row["faulting_thread_id"] == view["tid"],
          "wrong scheduled fault")
    if (schedule["status"] != "covered" or any(uint(schedule[k]) for k in
            ("unsupported_switch_records", "unsupported_thread_boundaries", "unsupported_ready_records"))):
        raise Unavailable("fault_schedule_unqualified")
    items = schedule["intervals"]
    check(0 < len(items) == uint(schedule["intersecting_intervals"], 128), "missing fault schedule intervals")
    evidence = schedule["thread_evidence"]
    records = lifetime(view, row, evidence)
    item["thread_evidence"] = evidence
    lo, hi = tick(row["initial_time_raw"]), tick(row["raw_timestamp"])
    cursor = lo
    off = {}
    durations = {"running_on_cpu": 0, "off_cpu": 0}
    seen_ready = 0
    for i, span in enumerate(items):
        a, b = span["start"], span["end"]
        start, stop = max(lo, tick(a["raw_timestamp"])), min(hi, tick(b["raw_timestamp"]))
        mode = span["relation"]
        expected = ("switch_in", "switch_out") if mode == "running_on_cpu" else ("switch_out", "switch_in")
        check((a["kind"], b["kind"]) == expected and
              all(edge["opcode"] == 36 and 2 <= uint(edge["version"]) <= 5 for edge in (a, b)) and
              0 < uint(a["switch_ordinal"]) < uint(b["switch_ordinal"]) <= uint(schedule["decoded_switches"]) and
              (mode != "running_on_cpu" or (a["cpu"], a["cpu_field"]) == (b["cpu"], b["cpu_field"])),
              "inconsistent switch evidence")
        if i:
            previous = items[i-1]["end"]
            check(previous == a or (previous["record_ordinal"] < a["record_ordinal"] and
                                    previous["raw_timestamp"] == a["raw_timestamp"]), "conflicting adjacent switches")
        check(mode in durations and cursor == start < stop and
              a["logger_id"] == b["logger_id"] == row["logger_id"] and
              a["payload_tid"] == b["payload_tid"] == view["tid"] and
              records[0] < a["record_ordinal"] < b["record_ordinal"] < records[1] and
              (start, stop, stop-start) == tuple(decimal(span[k]) for k in
                   ("overlap_start_raw", "overlap_end_raw", "overlap_ticks")), "inconsistent fault interval")
        cursor = stop
        durations[mode] += stop-start
        if mode == "off_cpu":
            seen_ready += uint(span["readiness"]["ready_records"])
            off[a["record_ordinal"]] = (i, span)
    check(seen_ready <= uint(schedule["ready_records"]) and cursor == hi and
          durations["running_on_cpu"] == decimal(schedule["on_cpu_ticks"]) and
          durations["off_cpu"] == decimal(schedule["off_cpu_ticks"]), "incomplete fault schedule")
    for index in range(bisect_right(ends, lo), bisect_left(starts, hi)):
        ep = view["episodes"][index]
        pair = off.get(ep["switch_out"]["record_ordinal"])
        if not pair or records != ep["thread_records"]:
            raise Unavailable("fault_episode_unconfirmed")
        i, span = pair
        ready = span["readiness"]
        left, right = tick(span["overlap_start_raw"]), tick(span["overlap_end_raw"])
        pivot = min(right, max(left, tick(ep["ready_event"]["raw_timestamp"])))
        check(span["start"] == ep["switch_out"] and span["end"]["kind"] == "switch_in" and
              all(span["end"][k] == ep["switch_in"][k] for k in ("record_ordinal", "raw_timestamp", "cpu", "cpu_field")) and
              ready["relation"] == "waiting_ready_switch_in" and ready["first_ready"] == ep["ready_event"] and
              ready["ready_records"] == ready["dispatchable_records"] == 1 and ready["last_ready"] is None and
              decimal(ready["before_ready_ticks"]) == pivot-left and decimal(ready["after_ready_ticks"]) == right-pivot,
              "fault dispatch does not match selected episode")
        item["episode_intervals"].append(dict(episode=index, fault_interval=i))


def schedules(report, reader, result):
    clocks = [([tick(ep["switch_out"]["raw_timestamp"]) for ep in view["episodes"]],
               [tick(ep["switch_in"]["raw_timestamp"]) for ep in view["episodes"]]) for view in report["actors"]]
    for item in result["selected"]:
        number = item["fault"]["fault_ordinal"]
        receipt = dict(fault_ordinal=number)
        item["schedule_query"] = receipt
        page = query(report, reader, receipt, "--schedule-of", number)
        check(identity(page) == result["source"] and page["hard_faults"] == [item["fault"]] and
              uint(page["after"]) == number-1 and page["next_after"] is None, "scheduled fault differs from source page")
        side = item["actor"]
        bind(report["actors"][side], item, page["fault_schedule"], *clocks[side])


def compare(doc, report, result):
    tids = [view["tid"] for view in report["actors"]]
    check(doc["schema"] == "kn.hard_fault_rows.v1" and doc["source_sha256"] == report["etl_sha256"] and
          uint(doc["source_bytes"]) == report["etl_bytes"] and doc["requested_tids"] == tids, "unexpected SDK fault selection")
    sdk.verify_modules(doc["loaded_processing_modules"], ("Memory", "Processes", "Processing"))
    if doc["reason"] is not None:
        return dict(status="partial", links=[])
    hz = uint(doc["qpc_hz"], 10**9)
    total = uint(doc["fault_table_count"], 32768)
    selected, rows = result["selected"], doc["selected_faults"]
    check(hz == tick(report["qpc_hz"]) and not (uint(doc["lost_events"]) or uint(doc["lost_buffers"])) and
          total == result["source"]["decoded_hard_faults"] and type(rows) is list and len(selected) == len(rows) <= 256,
          "inconsistent fault coverage")
    reference, origin = uint(doc["reference_qpc"]), uint(doc["reference_ns"])
    previous = 0
    for row in rows:
        fields(row, "fault_table_row tid pid relative_ns counter_qpc io_100ns read_offset read_bytes", "SDK fault")
        check(previous < uint(row["fault_table_row"], total), "repeated SDK fault row")
        previous = row["fault_table_row"]
    used, links = set(), []
    for item in selected:
        source = item["fault"]
        actor = report["actors"][item["actor"]]
        # The SDK reports a TimeSpan in 100 ns units. Do not infer the native start from it.
        duration = decimal(source["elapsed_qpc_ticks"])
        matches = [row["fault_table_row"] for row in rows if
                   uint(row["tid"]) == actor["tid"] and uint(row["pid"]) == actor["pid"] and
                   uint(row["read_offset"]) == decimal(source["read_offset"]) and
                   uint(row["read_bytes"]) == uint(source["byte_count"]) and
                   abs(uint(row["io_100ns"])*hz-duration*10**7) < hz and
                   corresponds(tick(source["raw_timestamp"]), row, reference, origin, hz)]
        if len(matches) != 1 or matches[0] in used:
            return dict(status="unconfirmed", links=links)
        used.add(matches[0])
        links.append(dict(fault_record=source["record_ordinal"], fault_table_row=matches[0]))
    return dict(status="matched", links=links)


def corroborate(report, reader, result, runtime):
    _, _, etl, folder, files = reader
    arguments = [str(etl), report["etl_sha256"], "--hard-faults", *(str(v["tid"]) for v in report["actors"])]
    query = sdk.read_query(arguments, None, runtime, folder, 60000, files, decode, lambda d: compare(d, report, result))
    result["adapter"] = dict(runtime[2], tables=["IHardFaultDataSource.Faults"])
    result["sdk_query"] = query
    if query["status"] != "matched" or query["reader"]["stderr_bytes"]:
        raise Unavailable("sdk_fault_rows_unconfirmed")
