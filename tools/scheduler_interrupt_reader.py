"""Bind the TraceProcessor interrupt table to original PerfInfo times before computing overlap."""
from collections import Counter, defaultdict

from etl_interrupt_overlap import DPC, ISR, TABLES
import etl_traceprocessor as sdk
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, fields, uint


PERFINFO = "ce1dbfb4-137e-4da6-87b0-3f59aa102cbc"
PAGE = 2048
CODES = {50: (ISR, 24), 67: (ISR, 20), 68: (DPC, 16), 69: (DPC, 16)}
HEADER = ("schema source_sha256 source_bytes qpc_hz lost_buffers lost_events reference_qpc reference_ns "
          "loaded_processing_modules provider cpu_field interrupt_record_count threaded_dpc_records unsupported_count "
          "activity_count dpc_rows isr_rows")


class Unavailable(Exception):
    """Retain receipts, but withhold the overlap when a projection is incomplete."""


def validate(doc, report, cursor):
    fields(doc, HEADER+" after limit reason records rows", "interrupt projection")
    check(doc["schema"] == "kn.interrupt_rows.v1" and doc["provider"] == PERFINFO and
          doc["source_sha256"] == report["etl_sha256"] and uint(doc["source_bytes"]) == report["etl_bytes"] and
          uint(doc["after"]) == cursor and uint(doc["limit"]) == PAGE and doc["cpu_field"] == "processor_index",
          "wrong interrupt input, cursor or CPU field")
    sdk.verify_cpu_modules(doc["loaded_processing_modules"])
    check("Microsoft.Windows.EventTracing.Metadata.dll" in doc["loaded_processing_modules"], "missing interrupt metadata")
    if doc["reason"] is not None:
        check(doc["reason"] in ("trace_loss", "clock_unqualified", "unsupported_interrupt_format", "interrupt_count_mismatch",
                                "interrupt_family_unobserved", "missing_interrupt_fragments", "interrupt_fragment_limit"),
              "unknown interrupt gap")
        return dict(status="partial", reason=doc["reason"])
    n = uint(doc["activity_count"])
    check(uint(doc["qpc_hz"], 10**9) == tick(report["qpc_hz"]) and uint(doc["reference_qpc"]) and
          not any(uint(doc[k]) for k in ("lost_events", "lost_buffers", "unsupported_count")), "unqualified interrupt clock")
    uint(doc["reference_ns"])
    uint(doc["threaded_dpc_records"])
    check(cursor < n == uint(doc["interrupt_record_count"]) == uint(doc["dpc_rows"])+uint(doc["isr_rows"]) and
          doc["dpc_rows"] and doc["isr_rows"] and type(doc["records"]) is list and type(doc["rows"]) is list and
          len(doc["records"]) == len(doc["rows"]) == min(PAGE, n-cursor), "incomplete interrupt input")
    fragments = 0
    for i, (record, row) in enumerate(zip(doc["records"], doc["rows"], strict=True), cursor+1):
        fields(record, "interrupt_record code version payload_bytes cpu logger_id initial_qpc stop_qpc stop_ns", "PerfInfo record")
        fields(row, "interrupt_activity_row kind cpu start_ns stop_ns exclusive_ns", "interrupt activity")
        check(uint(record["interrupt_record"]) == i == uint(row["interrupt_activity_row"]) and
              type(row["exclusive_ns"]) is list and row["exclusive_ns"], "interrupt table position or fragments missing")
        fragments += len(row["exclusive_ns"])
    check(fragments <= 2*PAGE, "excessive interrupt fragments")
    return dict(status="read", after=cursor, interrupt_activity_rows=len(doc["rows"]), exclusive_fragments=fragments)


def counter(ns, source):
    """Require exactly one counter tick strictly within the SDK's sub-ns conversion tolerance."""
    hz = source["qpc_hz"]
    lower, rem = divmod((uint(ns)-source["reference_ns"])*hz, 10**9)
    check(min(rem, 10**9-rem) < hz <= max(rem, 10**9-rem), "ambiguous or incompatible interrupt timestamp")
    return source["reference_qpc"] + lower + (rem > 500_000_000)


def exclusive(records, logger, source):
    """Reconstruct exclusive time from raw events, independently of SDK fragments."""
    events = defaultdict(list)
    coords = {}
    last = 0
    for r in records:
        kind, size = CODES[uint(r["code"])]
        cpu, a, b = uint(r["cpu"], 65535), uint(r["initial_qpc"]), uint(r["stop_qpc"])
        check(uint(r["logger_id"], 65535) == logger and uint(r["version"]) == 2 and uint(r["payload_bytes"]) == size and
              0 < a < b == counter(r["stop_ns"], source) and last <= b, "unqualified original interrupt")
        last = b
        key = cpu, a, b, kind
        check(key not in coords, "repeated interrupt coordinates")
        coords[key] = (r["interrupt_record"], [])
        events[cpu].append((a, 1, -b, key))
        events[cpu].append((b, 0, -a, key))
    for edges in events.values():
        stack = []
        previous = 0
        for at, entering, _, key in sorted(edges):
            if stack and previous < at:
                coords[stack[-1]][1].append((previous, at))
            if entering:
                check(not stack or key[2] <= stack[-1][2], "crossing interrupt intervals")
                stack.append(key)
            else:
                check(stack and stack.pop() == key, "inconsistent nested interrupts")
            previous = at
        check(not stack, "unfinished interrupt")
    return coords


def reconcile(pages, source, logger):
    coords = exclusive((r for p in pages for r in p["records"]), logger, source)
    families = Counter()
    by_cpu = defaultdict(list)
    mapping = []
    for page in pages:
        for row in page["rows"]:
            cpu, kind = uint(row["cpu"], 65535), row["kind"]
            check(kind in (DPC, ISR), "unsupported activity kind")
            a, b = (counter(row[k], source) for k in ("start_ns", "stop_ns"))
            record, expected = coords.pop((cpu, a, b, kind))
            mapping.append(record)
            families[kind] += 1
            for j, (raw, observed) in enumerate(zip(expected, row["exclusive_ns"], strict=True), 1):
                check(type(observed) is list and tuple(counter(t, source) for t in observed) == raw,
                      "exclusive interrupt interval changed")
                by_cpu[cpu].append((*raw, row["interrupt_activity_row"], j, record, kind))
    check(not coords and families == {DPC: source["dpc_rows"], ISR: source["isr_rows"]}, "unmatched interrupts")
    for spans in by_cpu.values():
        spans.sort()
    return by_cpu, mapping


def collect(report, result, runtime, etl, folder, files, limit):
    phases = report["scheduler_phases"]
    if not phases["windows"]:
        raise Unavailable("no_guarded_phase_window")
    logger = report["actors"][0]["episodes"][0]["switch_in"]["logger_id"]
    return collect_pages(report, result, runtime, etl, folder, files, limit, logger)


def collect_pages(report, result, runtime, etl, folder, files, limit, logger, *, timeout=60000):
    """Read and reconcile complete interrupt histories for one trace and logger."""
    result["adapter"] = dict(runtime[2], tables=[PERFINFO, *TABLES])
    pages = []
    for i in range(limit):
        after = i*PAGE
        args = [str(etl), "--interrupt-rows", report["etl_sha256"], str(after)]
        query = sdk.read_query(args, None, runtime, folder, timeout, files, decode,
                               lambda doc: validate(doc, report, after))
        result["queries"].append(query)
        if query["reader"]["stderr_bytes"] or query["status"] not in ("read", "partial"):
            raise Unavailable("interrupt_query_unavailable")
        if query["status"] == "partial":
            raise Unavailable(query["correspondence"]["reason"])
        doc = query["projection"]
        identity = {k: doc[k] for k in HEADER.split()}
        if not i:
            result["source"] = identity
        if identity != result["source"]:
            raise Unavailable("interrupt_page_identity_changed")
        pages.append(doc)
        if after+PAGE >= doc["activity_count"]:
            try:
                indexed, mapping = reconcile(pages, identity, logger)
            except (KeyError, TypeError, ValueError) as exc:
                raise Unavailable("interrupt_rows_unconfirmed") from exc
            result["activity_to_record"] = mapping
            return indexed
    raise Unavailable("interrupt_page_budget")
