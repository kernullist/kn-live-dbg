"""Compare recorded request order and TraceProcessor duration projections without assigning hardware service."""
from collections import defaultdict

import etl_disk_waits as disk
from etl_activity_waits import tick
from owned_module_benchmark import check, decimal, fields, uint
import scheduler_disk_peers as peers
import scheduler_disk_reader as source

COUNTERS = ("queue_at_init", "queue_at_complete", "before_before", "before_after", "after_before", "after_after")
DURATIONS = ("io_duration", "disk_service_duration", "storport_duration")


def bounds(report):
    # A selected request can start before the first guarded tick or finish after the last one.
    rows = [r for p in report["scheduler_disk"]["native_pages"] for r in p["page"]["disk_events"]]
    completions = [tick(r["raw_timestamp"]) for r in rows if r["phase"] == "completion"]
    if not completions or min(tick(r["raw_timestamp"]) for r in rows) >= max(completions):
        raise disk.Unavailable("disk_service_range_unavailable")
    return str(min(tick(r["raw_timestamp"]) for r in rows)), str(max(completions))


def bind(report, page):
    """Cover the full completed histories and check the earlier restricted query against them."""
    fields(page, "schema disk_history service_rows", "disk service projection")
    check(page["schema"] == "kn.traceprocessor_disk_service.v1", "invalid disk service projection")
    doc = page["disk_history"]
    section = report["scheduler_disk_peers"]
    prior = section["peer_query"]["page"]
    start, stop = bounds(report)
    rows, suffix = peers.bind(report, doc, start, stop)
    check(all(doc[k] == prior[k] for k in ("source_sha256", "source_bytes", "events", "activity_rows")) and
          all(doc["clock"][k] == prior["clock"][k] for k in ("reference_qpc", "reference_ns", "frequency")) and
          suffix == section["later_unpaired_disk_ordinals"], "disk service history changed")
    check(len(rows)*2+len(suffix) == doc["disk_events"], "missing service endpoint")
    if len(rows) != doc["activity_rows"]:
        raise disk.Unavailable("disk_service_table_incomplete")
    last = max(row["complete_disk_ordinal"] for row in rows)
    if any(n <= last or tick(doc["events"][n-1]["raw_timestamp"]) <= tick(stop) for n in suffix):
        raise disk.Unavailable("unresolved_service_boundary")
    left, right = map(tick, section["peer_query"]["peer_filter_qpc"])
    overlap = [r for r in rows if max(left, tick(r["start_qpc"])) < min(right, tick(r["stop_qpc"]))]
    check(overlap == section["peer_requests"], "disk peer request changed")
    services = page["service_rows"]
    check(type(services) is list and len(services) == len(rows), "disk service count differs")
    for index, (service, activity) in enumerate(zip(services, doc["activities"], strict=True), 1):
        fields(service, " ".join(("table_row", *DURATIONS, *COUNTERS)), "service row")
        check(uint(service["table_row"]) == index == activity["table_row"], "disk service table order differs")
        for k in COUNTERS:
            uint(service[k], disk.LIMIT)
        for k in DURATIONS:
            value = service[k]
            if value is None:
                continue
            fields(value, "nanoseconds is_partial", "disk duration")
            check(type(value["is_partial"]) is bool and decimal(value["nanoseconds"]) <= (1 << 63)-1,
                  "invalid disk duration")
    return rows, services


def queues(rows):
    """Classify a pair once, when the first request finishes. Never merge separate disk numbers."""
    events = []
    counts = {}
    for row in rows:
        n = row["table_row"]
        counts[n] = dict.fromkeys(COUNTERS, 0)
        events.append((row["init_record"], tick(row["start_qpc"]), True, row))
        events.append((row["complete_record"], tick(row["stop_qpc"]), False, row))
    pending = defaultdict(dict)
    last_tick, last_completion = {}, {}
    results = {}
    for ordinal, at, begin, row in sorted(events, key=lambda item: item[0]):
        number, n = row["disk_number"], row["table_row"]
        if number in last_tick and at <= last_tick[number]:
            raise disk.Unavailable("disk_service_endpoint_order_unresolved")
        last_tick[number] = at
        active = pending[number]
        if begin:
            counts[n]["queue_at_init"] = len(active)
            active[n] = ordinal
            continue
        first = active.pop(n)
        counts[n]["queue_at_complete"] = len(active)
        for other, earlier in active.items():
            if earlier < first:
                counts[n]["before_after"] += 1
                counts[other]["after_before"] += 1
            else:
                counts[n]["after_after"] += 1
                counts[other]["before_before"] += 1
        results[n] = counts[n], last_completion.get(number)
        last_completion[number] = row
    check(len(results) == len(rows) and not any(pending.values()), "incomplete service histories")
    return results


def agrees(value, ticks, hz):
    if value is None:
        return None
    return abs(int(value["nanoseconds"])*hz - ticks*1_000_000_000) < hz


def compare(row, service, counters, previous, hz):
    """Test a numerical model of the SDK projection, independent of the availability of hardware records."""
    elapsed, response = int(row["elapsed_ticks"]), int(row["reported_response_ticks"])
    gap = tick(row["stop_qpc"])-tick(previous["stop_qpc"]) if previous is not None else None
    model = min(response, gap) if gap is not None else response
    io, duration = service["io_duration"], service["disk_service_duration"]
    delta = int(duration["nanoseconds"])-int(io["nanoseconds"]) if io and duration else None
    return dict(table_row=row["table_row"], init_record=row["init_record"], complete_record=row["complete_record"],
                selected_disk_index=row["selected_disk_index"], reconstructed_queue=counters,
                queue_counts_match=all(service[k] == counters[k] for k in COUNTERS),
                previous_completion_row=previous["table_row"] if previous else None,
                completion_gap_ticks=str(gap) if gap is not None else None, response_bound_ticks=str(model),
                io_matches_endpoints=agrees(io, elapsed, hz), service_matches_bound=agrees(duration, model, hz),
                service_minus_io_ns=str(delta) if delta is not None else None,
                partial_duration_fields=[k for k in DURATIONS if service[k] is not None and service[k]["is_partial"]],
                absent_duration_fields=[k for k in DURATIONS if service[k] is None])


def summarize(details):
    return dict(service_requests=len(details), queue_matches=sum(d["queue_counts_match"] for d in details),
                bound_matches=sum(d["service_matches_bound"] is True for d in details),
                service_above_io=sum(d["service_minus_io_ns"] is not None and int(d["service_minus_io_ns"]) > 0
                                     for d in details),
                partial_service_requests=sum("disk_service_duration" in d["partial_duration_fields"] for d in details),
                missing_service_requests=sum("disk_service_duration" in d["absent_duration_fields"] for d in details))


def account(selected, details, gaps):
    """Count each guarded tick once even when several requests were active at issue."""
    by_index = {d["selected_disk_index"]: d for d in details if d["selected_disk_index"] is not None}
    check(by_index.keys() == set(range(len(selected["requests"]))), "different selected service requests")
    times = dict(empty_at_issue=0, busy_at_issue=0, mixed_at_issue=0, unresolved_at_issue=0)
    used = set()
    for f in selected["fragments"]:
        used.update(f["disk_indices"])
        values = {by_index[i]["reconstructed_queue"]["queue_at_init"] > 0 if by_index[i]["queue_counts_match"] else None
                  for i in f["disk_indices"]}
        if None in values:
            label = "unresolved_at_issue"
        elif len(values) == 2:
            label = "mixed_at_issue"
        else:
            label = "busy_at_issue" if True in values else "empty_at_issue"
        a, b = map(tick, f["qpc"])
        times[label] += b-a
    check(str(sum(times.values())) == selected["totals"]["disk_union_ticks"], "disk service union differs")
    relevant = [by_index[k] for k in sorted(used)]
    support, contrary, missing = [], [], []
    for d in relevant:
        if not d["queue_counts_match"]:
            gaps.add("selected_queue_counts_differ")
            missing.append(d["table_row"])
        elif d["reconstructed_queue"]["queue_at_init"]:
            support.append(d["table_row"])
        else:
            contrary.append(d["table_row"])
        if d["io_matches_endpoints"] is not True:
            gaps.add("selected_io_duration_unconfirmed")
        if d["service_matches_bound"] is None:
            gaps.add("selected_service_duration_missing")
        if set(d["partial_duration_fields"]) & {"io_duration", "disk_service_duration"}:
            gaps.add("selected_duration_partial")
        if d["service_minus_io_ns"] is not None and int(d["service_minus_io_ns"]) > 0:
            gaps.add("selected_service_exceeds_io")
    return dict(totals=dict(**summarize(relevant), issue_queue_ticks={k:str(v) for k, v in times.items()}),
                selected_service_rows=[d["table_row"] for d in relevant],
                hypothesis=dict(candidate="another_request_at_every_selected_disk_initiation",
                                busy_issue_rows=support, empty_issue_rows=contrary, unconfirmed_issue_rows=missing,
                                next_observation="correlate_independent_device_start_and_completion_records",
                                attributed_delay_ticks=None))


def measure(report, runtime, etl, folder, files):
    prior = report["scheduler_disk_peers"]
    gaps = set(prior["scope_gaps"])
    result = dict(service_query=None, service_details=None, history_totals=None, totals=None, hypothesis=None,
                  selected_service_rows=None, device_service_ticks=None, device_queue_ticks=None, wait_cause_established=False)
    try:
        if prior["totals"] is None:
            raise disk.Unavailable("disk_peer_coverage_unavailable")
        start, stop = bounds(report)
        query = result["service_query"] = dict(service_filter_qpc=[start, stop])
        page = source.read(*runtime[:2], [etl, "--disk-service", start, stop], folder, files, query)["page"]
        rows, services = bind(report, page)
        order = queues(rows)
        details = [compare(r, services[r["table_row"]-1], *order[r["table_row"]], int(report["qpc_hz"])) for r in rows]
        result.update(service_details=details, history_totals=summarize(details),
                      **account(report["scheduler_disk"], details, gaps))
    except disk.Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result


def counts(section):
    keys = ("service_requests", "queue_matches", "partial_service_requests")
    return {key: section["totals"][key] if section["totals"] is not None else None for key in keys}
