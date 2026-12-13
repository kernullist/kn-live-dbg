"""Original disk completion, exclusive interrupt fragments and CPU slices for issuer Ready periods."""
from bisect import bisect_right

from mutex_wait_evidence import tick
from owned_module_benchmark import check, uint
import scheduler_dispatch_reader as dispatch
import scheduler_interrupt_reader as interrupts
from scheduler_interrupts import pieces, reference


class Interrupts:
    def __init__(self, report, logger):
        section = report["scheduler_interrupts"]
        if section["totals"] is None:
            raise dispatch.Unavailable("wake_interrupts_unavailable")
        self.source = section["source"]
        check(self.source["source_sha256"] == report["etl_sha256"] and
              self.source["source_bytes"] == report["etl_bytes"] and self.source["qpc_hz"] == tick(report["qpc_hz"]),
              "wake interrupt source changed")
        pages = [q["projection"] for q in section["queries"]]
        self.index, mapping = interrupts.reconcile(pages, self.source, logger)
        check(mapping == section["activity_to_record"], "wake interrupt activity mapping changed")
        self.records = [r for p in pages for r in p["records"]]
        self.ends = {cpu:[p[1] for p in spans] for cpu, spans in self.index.items()}
        self.ready = {(c["actor"], c["episode"]):c for c in section["ready_contexts"]}

    def locate(self, cpu, at):
        # Interval accounting uses half-open spans. An event stamped exactly at a cut
        # has no independently observed order against the interrupt transition.
        seq = self.index.get(cpu, ())
        k = bisect_right(self.ends.get(cpu, ()), at)
        current = seq[k] if k < len(seq) and seq[k][0] <= at else None
        touching = (k and seq[k-1][1] == at) or (current and current[0] == at)
        return dict(interrupt=reference(cpu, current) if current else None, boundary=bool(touching))

    def during(self, cpu, start, end):
        return pieces(cpu, self.index, self.ends, start, end)

    def at_ready(self, request, event):
        context = self.ready[request["actor"], request["episode"]]
        point = self.locate(event["cpu"], request["start"])
        check(context["ready_record"] == event["record_ordinal"] and context["ready_cpu"] == event["cpu"]
              and context["dispatch_cpu"] == request["cpu"] and context["dpc_flag"] is (event["ready_flags"] == 1)
              and context["interrupt_at_ready"] == point["interrupt"], "wake interrupt context differs")
        return point


def disk_events(report):
    records = {}
    for page, query in enumerate(report["scheduler_disk"]["native_pages"]):
        for index, event in enumerate(query["page"]["disk_events"]):
            n = event["record_ordinal"]
            check(n not in records, "duplicate wake disk record")
            records[n] = page, index, event
    return records


def completion(report, events, candidate, request, irq):
    item = report["scheduler_io_wake"]["candidates"][candidate]
    disk = report["scheduler_disk"]["requests"][item["disk_index"]]
    page, index, event = events[disk["complete_record"]]
    check(disk["actor"] == request["actor"] and event["phase"] == "completion"
          and event["disk_event_ordinal"] == disk["complete_disk_ordinal"] and event["operation"] == disk["operation"]
          and event["raw_timestamp"] == disk["stop_qpc"] and event["logger_id"] == request["logger"],
          "wake completion source differs")
    if event["cpu_field"] != "processor_index":
        raise dispatch.Unavailable("wake_disk_cpu_unconfirmed")
    cpu = uint(event["cpu"], 65535)
    return dict(wake_candidate=candidate, disk_native_page=page, disk_event_index=index, completion_cpu=cpu,
                completion_record=event["record_ordinal"], **irq.locate(cpu, tick(event["raw_timestamp"])))


def schedules(report, result, work, runtime, etl, folder, files, *, limit=1, section="scheduler_wake_path"):
    """Reuse full chains and cross-check any new queries against the same tables."""
    existing = {}
    previous = []
    for origin in ("scheduler_dispatch", "scheduler_wake_path"):
        earlier = report.get(origin)
        if origin == section or not earlier or earlier["totals"] is None:
            continue
        previous.extend(earlier["queries"])
        for batch, q in enumerate(earlier["queries"]):
            for r in q["correspondence"]["ranges"]:
                key = r["actor"], r["episode"]
                check(key not in existing, "repeated dispatch query for one episode")
                existing[key] = origin, batch, q, r["dispatch_pairs"]
    missing = [r for r in work if (r["actor"], r["episode"]) not in existing]
    extra = {}
    if missing:
        extra = dispatch.collect(report, result, runtime, etl, folder, files, limit, work=missing, previous=previous)
    for r in work:
        key = r["actor"], r["episode"]
        if key in existing:
            yield existing[key]
        else:
            batch, chain = extra[key]
            yield section, batch, result["queries"][batch], chain


def residency(report, row, request, schedule):
    query = schedule[2]
    witness = report["scheduler_io_wake"]["wake_queries"][row["wake_query"]]
    page = witness["page"]
    dispatch_checked = witness["gap"] in (None, "wake_stack_unconfirmed")
    if dispatch_checked:
        # Both readers count the whole trace, even when the requested slices are a small subset.
        doc = query["projection"]
        check(uint(page["decoded_switches"]) == doc["switch_rows"]
              and uint(page["thread_boundary_records"]) == doc["boundary_rows"],
              "different wake switch or thread boundary coverage")
    target = page["target_dispatch"]["switch_in"] if dispatch_checked else None
    yield from slices(request, schedule, target)


def slices(request, schedule, target=None):
    origin, batch, query, chain = schedule
    begin, end = request["start"], request["stop"]
    cursor = begin
    for j in chain:
        pair = query["projection"]["pairs"][j]
        start, stop = pair["dispatch_begin"], pair["dispatch_end"]
        link = query["correspondence"]["links"][j]
        a, b = max(begin, start["qpc"]), stop["qpc"]
        check(a == cursor < b <= end and request["cpu"] == start["cpu"] == stop["cpu"]
              and request["logger"] == start["logger_id"] == stop["logger_id"]
              and start["incoming_tid"] != request["tid"], "wake schedule does not cover the selected Ready interval")
        yield a, b, dict(schedule_section=origin, dispatch_batch=batch, dispatch_pair=j,
                         dispatch_slice_row=link["dispatch_slice_row"], residency=link["residency"])
        cursor = b
    check(chain and cursor == end and stop["incoming_tid"] == request["tid"], "wake dispatch not reproduced")
    if target is not None:
        check(stop["switch_row"] == target["switch_ordinal"] and stop["version"] == target["version"],
              "wake stack and dispatch point to different switches")
