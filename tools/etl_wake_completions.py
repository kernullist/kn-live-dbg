"""Check competing disk completions during the DPC containing a marked thread's ReadyThread."""
from bisect import bisect_right
from collections import defaultdict

from etl_activity_waits import MAX_RECORDS, tick
from etl_disk_waits import Unavailable
from etl_interrupt_overlap import DPC
from owned_module_benchmark import check, fields, uint
from saved_etl_comparison import MIB
import scheduler_interrupt_reader as interrupts
from scheduler_interrupts import reference
import scheduler_ready_reader as stacks


MAX_WAKES = 128
MAX_STACK_BYTES = 16*MIB
MAX_LINKS = 8192
INTERRUPT_PAGES = 8
ORDERS = ("one_observed", "several_observed", "none_observed", "unresolved")
ORIGIN = ("selected_ready header_thread_id header_process_id header_flags executing_dpc direct_switch_attempt "
          "source_cpu_context target_dispatch relationship")


class Selection:
    """Keep bounded references as the activity reader streams each schedule page."""

    def __init__(self):
        self.used = bytearray(MAX_RECORDS+1)
        self.triggers = []
        self.counts = dict(waiting_dispatches=0, ready_outside_window=0, ordinary_ready=0,
                           dpc_ready=0, uncertain_marker_order=0)

    def occupy(self, *points):
        for p in points:
            if p:
                self.used[uint(p["record_ordinal"], MAX_RECORDS)] = 1

    def account(self, window, waits, origins):
        self.occupy(window["start"], window["stop"], window["thread_evidence"]["before"], window["thread_evidence"]["after"])
        off = iter(waits)
        for interval in window["intervals"]:
            self.occupy(interval["start"], interval["end"])
            if interval["relation"] == "running_on_cpu":
                continue
            seq = interval["readiness"]
            self.occupy(seq["first_ready"], seq["last_ready"])
            wait = next(off)
            if wait["ready_record"] is None:
                continue
            origin = origins[wait["ready_record"]]
            context = origin["source_cpu_context"]
            self.occupy(context["switch_in"], context["switch_out"])
            if wait["dispatch_relation"] != "waiting_ready_switch_in":
                continue
            self.counts["waiting_dispatches"] += 1
            ready = origin["selected_ready"]
            left, right = side(ready, window["start"]), side(ready, window["stop"])
            if left == right != 0:
                self.counts["ready_outside_window"] += 1
            elif (left, right) != (1, -1) or wait["ready_position"] != "in_overlap":
                self.counts["uncertain_marker_order"] += 1
            elif not origin["executing_dpc"]:
                self.counts["ordinary_ready"] += 1
            else:
                self.counts["dpc_ready"] += 1
                if len(self.triggers) < MAX_WAKES:
                    self.triggers.append((wait["interval_ordinal"], origin))

    def reserve_records(self, result):
        for q in result["disk_requests"]["native_pages"]:
            self.occupy(*(q["page"]["disk_events"]))
        if result["file_operations"]["status"] == "compared":
            for q in result["file_operations"]["native_pages"]:
                self.occupy(*q["page"]["operation_records"])
        for q in result["file_disk_lifetimes"]["native_queries"]:
            if q.get("binding_status") == "temporal_candidate":
                p = q["page"]
                self.occupy(p["open_completion"]["candidate_end"], *p["boundary_records"])


def side(record, boundary):
    """A tie in either coordinate cannot establish order on another processor."""
    delta = tick(record["raw_timestamp"])-tick(boundary["raw_timestamp"])
    order = record["record_ordinal"]-boundary["record_ordinal"]
    if not order or not delta or (order > 0) != (delta > 0):
        return 0
    return 1 if delta > 0 else -1


def phase(event, switch_out, ready):
    a, b = side(event, switch_out), side(event, ready)
    if not a or not b:
        return "unresolved"
    return "before_wait" if a < 0 else "after_ready" if b > 0 else "during_wait"


class CompletionIndex:
    """Index every native completion, including issuers absent from the SDK disk selection."""

    def __init__(self, index, logger, disk):
        self.index = index
        self.ends = {cpu: [s[1] for s in spans] for cpu, spans in index.items()}
        self.groups = defaultdict(list)
        self.counts = dict(completions=0, other_logger=0, outside_dpc=0, dpc_interior=0, dpc_boundary=0)
        for page, query in enumerate(disk["native_pages"]):
            for offset, event in enumerate(query["page"]["disk_events"]):
                if event["phase"] != "completion":
                    continue
                self.counts["completions"] += 1
                if uint(event["logger_id"], 65535) != logger:
                    self.counts["other_logger"] += 1
                    continue
                if event["cpu_field"] != "processor_index":
                    raise Unavailable("disk_cpu_unqualified")
                hits = self.locate(event)
                if not hits:
                    self.counts["outside_dpc"] += 1
                    continue
                self.counts["dpc_boundary" if hits[0][1] else "dpc_interior"] += 1
                for ref, boundary in hits:
                    self.groups[ref["interrupt_record"]].append((page, offset, event, ref, boundary))

    def locate(self, event):
        # Keep both parents at a transition, including the outer DPC on
        # either side of an intervening ISR. Never assign a boundary hit.
        cpu, at = uint(event["cpu"], 65535), tick(event["raw_timestamp"])
        spans = self.index.get(cpu, ())
        i = bisect_right(self.ends.get(cpu, ()), at)
        hits = []
        for span in spans[max(0, i-1):i+1]:
            lo, hi, _, _, _, kind = span
            if kind == DPC and lo <= at <= hi:
                hits.append((reference(cpu, span), at in (lo, hi)))
        return hits

    def group(self, origin, row, links, remaining):
        event = origin["selected_ready"]
        if event["cpu_field"] != "processor_index" or uint(event["ready_flags"]) != 1:
            raise Unavailable("ready_cpu_unqualified")
        hits = self.locate(event)
        if len(hits) != 1 or hits[0][1]:
            raise Unavailable("ready_dpc_unconfirmed")
        ref = row["ready_dpc"] = hits[0][0]
        out = origin["target_dispatch"]["switch_out"]
        members = self.groups[ref["interrupt_record"]]
        if len(members) > remaining:
            raise Unavailable("dpc_completion_limit")
        active, phases = [], {}
        for page, offset, disk, fragment, boundary in members:
            where = "unresolved" if boundary else phase(disk, out, event)
            n = disk["record_ordinal"]
            phases[n] = where
            if where == "during_wait":
                active.append(n)
            if n in links:
                check(where in ("during_wait", "unresolved") and disk["reported_issuing_tid"] == event["payload_tid"],
                      "ordered file comparison disagrees with wake episode")
            row["dpc_completions"].append(dict(disk_native_page=page, disk_event_index=offset, completion_record=n,
                interrupt=fragment, at_boundary=boundary, completion_phase=where,
                reported_tid_matches=disk["reported_issuing_tid"] == event["payload_tid"],
                completion_to_ready_ticks=str(tick(event["raw_timestamp"])-tick(disk["raw_timestamp"]))
                if where == "during_wait" else None, ordered_pair_indices=links.get(n, [])))
        for link in row["ordered_file_pairs"]:
            where = phases.get(link["completion_record"])
            if where != "unresolved":
                link["dpc_relation"] = "same_dpc" if where else "outside_dpc"
        if "unresolved" in phases.values():
            raise Unavailable("completion_order_unconfirmed")
        row["waiting_completions"] = active
        row["completion_count_status"] = "none_observed" if not active else "one_observed" if len(active) == 1 else "several_observed"


def ordered_pairs(result, triggers):
    """A comparison index belongs to one wait and one disk completion."""
    summary = result["file_disk_lifetimes"]["summary"]
    pairs = defaultdict(lambda: defaultdict(list))
    if summary:
        selected = dict(triggers)
        for i, c in enumerate(summary["comparisons"]):
            ordinal = c["interval_ordinal"]
            if c["request_wait_order"] != "observed" or ordinal not in selected:
                continue
            context = result["file_operations"]["summary"]["contexts"][c["file_context"]]
            d = selected[ordinal]["target_dispatch"]
            expected = dict(file_start=context["file_start_record"], disk_init=context["disk_init_record"],
                            switch_out=d["switch_out"]["record_ordinal"], disk_end=context["disk_completion_record"],
                            ready=selected[ordinal]["selected_ready"]["record_ordinal"],
                            switch_in=d["switch_in"]["record_ordinal"], file_end=context["file_end_record"])
            check(stacks.same(c["request_wait_records"], expected), "ordered file comparison changed")
            pairs[ordinal][expected["disk_end"]].append(i)
    return pairs


def stack_record(query, common, window, origin, used):
    page = query["page"]
    if page is None or query["reader"]["stderr_bytes"]:
        raise Unavailable("ready_stack_reader_unavailable")
    stacks.coverage(query, common)
    n = origin["selected_ready"]["record_ordinal"]
    fields(origin, ORIGIN, "ReadyThread origin")
    check(uint(page["requested_ready_record"]) == n and uint(page["header_flags"], 65535) == origin["header_flags"]
          and origin["relationship"] == dict(relation="dpc_context", readying_tid=None, readying_pid=None)
          and all(stacks.same(page[k], v) for k, v in origin.items()),
          "changed ReadyThread origin or dispatch")
    for key, other in (("ready_records", "ready_records"), ("thread_boundary_records", "thread_boundaries")):
        check(uint(page[key]) == window[other], "inconsistent stack coverage")
    record = stacks.inline_stack(page, common)
    check(not used[record], "stack ordinal is already occupied")
    used[record] = 1
    return record


def compare(selection, common, window, result, native, read_interrupts, out, gaps):
    if selection.counts["dpc_ready"] > MAX_WAKES:
        raise Unavailable("dpc_ready_limit")
    if selection.counts["uncertain_marker_order"]:
        gaps.add("ready_marker_order_unconfirmed")
    if result["file_disk_lifetimes"]["status"] not in ("compared", "no_disk_requests"):
        gaps.add("file_pair_coverage_incomplete")
    counts = dict.fromkeys(ORDERS, 0)
    stacks_seen = 0
    if not selection.triggers:
        return dict(completion_counts=counts, matched_stacks=0)
    selection.reserve_records(result)
    index = interrupt_gap = inline_total = None
    try:
        indexed = read_interrupts(out["interrupts"])
        index = CompletionIndex(indexed, window["start"]["logger_id"], result["disk_requests"])
        out["disk_coverage"] = index.counts
    except (Unavailable, interrupts.Unavailable) as exc:
        interrupt_gap = str(exc)
        gaps.add(interrupt_gap)
    pairs = ordered_pairs(result, selection.triggers)
    size, remaining = 0, MAX_LINKS
    for ordinal, origin in selection.triggers:
        ready = origin["selected_ready"]
        n = ready["record_ordinal"]
        query = native(["--ready-stack", str(n)])
        size += uint(query["reader"]["stdout_bytes"])
        out["stack_queries"].append(query)
        if size > MAX_STACK_BYTES:
            query["page"] = None
            raise Unavailable("wake_stack_page_budget")
        links = pairs[ordinal]
        row = dict(interval_ordinal=ordinal, ready_record=n, ready_cpu=ready["cpu"], dpc_gap=interrupt_gap,
                   stack_query=len(out["stack_queries"])-1, stack_record=None, stack_gap=None, ready_dpc=None,
                   dpc_completions=[], waiting_completions=None, completion_count_status="unresolved",
                   ordered_file_pairs=[dict(comparison_index=i, completion_record=record, dpc_relation="unresolved")
                                       for record, group in links.items() for i in group])
        try:
            row["stack_record"] = stack_record(query, common, window, origin, selection.used)
            total = uint(query["page"]["ready_stack"]["inline_records"], common["records_seen"])
            check(inline_total in (None, total) and total > stacks_seen, "changed inline stack coverage")
            inline_total = total
            stacks_seen += 1
        except Unavailable as exc:
            row["stack_gap"] = str(exc)
            gaps.add(str(exc))
        if index is not None:
            try:
                index.group(origin, row, links, remaining)
            except Unavailable as exc:
                if str(exc) == "dpc_completion_limit":
                    raise
                row["dpc_gap"] = str(exc)
                gaps.add(row["dpc_gap"])
        remaining -= len(row["dpc_completions"])
        counts[row["completion_count_status"]] += 1
        out["episodes"].append(row)
    check(sum(counts.values()) == selection.counts["dpc_ready"], "missing DPC dispatch")
    return dict(completion_counts=counts, matched_stacks=stacks_seen)


def measure(selection, common, window, result, native, read_interrupts):
    out = dict(status="native_window_unavailable", selection=None, gaps=[],
               interrupts=dict(adapter=None, queries=[], source=None, activity_to_record=None),
               disk_coverage=None, stack_queries=[], episodes=[], summary=None,
               wait_object=None, causing_request=None, cause_established=False)
    if result["status"] != "accounted":
        return out
    out["selection"] = selection.counts
    if result["traceprocessor_status"] not in ("matched", "no_ready_records"):
        out["status"] = "cpu_correspondence_unconfirmed"
        return out
    if result["disk_requests"]["status"] != "measured":
        out["status"] = "disk_records_unavailable"
        return out
    gaps = set()
    try:
        summary = compare(selection, common, window, result, native, read_interrupts, out, gaps)
        out.update(summary=summary, status="partial" if gaps else "compared" if selection.triggers else "no_dpc_ready")
    except Unavailable as exc:
        out["status"] = str(exc)
    except (KeyError, TypeError, ValueError, IndexError, RecursionError):
        out["status"] = "inconsistent_wake_evidence"
    out["gaps"] = sorted(gaps)
    return out
