"""Measure DPC and ISR coincidence on each thread's subsequent dispatch processor."""
from bisect import bisect_right
from collections import defaultdict

from etl_interrupt_overlap import DPC, ISR
from mutex_wait_evidence import tick
from owned_module_benchmark import check
import scheduler_interrupt_reader as source
from scheduler_phases import PHASES


MAX_SPANS = 65536
TYPES = {DPC: "dpc", ISR: "isr"}


def reference(cpu, piece):
    a, b, row, child, record, kind = piece
    return dict(cpu=cpu, interrupt_record=record, interrupt_activity_row=row, fragment=child, kind=kind)


def pieces(cpu, indexed, ends, start, stop):
    spans = indexed.get(cpu, ())
    pos = bisect_right(ends.get(cpu, ()), start)
    while pos < len(spans) and spans[pos][0] < stop:
        part = spans[pos]
        yield max(start, part[0]), min(stop, part[1]), reference(cpu, part)
        pos += 1


def partition(report, indexed):
    """Split only when a phase or one of the two active fragments changes."""
    ends = {cpu: [p[1] for p in spans] for cpu, spans in indexed.items()}
    logger = report["actors"][0]["episodes"][0]["switch_in"]["logger_id"]
    contexts, spans = {}, []
    for wi, window in enumerate(report["scheduler_phases"]["windows"]):
        lo, hi = map(tick, window["qpc"])
        changes = defaultdict(list)
        for side, index in enumerate(window["episode_indices"]):
            episode = report["actors"][side]["episodes"][index]
            ready, enter = episode["ready_event"], episode["switch_in"]
            if (episode["sdk_status"] != "matched" or ready["cpu_field"] != "processor_index" or
                    enter["cpu_field"] != "processor_index" or ready["logger_id"] != logger or enter["logger_id"] != logger):
                raise source.Unavailable("dispatch_processor_unconfirmed")
            cpu = enter["cpu"]
            if (side, index) not in contexts:
                at = tick(ready["raw_timestamp"])
                match = next(pieces(ready["cpu"], indexed, ends, at, at+1), None)
                contexts[side, index] = dict(actor=side, episode=index, ready_record=ready["record_ordinal"],
                                             ready_cpu=ready["cpu"], dispatch_cpu=cpu, dpc_flag=ready["ready_flags"] == 1,
                                             interrupt_at_ready=match[2] if match else None)
            for a, b, ref in pieces(cpu, indexed, ends, lo, hi):
                changes[a].append((side, ref))
                changes[b].append((side, None))
        active = [None, None]
        previous = lo
        for at, edits in sorted(changes.items()):
            if any(active):
                if len(spans) >= MAX_SPANS:
                    raise source.Unavailable("interrupt_span_budget")
                spans.append(dict(phase_window=wi, qpc=[str(previous), str(at)], dispatch_interrupts=active.copy()))
            for side, item in edits:
                check((active[side] is None) != (item is None), "overlapping exclusive interrupts")
                active[side] = item
            previous = at
        check(not any(active), "unfinished dispatch interrupt")
    return spans, list(contexts.values())


def account(phases, spans):
    """Each actor has its own exposure. Wall time counts simultaneous activity once."""
    states = ("waiting", "ready", "transition")
    amounts = [{k: dict(dpc=0, isr=0, outside=0) for k in states} for _ in range(2)]
    support = [[], []]
    uncovered = [{}, {}]
    by_phase = dict.fromkeys(PHASES, 0)
    coverage = dict(left_only=0, right_only=0, same_cpu=0, distinct_cpus=0)
    for wi, window in enumerate(phases["windows"]):
        for side, state in enumerate(window["states"]):
            n = int(window["ticks"])
            amounts[side][state]["outside"] += n
            if state == "ready":
                uncovered[side][wi] = n
    previous = 0
    for i, part in enumerate(spans):
        a, b = map(tick, part["qpc"])
        check(previous <= a < b, "overlapping interrupt spans")
        previous = b
        wi, n = part["phase_window"], b-a
        window = phases["windows"][wi]
        by_phase[window["phase"]] += n
        left, right = part["dispatch_interrupts"]
        if left and right:
            if left["cpu"] == right["cpu"]:
                check(left == right, "inconsistent same-CPU interrupt")
                coverage["same_cpu"] += n
            else:
                coverage["distinct_cpus"] += n
        else:
            coverage["left_only" if left else "right_only"] += n
        for side, record in enumerate((left, right)):
            if record:
                state = window["states"][side]
                amounts[side][state][TYPES[record["kind"]]] += n
                amounts[side][state]["outside"] -= n
                if state == "ready":
                    support[side].append(i)
                    uncovered[side][wi] -= n
    total = int(phases["totals"]["guarded_overlap_ticks"])
    union = sum(coverage.values())
    check(0 <= union == sum(by_phase.values()) <= total, "invalid interrupt union")
    actors = []
    for side, rows in enumerate(amounts):
        values = [n for row in rows.values() for n in row.values()]
        check(min(values) >= 0 and sum(values) == total and sum(uncovered[side].values()) == rows["ready"]["outside"],
              "interrupt state accounting mismatch")
        actors.append(dict(actor=side, by_state_ticks={k: strings(v) for k, v in rows.items()},
                           hypothesis="recorded_interrupts_cover_ready_time_on_next_dispatch_cpu",
                           supporting_interrupt_spans=support[side],
                           contrary_ready_windows=[dict(phase_window=i, ready_outside_interrupt_ticks=str(n))
                                                   for i, n in uncovered[side].items() if n],
                           unobserved="processor_eligibility_and_dispatch_queue",
                           next_observation="compare_eligible_processors_and_running_threads",
                           attributed_delay_ticks=None))
    return dict(interrupt_union_ticks=str(union), outside_observed_interrupts_ticks=str(total-union),
                by_coverage_ticks=strings(coverage), by_phase_ticks=strings(by_phase), actors=actors)


def strings(values):
    return {k: str(v) for k, v in values.items()}


def context(report, spans):
    starts = [tick(p["qpc"][0]) for p in spans]
    def locate(a, b):
        i = bisect_right(starts, a)-1
        return i if i >= 0 and b < tick(spans[i]["qpc"][1]) else None
    point = report["scheduler_phases"]["point"]
    at = None
    if point and point["phase_window"] is not None:
        t = tick(point["qpc"])
        at = dict(qpc=point["qpc"], phase_window=point["phase_window"], interrupt_span=locate(t, t))
    memory = report.get("scheduler_memory")
    links = None
    if memory and memory["unsampled_windows"] is not None:
        links = []
        for i, sample in enumerate(memory["memory_query"]["correspondence"]["samples"]):
            if sample["phase_window"] is not None:
                pos = locate(*map(tick, sample["observed_qpc"]))
                if pos is not None:
                    check(spans[pos]["phase_window"] == sample["phase_window"], "memory phase mismatch")
                    links.append(dict(memory_sample=i, interrupt_span=pos))
    faults = report.get("scheduler_faults")
    intersections = None
    if faults and faults["totals"] is not None:
        intersections = []
        j = 0
        fragments = faults["fragments"]
        for i, span in enumerate(spans):
            a, b = map(tick, span["qpc"])
            while j < len(fragments):
                x, y = map(tick, fragments[j]["qpc"])
                if x >= b:
                    break
                if a < y:
                    check(span["phase_window"] == fragments[j]["phase_window"], "fault phase mismatch")
                    intersections.append(dict(interrupt_span=i, fault_fragment=j, qpc=[str(max(a, x)), str(min(b, y))]))
                if y > b:
                    break
                j += 1
    return at, links, intersections


def measure(report, runtime, etl, folder, files, limit):
    phases = report["scheduler_phases"]
    gaps = set(phases["scope_gaps"])
    result = dict(adapter=None, source=None, queries=[], activity_to_record=None, ready_contexts=None, spans=[],
                  totals=None, point=None, fault_intersections=None, memory_links=None,
                  processor_eligibility_established=False, dispatch_delay_cause_established=False)
    try:
        indexed = source.collect(report, result, runtime, etl, folder, files, limit)
        spans, contexts = partition(report, indexed)
        totals = account(phases, spans)
        point, links, intersections = context(report, spans)
        result.update(spans=spans, ready_contexts=contexts, totals=totals, point=point, memory_links=links,
                      fault_intersections=intersections)
    except source.Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
