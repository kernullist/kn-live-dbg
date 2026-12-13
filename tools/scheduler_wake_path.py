"""Relate disk completion to ReadyThread and partition the full interval until the issuer resumes."""
from collections import defaultdict

from etl_interrupt_overlap import DPC, ISR
from mutex_wait_evidence import tick
from owned_module_benchmark import check
import scheduler_dispatch_reader as dispatch
from scheduler_files import duration, strings
import scheduler_wake_cpu as cpu


MAX_PARTS = 65536
ACTIVITY = ("ready_dpc", "other_dpc", "isr", "thread", "idle", "unresolved")


def ready_dpc(point, event):
    ref = point["interrupt"]
    if event["ready_flags"] == 1 and not point["boundary"] and ref and ref["kind"] == DPC:
        return ref["interrupt_record"]
    return None


def comparison(item, completion, record):
    """Compare parent activities, not exclusive fragments separated by nested interrupts."""
    if item["completion_phase"] == "unresolved":
        return "unresolved"
    if item["completion_phase"] != "waiting":
        return "contrary"
    observed = completion["interrupt"]
    if record is None or completion["boundary"] or not observed:
        return "unresolved"
    return "supporting" if observed["kind"] == DPC and observed["interrupt_record"] == record else "contrary"


def partition(irq, request, source_cpu, record, residency):
    """Cut each CPU slice at changes in either observation. Remote DPC time is a separate overlay."""
    for lo, hi, slot in residency:
        changes = defaultdict(dict)
        changes[hi] = {}
        for a, b, ref in irq.during(request["cpu"], lo, hi):
            changes[a]["dispatch_interrupt"] = ref
            changes[b]["dispatch_interrupt"] = None
        if record is not None:
            for a, b, ref in irq.during(source_cpu, lo, hi):
                if ref["interrupt_record"] == record:
                    changes[a]["ready_dpc_fragment"] = ref
                    changes[b]["ready_dpc_fragment"] = None
        active = dict(dispatch_interrupt=None, ready_dpc_fragment=None)
        cursor = lo
        for at, edit in sorted(changes.items()):
            if cursor < at:
                where = slot["residency"]
                interrupt = active["dispatch_interrupt"]
                if interrupt:
                    if interrupt["kind"] == ISR:
                        where = "isr"
                    else:
                        where = "ready_dpc" if interrupt["interrupt_record"] == record else "other_dpc"
                if source_cpu == request["cpu"] and active["ready_dpc_fragment"]:
                    check(active["ready_dpc_fragment"] == interrupt, "wake DPC was counted on a different processor")
                yield dict(qpc=[str(cursor), str(at)], dispatch_observation=where, **slot, **active)
            active.update(edit)
            cursor = at


def add_path(report, result, irq, events, nth, request, schedule, gaps):
    wake = report["scheduler_io_wake"]
    row = wake["episodes"][nth]
    event = report["actors"][request["actor"]]["episodes"][request["episode"]]["ready_event"]
    at = irq.at_ready(request, event)
    record = ready_dpc(at, event)
    stop = relation = None
    if record is not None:
        stop = irq.records[record-1]["stop_qpc"]
        relation = ("before_dispatch" if stop < request["stop"] else
                    "after_dispatch" if stop > request["stop"] else "at_dispatch_tick")
    elif at["boundary"] or event["ready_flags"] == 1:
        gaps.add("wake_dpc_unconfirmed")
    candidates = []
    for j in row["wake_candidates"]:
        item = wake["candidates"][j]
        check(item["wake_episode"] == nth, "wrong wake path candidate")
        completion = cpu.completion(report, events, j, request, irq)
        verdict = comparison(item, completion, record)
        if verdict == "unresolved":
            gaps.add("wake_completion_context_unconfirmed")
        candidates.append(dict(completion, completion_dpc_order=verdict))

    counts = dict.fromkeys(ACTIVITY, 0)
    parts = result["parts"]
    first = len(parts)
    source_ticks = 0
    slices = cpu.residency(report, row, request, schedule)
    for part in partition(irq, request, event["cpu"], record, slices):
        if len(parts) >= MAX_PARTS:
            raise dispatch.Unavailable("wake_path_part_budget")
        elapsed = duration(part)
        counts[part["dispatch_observation"]] += elapsed
        if part["ready_dpc_fragment"]:
            source_ticks += elapsed
        if part["residency"] == "unresolved":
            gaps.add("wake_scheduled_thread_unresolved")
        parts.append(dict(wake_path=nth, **part))
    ticks = request["stop"]-request["start"]
    same_cpu = event["cpu"] == request["cpu"]
    check(sum(counts.values()) == ticks == int(row["ready_to_dispatch_ticks"])
          and counts["ready_dpc"] == (source_ticks if same_cpu else 0), "wake path duration differs")
    result["paths"].append(dict(wake_episode=nth, ready_record=row["ready_record"], ready_cpu=event["cpu"],
        dispatch_cpu=request["cpu"], ready_context=at, completion_contexts=candidates, ready_dpc_record=record,
        ready_dpc_stop_qpc=str(stop) if stop is not None else None, ready_dpc_end=relation,
        ready_dpc_exclusive_ticks=str(source_ticks) if record is not None else None,
        first_path_part=first, path_part_count=len(parts)-first, ready_ticks=str(ticks), dispatch_ticks=strings(counts)))


def summarize(report, result):
    wake = report["scheduler_io_wake"]
    counts = [dict.fromkeys(ACTIVITY, 0) for _ in range(2)]
    verdicts = {s+"_completion_candidates":[] for s in ("supporting", "contrary", "unresolved")}
    for path in result["paths"]:
        n = path["wake_episode"]
        for item in path["completion_contexts"]:
            verdicts[item["completion_dpc_order"]+"_completion_candidates"].append(item["wake_candidate"])
        side = wake["episodes"][n]["actor"]
        for kind, amount in path["dispatch_ticks"].items():
            counts[side][kind] += int(amount)
    point = report["scheduler_phases"]["point"]
    selected = []
    wall = stop = 0
    for i, part in sorted(enumerate(result["parts"]), key=lambda v:tick(v[1]["qpc"][0])):
        a, b = map(tick, part["qpc"])
        wall += max(0, b-max(a, stop))
        stop = max(stop, b)
        if point and a <= tick(point["qpc"]) < b:
            selected.append(i)
    if point:
        result["point"] = dict(point, ready_path_parts=sorted(selected))
    result["totals"] = dict(ready_wall_ticks=str(wall), dispatch_ticks_by_actor=[strings(c) for c in counts],
        hypothesis="disk_completion_during_waiting_and_ready_in_one_observed_dpc", **verdicts,
        unobserved="wait_object_signal_processor_eligibility_and_queue",
        next_observation="bind_completion_to_the_waited_object_and_observe_dispatch_eligibility",
        attributed_delay_ticks=None)


def measure(report, runtime, etl, folder, files):
    wake = report["scheduler_io_wake"]
    gaps = set(wake["scope_gaps"])
    result = dict(adapter=None, queries=[], requested_episodes=0, paths=[], parts=[], totals=None, point=None,
                  processor_eligibility_established=False, delay_cause_established=False, critical_path=None)
    try:
        if wake["episodes"] is None:
            raise dispatch.Unavailable("wake_episodes_unavailable")
        rows = wake["episodes"][:wake["wake_limit"]]
        if len(rows) < len(wake["episodes"]):
            gaps.add("wake_query_budget")
        if rows:
            work = [dispatch.target(report, r["actor"], r["actor_episode"]) for r in rows]
            irq = cpu.Interrupts(report, work[0]["logger"])
            events = cpu.disk_events(report)
            schedules = cpu.schedules(report, result, work, runtime, etl, folder, files)
            for i, (request, schedule) in enumerate(zip(work, schedules, strict=True)):
                add_path(report, result, irq, events, i, request, schedule, gaps)
        summarize(report, result)
    except dispatch.Unavailable as exc:
        result.update(paths=None, parts=None, point=None, totals=None)
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
