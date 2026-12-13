"""Partition shared off-CPU windows by observed disk requests and selected hard-fault interiors."""
from collections import defaultdict

from etl_disk_waits import Unavailable
from mutex_wait_evidence import tick
from owned_module_benchmark import check
from scheduler_phases import PHASES
import scheduler_disk_reader as source


LINK_LIMIT = 65536


def partition(report, requests):
    """Use half-open disk intervals. Close an earlier use before admitting a later one at the same tick."""
    windows = report["scheduler_phases"]["windows"]
    links = report["scheduler_processes"]["phase_links"]
    edges = defaultdict(list)
    for n, row in enumerate(requests):
        a, b = tick(row["start_qpc"]), tick(row["stop_qpc"])
        check(a < b, "empty disk interval")
        edges[a].append((True, n))
        edges[b].append((False, n))
    cursor = references = previous = 0
    active = set()
    for at, changes in sorted(edges.items()):
        if active:
            while cursor < len(windows):
                a, b = map(tick, windows[cursor]["qpc"])
                if a >= at:
                    break
                if b > previous:
                    references += len(active)
                    if references > LINK_LIMIT:
                        raise Unavailable("disk_fragment_budget")
                    sides = set()
                    for n in active:
                        row = requests[n]
                        side = row["actor"]
                        check(row["issuer_binding"] == links[cursor]["actor_bindings"][side],
                              "request crosses a thread generation")
                        sides.add(side)
                    label = "both" if len(sides) == 2 else "left_only" if 0 in sides else "right_only"
                    yield dict(phase_window=cursor, disk_indices=sorted(active), overlap_side=label,
                               qpc=[str(max(a, previous)), str(min(b, at))])
                if b > at:
                    break
                cursor += 1
        for begin, n in sorted(changes):
            if begin:
                active.add(n)
            else:
                active.remove(n)
        previous = at


def fault_overlaps(report, fragments, requests):
    """A shared tick is contextual evidence. Each actor must match its own thread on both sides of the join."""
    faults = report.get("scheduler_faults")
    if faults is None or faults["totals"] is None:
        return None, [None, None]
    processes = report["scheduler_processes"]
    actors = []
    for f in faults["fragments"]:
        sides = set()
        for n in f["fault_indices"]:
            item = faults["selected"][n]
            side = item["actor"]
            idx = processes["phase_links"][f["phase_window"]]["actor_bindings"][side]
            records = [item["thread_evidence"][k]["record_ordinal"] for k in ("before", "after")]
            check(records == processes["bindings"][idx]["thread_records"], "fault and disk issuer generation differ")
            sides.add(side)
        actors.append(sides)
    matches, totals = [], [0, 0]
    j = 0
    for i, part in enumerate(fragments):
        selected = {requests[k]["actor"] for k in part["disk_indices"]}
        a, b = map(tick, part["qpc"])
        while j < len(actors):
            fault = faults["fragments"][j]
            x, y = map(tick, fault["qpc"])
            if x >= b:
                break
            overlap = sorted(selected & actors[j])
            if a < y and overlap:
                if len(matches) >= LINK_LIMIT:
                    raise Unavailable("disk_fault_budget")
                check(part["phase_window"] == fault["phase_window"], "disk and fault phases differ")
                lo, hi = max(a, x), min(b, y)
                for side in overlap:
                    totals[side] += hi-lo
                matches.append(dict(disk_fragment=i, fault_fragment=j, shared_actors=overlap, qpc=[str(lo), str(hi)]))
            if y > b:
                break
            j += 1
    return matches, list(map(str, totals))


def strings(amounts):
    return {k:str(v) for k, v in amounts.items()}


def account(phases, requests, parts, fault_ticks):
    by_side = dict(left_only=0, right_only=0, both=0)
    by_phase = dict.fromkeys(PHASES, 0)
    summaries = []
    point = phases["point"]
    selected = None
    if point and point["phase_window"] is not None:
        selected = dict(point, disk_fragment=None)
    previous = 0
    for i, part in enumerate(parts):
        a, b = map(tick, part["qpc"])
        check(previous <= a < b, "disk time counted twice")
        previous = b
        by_side[part["overlap_side"]] += b-a
        by_phase[phases["windows"][part["phase_window"]]["phase"]] += b-a
        if selected and a <= tick(point["qpc"]) < b:
            check(point["phase_window"] == part["phase_window"], "disk point outside phase")
            selected["disk_fragment"] = i
    for side in (0, 1):
        states = dict(waiting=0, transition=0, ready=0)
        kinds = dict(read=0, write=0, flush=0)
        waiting, ready = [], []
        for i, part in enumerate(parts):
            operations = {requests[n]["operation"] for n in part["disk_indices"] if requests[n]["actor"] == side}
            if not operations:
                continue
            a, b = map(tick, part["qpc"])
            state = phases["windows"][part["phase_window"]]["states"][side]
            states[state] += b-a
            for operation in operations:
                kinds[operation] += b-a
            if state == "waiting":
                waiting.append(i)
            elif state == "ready":
                ready.append(i)
        union = sum(states.values())
        check(union == by_side[("left_only", "right_only")[side]]+by_side["both"] and
              (fault_ticks[side] is None or int(fault_ticks[side]) <= union), "inconsistent issuer coverage")
        summaries.append(dict(actor=side, disk_union_ticks=str(union), disk_state_ticks=strings(states),
            operation_union_ticks=strings(kinds), concurrent_fault_ticks=fault_ticks[side],
            hypothesis="issuer_waiting_throughout_observed_disk_overlap", supporting_disk_fragments=waiting,
            contrary_ready_fragments=ready, unobserved="specific_wait_dependency",
            next_observation="match_completion_to_the_waited_object_and_wakeup", attributed_delay_ticks=None))
    total = int(phases["totals"]["guarded_overlap_ticks"])
    union = sum(by_side.values())
    check(union == sum(by_phase.values()) <= total, "disk union exceeds guarded overlap")
    return dict(disk_union_ticks=str(union), outside_observed_disk_ticks=str(total-union),
                by_side_ticks=strings(by_side), by_phase_ticks=strings(by_phase), actors=summaries), selected


def measure(report, reader, runtime, common, limit):
    phases = report["scheduler_phases"]
    gaps = set(phases["scope_gaps"])
    result = dict(adapter=runtime[2], source=common, native_pages=[], disk_queries=[], requested_disk_queries=None,
                  requests=[], fragments=[], fault_overlaps=None, totals=None, point=None, wait_cause_established=False,
                  device_service_ticks=None, absence_of_disk_io_established=False)
    try:
        requests = source.collect(report, reader, runtime, result, limit)
        parts = list(partition(report, requests))
        matches, fault_ticks = fault_overlaps(report, parts, requests)
        if "scheduler_faults" in report and matches is None:
            gaps.add("disk_fault_comparison_unavailable")
        totals, point = account(phases, requests, parts, fault_ticks)
        result.update(requests=requests, fragments=parts, fault_overlaps=matches, totals=totals, point=point)
    except Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
