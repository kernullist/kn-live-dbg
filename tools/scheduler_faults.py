"""Intersect qualified hard faults and scheduler phases without double counting simultaneous faults."""
from bisect import bisect_right
from collections import defaultdict

from mutex_wait_evidence import tick
from owned_module_benchmark import check
import scheduler_fault_reader as source
from scheduler_phases import PHASES


def ranges(selected):
    """Partition the guarded fault interiors at changes to the active set."""
    changes = defaultdict(list)
    for i, item in enumerate(selected):
        row = item["fault"]
        a, b = tick(row["initial_time_raw"])+1, tick(row["raw_timestamp"])-1
        if a < b:
            changes[a].append((i, True))
            changes[b].append((i, False))
    active = set()
    previous = 0
    for at, edits in sorted(changes.items()):
        if active:
            yield previous, at, sorted(active)
        for i, entering in edits:
            if entering:
                active.add(i)
            else:
                active.remove(i)
        previous = at


def partition(windows, selected):
    """Only include intervals independently bound to both the fault and the phase episode."""
    matches = [{v["episode"] for v in item["episode_intervals"]} for item in selected]
    i = references = 0
    for start, stop, active in ranges(selected):
        while i < len(windows):
            window = windows[i]
            a, b = map(tick, window["qpc"])
            if a >= stop:
                break
            if b > start:
                references += len(active)
                if references > 65536:
                    raise source.Unavailable("fault_link_budget")
                sides = set()
                for j in active:
                    side = selected[j]["actor"]
                    check(window["episode_indices"][side] in matches[j], "fault lacks interval in selected window")
                    sides.add(side)
                label = "both" if len(sides) == 2 else "left_only" if 0 in sides else "right_only"
                yield dict(phase_window=i, fault_indices=active, overlap_side=label,
                           qpc=[str(max(a, start)), str(min(b, stop))])
            if b > stop:
                break
            i += 1


def account(phases, parts):
    by_side = dict(left_only=0, right_only=0, both=0)
    by_phase = dict.fromkeys(PHASES, 0)
    previous = 0
    for part in parts:
        a, b = map(tick, part["qpc"])
        check(previous <= a < b, "counted a fault interval more than once")
        previous = b
        by_side[part["overlap_side"]] += b-a
        by_phase[phases["windows"][part["phase_window"]]["phase"]] += b-a
    union = sum(by_side.values())
    total = int(phases["totals"]["guarded_overlap_ticks"])
    check(0 <= union == sum(by_phase.values()) <= total, "fault union exceeds measured overlap")
    return dict(fault_union_ticks=str(union), outside_fault_interiors_ticks=str(total-union),
                by_side_ticks={k: str(v) for k, v in by_side.items()}, by_phase_ticks={k: str(v) for k, v in by_phase.items()})


def context(report, parts):
    """Attach a measurement only when its full observation bracket lies inside one fragment."""
    starts = [tick(p["qpc"][0]) for p in parts]
    def locate(a, b):
        i = bisect_right(starts, a)-1
        return i if i >= 0 and b < tick(parts[i]["qpc"][1]) else None
    point = report["scheduler_phases"]["point"]
    at = None
    if point is not None and point["phase_window"] is not None:
        t = tick(point["qpc"])
        at = dict(qpc=point["qpc"], fault_fragment=locate(t, t))
    memory = report.get("scheduler_memory")
    links = None
    if memory and memory["unsampled_windows"] is not None:
        samples = memory["memory_query"]["correspondence"]["samples"]
        links = []
        for i, sample in enumerate(samples):
            if sample["phase_window"] is None:
                continue
            index = locate(*map(tick, sample["observed_qpc"]))
            if index is not None:
                check(parts[index]["phase_window"] == sample["phase_window"], "memory observation changed phase")
                links.append(dict(memory_sample=i, fault_fragment=index))
    return at, links


def contrast(phases, selected, parts):
    """For each side, compare Waiting with already Ready during that side's recorded faults."""
    results = []
    for side in (0, 1):
        buckets = {state: [] for state in ("waiting", "ready", "transition")}
        ticks = dict.fromkeys(buckets, 0)
        for i, part in enumerate(parts):
            if not any(selected[j]["actor"] == side for j in part["fault_indices"]):
                continue
            state = phases["windows"][part["phase_window"]]["states"][side]
            buckets[state].append(i)
            start, end = map(tick, part["qpc"])
            ticks[state] += end-start
        hypotheses = []
        for state, other, missing, next_step in (
                ("waiting", "ready", "specific_wait_object", "correlate_wait_object_and_paging_io_completion"),
                ("ready", "waiting", "dispatch_delay_cause", "compare_running_threads_and_interrupts_before_dispatch")):
            hypotheses.append(dict(candidate=state+"_during_fault", supporting_fragments=buckets[state],
                                   contrary_fragments=buckets[other], unobserved=missing, next_observation=next_step))
        results.append(dict(actor=side, state_ticks={k: str(v) for k, v in ticks.items()},
                            transition_fragments=buckets["transition"], hypotheses=hypotheses, attributed_cause=None))
    return results


def measure(report, reader, runtime, page_size, max_pages, limit):
    phases = report["scheduler_phases"]
    gaps = set(phases["scope_gaps"])
    result = dict(source=None, pages=[], selected=[], schedule_limit=limit, adapter=None, sdk_query=None,
                  fragments=[], totals=None, point=None, memory_links=None, explanations=None,
                  wait_cause_established=False, absence_of_faults_established=False)
    try:
        if not phases["windows"]:
            raise source.Unavailable("no_guarded_phase_window")
        source.collect(report, reader, result, page_size, max_pages, limit)
        source.schedules(report, reader, result)
        if runtime:
            source.corroborate(report, reader, result, runtime)
        parts = list(partition(phases["windows"], result["selected"]))
        totals = account(phases, parts)
        point, links = context(report, parts)
        result.update(fragments=parts, totals=totals, point=point, memory_links=links,
                      explanations=contrast(phases, result["selected"], parts))
    except source.Unavailable as error:
        gaps.add(str(error))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
