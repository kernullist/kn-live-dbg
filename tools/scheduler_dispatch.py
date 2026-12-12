"""Measure scheduled residency on the subsequent dispatch processor during shared Ready windows."""
from collections import defaultdict

from mutex_wait_evidence import tick
from owned_module_benchmark import check
import scheduler_dispatch_reader as source
from scheduler_interrupts import TYPES


CATEGORIES = ("idle", "matching_pid", "other_pid", "unresolved")
MAX_PARTS = 65536


def interrupt_links(report):
    section = report.get("scheduler_interrupts")
    if not section or section["totals"] is None:
        return None
    events = defaultdict(list)
    for i, span in enumerate(section["spans"]):
        for side, ref in enumerate(span["dispatch_interrupts"]):
            if ref:
                events[span["phase_window"], side].append((i, *map(tick, span["qpc"]), ref))
    return events


def pieces(report, result, paths):
    """One partition per Ready side. Two sides may share a CPU or a wall-time interval."""
    interrupts = interrupt_links(report)
    parts, hits = [], [] if interrupts is not None else None
    actors = report["actors"]
    for wi, w in enumerate(report["scheduler_phases"]["windows"]):
        lo, hi = map(tick, w["qpc"])
        for side, index in enumerate(w["episode_indices"]):
            if w["states"][side] != "ready":
                continue
            batch, indices = paths[side, index]
            query = result["queries"][batch]
            cursor, pos = lo, 0
            observed = interrupts.get((wi, side), []) if interrupts is not None else []
            for pair_index in indices:
                pair = query["projection"]["pairs"][pair_index]
                start = pair["dispatch_begin"]
                a, b = max(lo, start["qpc"]), min(hi, pair["dispatch_end"]["qpc"])
                if b <= a:
                    continue
                if len(parts) >= MAX_PARTS:
                    raise source.Unavailable("dispatch_part_budget")
                check(a == cursor and all(start["incoming_tid"] != v["tid"] for v in actors),
                      "scheduled context conflicts with off-CPU evidence")
                cursor = b
                link = query["correspondence"]["links"][pair_index]
                label = link["residency"]
                if label == "thread":
                    label = "matching_pid" if link["observed_pid"] == actors[side]["pid"] else "other_pid"
                while pos < len(observed):
                    i, left, right, ref = observed[pos]
                    if left >= b:
                        break
                    check(a < right and ref["cpu"] == start["cpu"], "interrupt and scheduler CPU disagree")
                    if len(hits) >= 2*MAX_PARTS:
                        raise source.Unavailable("dispatch_intersection_budget")
                    hits.append(dict(dispatch_part=len(parts), interrupt_span=i, kind=TYPES[ref["kind"]],
                                     qpc=[str(max(a, left)), str(min(b, right))]))
                    if right > b:
                        break
                    pos += 1
                parts.append(dict(phase_window=wi, actor=side, episode=index, dispatch_batch=batch, dispatch_pair=pair_index,
                                  scheduled_context=label, qpc=[str(a), str(b)]))
            check(cursor == hi and pos == len(observed), "incomplete Ready coverage")
    return parts, hits


def duration(entry):
    a, b = map(tick, entry["qpc"])
    check(a < b, "empty dispatch interval")
    return b-a


def account(report, parts, hits):
    windows = report["scheduler_phases"]["windows"]
    point = report["scheduler_phases"]["point"]
    selected = None
    if point and point["phase_window"] is not None:
        selected = dict(point, dispatch_parts=[None, None])
    summaries = []
    for side in (0, 1):
        ready = sum(int(w["ticks"]) for w in windows if w["states"][side] == "ready")
        groups = {key: [] for key in CATEGORIES}
        ticks = dict.fromkeys(groups, 0)
        for i, p in enumerate(parts):
            if p["actor"] != side:
                continue
            k = p["scheduled_context"]
            groups[k].append(i)
            ticks[k] += duration(p)
            if selected and p["phase_window"] == selected["phase_window"]:
                if int(p["qpc"][0]) <= tick(selected["qpc"]) < int(p["qpc"][1]):
                    selected["dispatch_parts"][side] = i
        check(ready == sum(ticks.values()), "scheduled time differs from Ready time")
        adjusted = None
        if hits is not None:
            amounts = {k: dict(dpc=0, isr=0, outside=v) for k, v in ticks.items()}
            for overlap in hits:
                part = parts[overlap["dispatch_part"]]
                if part["actor"] == side:
                    row = amounts[part["scheduled_context"]]
                    n = duration(overlap)
                    row[overlap["kind"]] += n
                    row["outside"] -= n
                    check(row["outside"] >= 0, "interrupt exceeds residency")
            expected = report["scheduler_interrupts"]["totals"]["actors"][side]["by_state_ticks"]["ready"]
            for kind in ("dpc", "isr", "outside"):
                check(sum(row[kind] for row in amounts.values()) == int(expected[kind]), "Ready interrupt totals changed")
            adjusted = {k: {name: str(n) for name, n in row.items()} for k, row in amounts.items()}
        if ticks["unresolved"]:
            result = "incomplete"
        elif not ready:
            result = "no_ready_time"
        elif ticks["idle"] == ready:
            result = "idle_only"
        elif not ticks["idle"]:
            result = "thread_only"
        else:
            result = "mixed"
        summaries.append(dict(actor=side, ready_ticks=str(ready), by_context_ticks={k: str(n) for k, n in ticks.items()},
                              interrupt_ticks_by_context=adjusted, observed_residency=result,
                              hypothesis="nonidle_context_scheduled_throughout_ready",
                              supporting_dispatch_parts=sorted(groups["matching_pid"]+groups["other_pid"]),
                              contrary_idle_parts=groups["idle"], unresolved_dispatch_parts=groups["unresolved"],
                              unobserved="processor_eligibility_and_queue_position",
                              next_observation="verify_affinity_and_dispatch_queue_during_ready", attributed_delay_ticks=None))
    if selected:
        states = windows[selected["phase_window"]]["states"]
        check([i is not None for i in selected["dispatch_parts"]] == [state == "ready" for state in states],
              "missing Ready point")
    wall = sum(int(w["ticks"]) for w in windows if "ready" in w["states"])
    return dict(any_ready_wall_ticks=str(wall), actors=summaries), selected


def measure(report, runtime, etl, folder, files, limit):
    gaps = set(report["scheduler_phases"]["scope_gaps"])
    result = dict(adapter=None, queries=[], requested_episodes=0, parts=[], totals=None, interrupt_intersections=None,
                  point=None, processor_eligibility_established=False, competing_thread_cause_established=False)
    try:
        paths = source.collect(report, result, runtime, etl, folder, files, limit)
        parts, hits = pieces(report, result, paths)
        totals, point = account(report, parts, hits)
        if any(a["observed_residency"] == "incomplete" for a in totals["actors"]):
            gaps.add("dispatch_owner_unresolved")
        if "scheduler_interrupts" in report and hits is None:
            gaps.add("dispatch_interrupts_unavailable")
        result.update(parts=parts, totals=totals, point=point, interrupt_intersections=hits)
    except source.Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
