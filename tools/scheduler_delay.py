"""Account for shared off-CPU time once, keeping the observations on each actor separate."""
from bisect import bisect_right
from collections import Counter, defaultdict

from mutex_wait_evidence import tick
from owned_module_benchmark import check
from scheduler_files import VERDICTS, strings
from scheduler_interrupts import TYPES
from scheduler_processes import RELATIONS


MAX_PARTS = 65536
INPUTS = ("phases", "faults", "interrupts", "dispatch", "processes", "disk", "files")
WAITING = ("neither_observed", "disk_only", "fault_only", *VERDICTS)
READY = ("dpc", "isr", "idle", *RELATIONS)


class Unavailable(Exception):
    pass


def corroborate(report, native):
    """Require the same original trace traversal even when no issuer wake path was requested."""
    dispatch = report["scheduler_dispatch"]
    if dispatch["totals"] is not None:
        check(set(native) == {"switch_rows", "boundary_rows"} and dispatch["queries"], "missing delay source counts")
        for query in dispatch["queries"]:
            check(all(query["projection"][k] == v for k, v in native.items()), "different delay CPU table coverage")
    disk, fault = report["scheduler_disk"]["source"], report["scheduler_faults"]["source"]
    if disk and fault:
        check(all(disk[k] == fault[k] for k in ("clock", "log_header", "records_seen", "buffers_processed",
                                                 "buffer_comparison", "loss_marker_records")),
              "different delay trace coverage")


def split(windows, sources):
    """Merge already clipped ranges. Each lane can hold at most one row at a time."""
    groups = defaultdict(list)
    for key, rows in sources.items():
        for n, row in enumerate(rows):
            lane = row["actor"] if key == "dispatch" else key
            index = row["phase_window"]
            check(0 <= index < len(windows), "invalid delay window")
            groups[index].append((lane, n, row))
    for wi, w in enumerate(windows):
        lo, hi = map(tick, w["qpc"])
        edits = defaultdict(list)
        edits[hi] = []
        for lane, n, row in groups[wi]:
            a, b = map(tick, row["qpc"])
            check(lo <= a < b <= hi, "observation crosses delay window")
            edits[a].append((True, lane, n))
            edits[b].append((False, lane, n))
        active = {}
        cursor = lo
        for at, changes in sorted(edits.items()):
            if cursor < at:
                yield wi, cursor, at, active.copy()
            for entering, lane, n in sorted(changes, key=lambda e: e[0]):
                if entering:
                    check(lane not in active, "overlapping delay observations on one lane")
                    active[lane] = n
                else:
                    check(active.pop(lane, None) == n, "unpaired delay observation")
            cursor = at


def comparisons(disks, files):
    """The same disk/fault fragments may describe different reads on the two sides."""
    index = {}
    for i, row in enumerate(files["fault_comparison"]["spans"]):
        hit = disks["fault_overlaps"][row["disk_fault_overlap"]]
        key = hit["disk_fragment"], hit["fault_fragment"], row["actor"]
        check(key not in index and row["actor"] in hit["shared_actors"], "ambiguous delay comparison")
        index[key] = i
    return index


def covers(part, side):
    return part["overlap_side"] in ("both", ("left_only", "right_only")[side])


def partition(data):
    phases, files = data["phases"], data["files"]
    disks, faults = data["disk"], data["faults"]
    index = comparisons(disks, files)
    sources = dict(disk=disks["fragments"], fault=faults["fragments"],
                   interrupt=data["interrupts"]["spans"], dispatch=data["dispatch"]["parts"])
    windows = phases["windows"]
    for n, (wi, lo, hi, live) in enumerate(split(windows, sources)):
        if n >= MAX_PARTS:
            raise Unavailable("delay_part_budget")
        d, f, irq = (live.get(k) for k in ("disk", "fault", "interrupt"))
        codes, matches, scheduled = [], [], []
        for side, state in enumerate(windows[wi]["states"]):
            disk = d is not None and covers(sources["disk"][d], side)
            fault = f is not None and covers(sources["fault"][f], side)
            ref = index.get((d, f, side))
            check((ref is not None) == (disk and fault), "missing or unrelated delay comparison")
            matches.append(ref)
            part = live.get(side)
            check((part is not None) == (state == "ready"), "incomplete delay dispatch coverage")
            scheduled.append(part)
            if state == "waiting":
                if ref is not None:
                    code = files["fault_comparison"]["spans"][ref]["disk_verdict"]
                else:
                    code = "disk_only" if disk else "fault_only" if fault else "neither_observed"
            elif state == "ready":
                context = data["processes"]["dispatch_links"][part]
                check(context["dispatch_part"] == part, "delay context out of order")
                event = sources["interrupt"][irq]["dispatch_interrupts"][side] if irq is not None else None
                code = TYPES[event["kind"]] if event else context["process_relation"]
            else:
                check(state == "transition", "unknown delay state")
                code = state
            codes.append(code)
        yield dict(phase_window=wi, qpc=[str(lo), str(hi)], delay_observations=codes, disk_fragment=d,
                   fault_fragment=f, interrupt_span=irq, dispatch_parts=scheduled, fault_file_spans=matches)


def memory_links(memory, parts):
    """Never extrapolate a pair of memory observations to a duration or across an activity boundary."""
    if not memory or memory["unsampled_windows"] is None:
        return None
    starts = [tick(p["qpc"][0]) for p in parts]
    rows = []
    for i, sample in enumerate(memory["memory_query"]["correspondence"]["samples"]):
        if sample["phase_window"] is None:
            continue
        a, b = map(tick, sample["observed_qpc"])
        j = bisect_right(starts, a)-1
        check(0 <= j and parts[j]["phase_window"] == sample["phase_window"] and a <= b, "memory sample changed phase")
        rows.append(dict(memory_sample=i, delay_part=j if b < tick(parts[j]["qpc"][1]) else None))
    return rows


def hypothesis(name, observed, support, contrary, missing, follow_up):
    groups = dict(supporting=[], contrary=[], unresolved=[])
    for part, code in observed:
        group = "supporting" if code in support else "contrary" if code in contrary else "unresolved"
        groups[group].append(part)
    return dict(hypothesis=name, delay_part_indices=groups, unobserved=missing, next_observation=follow_up)


def account(data, parts):
    phases = data["phases"]
    actors, joint = [], Counter()
    unions = Counter()
    point = phases["point"]
    selected = None
    for i, p in enumerate(parts):
        a, b = map(tick, p["qpc"])
        joint[tuple(p["delay_observations"])] += b-a
        for key in ("disk_fragment", "fault_fragment", "interrupt_span"):
            if p[key] is not None:
                unions[key] += b-a
        if point and a <= tick(point["qpc"]) < b:
            check(selected is None and point["phase_window"] == p["phase_window"], "ambiguous delay point")
            selected = dict(point, delay_part=i)
    check((selected is not None) == bool(point and point["phase_window"] is not None), "delay point missing")
    elapsed = sum(joint.values())
    check(elapsed == int(phases["totals"]["guarded_overlap_ticks"])
          and unions["disk_fragment"] == int(data["disk"]["totals"]["disk_union_ticks"])
          and unions["fault_fragment"] == int(data["faults"]["totals"]["fault_union_ticks"])
          and unions["interrupt_span"] == int(data["interrupts"]["totals"]["interrupt_union_ticks"]),
          "delay accounting differs from input unions")
    for side in (0, 1):
        waiting, ready = dict.fromkeys(WAITING, 0), dict.fromkeys(READY, 0)
        transition = 0
        wait_parts, ready_parts = [], []
        for i, part in enumerate(parts):
            a, b = map(tick, part["qpc"])
            code = part["delay_observations"][side]
            state = phases["windows"][part["phase_window"]]["states"][side]
            if state == "waiting":
                waiting[code] += b-a
                wait_parts.append((i, code))
            elif state == "ready":
                ready[code] += b-a
                ready_parts.append((i, code))
            else:
                transition += b-a
        original = data["interrupts"]["totals"]["actors"][side]["by_state_ticks"]["ready"]
        check(sum(waiting.values())+sum(ready.values())+transition == elapsed
              and sum(ready.values()) == int(data["dispatch"]["totals"]["actors"][side]["ready_ticks"])
              and all(ready[k] == int(original[k]) for k in ("dpc", "isr")),
              "delay states differ from source activity")
        actors.append(dict(actor=side, waiting_observation_ticks=strings(waiting), ready_observation_ticks=strings(ready),
            transition_ticks=str(transition), hypotheses=[
                hypothesis("one_disk_read_matches_fault_fields_throughout_waiting", wait_parts, {"one_match"},
                           {"different", "several_matches"}, "wait_dependency_and_unrecorded_requests",
                           "verify_the_request_and_the_wait_object_in_the_same_thread_lifetime"),
                hypothesis("dispatch_cpu_interrupt_active_throughout_ready", ready_parts, {"dpc", "isr"},
                           {"same_generation", "different_generation", "idle"}, "processor_eligibility_and_priority",
                           "compare_eligible_cpus_and_scheduling_decisions_at_ready")]))
    matrix = [dict(delay_observations=list(pair), wall_ticks=str(v)) for pair, v in sorted(joint.items())]
    return dict(guarded_wall_ticks=str(elapsed), joint_observations=matrix, actors=actors), selected


def measure(report):
    data = {key: report["scheduler_"+key] for key in INPUTS}
    gaps = {g for source in data.values() for g in source["scope_gaps"]}
    memory = report.get("scheduler_memory")
    if memory:
        gaps.update(memory["scope_gaps"])
    result = dict(parts=None, totals=None, point=None, memory_links=None, attributed_delay_ticks=None,
                  critical_path_established=False, wait_cause_established=False)
    try:
        if (not data["phases"]["windows"] or any(source["totals"] is None for source in data.values())
                or data["processes"]["dispatch_links"] is None or data["files"]["fault_comparison"] is None):
            raise Unavailable("delay_inputs_incomplete")
        parts = list(partition(data))
        totals, point = account(data, parts)
        result.update(parts=parts, totals=totals, point=point, memory_links=memory_links(memory, parts))
    except Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
