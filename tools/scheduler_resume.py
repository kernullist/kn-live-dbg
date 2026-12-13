"""Compare the two resumptions following a shared Waiting interval in a saved ETL."""

from mutex_scheduler_evidence import generation
from mutex_wait_evidence import tick
from owned_module_benchmark import check
import scheduler_dispatch_reader as dispatch
from scheduler_files import strings
from scheduler_interrupts import TYPES
import scheduler_phases as phases
import scheduler_wake_cpu as cpu


MAX_PARTS = 65536
STATES = ("waiting", "transition", "ready")
CONTEXTS = ("thread", "idle", "unresolved", "dpc", "isr")


def compare(left, right):
    """The one-tick guards must be disjoint. Record order cannot break a clock tie."""
    dt = tick(left["raw_timestamp"]) - tick(right["raw_timestamp"])
    dr = left["record_ordinal"] - right["record_ordinal"]
    check(dr != 0 and left["logger_id"] == right["logger_id"], "incomparable resume records")
    reason = "within_guard" if abs(dt) <= 2 else "record_order_conflict" if dr*dt < 0 else None
    return dict(last_actor=None if reason else int(dt < 0), separation_ticks=str(abs(dt)), uncertainty=reason)


def durations(lo, hi, ready):
    check(lo < hi and ready < hi+1, "invalid resume interval")
    a, b = (min(hi, max(lo, t)) for t in (ready-1, ready+1))
    return dict(waiting=str(a-lo), transition=str(b-a), ready=str(hi-b))


def validate(report):
    actors, source = report["actors"], report["scheduler_phases"]
    check(len(actors) == 2 and actors[0]["tid"] != actors[1]["tid"], "resume requires two distinct threads")
    batches = [[] for _ in source["sdk_queries"]]
    for view in actors:
        phases.validate(view)
        tid = view["tid"]
        span_index = 0
        for ep in view["episodes"]:
            a, b, c = ep["switch_out"], ep["ready_event"], ep["switch_in"]
            start, ready, _ = phases.times(ep)
            if start+1 < ready-1:
                check(ep["waiting_span"] == span_index and span_index < len(view["spans"]),
                      "missing original Waiting span")
                span = view["spans"][span_index]
                check(span["thread_records"] == ep["thread_records"] and span["logger"] == a["logger_id"]
                      and span["qpc"] == [str(start+1), str(ready-1)]
                      and [span[k] for k in ("switch_out", "ready", "switch_in")] ==
                      [r["record_ordinal"] for r in (a, b, c)], "resume and Waiting evidence disagree")
                span_index += 1
            else:
                check(ep["waiting_span"] is None, "unexpected short Waiting span")
            if "sdk_batch" in ep:
                check(0 <= ep["sdk_batch"] < len(batches), "missing resume CPU batch")
                batch = batches[ep["sdk_batch"]]
                check(ep["sdk_index"] == len(batch), "resume CPU row out of order")
                batch.append(phases.target(view, ep))
            if ep["sdk_status"] != "matched":
                continue
            check("sdk_batch" in ep, "missing matched resume query")
            query = source["sdk_queries"][ep["sdk_batch"]]
            check(query["correspondence"] and not query["reader"]["stderr_bytes"]
                  and ep["sdk_index"] < len(query["correspondence"]["links"]), "missing resume correspondence")
            link = query["correspondence"]["links"][ep["sdk_index"]]
            bounds = generation(view["lifetimes"]["boundaries"], view["pid"], tid, a, c, c["logger_id"])
            check(a["logger_id"] == b["logger_id"] == c["logger_id"]
                  and tid == a["payload_tid"] == b["payload_tid"] == c["new_thread_id"]
                  and bounds and bounds == ep["thread_records"]
                  and link["status"] == "matched" and link["scope"] == "target_dispatch"
                  and b["record_ordinal"] == link["ready_record"], "resume target differs from original episode")
        check(span_index == len(view["spans"]), "unpaired original Waiting span")
    for origins, query in zip(batches, source["sdk_queries"], strict=True):
        if query["correspondence"] and not query["reader"]["stderr_bytes"]:
            check(phases.compare_batch(query["projection"], origins, report["etl_sha256"], report["etl_bytes"])
                  == query["correspondence"], "resume and CPU activity disagree")
    check(source["windows"] == list(phases.partition(actors)), "resume phase coverage changed")


def order(report):
    """A Waiting/Waiting window uniquely selects two episodes. Either may recur with another peer."""
    rows, groups, lookup = [], [], {}
    for wi, window in enumerate(report["scheduler_phases"]["windows"]):
        if window["phase"] != "waiting_waiting":
            continue
        indices = window["episode_indices"]
        left, right = [actor["episodes"][i] for actor, i in zip(report["actors"], indices, strict=True)]
        ready = compare(left["ready_event"], right["ready_event"])
        resume = compare(left["switch_in"], right["switch_in"])
        side = resume["last_actor"]
        verdict = ("unresolved" if side is None or ready["last_actor"] is None else
                   "supporting" if ready["last_actor"] == side else "contrary")
        row = dict(phase_window=wi, episode_indices=indices, ready_order=ready, resume_order=resume,
                   order_evidence=verdict, resume_group=None, remaining_qpc=None, remaining_ticks=None)
        if side is not None:
            last, first = (left, right) if side == 0 else (right, left)
            _, at, stop = phases.times(last)
            lo, hi = phases.times(first)[2]+1, stop-1
            row.update(remaining_qpc=[str(lo), str(hi)], remaining_ticks=durations(lo, hi, at))
            key = side, indices[side]
            if key not in lookup:
                lookup[key] = len(groups)
                groups.append(dict(actor=side, episode=indices[side], resume_pairs=[], remaining_qpc=row["remaining_qpc"],
                                   remaining_ticks=row["remaining_ticks"], ready_parts=None))
            row["resume_group"] = lookup[key]
            group = groups[row["resume_group"]]
            group["resume_pairs"].append(len(rows))
            # All comparisons for this final episode end at the same switch-in.
            if lo < tick(group["remaining_qpc"][0]):
                group.update(remaining_qpc=row["remaining_qpc"], remaining_ticks=row["remaining_ticks"])
        rows.append(row)
    return rows, groups


def summarize(rows, groups):
    evidence = dict(supporting=[], contrary=[], unresolved=[])
    for i, row in enumerate(rows):
        evidence[row["order_evidence"]].append(i)
    amounts = dict.fromkeys(STATES, 0)
    end = elapsed = 0
    for group in groups:
        a, b = map(tick, group["remaining_qpc"])
        check(end <= a < b, "overlapping final resume groups")
        elapsed += b-a
        end = b
        for key in amounts:
            amounts[key] += int(group["remaining_ticks"][key])
    check(elapsed == sum(amounts.values()), "unaccounted resume time")
    return dict(hypothesis="the_later_ready_thread_resumed_last", resume_pair_indices=evidence,
                unobserved="shared_task_dependency_and_processor_eligibility",
                next_observation="verify_joint_completion_requirements_and_eligible_cpus_for_both_waits",
                remaining_wall_ticks=str(elapsed) if groups else None,
                remaining_state_ticks=strings(amounts) if groups else None, remaining_context_ticks=None)


def segments(irq, request, schedule, lo, hi):
    """Verify the full dispatch chain even for the time before the other actor resumed."""
    for start, stop, slot in cpu.slices(request, schedule):
        a, b = max(start, lo), min(stop, hi)
        if a >= b:
            continue
        for begin, end, event in irq.during(request["cpu"], a, b):
            if a < begin:
                yield a, begin, slot, None
            yield begin, end, slot, event
            a = end
        if a < b:
            yield a, b, slot, None


def activity(report, result, runtime, etl, folder, files, native, limit):
    groups = result["groups"]
    selected = [i for i, g in enumerate(groups) if int(g["remaining_ticks"]["ready"])]
    work = [dispatch.target(report, groups[i]["actor"], groups[i]["episode"]) for i in selected]
    sums = dict.fromkeys(CONTEXTS, 0)
    parts, indices = [], [[] for _ in groups]
    if work:
        irq = cpu.Interrupts(report, work[0]["logger"])
        schedules = cpu.schedules(report, result, work, runtime, etl, folder, files,
                                  limit=limit, section="scheduler_resume")
        for gi, req, schedule in zip(selected, work, schedules, strict=True):
            projection = schedule[2]["projection"]
            check(set(native) == {"switch_rows", "boundary_rows"}
                  and all(projection[k] == v for k, v in native.items()), "different resume CPU table coverage")
            ep = report["actors"][req["actor"]]["episodes"][req["episode"]]
            irq.at_ready(req, ep["ready_event"])
            lo, hi = map(tick, groups[gi]["remaining_qpc"])
            cursor = max(lo, req["start"]+1)
            for a, b, slot, event in segments(irq, req, schedule, cursor, hi):
                if len(parts) >= MAX_PARTS:
                    raise dispatch.Unavailable("resume_part_budget")
                check(cursor == a < b <= hi, "incomplete remaining Ready schedule")
                kind = TYPES[event["kind"]] if event else slot["residency"]
                sums[kind] += b-a
                indices[gi].append(len(parts))
                parts.append(dict(resume_group=gi, qpc=[str(a), str(b)], remaining_context=kind,
                                  dispatch_interrupt=event, **slot))
                cursor = b
            check(cursor == hi, "remaining Ready schedule ended early")
    check(sum(sums.values()) == int(result["totals"]["remaining_state_ticks"]["ready"]),
          "remaining Ready time differs from CPU accounting")
    for g, refs in zip(groups, indices, strict=True):
        g["ready_parts"] = refs
    result["parts"] = parts
    result["totals"]["remaining_context_ticks"] = strings(sums)
    return sums["unresolved"]


def locate(point, result):
    if point is None or result["pairs"] is None:
        return None
    def contains(interval):
        return interval and tick(interval[0]) <= tick(point["qpc"]) < tick(interval[1])
    hits = [i for i, r in enumerate(result["pairs"]) if contains(r["remaining_qpc"])]
    part = next((i for i, p in enumerate(result["parts"] or ()) if contains(p["qpc"])), None)
    return dict(point, remaining_pairs=hits, remaining_part=part)


def measure(report, runtime, etl, folder, files, native, limit):
    source = report["scheduler_phases"]
    gaps = set(source["scope_gaps"]) | set(report["scheduler_interrupts"]["scope_gaps"])
    result = dict(adapter=None, queries=[], requested_episodes=0, pairs=None, groups=None, parts=None,
                  totals=None, point=None, common_dependency_established=False, critical_path_established=False,
                  attributed_delay_ticks=None)
    try:
        if not source["windows"]:
            raise dispatch.Unavailable("resume_windows_unavailable")
        validate(report)
        rows, groups = order(report)
        if not rows:
            raise dispatch.Unavailable("simultaneous_waiting_unobserved")
        totals = summarize(rows, groups)
        result.update(pairs=rows, groups=groups, totals=totals)
        if totals["resume_pair_indices"]["unresolved"]:
            gaps.add("resume_order_unresolved")
        if groups and activity(report, result, runtime, etl, folder, files, native, limit):
            gaps.add("resume_owner_unresolved")
    except dispatch.Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps),
                  point=locate(source["point"], result))
    return result


def counts(resume):
    if resume["pairs"] is None:
        return dict(resume_pairs=None, order_reversals=None)
    return dict(resume_pairs=len(resume["pairs"]),
                order_reversals=len(resume["totals"]["resume_pair_indices"]["contrary"]))
