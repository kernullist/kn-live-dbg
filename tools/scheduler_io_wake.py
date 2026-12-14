"""Place observed request completions beside issuing-thread waits, ReadyThread stacks and dispatch."""
from collections import defaultdict

from etl_disk_waits import Unavailable
from mutex_wait_evidence import tick
from owned_module_benchmark import check
from scheduler_files import MAX_REFERENCES, duration, strings
import scheduler_lifetime_reader as reader
from scheduler_phases import times
import scheduler_ready_reader as ready


def position(record, qpc, episode):
    """Require the same strict order in both coordinates, including on different processors."""
    phase = "before_wait"
    for name, following in (("switch_out", "waiting"), ("ready_event", "ready"), ("switch_in", "after_dispatch")):
        boundary = episode[name]
        delta = qpc-tick(boundary["raw_timestamp"])
        ordinal = record-boundary["record_ordinal"]
        if not delta or not ordinal or (delta > 0) != (ordinal > 0):
            return "unresolved"
        if delta > 0:
            phase = following
    return phase


def placement(episode, request, contexts, files):
    a, b, c = times(episode)
    start, end = tick(request["start_qpc"]), tick(request["stop_qpc"])
    begin = position(request["init_record"], start, episode)
    done = position(request["complete_record"], end, episode)
    if "unresolved" in (begin, done):
        order = "unresolved"
    elif begin == "before_wait" and done == "waiting":
        order = "supporting"
    else:
        order = "contrary"
    endings = []
    for index in contexts:
        ctx = files[index]
        file_end = end+int(ctx["after_disk_ticks"])
        state = position(ctx["file_end_record"], file_end, episode)
        endings.append(dict(file_context=index, file_end_phase=state,
                            dispatch_to_file_end_ticks=str(file_end-c) if state == "after_dispatch" else None))
    return dict(init_phase=begin, completion_phase=done, request_order=order, file_endings=endings,
                init_to_wait_ticks=str(a-start) if begin == "before_wait" else None,
                completion_to_ready_ticks=str(b-end) if done == "waiting" else None)


def group(report):
    """A long request can cross several waits. A wait can cover several requests or guarded fragments."""
    disk = report["scheduler_disk"]
    operations = report["scheduler_files"]
    if disk["totals"] is None:
        raise Unavailable("wake_disk_unavailable")
    windows = report["scheduler_phases"]["windows"]
    contexts, pairs = defaultdict(list), defaultdict(set)
    for index, ctx in enumerate(operations["contexts"]):
        contexts[ctx["disk_index"]].append(index)
    comparison = operations["fault_comparison"]
    if comparison is not None:
        for span in comparison["spans"]:
            k = disk["fault_overlaps"][span["disk_fault_overlap"]]["disk_fragment"]
            for pair in span["read_pairs"]:
                pairs[k, comparison["pairs"][pair]["disk_index"]].add(pair)
    groups, candidates = {}, []
    links = 0
    for k, part in enumerate(disk["fragments"]):
        for j in part["disk_indices"]:
            req = disk["requests"][j]
            side = req["actor"]
            eid = windows[part["phase_window"]]["episode_indices"][side]
            episode = report["actors"][side]["episodes"][eid]
            key = side, eid
            members = groups.setdefault(key, {})
            if j not in members:
                links += len(contexts[j])+1
                if len(candidates) >= 4096 or links > MAX_REFERENCES:
                    raise Unavailable("wake_link_budget")
                binding = report["scheduler_processes"]["bindings"][req["issuer_binding"]]
                check(binding["actor"] == side and binding["tid"] == report["actors"][side]["tid"]
                      and binding["thread_records"] == episode["thread_records"], "wrong wake issuer generation")
                members[j] = len(candidates)
                result = placement(episode, req, contexts[j], operations["contexts"])
                candidates.append(dict(disk_index=j, disk_fragments=[],
                                       fault_read_pairs=set() if comparison is not None else None, **result))
            item = candidates[members[j]]
            item["disk_fragments"].append(k)
            if comparison is not None:
                item["fault_read_pairs"].update(pairs[k, j])
    for item in candidates:
        if comparison is not None:
            item["fault_read_pairs"] = sorted(item["fault_read_pairs"])
    return groups, candidates


def durations(episode, indices, candidates):
    a, b, c = times(episode)
    possible = [i for i in indices if candidates[i]["completion_phase"] in ("waiting", "unresolved")]
    split = lead = tail = None
    if len(possible) == 1 and candidates[possible[0]]["request_order"] == "supporting":
        split, = possible
        tail = candidates[split]["completion_to_ready_ticks"]
        lead = str(b-a-int(tail))
    return dict(off_cpu_ticks=str(c-a), waiting_ticks=str(b-a), ready_to_dispatch_ticks=str(c-b),
                split_candidate=split, wait_to_completion_ticks=lead, completion_to_ready_ticks=tail)


def account(report, groups, candidates):
    fragments = report["scheduler_disk"]["fragments"]
    rows = []
    totals = [dict(guarded_disk=0, off_cpu=0, ready_to_dispatch=0, wait_to_completion=0,
                   completion_to_ready=0, unsplit_waiting=0) for _ in range(2)]
    seen = set()
    for (side, eid), members in groups.items():
        episode = report["actors"][side]["episodes"][eid]
        n = episode["ready_event"]["record_ordinal"]
        check(n not in seen, "reused issuer ReadyThread")
        seen.add(n)
        indices = list(members.values())
        active = set()
        for i in indices:
            candidates[i]["wake_episode"] = len(rows)
            active.update(candidates[i]["disk_fragments"])
        overlap = sum(duration(fragments[k]) for k in active)
        values = durations(episode, indices, candidates)
        total = totals[side]
        total["guarded_disk"] += overlap
        total["off_cpu"] += int(values["off_cpu_ticks"])
        total["ready_to_dispatch"] += int(values["ready_to_dispatch_ticks"])
        if values["split_candidate"] is None:
            total["unsplit_waiting"] += int(values["waiting_ticks"])
        else:
            for key in ("wait_to_completion", "completion_to_ready"):
                total[key] += int(values[key+"_ticks"])
        rows.append(dict(actor=side, actor_episode=eid, ready_record=n, wake_candidates=indices,
                         guarded_disk_ticks=str(overlap), wake_query=None, stack_record=None, **values))
    for side, total in enumerate(totals):
        check(total["guarded_disk"] == int(report["scheduler_disk"]["totals"]["actors"][side]["disk_union_ticks"])
              and total["off_cpu"] == sum(total[k] for k in ("ready_to_dispatch", "wait_to_completion",
                                                             "completion_to_ready", "unsplit_waiting")),
              "inconsistent wake accounting")
    summary = dict(actor_ticks=[strings(t) for t in totals],
                   hypothesis="request_started_before_switch_out_and_completed_during_waiting",
                   unobserved="waited_object_and_completion_dependency",
                   next_observation="bind_request_completion_and_waited_object_to_the_same_thread_generation",
                   attributed_delay_ticks=None)
    for state in ("supporting", "contrary", "unresolved"):
        summary[state+"_wake_candidates"] = [i for i, item in enumerate(candidates) if item["request_order"] == state]
    return rows, summary


def occupied_records(report):
    """An inline StackWalk cannot also be a switch, ReadyThread, boundary or selected I/O event."""
    occupied = set()
    for actor in report["actors"]:
        occupied.update(r["record_ordinal"] for r in actor["lifetimes"]["boundaries"])
        for ep in actor["episodes"]:
            occupied.update(ep[k]["record_ordinal"] for k in ("switch_out", "ready_event", "switch_in"))
    for req in report.get("scheduler_disk", {}).get("requests") or []:
        occupied.update((req["init_record"], req["complete_record"]))
    for page in report.get("scheduler_files", {}).get("operation_pages") or []:
        occupied.update(page["operation_selectors"])
    for selected in report.get("scheduler_faults", {}).get("selected") or []:
        occupied.add(selected["fault"]["record_ordinal"])
    return occupied


def collect(report, runtime, result, limit, gaps, *, source=None):
    exe, image, etl, directory, files = runtime
    common = report["scheduler_disk"]["source"] if source is None else source
    queries, used = result["wake_queries"], set()
    occupied = occupied_records(report) if result["episodes"] else set()
    for row in result["episodes"]:
        if len(queries) == limit:
            gaps.add("wake_query_budget")
            break
        actor = report["actors"][row["actor"]]
        episode = actor["episodes"][row["actor_episode"]]
        n = row["ready_record"]
        item = dict(wake_selector=n, gap=None)
        row["wake_query"] = len(queries)
        queries.append(item)
        try:
            reader.read(exe, image, ["--etl-switches", etl, "--sha256", common["source_sha256"], "--ready-stack", n],
                        directory, files, item, failure="wake_reader_unavailable")
            record = ready.validate(item, common, actor, episode)
            # A different query can expose a switch on the readying CPU that the
            # issuer-only scheduler pages never showed. Check both query orders.
            context = item["page"]["source_cpu_context"]
            occupied.update(context[k]["record_ordinal"] for k in ("switch_in", "switch_out") if context[k])
            check(record not in occupied and record not in used, "reused wake stack")
            row["stack_record"] = record
            used.add(record)
        except Unavailable as exc:
            item["gap"] = str(exc)
            gaps.add(str(exc))
    check(used.isdisjoint(occupied), "reused wake stack")
    result["totals"]["matched_wake_stacks"] = len(used)


def measure(report, runtime, limit):
    operations = report["scheduler_files"]
    gaps = set(operations["scope_gaps"])
    result = dict(wake_limit=limit, wake_queries=[], candidates=None, episodes=None, totals=None, point=None,
                  io_wait_cause_established=False, waking_thread_established=False, critical_path=None)
    try:
        groups, candidates = group(report)
        rows, summary = account(report, groups, candidates)
        result.update(candidates=candidates, episodes=rows, totals=summary)
        if any(not item["file_endings"] for item in candidates):
            gaps.add("wake_file_context_unobserved")
        if summary["unresolved_wake_candidates"] or any(f["file_end_phase"] == "unresolved"
                for item in candidates for f in item["file_endings"]):
            gaps.add("wake_order_unconfirmed")
        point = report["scheduler_disk"]["point"]
        if point is not None:
            indices = [i for i, item in enumerate(candidates) if point["disk_fragment"] in item["disk_fragments"]]
            active = sorted({candidates[i]["wake_episode"] for i in indices})
            result["point"] = dict(point, wake_candidates=indices, wake_episodes=active)
        collect(report, runtime, result, limit, gaps)
    except Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result
