"""Compare observed system memory around replayed hard faults of two selected threads."""

from bisect import bisect_left, bisect_right

from mutex_wait_evidence import tick
from owned_module_benchmark import check, decimal, uint


def neighbor(index, low, high, hz, limit_ms):
    # Use the far edge of the observation. A rounded time or midpoint could admit a stale sample.
    check(0 < low <= high, "memory observation overlaps fault")
    return dict(memory_sample=index, nearest_ticks=str(low), farthest_ticks=str(high),
                within_limit=high * 1000 <= limit_ms * hz)


def surrounding(starts, ends, begin, end, hz, limit_ms):
    """A tied clock value cannot order a measurement and an edge of the fault."""
    left = bisect_left(ends, begin) - 1
    right = bisect_right(starts, end)
    before = after = None
    if left >= 0:
        before = neighbor(left, begin - ends[left], begin - starts[left], hz, limit_ms)
    if right < len(starts):
        after = neighbor(right, starts[right] - end, ends[right] - end, hz, limit_ms)
    interior, boundary = [], []
    for i in range(left + 1, right):
        target = interior if begin < starts[i] and ends[i] < end else boundary
        target.append(i)
    return dict(before_fault=before, after_fault=after, interior_samples=interior, boundary_samples=boundary,
                memory_pair=None, fault_fragments=[])


def compare_pair(samples, starts, ends, left, right, threshold):
    """Count a distinct measurement interval once, even when faults overlap."""
    below, other = [], []
    for i in range(left, right + 1):
        (below if decimal(samples[i]["available_bytes"]) < threshold else other).append(i)
    change = {}
    for key in ("available_bytes", "modified_bytes", "commit_bytes"):
        change[key] = str(decimal(samples[right][key]) - decimal(samples[left][key]))
    gap = max(starts[j] - ends[j-1] for j in range(left + 1, right + 1))
    return dict(first_sample=left, last_sample=right, fault_indices=[], change_bytes=change,
                below_samples=below, at_or_above_samples=other, largest_sample_gap_ticks=str(gap),
                sample_class="all_below" if not other else "none_below" if not below else "mixed")


def account(faults, contexts, pairs):
    """Partition the existing guarded union. Never multiply ticks by the number of active faults."""
    totals = dict(all_below=0, none_below=0, mixed=0, unresolved=0)
    previous = 0
    for i, part in enumerate(faults["fragments"]):
        a, b = map(tick, part["qpc"])
        check(previous <= a < b and part["fault_indices"], "invalid guarded fault fragment")
        previous = b
        labels = set()
        last_index = -1
        for j in part["fault_indices"]:
            context = contexts[uint(j, len(contexts)-1)]
            fault = faults["selected"][j]["fault"]
            check(j > last_index and tick(fault["initial_time_raw"]) < a < b < tick(fault["raw_timestamp"]),
                  "fragment outside its guarded fault or repeated index")
            last_index = j
            context["fault_fragments"].append(i)
            key = context["memory_pair"]
            labels.add("unresolved" if key is None else pairs[key]["sample_class"])
        label = "unresolved" if "unresolved" in labels else next(iter(labels)) if len(labels) == 1 else "mixed"
        totals[label] += b-a
    check(sum(totals.values()) == decimal(faults["totals"]["fault_union_ticks"]), "fault time partition mismatch")
    return {label: str(value) for label, value in totals.items()}


def analyze(faults, samples, hz, threshold, limit_ms):
    starts, ends = [], []
    for sample in samples:
        a, b = map(tick, sample["observed_qpc"])
        check(a <= b and (not ends or ends[-1] < a), "memory brackets are not ordered")
        starts.append(a)
        ends.append(b)
    check(0 < len(samples) <= 512 and len(faults["selected"]) <= 256, "unbounded fault or memory evidence")
    contexts, pairs, by_samples = [], [], {}
    missing = []
    gaps = set()
    for i, item in enumerate(faults["selected"]):
        row = item["fault"]
        begin, end = tick(row["initial_time_raw"]), tick(row["raw_timestamp"])
        check(begin < end, "invalid hard fault duration")
        context = surrounding(starts, ends, begin, end, hz, limit_ms)
        contexts.append(context)
        for name in ("before_fault", "after_fault"):
            value = context[name]
            if value is None:
                gaps.add(name + "_sample_missing")
            elif not value["within_limit"]:
                gaps.add(name + "_sample_too_far")
        if any(not context[k] or not context[k]["within_limit"] for k in ("before_fault", "after_fault")):
            missing.append(i)
            continue
        key = context["before_fault"]["memory_sample"], context["after_fault"]["memory_sample"]
        if key not in by_samples:
            by_samples[key] = len(pairs)
            pairs.append(compare_pair(samples, starts, ends, *key, threshold))
        context["memory_pair"] = by_samples[key]
        pairs[by_samples[key]]["fault_indices"].append(i)

    ticks = account(faults, contexts, pairs)
    observed = {i for p in pairs for i in range(p["first_sample"], p["last_sample"] + 1)}
    totals = dict(bracketed_faults=len(contexts)-len(missing), unbracketed_faults=len(missing),
                  distinct_memory_pairs=len(pairs), distinct_bracket_samples=len(observed),
                  guarded_fault_ticks_by_sample_class=ticks)
    # Agreement of discrete observations cannot establish what happened between them.
    hypothesis = dict(candidate="low_available_memory_around_faults",
                      supporting_memory_pairs=[i for i, p in enumerate(pairs) if p["sample_class"] == "all_below"],
                      contrary_memory_pairs=[i for i, p in enumerate(pairs) if p["sample_class"] == "none_below"],
                      mixed_memory_pairs=[i for i, p in enumerate(pairs) if p["sample_class"] == "mixed"],
                      unbracketed_fault_indices=missing, attributed_cause=None,
                      next_observation="compare_paging_io_and_more_frequent_memory_samples")
    return dict(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps), fault_contexts=contexts,
                memory_pairs=pairs, totals=totals, hypothesis=hypothesis)


def common_source(report, memory, faults, hz):
    """Join the two validated projections only within one logger, clock and adapter."""
    mq, fq = memory["memory_query"], faults["sdk_query"]
    for query in (mq, fq):
        doc = query["projection"]
        if (query["status"] != "matched" or query["correspondence"]["status"] != "matched" or
                query["reader"]["stderr_bytes"] or doc["reason"] is not None or doc["lost_events"] or
                doc["lost_buffers"] or doc["qpc_hz"] != hz or doc["source_sha256"] != report["etl_sha256"] or
                doc["source_bytes"] != report["etl_bytes"]):
            return False
    if (memory["adapter"]["package_sha256"] != faults["adapter"]["package_sha256"] or
            any(mq["projection"][k] != fq["projection"][k] for k in ("reference_qpc", "reference_ns"))):
        return False
    logger = report["actors"][0]["episodes"][0]["switch_in"]["logger_id"]
    if any(r["logger_id"] != logger for r in mq["projection"]["records"]):
        return False
    links = fq["correspondence"]["links"]
    if len(links) != len(faults["selected"]):
        return False
    for item, link in zip(faults["selected"], links, strict=True):
        row, witness = item["fault"], item["thread_evidence"]
        actor = report["actors"][item["actor"]]
        if (link["fault_record"] != row["record_ordinal"] or row["logger_id"] != logger or
                row["faulting_thread_id"] != actor["tid"] or witness["paired_record_pid"] != actor["pid"] or
                any(witness[key]["logger_id"] != logger for key in ("before", "after"))):
            return False
    return True


def measure(report, limit_ms):
    """Consume only the two in-process projections from the same leased ETL and SDK adapter."""
    faults, memory = report["scheduler_faults"], report["scheduler_memory"]
    result = dict(fault_memory_ms=limit_ms, available_below_bytes=memory["available_below_bytes"],
                  sustained_pressure_established=False, wait_cause_established=False)
    query = memory["memory_query"]
    gaps = set(faults["scope_gaps"])
    if faults["totals"] is None:
        gaps.add("fault_intervals_unavailable")
    if memory["unsampled_windows"] is None:
        gaps.update(memory["scope_gaps"])
        gaps.add("memory_observations_unavailable")
    if not gaps and not common_source(report, memory, faults, tick(report["qpc_hz"])):
        gaps.add("fault_memory_source_conflict")
    if gaps:
        return dict(result, status="partial", scope_gaps=sorted(gaps), fault_contexts=None,
                    memory_pairs=None, totals=None, hypothesis=None)

    # A gap in phase-local sampling does not exclude observations on either side
    # of a fault. The parent report still retains that gap and its partial status.
    samples = query["correspondence"]["samples"]
    return dict(result, **analyze(faults, samples, tick(report["qpc_hz"]),
                                  decimal(memory["available_below_bytes"]), decimal(limit_ms)))


def counts(section):
    keys = ("bracketed_faults", "unbracketed_faults", "distinct_memory_pairs")
    return {key: section["totals"][key] if section["totals"] is not None else None for key in keys}
