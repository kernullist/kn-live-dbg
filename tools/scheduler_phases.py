"""Partition overlapping switch-out to switch-in intervals from two selected ETL lifetimes."""
from collections import Counter
from fractions import Fraction

import etl_ready_correspondence as ready_rows
from etl_traceprocessor import read_query
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, uint


BATCH = 128
PHASES = ("waiting_waiting", "waiting_ready", "ready_waiting", "ready_ready", "boundary_uncertain")


def times(episode):
    return tuple(tick(episode[key]["raw_timestamp"]) for key in ("switch_out", "ready_event", "switch_in"))


def validate(view):
    previous = ordinal = 0
    for ep in view["episodes"]:
        a, b, c = times(ep)
        check(previous <= a < b < c, "overlapping off-CPU episodes for one thread")
        previous = c
        for field in ("switch_out", "ready_event", "switch_in"):
            row = ep[field]
            uint(row["cpu"], 65535)
            check(ordinal < uint(row["record_ordinal"]), "reused or unordered native scheduler record")
            ordinal = row["record_ordinal"]


def target(view, episode):
    # Only project the recorded target. No source CPU or waking-thread claim.
    point = episode["ready_event"]
    dispatch = dict(relation="waiting_ready_switch_in", switch_out=episode["switch_out"],
                    switch_in=episode["switch_in"], thread_evidence=dict(paired_record_pid=view["pid"]))
    return dict(selected_ready=point, executing_dpc=point["ready_flags"] == 1, direct_switch_attempt=False,
                relationship=None, target_dispatch=dispatch)


def compare_batch(document, origins, pin, size):
    rows = ready_rows.correlate(document, origins, pin, size, target_only=True)
    ok = all(row["status"] == "matched" and row["scope"] == "target_dispatch" for row in rows)
    return dict(status="matched" if ok else "unconfirmed", links=rows)


def corroborate(views, pin, size, runtime, etl, folder, files, limit, queries, gaps):
    """Retain independent projections, including failed or ambiguous queries."""
    bindings = ready_rows.TableBindings()
    pending = [(ep, target(view, ep)) for view in views for ep in view["episodes"]]
    counts = Counter(ready_rows.key(origin) for _, origin in pending)
    for ep, origin in pending:
        if counts[ready_rows.key(origin)] > 1:
            ep["sdk_status"] = "ambiguous_key"
            gaps.add("repeated_ready_coordinate")
        else:
            ep["sdk_status"] = "not_queried"
    work = [(ep, origin) for ep, origin in pending if ep["sdk_status"] == "not_queried"]
    for start in range(0, len(work), BATCH):
        if len(queries) >= limit:
            gaps.add("sdk_query_budget")
            break
        episodes, origins = zip(*work[start:start+BATCH])
        args = [str(etl), "--cpu-context", *map(ready_rows.key, origins)]
        # One batch can span several native pages. Each episode retains
        # the cursor of its own page and the corresponding actor's receipt.
        result = read_query(args, None, runtime, folder, 60000, files, decode,
                            lambda doc: compare_batch(doc, origins, pin, size))
        queries.append(result)
        for index, ep in enumerate(episodes):
            ep.update(sdk_batch=len(queries)-1, sdk_index=index, sdk_status="query_unavailable")
        if result["correspondence"] is None or result["reader"]["stderr_bytes"]:
            gaps.add("sdk_query_unavailable")
            continue
        links = result["correspondence"]["links"]
        bindings.check(result["projection"], origins, links)
        for ep, link in zip(episodes, links, strict=True):
            ep["sdk_status"] = link["status"]
            if link["status"] != "matched":
                gaps.add("sdk_dispatch_unconfirmed")


def state(t, ready):
    if t < ready-1:
        return "waiting"
    return "ready" if t >= ready+1 else "transition"


def partition(views):
    """Linear merge of the two ordered, nonoverlapping lists. All intervals are half open."""
    left, right = (view["episodes"] for view in views)
    i = j = 0
    while i < len(left) and j < len(right):
        first, second = left[i], right[j]
        a, b, c = times(first)
        x, y, z = times(second)
        lo, hi = max(a, x)+1, min(c, z)-1
        if (lo < hi and first["switch_in"]["logger_id"] == second["switch_in"]["logger_id"] and
                all(ep.get("sdk_status", "matched") == "matched" for ep in (first, second))):
            cuts = [lo, *sorted({k for k in (b-1, b+1, y-1, y+1) if lo < k < hi}), hi]
            for start, end in zip(cuts, cuts[1:]):
                states = [state(start, b), state(start, y)]
                phase = "boundary_uncertain" if "transition" in states else "_".join(states)
                yield dict(episode_indices=[i, j], states=states, phase=phase,
                           qpc=[str(start), str(end)], ticks=str(end-start))
        if c <= z:
            i += 1
        if z <= c:
            j += 1


def totals(windows, hz):
    amounts = dict.fromkeys(PHASES, 0)
    previous = 0
    for part in windows:
        lo, hi = map(tick, part["qpc"])
        check(previous <= lo < hi and hi-lo == int(part["ticks"]), "phase windows overlap or have inconsistent duration")
        amounts[part["phase"]] += hi-lo
        previous = hi
    elapsed = sum(amounts.values())
    scale = Fraction(1_000_000_000, tick(hz))
    return dict(guarded_overlap_ticks=str(elapsed), classified_ticks=str(elapsed-amounts["boundary_uncertain"]),
                phase_ticks={name: str(v) for name, v in amounts.items()},
                phase_ns={name: dict(numerator=str((v*scale).numerator), denominator=str((v*scale).denominator))
                          for name, v in amounts.items()})


def measure(report, selected, runtime, etl, folder, files, limit):
    views = report["actors"]
    gaps = set(report["scope_gaps"])
    windows, queries = [], []
    summary = None
    if not gaps:
        for view in views:
            validate(view)
        if not all(view["episodes"] for view in views):
            gaps.add("qualified_episode_unavailable")
        elif len({ep["switch_in"]["logger_id"] for view in views for ep in view["episodes"]}) != 1:
            gaps.add("incomparable_scheduler_loggers")
    if not gaps:
        if runtime:
            corroborate(views, report["etl_sha256"], report["etl_bytes"], runtime, etl, folder, files, limit, queries, gaps)
        if all(any(ep.get("sdk_status", "matched") == "matched" for ep in v["episodes"]) for v in views):
            windows = list(partition(views))
            summary = totals(windows, report["qpc_hz"])
    point = None
    if selected is not None:
        t = tick(selected)
        index = next((i for i, w in enumerate(windows) if tick(w["qpc"][0]) <= t < tick(w["qpc"][1])), None)
        point = dict(qpc=selected, phase_window=index)
        if index is None:
            gaps.add("point_outside_guarded_overlap")
    return dict(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps), windows=windows, totals=summary,
                point=point, sdk_queries=queries, adapter=runtime[2] if runtime else None,
                wait_cause_established=False, complete_thread_history_established=False)
