"""Compare non-overlapping elapsed phases on the recorded worker join path."""
from collections import Counter
from fractions import Fraction
from itertools import combinations, combinations_with_replacement, product

import etl_handoff as study
import etl_handoff_contrast as contrast
from owned_module_benchmark import check, encoded


TIMER_PHASES = ("start_to_caller", "before_timer_set", "timer_pending", "after_timer_signal",
                "join_return_delay", "return_to_stop")


def corners(arrival, limits):
    """Extrema of linear combinations of elapsed phases occur on this small grid.

    Split the ordered set, signal and exit ranges at caller arrival. In each
    piece the clipped durations are affine. At a vertex each equal-time group
    touches a range endpoint or arrival, otherwise that group can still move.
    A trace without timer probes has only the exit range.
    """
    check(len(limits) in (1, 3) and all(lo <= hi for lo, hi in limits), "invalid path bounds")
    cuts = sorted({arrival}.union(*limits))
    for times in combinations_with_replacement(cuts, len(limits)):
        if all(lo <= t <= hi for t, (lo, hi) in zip(times, limits)):
            yield times


def partitions(row):
    """Keep one original clock assignment for each distinct elapsed vector."""
    m = row["measurement"]
    path = m["join_path"]
    arrival, returned = int(path["caller_arrival_qpc"]), int(path["join_return_qpc"])
    events = {x["event"]["record_ordinal"]: int(x["event"]["raw_timestamp"]) for x in row["marker_page"]["markers"]}
    start = events[path["activity_start_record"]]
    stop = events[path["activity_stop_record"]]
    check(start <= arrival <= returned <= stop and stop-start == int(m["ticks"]["activity"]),
          "invalid activity boundaries")
    limits = []
    if "timer_path" in m:
        timer = m["timer_path"]
        for event in ("timer_set", "timer_signal"):
            limits.append(tuple(int(timer[event+"_"+k+"_qpc"]) for k in ("earliest", "latest")))
    limits.append(tuple(int(path["worker_signal_"+k+"_qpc"]) for k in ("earliest", "latest")))
    result = {}
    for times in corners(arrival, limits):
        boundaries = [start, arrival, *(max(t, arrival) for t in times), returned, stop]
        ticks = tuple(b-a for a, b in zip(boundaries, boundaries[1:]))
        check(start <= times[0] and min(ticks) >= 0 and sum(ticks) == stop-start, "inconsistent path partition")
        result.setdefault(ticks, times)
    check(result, "no ordered path endpoints")
    return result


def project(arms, weights, maximize):
    """Each arm has its own QPC frequency and independent feasible path."""
    total = Fraction()
    example = []
    for slot, scale, paths in arms:
        def score(ticks):
            return sum(t*w for t, w in zip(ticks, weights, strict=True))

        choose = max if maximize == (scale > 0) else min
        best = choose(paths, key=score)
        total += scale*score(best)
        example.append((slot, paths[best], best))
    return total, example


def compare(arms, phases, elapsed):
    """Orient pairwise leads toward the sign of the observed elapsed change."""
    n = len(phases)
    unit = [tuple(int(i == j) for i in range(n)) for j in range(n)]

    def span(weights):
        return tuple(project(arms, weights, high)[0] for high in (False, True))

    check(span((1,)*n) == (elapsed, elapsed), "partition differs from measured change")
    changes = {name:contrast.interval(span(w)) for name, w in zip(phases, unit)}
    # The most opposing movement is the maximum over subsets of the
    # opposite-signed sum. Pick a single feasible partition per arm for it.
    sign = 1 if elapsed >= 0 else -1
    offset, witness = max((project(arms, w, True) for w in product((0, -sign), repeat=n)), key=lambda x:x[0])
    examples = []
    for slot, times, ticks in witness:
        ex = dict(path_slot=slot, path_exit_qpc=str(times[-1]), partition_ticks=list(map(str, ticks)))
        if len(times) == 3:
            ex.update(path_set_qpc=str(times[0]), path_signal_qpc=str(times[1]))
        examples.append(ex)
    leads = []
    supporting, contrary, unresolved = [], [], []
    if elapsed:
        wins = Counter()
        excluded = set()
        for i, j in combinations(range(n), 2):
            lo, hi = span(tuple(sign*(a-b) for a, b in zip(unit[i], unit[j])))
            leads.append(dict(tested_phase=phases[i], against_phase=phases[j], lead_ns=contrast.interval((lo, hi))))
            wins[i] += lo > 0
            wins[j] += hi < 0
            if hi <= 0:
                excluded.add(i)
            if lo >= 0:
                excluded.add(j)
        for i, name in enumerate(phases):
            group = supporting if wins[i] == n-1 else contrary if i in excluded else unresolved
            group.append(name)
    return dict(elapsed_change_ns=study.rational(elapsed), path_change_ns=changes,
                change_direction="increase" if elapsed > 0 else "decrease" if elapsed < 0 else "unchanged",
                max_offset_ns=study.rational(offset), offset_witness=examples, phase_leads=leads,
                largest_change=dict(supporting=supporting, contrary=contrary, unresolved=unresolved) if elapsed else None)


def comparison(group, phases, paths, gaps, expected):
    """Pair is candidate minus baseline. Block is short pair minus long pair."""
    arms, missing, sources = [], [], []
    elapsed = Fraction()
    for row in group:
        s = row["selection"]
        slot = s["slot"]
        sign = 1 if s["role"] == "candidate" else -1
        if len(group) == 4 and s["caller_level"] == "long":
            sign = -sign
        sources.append(dict(path_slot=slot, coefficient=sign))
        if slot in gaps:
            missing.append(dict(path_slot=slot, path_gap=gaps[slot]))
            continue
        elapsed += sign*study.nanoseconds(row, "activity")
        scale = Fraction(sign*1_000_000_000, int(row["measurement"]["frequency"]))
        arms.append((slot, scale, paths[slot]))
    result = dict(path_sources=sources, missing_paths=missing, path_comparison=None)
    if not missing:
        check(expected is not None and elapsed == contrast.number(expected), "different elapsed change")
        result["path_comparison"] = compare(arms, phases, elapsed)
    return result


def counts(rows, phases):
    leaders = Counter()
    unchanged = indecisive = unavailable = 0
    for row in rows:
        result = row["path_comparison"]
        if result is None:
            unavailable += 1
        elif result["largest_change"] is None:
            unchanged += 1
        elif result["largest_change"]["supporting"]:
            leaders.update(result["largest_change"]["supporting"])
        else:
            indecisive += 1
    return dict(planned=len(rows), compared=len(rows)-unavailable, unavailable=unavailable, unchanged=unchanged,
                leader_unconfirmed=indecisive, largest_by_phase={p: leaders[p] for p in phases})


def summarize(report):
    cfg = study.registered(report["plan"])
    rows = report["observations"]
    check(encoded([r["selection"] for r in rows]) == encoded(cfg["slots"]) and len(report["pairs"]) == cfg["pairs"],
          "critical path order changed")
    phases = TIMER_PHASES if cfg.get("observe_timer") else contrast.PATH
    paths, gaps = {}, {}
    for row in rows:
        slot = row["selection"]["slot"]
        gap = contrast.arm_gap(report, row)
        if not gap and cfg.get("observe_timer") and row["measurement"]["timer_path"]["status"] != "bounded":
            gap = "timer_bounds_unavailable"
        if gap:
            gaps[slot] = gap
        else:
            paths[slot] = partitions(row)
    pairs, blocks = [], []
    for i, pair in enumerate(report["pairs"]):
        group = rows[2*i:2*i+2]
        check(pair["pair"] == i+1 and pair["order"] == [r["selection"]["role"] for r in group],
              "critical path pair changed")
        expected = pair["candidate_minus_baseline_ns"]
        pairs.append(dict(pair=i+1, **comparison(group, phases, paths, gaps, expected and expected["activity"])))
    if "long_caller_ms" in cfg:
        prior = report["caller_contrast"]["blocks"]
        check(len(prior)*2 == len(pairs), "missing caller block")
        for i, block in enumerate(prior):
            check(block["block"] == i+1, "critical path block changed")
            delta = block["short_minus_long_ns"]
            if delta:
                check(delta["activity"]["lower"] == delta["activity"]["upper"], "ambiguous elapsed change")
            expected = delta and delta["activity"]["lower"]
            blocks.append(dict(block=i+1, **comparison(rows[4*i:4*i+4], phases, paths, gaps, expected)))
    summary = dict(path_phase_order=phases, path_pairs=pairs, pair_counts=counts(pairs, phases), path_blocks=blocks,
                   block_counts=counts(blocks, phases) if blocks else None,
                   equal_worker_settings=cfg["baseline_ms"] == cfg["candidate_ms"],
                   hypothesis="one_phase_has_the_largest_strict_change_in_the_elapsed_direction",
                   unobserved="exact_worker_exit_and_external_load",
                   next_observation="repeat_in_reverse_order_with_scheduler_evidence")
    if gaps:
        report["status"] = "partial"
    report.update(schema="kn.etl_handoff_study.v8", critical_path_changes=summary)
    report["qualification"].update(critical_path_basis="recorded_join_wall_time", causal_effect_established=False)
