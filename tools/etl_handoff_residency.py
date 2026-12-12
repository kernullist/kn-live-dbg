"""Bound caller off-CPU time inside and outside the joined worker's pending one-shot timer."""
from fractions import Fraction

from etl_handoff import paired_phase_bounds
from etl_handoff_scheduling import MAX_VIEWS
from owned_module_benchmark import check


PHASES = ("pending_in_join", "off_cpu_while_pending", "off_cpu_outside_pending")


def overlap(start, stop, window):
    return max(0, min(stop, window[1])-max(start, window[0]))


def floors(witnesses, switches, inner, outer):
    """Minimize each cost separately over possible groups of consecutive sightings."""
    n = len(witnesses)
    check(n <= MAX_VIEWS and (not n or switches), "invalid witness budget")
    if not n:
        return 0, 0
    # A switch count from a WCT node has a different origin from a dispatch
    # reading. Equal positive WCT counts exclude a cut. Distinct positive
    # counts require one. Zero by itself cannot certify continuity.
    choices = {0: (0, 0)}
    for _ in range(min(n, switches)):
        previous = choices
        choices = {0: (0, 0)}
        for start, (inside, outside) in previous.items():
            if start == n:
                continue
            count = witnesses[start][2]
            if start and count and count == witnesses[start-1][2]:
                continue
            for end in range(start, n):
                current = witnesses[end][2]
                if count and current and current != count:
                    break
                count = current or count
                # Unknown sighting instants can be as late as the end of the
                # first query and as early as the start of the last query.
                a, b = witnesses[start][1], witnesses[end][0]
                pending = inside + overlap(a, b, inner)
                other = outside + max(0, b-a) - overlap(a, b, outer)
                old = choices.get(end+1, (pending, other))
                choices[end+1] = min(old[0], pending), min(old[1], other)
    check(n in choices, "incompatible dispatch and wait-chain counts")
    return choices[n]


def bounds(join, arm, signal, witnesses, switches):
    """Use the common timer core for lower bounds and its full envelope for upper bounds."""
    lo, hi = join
    check(lo <= hi and arm[0] <= arm[1] <= signal[1] and arm[0] <= signal[0] <= signal[1],
          "inconsistent join or timer windows")
    inner = max(lo, arm[1]), min(hi, signal[0])
    outer = max(lo, arm[0]), min(hi, signal[1])
    certain = max(0, inner[1]-inner[0])
    possible = max(0, outer[1]-outer[0])
    pending, other = floors(witnesses, switches, inner, outer)
    upper = hi-lo if switches else 0
    ranges = ((certain, possible), (pending, min(possible, upper-other)),
              (other, min(hi-lo-certain, upper-pending)))
    check(all(0 <= a <= b <= hi-lo for a, b in ranges), "inconsistent timer and descheduling bounds")
    return ranges


def joint(measurement, sdk=None):
    profile, timer = measurement["scheduling"], measurement["timer_path"]

    def unavailable(reason):
        return dict(status="unavailable", reason=reason, caller_dispatch_record=profile["caller_join"].get("stop_record"))

    if profile["status"] != "measured":
        return unavailable("scheduling_unqualified")
    if timer["status"] != "bounded":
        return unavailable("timer_unqualified")
    observer = profile["observer"]
    if observer["observer_tid"] == timer["timer_observer_tid"]:
        return unavailable("observer_identity_conflict")
    if sdk is not None and sdk["status"] != "matched":
        return unavailable("marker_correspondence_unconfirmed")
    path = measurement["join_path"]
    join = int(path["join_call_start_qpc"]), int(path["join_return_qpc"])
    arm = int(timer["timer_set_earliest_qpc"]), int(timer["timer_set_latest_qpc"])
    signal = int(timer["timer_signal_earliest_qpc"]), int(timer["timer_signal_latest_qpc"])
    counter = profile["caller_join"]
    queries = observer["views"]
    # Never bridge a different wait state inside the final join.
    if any(q["relation"] == "other_wait_state" for q in queries):
        return unavailable("other_state_inside_join")
    direct = [q for q in queries if q["relation"] == "blocked_on_joined_worker"]
    witnesses = [(int(q["begin_qpc"])-1, int(q["end_qpc"])+1, q["nodes"][0]["context_switches"]) for q in direct]
    ranges = bounds(join, arm, signal, witnesses, counter["switch_delta"])
    if ranges[0][1] == 0:
        support = "no_pending_time_in_join"
    elif ranges[1][1] == 0:
        support = "no_caller_switch"
    elif ranges[1][0] == 0:
        support = "possible_only"
    else:
        support = "positive_lower_bound"
    result = dict(status="bounded", overlap_support=support, caller_dispatch_record=counter["stop_record"],
                  timer_arm_records=[timer["timer_set_start_record"], timer["timer_set_stop_record"]],
                  last_timeout_record=timer["probes"][-2]["start_record"],
                  first_signal_record=timer["probes"][-1]["result_record"],
                  timer_return_record=profile["worker_timer"]["stop_record"],
                  witness_stop_records=[q["stop_record"] for q in direct],
                  marker_correspondence="matched" if sdk is not None else "not_requested")
    for phase, (lower, upper) in zip(PHASES, ranges, strict=True):
        result[phase+"_ticks"] = dict(lower=str(lower), upper=str(upper))
    return result


def summarize(report):
    """Keep the original timing, timer and dispatch qualification separate from their intersection."""
    for row in report["observations"]:
        measure = row["measurement"]
        if measure is not None:
            measure["timer_residency"] = joint(measure, row.get("traceprocessor"))

    def intervals(measurement):
        facts = measurement["timer_residency"]
        if facts["status"] != "bounded":
            return None
        scale = Fraction(1_000_000_000, int(measurement["frequency"]))
        return {phase: [scale*int(facts[phase+"_ticks"][k]) for k in ("lower", "upper")] for phase in PHASES}

    summary = paired_phase_bounds(report, PHASES, "timer_residency_change_ns", intervals)
    report.update(schema="kn.etl_handoff_study.v6", timer_residency_summary=summary)
    report["qualification"].update(timer_residency="caller_off_cpu_during_join_and_worker_timer_pending",
                                   scheduler_timeline=None, timer_causality_established=False)
    if summary["unavailable_pairs"]:
        report["status"] = "partial"
