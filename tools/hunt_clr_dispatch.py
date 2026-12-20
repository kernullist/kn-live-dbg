"""Account for the time between scheduled and actual CLR requests on the controller QPC clock."""
from collections import Counter

from owned_module_benchmark import check, decimal


SCHEMA = "kn.hunt_clr_dispatch.v1"


def overlap(left, right, begin, end):
    return max(0, min(right, end) - max(left, begin))


def at_tick(tick, requests):
    """Classify a point, keeping controller ties and uncertain ETL order explicit."""
    ties = [row["serial"] for begin, end, row in requests if tick in (begin, end)]
    if ties:
        return dict(position="request_boundary", serials=ties, declaration_phase=None)
    for begin, end, row in requests:
        if begin < tick < end:
            phase = "unconfirmed"
            if row["state"] == "paired":
                evidence = row["declaration"]
                jit = decimal(evidence["jit_start_qpc"])
                load = decimal(evidence["load_qpc"])
                check(begin + 1 < jit < load and load + 1 < end, "unbound CLR declaration")
                if tick + 1 < jit:
                    phase = "before_jit_start"
                elif load + 1 < tick:
                    phase = "after_method_load"
                elif jit + 1 < tick < load - 1:
                    phase = "between_declarations"
                else:
                    phase = "event_boundary"
            return dict(position="within_request", serials=[row["serial"]], declaration_phase=phase)
    return dict(position="outside_requests", serials=[], declaration_phase=None)


def pending_time(waits, requests):
    """Union of half-open dispatch waits. A reply can overlap several scheduled waits."""
    spans, changes = [], []
    for target, actual, serial in waits:
        if target == actual:
            continue
        changes.extend(((target, 1), (actual, -1)))
        if not spans or spans[-1][1] < target:
            spans.append([target, actual, serial, serial])
        else:
            # The controller dispatches in order. Touching waits have no elapsed gap.
            spans[-1][1], spans[-1][3] = actual, serial
    depth = peak = 0
    for _, delta in sorted(changes):  # End before start at the same tick.
        depth += delta
        peak = max(peak, depth)
    total = sum(right - left for left, right, _, _ in spans)
    busy = sum(overlap(left, right, begin, end) for left, right, _, _ in spans for begin, end, _ in requests)
    longest = None
    if spans:
        a, b, first, last = max(spans, key=lambda span: span[1] - span[0])
        longest = dict(first_serial=first, last_serial=last, ticks=b - a)
    return dict(dispatch_wait_sum_ticks=sum(end - start for start, end, _ in waits),
                dispatch_wait_union_ticks=total, pending_inside_request_ticks=busy,
                pending_outside_request_ticks=total - busy, peak_pending_dispatches=peak,
                longest_pending_span=longest)


def dispatch_timing(calls, rows, slots, epoch, hz):
    """Use the already verified single-arm requests, excluding both controls."""
    check(len(calls) == len(rows) == len(slots) + 2, "CLR dispatch population mismatch")
    requests, waits, details = [], [], []
    missed = Counter()
    prior_end = decimal(calls[0]["end_qpc"])
    for i, (due, until) in enumerate(slots, 1):
        target, deadline = epoch + due, epoch + until
        call, row = calls[i], rows[i]
        begin, end = decimal(call["begin_qpc"]), decimal(call["end_qpc"])
        check(call["serial"] == row["serial"] == i + 1 and target < deadline and target <= begin <= end and
              prior_end <= begin and (not waits or waits[-1][0] < target), "inconsistent CLR dispatch sequence")
        earlier = []
        for a, b, prev in requests:
            ticks = overlap(target, begin, a, b)
            if ticks:
                earlier.append(dict(serial=prev["serial"], ticks=ticks))
        # Earlier calls can be waiting for dispatch themselves at the current target.
        carried = max(0, prior_end - target)
        prior = at_tick(target, requests)
        requests.append((begin, end, row))
        waits.append((target, begin, i + 1))
        cutoff = None
        if end >= deadline:
            cutoff = at_tick(deadline, requests)
            missed[cutoff["position"]] += 1
        details.append(dict(serial=i + 1, slot_budget_ticks=deadline - target,
                            dispatch_wait_ticks=begin - target, prior_at_target=prior,
                            missed_at_cutoff=cutoff, earlier_roundtrips=earlier,
                            before_prior_response_ticks=carried,
                            prior_response_gap_ticks=carried - sum(e["ticks"] for e in earlier),
                            after_prior_response_ticks=begin - max(prior_end, target)))
        prior_end = end
    return dict(qpc_frequency=str(hz), clr_dispatch_waits=details, missed_cutoff_positions=dict(missed),
                **pending_time(waits, requests))
