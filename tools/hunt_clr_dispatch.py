"""Account for the time between scheduled and actual CLR requests on the controller QPC clock."""
from collections import Counter

from owned_module_benchmark import check, decimal, fields, uint


def worker_bounds(call, stamp):
    fields(stamp, "serial worker_received_qpc worker_ready_qpc", "CLR worker sample")
    received, ready = decimal(stamp["worker_received_qpc"]), decimal(stamp["worker_ready_qpc"])
    begin, end = decimal(call["begin_qpc"]), decimal(call["end_qpc"])
    check(uint(stamp["serial"]) == call["serial"] and 0 < begin <= received <= ready <= end < (1 << 63),
          "invalid CLR worker response interval")
    return begin, received, ready, end


def worker_timing(calls, rows, clock, hz):
    """Verify both controls as well as scheduled calls. Keep clock evidence separate from trace coverage."""
    fields(clock, "qpc_frequency samples", "CLR worker clock")
    stamps = clock["samples"]
    check(decimal(clock["qpc_frequency"]) == hz and type(stamps) is list and len(stamps) == len(calls) == len(rows),
          "CLR worker clock or population mismatch")
    samples = []
    for serial, (call, row, stamp) in enumerate(zip(calls, rows, stamps), 1):
        check(call["serial"] == row["serial"] == serial, "CLR worker order mismatch")
        begin, received, ready, end = worker_bounds(call, stamp)
        sample = dict(serial=serial, worker_state="unconfirmed", to_worker_ticks=None, worker_interval_ticks=None,
                      to_controller_ticks=None, receive_to_jit_ticks=None, load_to_ready_ticks=None)
        samples.append(sample)
        event = row["declaration"]
        if event is not None:
            jit, load = decimal(event["jit_start_qpc"]), decimal(event["load_qpc"])
            check(received <= jit + 1 and jit < load <= ready + 1, "CLR declaration outside worker interval")
        if received <= begin + 1 or end <= ready + 1:
            sample["worker_state"] = "request_boundary"
            continue
        sample.update(to_worker_ticks=received - begin, worker_interval_ticks=ready - received,
                      to_controller_ticks=end - ready)
        if row["state"] == "paired":
            check(event is not None, "missing paired CLR declaration")
            if jit <= received + 1 or ready <= load + 1:
                sample["worker_state"] = "event_boundary"
            else:
                sample.update(worker_state="confirmed", receive_to_jit_ticks=jit - received, load_to_ready_ticks=ready - load)
    return dict(qpc_frequency=str(hz), samples=samples)


def worker_phase(tick, stamp):
    received, ready = decimal(stamp["worker_received_qpc"]), decimal(stamp["worker_ready_qpc"])
    if tick + 1 < received:
        return "before_worker_receive"
    if ready + 1 < tick:
        return "after_worker_ready"
    if received + 1 < tick < ready - 1:
        return "within_worker"
    return "worker_boundary"


def overlap(left, right, begin, end):
    return max(0, min(right, end) - max(left, begin))


def at_tick(tick, requests, clock=None):
    """Classify a point, keeping controller ties and uncertain ETL order explicit."""
    extra = {} if clock is None else dict(worker_phase=None)
    ties = [row["serial"] for begin, end, row in requests if tick in (begin, end)]
    if ties:
        return dict(position="request_boundary", serials=ties, declaration_phase=None, **extra)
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
            if clock is not None:
                # This can be an earlier serial than the one whose deadline was missed.
                extra["worker_phase"] = worker_phase(tick, clock["samples"][row["serial"] - 1])
            return dict(position="within_request", serials=[row["serial"]], declaration_phase=phase, **extra)
    return dict(position="outside_requests", serials=[], declaration_phase=None, **extra)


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


def dispatch_timing(calls, rows, slots, epoch, hz, clock=None):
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
        prior = at_tick(target, requests, clock)
        requests.append((begin, end, row))
        waits.append((target, begin, i + 1))
        cutoff = None
        if end >= deadline:
            cutoff = at_tick(deadline, requests, clock)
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
