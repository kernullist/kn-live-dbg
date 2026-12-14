"""Compare READ layer observations, scheduler transitions and the two API return marks."""

from pathlib import Path
import runpy

from owned_module_benchmark import check


explanation = runpy.run_path(str(Path(__file__).with_name("replay-pending-io-trace.py")))["explanation"]
STATES = ("sampled_waiting", "sampled_ready", "outside_episode")


def extent(values):
    return [str(min(values)), str(max(values))]


def translated(episode):
    if episode is None:
        return None
    a, b = map(int, episode["waiting_qpc"])
    return a, b, int(episode["ready_qpc"][1])


def partition(interval, triple, offset):
    """Only account for the one corroborated scheduler episode. Other time is unclassified."""
    lo, hi = interval
    a, b, c = (min(hi, max(lo, mark + offset)) for mark in triple)
    return b - a, c - b, (a - lo) + (hi - c)


def summarize(terms, delta, *, status_difference=None):
    """Bound a duration or a signed difference using one translation for all components."""
    if any(triple is None for _, triple, _ in terms):
        return None
    lo, hi = delta
    boundaries = sorted({lo, hi} | {edge - point for span, triple, _ in terms
                                    for edge in span for point in triple if lo < edge - point < hi})
    names = list(STATES)
    if status_difference is not None:
        names.append("observed_status")

    def parts(offset):
        values = [0] * len(STATES)
        for span, triple, sign in terms:
            for i, ticks in enumerate(partition(span, triple, offset)):
                values[i] += sign * ticks
        if status_difference is not None:
            values.append(status_difference)
        return values

    # Between successive boundaries the terms are affine. A lead over the strongest
    # competitor can peak inside the segment where two competitor lines cross.
    points = set(boundaries)
    for left, right in zip(boundaries, boundaries[1:]):
        x, y = parts(left), parts(right)
        for i in range(len(names)):
            for j in range(i):
                start, stop = x[i] - x[j], y[i] - y[j]
                if start * stop < 0:
                    lower = left + (-start * (right - left)) // (stop - start)
                    points.update((lower, lower + 1))
    rows = [parts(t) for t in sorted(points)]
    total = sum(rows[0])
    check(all(sum(row) == total for row in rows), "return partition did not conserve time")
    quantities = {}
    for i, name in enumerate(names):
        margins = [row[i] - max(row[:i] + row[i + 1:]) for row in rows]
        verdict = "consistent" if min(margins) > 0 else "contradicted" if max(margins) < 0 else "unresolved"
        quantities[name] = dict(ticks=extent([row[i] for row in rows]), trace_lead_ticks=extent(margins),
                                trace_strictly_largest=verdict)
    return dict(trace_components=quantities, trace_accounted_ticks=str(total))


def landmark(event, triple, delta):
    """A positive difference places the transition strictly after the recorded layer event."""
    if event is None:
        return None
    ready = dispatch = None
    if triple:
        ready, dispatch = [extent([mark + d - event["qpc"] for d in delta]) for mark in triple[1:]]
    return dict(event=event, trace_ready_minus_event_ticks=ready, trace_dispatch_minus_event_ticks=dispatch)


def after(bounds):
    if bounds is not None:
        a, b = map(int, bounds)
        if a > 0 or b < 0:
            return a > 0
    return None


def alternatives(path, marks, binding):
    """Test precedence separately from agreement on a READ result."""
    def precedes(name):
        marker = marks[name]
        return after(marker["trace_ready_minus_event_ticks"]) if marker is not None else None

    def agrees(key):
        value = binding[key]["comparison"]
        return None if value == "unknown" else value == "agrees"

    incoming = marks["lower"]["trace_dispatch_minus_event_ticks"]
    dispatch_first = after([-int(t) for t in reversed(incoming)]) if incoming is not None else None
    prefix = path + "/trace_layer_marks/"
    return [
        explanation("sampled_ready_after_lower_decision", [
            ("decision_before_ready", prefix + "decision", precedes("decision"))],
            "The lower decision can precede completion by another layer.",
            "Compare the lower and upper result observations with the same ReadyThread record."),
        explanation("sampled_dispatch_before_lower_result", [
            ("lower_status_after_dispatch", prefix + "lower", dispatch_first)],
            "A sampled wait can end before a later wait for this request.",
            "Inspect subsequent waits through the API end mark on the same issuer."),
        explanation("sampled_ready_after_matching_layer_results", [
            ("lower_status_before_ready", prefix + "lower", precedes("lower")),
            ("upper_status_before_ready", prefix + "upper", precedes("upper")),
            ("lower_agrees_with_caller", path + "/binding/trace_caller_lower", agrees("trace_caller_lower")),
            ("upper_agrees_with_caller", path + "/binding/trace_caller_upper", agrees("trace_caller_upper"))],
            "Even an earlier matching status cannot identify the event that readied this thread.",
            "Check wait-object identity and the notifying operation for this request generation.")]


def read_path(index, slot, batch, matched, delta):
    record = batch["trace_caller_record"]
    binding = batch["trace_caller_bindings"][slot]
    reply = record["trace_caller_replies"][binding["trace_caller_reply_index"]]
    request = batch["requests"][-2 + slot]
    timed = batch["trace_read_timing"]["trace_timed_reads"][slot]
    events = {e["sequence"]: e for e in request["events"]}
    episode = matched["reads"][slot]["episode"] if matched else None
    triple = translated(episode)
    decision = events[timed["trace_disposition_sequence"]]
    lower = events[binding["trace_caller_lower"]["outcome_sequence"]]
    upper = events.get(binding["trace_caller_upper"]["outcome_sequence"])
    drain = next((e for e in events.values() if e["kind"] == "draining"), None)
    retained = events[binding["trace_caller_pending_sequence"]]
    marks = dict(pending=retained, decision=decision, lower=lower, upper=upper, draining=drain)
    marks = {name: landmark(event, triple, delta) for name, event in marks.items()}
    last = upper if upper is not None else lower
    start = last["qpc"]
    end = timed["trace_latency"]["trace_api_span"][1]
    check(request["request"] == binding["request"] == timed["request"] and reply["slot"] == slot
          and decision["qpc"] <= lower["qpc"] <= start <= end, "inconsistent read return path")
    path = f"/read_resumption/batches/{index}/reads/{slot}"
    sample = batch["trace_wait_evidence"]["trace_sample_links"][2 + slot]
    result = dict(binding=binding, reply=reply, trace_layer_marks=marks, trace_api_end_qpc=end,
                  trace_sample_api=sample["trace_sample_api"], trace_sample_index=sample["trace_sample_index"],
                  trace_last_status_layer=last["layer"], trace_status_to_return_ticks=str(end - start),
                  trace_post_status=summarize([((start, end), triple, 1)], delta),
                  scheduler_records=episode["scheduler_records"] if episode else None,
                  trace_alternatives=alternatives(path, marks, binding))
    return result, ((start, end), triple)


def return_gap(items, paths, delta):
    """Explain the signed contributions to the difference between the two API endpoints."""
    ends = [item[0][1] for item in items]
    gap = abs(ends[1] - ends[0])
    if not gap:
        return dict(trace_return_gap_ticks="0", trace_later_slot=None, trace_return_contributions=None,
                    trace_observed_status_shift_ticks=None, trace_post_status_shift_ticks=None,
                    trace_remaining_intervals=None)
    later = int(ends[1] > ends[0])
    (early, first), (late, second) = items[1 - later], items[later]
    terms = [(late, second, 1), (early, first, -1)]
    difference = late[0] - early[0]
    # These two shifts are on the fixture clock. A missing ETL must only withhold
    # the finer breakdown of time after the observations.
    elapsed_shift = (late[1] - late[0]) - (early[1] - early[0])
    check(difference + elapsed_shift == gap, "inconsistent return observations")
    contributions = summarize(terms, delta, status_difference=difference)
    if contributions is not None:
        check(int(contributions["trace_accounted_ticks"]) == gap, "return gap did not reconcile")

    # Once the first worker has returned, count the other worker's remaining wall time
    # once. A missing upper result is never turned into a zero-duration upper phase.
    marks = paths[later]["trace_layer_marks"]
    decision = marks["decision"]["event"]["qpc"]
    lower = marks["lower"]["event"]["qpc"]
    check(marks["pending"]["event"]["qpc"] <= early[1], "first return before the shared hold")
    cuts = [("lower_hold", decision), ("decision_to_lower_status", lower)]
    if marks["upper"] is not None:
        cuts.append(("lower_to_upper_status", late[0]))
    cuts.append(("after_last_observed_status", late[1]))
    cursor = early[1]
    intervals = []
    for stage, stop in cuts:
        end = max(cursor, stop)
        intervals.append(dict(stage=stage, qpc=[cursor, end], ticks=str(end - cursor),
                              trace_state_partition=summarize([((cursor, end), second, 1)], delta)))
        cursor = end
    check(cursor == late[1], "return stages did not cover the gap")
    return dict(trace_return_gap_ticks=str(gap), trace_later_slot=later, trace_return_contributions=contributions,
                trace_observed_status_shift_ticks=str(difference), trace_post_status_shift_ticks=str(elapsed_shift),
                trace_remaining_intervals=intervals)


def measure(inputs, comparison):
    batches = []
    delta = tuple(map(int, comparison["offset_ticks"])) if comparison["offset_ticks"] else None
    for i, batch in enumerate(inputs["batches"]):
        matched = comparison["batches"][i] if comparison["batches"] else None
        paths, items = zip(*(read_path(i, slot, batch, matched, delta) for slot in range(2)))
        check(paths[0]["trace_last_status_layer"] == paths[1]["trace_last_status_layer"],
              "different status layers in the same batch")
        batches.append(dict(trace_caller_record_sha256=batch["trace_caller_record_sha256"],
                            trace_caller_pages=batch["trace_caller_record"]["trace_caller_pages"],
                            reads=list(paths), **return_gap(items, paths, delta)))
    return dict(status=comparison["status"], gaps=comparison["gaps"], capture_epoch=inputs["capture_epoch"],
                qpc_hz=str(inputs["hz"]), offset_ticks=comparison["offset_ticks"], batches=batches,
                wait_cause_established=False, complete_thread_history_established=False)


def counts(result):
    if result["offset_ticks"] is None:
        return dict(trace_return_paths=None, trace_return_splits=None)
    return dict(trace_return_paths=sum(r["trace_post_status"] is not None for b in result["batches"] for r in b["reads"]),
                trace_return_splits=sum(b["trace_return_contributions"] is not None for b in result["batches"]))
