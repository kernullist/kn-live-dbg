"""Match auxiliary pipe waits with the recorded issuer and observer generations."""

from mutex_wait_evidence import tick
from owned_module_benchmark import check
from scheduler_pending_reads import match_call
from scheduler_phases import validate


def lifetime(messages):
    """The child creates a thread on the first command and joins it before the last reply."""
    first, _, last = messages
    data = last["trace_watch_value"]
    return [[first["trace_watch_exchange"][0], data["trace_watch_steps"][0]["trace_watch_cut"]["trace_event_cut_qpc"][0]],
            [data["trace_watch_final"]["trace_event_cut_qpc"][1], last["trace_sample_qpc"][1]]]


def bind(view, issuer, owner, brackets, offsets):
    if view["gaps"]:
        return None, "observer_schedule_unavailable"
    if view["qpc_hz"] != issuer["qpc_hz"] or view["log_mode"] != issuer["log_mode"]:
        return None, "observer_source_mismatch"
    life = view["lifetimes"]
    if life["omitted_boundaries"] or life["unsupported_process_boundaries"] or life["unsupported_thread_boundaries"]:
        return None, "observer_lifetime_incomplete"

    def processes(actor):
        return [row for row in actor["lifetimes"]["boundaries"] if row["payload_tid"] is None]

    # Both issuer views have already agreed on these rows, including the launch command and process key.
    if processes(view) != processes(issuer):
        return None, "observer_process_mismatch"
    begin, end = owner["process_records"]
    stamps = {r["record_ordinal"]: tick(r["raw_timestamp"]) for r in processes(view)}
    thread = [r for r in life["boundaries"] if r["payload_tid"] == view["tid"]]
    lo, hi = offsets
    choices = []
    for start, stop in zip(thread, thread[1:]):
        if ((start["opcode"], stop["opcode"]) != (1, 2)
                or any(r["payload_pid"] != view["pid"] or r["logger_id"] != owner["logger"] for r in (start, stop))):
            continue
        x, y = start["record_ordinal"], stop["record_ordinal"]
        a, b = tick(start["raw_timestamp"]), tick(stop["raw_timestamp"])
        if not (begin < x < y < end and stamps[begin] < a < b < stamps[end]):
            continue
        # Do not select an offset to make a reused TID fit. Even the least
        # favorable ends of the common clock range must fit both brackets.
        if all(left <= t + lo - 1 and t + hi + 1 <= right
               for t, (left, right) in zip((a, b), brackets, strict=True)):
            choices.append(dict(process_records=[begin, end], thread_records=[x, y], logger=owner["logger"]))
    return (choices[0], None) if len(choices) == 1 else (None, "observer_generation_unconfirmed")


def compare_wait(row, message, view, binding, offsets, failure, issuers):
    index = row["trace_watch_step"]
    # The first wait can be satisfied by either event. For the second,
    # one event is already set, so only the surviving READ remains.
    slot = row["trace_caller_slot"]
    selected = 2 + 2*index + slot
    needed = [selected] if index else [2, 3]
    span = message["trace_sample_qpc"]
    values = dict(trace_watch_step=index, trace_caller_slot=slot, trace_sample_qpc=span,
                  trace_watch_issuer_samples=needed, episode=None, gap=failure,
                  trace_watch_ready_delta_ticks=None, trace_watch_dispatch_delta_ticks=None,
                  trace_watch_shared_qpc=None, trace_watch_shared_ticks=None)
    if failure:
        return values
    if not row["trace_watch_verified"]:
        values["gap"] = "observer_event_unconfirmed"
    elif row["trace_observed_state"] != 5:
        values["gap"] = "observer_not_waiting"
    elif not row["trace_watch_sample_inside"]:
        values["gap"] = "observer_sample_outside_call"
    else:
        reason = message["trace_native_sample"]["thread_row"]["raw_wait_reason"]
        values["episode"], values["gap"] = match_call(view, binding, offsets, span, reason, row["trace_watch_qpc"])
    observed = values["episode"]
    if not observed:
        return values

    other = issuers.get(selected)
    if other:
        for i, field in enumerate(("trace_watch_ready_delta_ticks", "trace_watch_dispatch_delta_ticks")):
            values[field] = str(int(observed["ready_qpc"][i]) - int(other["ready_qpc"][i]))
    if not all(issuers.get(k) for k in needed):
        values["gap"] = "issuer_wait_unconfirmed"
        return values

    # All timestamps use one original ETL clock. Trim a tick at each
    # endpoint, intersect once, and exclude every Ready-to-running delay.
    waits = [observed["waiting_qpc"], *(issuers[k]["waiting_qpc"] for k in needed)]
    lower = max(int(a) for a, _ in waits) + 1
    upper = min(int(b) for _, b in waits) - 1
    values["trace_watch_shared_ticks"] = str(max(0, upper - lower))
    if lower < upper:
        values["trace_watch_shared_qpc"] = [str(lower), str(upper)]
    return values


def measure(report, control, select, corroborate=None):
    comparison = report["pipe_read_comparison"]
    views, rounds, gaps = [], [], set()
    result = dict(status="partial", trace_watch_views=views, trace_watch_rounds=None,
                  sdk_queries=[], gaps=[], wait_cause_established=False)
    if comparison["offset_ticks"] is None:
        result["gaps"] = ["observer_clock_unconfirmed"]
        return result
    offsets = tuple(map(int, comparison["offset_ticks"]))
    owner = comparison["process_bindings"][0]
    records = control["launch"]["trace_pipe_rounds"]
    # A numeric TID can recur across rounds. Reuse the complete view,
    # then qualify the generation for each round separately.
    ids = {}
    for record in records:
        handle = record["trace_pipe_observer"][0]["trace_worker_handle"]
        root = handle["owner_pid"], handle["thread_id"]
        if root not in ids:
            view = select(root)
            check(root == (view["pid"], view["tid"]), "different pipe observer selection")
            if not view["gaps"]:
                validate(view)
            ids[root] = len(views)
            views.append(view)
    if corroborate:
        corroborate([v for v in views if not v["gaps"]], result["sdk_queries"], gaps)

    for record, local, interval in zip(records, control["report"]["trace_pipe_results"],
                                       comparison["trace_pipe_intervals"], strict=True):
        messages = record["trace_pipe_observer"]
        worker = messages[0]["trace_watch_worker"]
        index = ids[worker["pid"], worker["tid"]]
        view = views[index]
        brackets = lifetime(messages)
        binding, failure = bind(view, report["actors"][0], owner, brackets, offsets)
        if "observer_exit_unconfirmed" in local["gaps"]:
            binding, failure = None, "observer_exit_unconfirmed"
        issuers = {m["trace_sample_index"]: m["episode"] for m in interval["trace_pipe_matches"]}
        samples = [compare_wait(row, msg, view, binding, offsets, failure, issuers)
                   for row, msg in zip(local["trace_pipe_waits"], messages[:2], strict=True)]
        gaps.update(s["gap"] for s in samples if s["gap"])
        rounds.append(dict(trace_pipe_cancelled=local["trace_pipe_cancelled"], trace_watch_worker=worker,
                           trace_watch_view=index, trace_watch_lifetime_qpc=brackets,
                           trace_watch_binding=binding, trace_watch_matches=samples))
    result.update(status="partial" if gaps else "evaluated", trace_watch_rounds=rounds, gaps=sorted(gaps))
    return result


def counts(result):
    rounds = result["trace_watch_rounds"]
    rows = [m for r in rounds or [] for m in r["trace_watch_matches"]]
    known = [int(m["trace_watch_shared_ticks"]) for m in rows if m["trace_watch_shared_ticks"] is not None]
    return dict(trace_watch_matched_waits=sum(r["episode"] is not None for r in rows) if rounds is not None else None,
                trace_watch_compared_waits=len(known) if rounds is not None else None,
                trace_watch_shared_waits=sum(t > 0 for t in known) if known else None,
                trace_watch_shared_total_ticks=str(sum(known)) if known else None)
