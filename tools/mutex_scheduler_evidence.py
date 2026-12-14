"""Intersect recorded Waiting-to-Ready transitions and bind them to cooperative mutex calls."""

from mutex_wait_evidence import tick
from owned_module_benchmark import check


def generation(lifetimes, pid, tid, first, last, logger):
    """Adjacent boundaries for this numeric TID prevent reuse from bridging an interval."""
    rows = [r for r in lifetimes if r["payload_tid"] == tid]
    before = next((r for r in reversed(rows) if r["record_ordinal"] < first["record_ordinal"]), None)
    after = next((r for r in rows if r["record_ordinal"] > first["record_ordinal"]), None)
    if (
        before
        and after
        and before["opcode"] in (1, 3)
        and after["opcode"] in (2, 4)
        and before["payload_pid"] == after["payload_pid"] == pid
        and before["logger_id"] == after["logger_id"] == logger
        and last["record_ordinal"] < after["record_ordinal"]
        and tick(before["raw_timestamp"])
        < tick(first["raw_timestamp"])
        < tick(last["raw_timestamp"])
        < tick(after["raw_timestamp"])
    ):
        return [before["record_ordinal"], after["record_ordinal"]]
    return None


def scheduler_spans(page, roots, spans, omitted, *, dispatch=False, episodes=None):
    life, source = page["wait_lifetimes"], page["interval_source"]
    pid, tid = roots
    check(
        (life["selected_pid"], life["selected_tid"], source["thread_filter"]) == (pid, tid, tid),
        "ETL page selected different participants",
    )
    bounds = life["boundaries"]
    check(
        len(bounds) <= 128 and all(a["record_ordinal"] < b["record_ordinal"] for a, b in zip(bounds, bounds[1:])),
        "unordered lifetime records",
    )
    gaps = []
    h = page["log_header"]
    if (
        page["status"] != "read"
        or page["buffer_comparison"] != "matched"
        or not 0 < page["buffers_processed"] == h["buffers_written"]
        or any((h["events_lost"], h["buffers_lost"], page["loss_marker_records"], page["unsupported_switch_records"]))
    ):
        gaps.append("etl_coverage_unqualified")
    if (
        page["clock"]["raw_type"] != 1
        or page["clock"]["kind"] != "qpc"
        or page["clock"]["header_perf_frequency"] != source["ticks_per_second"]
    ):
        gaps.append("etl_qpc_unqualified")
    if (
        source["cpu_scope"] != "comparable"
        or source["unknown_switch_tid"]
        or source["scheduler_clock_reversed"]
        or source["cpus_with_clock_conflict"]
        or source["cpus_with_tid_conflict"]
    ):
        gaps.append("scheduler_history_unqualified")
    if (
        life["omitted_boundaries"]
        or life["unsupported_thread_boundaries"]
        or source["unsupported_thread_boundaries"]
        or life["unassigned_ready_records"]
        or source["unsupported_ready_records"]
    ):
        gaps.append("thread_or_ready_coverage_unqualified")
    thread = [r for r in bounds if r["payload_tid"] == tid]
    if not any(
        a["opcode"] in (1, 3)
        and b["opcode"] in (2, 4)
        and a["payload_pid"] == b["payload_pid"] == pid
        and a["logger_id"] == b["logger_id"]
        and tick(a["raw_timestamp"]) < tick(b["raw_timestamp"])
        for a, b in zip(thread, thread[1:])
    ):
        gaps.append("selected_thread_lifetime_unavailable")
    if gaps:
        return gaps
    for row in page["switches"]:
        if row["new_thread_id"] != tid:
            continue
        off = row["off_cpu"]
        ready = off["readiness"]
        if off["relation"] != "off_cpu" or ready["relation"] != "waiting_ready_switch_in":
            omitted[off["relation"] if off["relation"] != "off_cpu" else ready["relation"]] += 1
            continue
        out, point = off["previous_thread_event"], ready["first_ready"]
        # A deferred ready can precede the final dispatchable event. The intervening state is ambiguous.
        if ready["ready_records"] != 1 or point["ready_flags"] not in (0, 1) or point["reserved_field"] != 0:
            omitted["multiple_or_unsupported_ready"] += 1
            continue
        a, b, c = (tick(r["raw_timestamp"]) for r in (out, point, row))
        logger = row["logger_id"]
        check(
            out["kind"] == "switch_out"
            and out["payload_tid"] == point["payload_tid"] == tid
            and out["old_state"] == 5
            and out["logger_id"] == point["logger_id"] == logger
            and out["cpu_field"] == point["cpu_field"] == row["cpu_field"]
            and out["record_ordinal"] < point["record_ordinal"] < row["record_ordinal"]
            and a < b < c
            and ready["dispatchable_records"] == 1
            and ready["last_ready"] is None
            and int(off["elapsed_ticks"]) == c - a
            and int(ready["switch_out_to_ready_ticks"]) == b - a
            and int(ready["ready_to_switch_in_ticks"]) == c - b,
            "inconsistent Waiting, ReadyThread or dispatch evidence",
        )
        pair = generation(bounds, pid, tid, out, row, logger)
        if not pair:
            omitted["thread_lifetime_unqualified"] += 1
            continue
        if episodes is not None:
            # A short Waiting period may still precede a long Ready period.
            # Keep the complete triple and its native page before trimming.
            incoming = {k: row[k] for k in ("record_ordinal", "raw_timestamp", "cpu", "cpu_field", "logger_id",
                                             "new_thread_id", "match_ordinal")}
            episodes.append(dict(thread_records=pair, page_after=page["after"], switch_out=out, ready_event=point,
                                 switch_in=incoming, waiting_span=len(spans) if a+1 < b-1 else None))
        if a + 1 < b - 1:
            spans.append(
                dict(
                    thread_records=pair,
                    switch_out=out["record_ordinal"],
                    ready=point["record_ordinal"],
                    switch_in=row["record_ordinal"],
                    logger=logger,
                    wait_reason=out["old_wait_reason"],
                    qpc=[str(a + 1), str(b - 1)],
                )
            )
            if dispatch:
                spans[-1]["dispatch_qpc"] = str(c)
    return []


def intersect(left, right):
    i = j = 0
    result = []
    while i < len(left) and j < len(right):
        a, b = left[i], right[j]
        x, y = map(tick, a["qpc"])
        u, v = map(tick, b["qpc"])
        start, end = max(x, u), min(y, v)
        if start < end and a["logger"] == b["logger"]:
            result.append(dict(span_indices=[i, j], qpc=[str(start), str(end)], lower_bound_ticks=str(end - start)))
        if y <= v:
            i += 1
        if v <= y:
            j += 1
    return result


def launch_binding(launch, actor, life):
    return bind_launch(launch, actor["root"]["pid"], actor["root"]["tid"],
                       actor["owner"]["acquired_qpc"], actor["last_qpc"], life)


def bind_launch(launch, pid, tid, started_by, last, life):
    """Require one recorded command launch and one thread covering the observed work."""
    if life["omitted_boundaries"] or life["unsupported_process_boundaries"]:
        return None
    proc = [r for r in life["boundaries"] if r["payload_tid"] is None]
    matches = [
        i for i, r in enumerate(proc) if r["opcode"] == 1 and r["command_utf16le_sha256"] == launch["command_utf16le_sha256"]
    ]
    if len(matches) != 1 or matches[0] + 1 == len(proc):
        return None
    start, stop = proc[matches[0] : matches[0] + 2]
    if (
        stop["opcode"] != 2
        or start["key_record"] is None
        or start["key_record"] != stop["key_record"]
        or start["logger_id"] != stop["logger_id"]
        or start["payload_pid"] != stop["payload_pid"]
        or start["payload_pid"] != pid
        or tick(start["raw_timestamp"]) >= tick(stop["raw_timestamp"])
    ):
        return None
    # delta = application QPC - ETL QPC. Allow the full uncertainty of both cross-process brackets.
    a, b = tick(start["raw_timestamp"]), tick(stop["raw_timestamp"])
    lo = max(tick(launch["before_qpc"]) - a, last - b) - 1
    hi = min(tick(started_by) - a, tick(launch["retired_by_qpc"]) - b) + 1
    thread = [r for r in life["boundaries"] if r["payload_tid"] == tid]
    candidates = []
    for opening, closing in zip(thread, thread[1:]):
        if (
            opening["opcode"] != 1
            or closing["opcode"] != 2
            or opening["logger_id"] != start["logger_id"]
            or closing["logger_id"] != start["logger_id"]
            or opening["payload_pid"] != start["payload_pid"]
            or closing["payload_pid"] != start["payload_pid"]
        ):
            continue
        x, y = tick(opening["raw_timestamp"]), tick(closing["raw_timestamp"])
        if not x < y or max(a, x) >= min(b, y):
            continue
        # A reused TID must also allow this very thread to cover every observed actor call.
        low = max(lo, tick(launch["before_qpc"]) - x - 1, last - y - 1)
        high = min(hi, tick(started_by) - x + 1, tick(launch["retired_by_qpc"]) - y + 1)
        if low <= high:
            candidates.append(
                dict(
                    process_records=[start["record_ordinal"], stop["record_ordinal"]],
                    logger=start["logger_id"],
                    thread_records=[opening["record_ordinal"], closing["record_ordinal"]],
                    offset_ticks=[str(low), str(high)],
                )
            )
    return candidates[0] if len(candidates) == 1 else None


def join_calls(app, measurements, common, hz):
    result = dict(status="partial", gaps=[], process_bindings=[], offset_ticks=None, overlaps=[])
    if app.get("actor_launches") is None:
        result["gaps"].append("actor_launch_witnesses_unavailable")
        return result
    if app["boot_id"] is None or app["qpc_hz"] != hz or any(g != "participant_incomplete" for g in app["scope_gaps"]):
        result["gaps"].append("application_clock_or_sources_unqualified")
        return result
    if not all(view["log_mode"] & 0x02000001 == 0x02000001 and not view["log_mode"] & 0x0001000E for view in measurements):
        result["gaps"].append("original_system_logger_unconfirmed")
        return result
    for actor, launch, view in zip(app["actors"], app["actor_launches"], measurements):
        binding = launch_binding(launch, actor, view["lifetimes"])
        result["process_bindings"].append(binding)
    bindings = result["process_bindings"]
    if not all(bindings):
        result["gaps"].append("etl_process_launch_unconfirmed")
        return result
    delta = [max(int(b["offset_ticks"][0]) for b in bindings), min(int(b["offset_ticks"][1]) for b in bindings)]
    if delta[0] > delta[1] or bindings[0]["logger"] != bindings[1]["logger"]:
        result["gaps"].append("incompatible_process_clocks_or_loggers")
        return result
    result.update(status="evaluated", offset_ticks=list(map(str, delta)))
    if app["scope_gaps"]:
        result.update(status="partial", gaps=list(app["scope_gaps"]))
    for pair in common:
        epochs = [view["spans"][idx] for view, idx in zip(measurements, pair["span_indices"])]
        if not all(
            b["process_records"][0] < s["switch_out"] < s["switch_in"] < b["process_records"][1]
            and s["logger"] == b["logger"]
            and s["thread_records"] == b["thread_records"]
            for s, b in zip(epochs, bindings)
        ):
            continue
        for calls in app["intersections"]:
            lo = max(tick(calls["qpc"][0]), tick(pair["qpc"][0]) + delta[1])
            hi = min(tick(calls["qpc"][1]), tick(pair["qpc"][1]) + delta[0])
            if lo >= hi:
                continue
            witnesses = []
            for epoch, actor, attempt in zip(epochs, app["actors"], calls["attempts"]):
                call = actor["waits"][attempt - 1]
                x, y = map(tick, epoch["qpc"])
                witnesses.append(
                    [
                        w["name_comparison"]
                        for w in call["sightings"]
                        if x + delta[1] <= tick(w["query_qpc"][0]) <= tick(w["query_qpc"][1]) <= y + delta[0]
                    ]
                )
            result["overlaps"].append(
                dict(
                    span_indices=pair["span_indices"],
                    attempts=calls["attempts"],
                    qpc=[str(lo), str(hi)],
                    lower_bound_ticks=str(hi - lo),
                    wct_names=witnesses,
                    both_mutex_waits_witnessed_in_scheduler_spans=all(witnesses),
                )
            )
    return result
