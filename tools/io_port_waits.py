"""Compare the issuing thread's observations with original completion-port dequeue calls."""
from owned_module_benchmark import check, decimal, fields, sha, uint


def flag_clock(flag):
    fields(flag, "start_tick_ms end_tick_ms status win32_error pending_flag_le", "thread I/O pending observation")
    start, end = decimal(flag["start_tick_ms"]), decimal(flag["end_tick_ms"])
    status = flag["status"]
    check(start <= end and status in ("read", "query_failed", "api_unavailable", "access_unavailable"),
          "invalid thread I/O flag observation")
    check(bool(uint(flag["win32_error"], 0xffffffff)) == (status != "read"), "inconsistent thread I/O flag error")
    value = flag["pending_flag_le"]
    if status == "read":
        check(type(value) is str and len(value) == 8 and bytes.fromhex(value).hex() == value,
              "invalid original pending BOOL")
    else:
        check(value is None, "pending flag reported without a successful call")
    return start, end


def sample_clock(sample, previous, start, end, live):
    first, last = sample["pending_before"], sample["pending_after"]
    if not live:
        check(first is None and last is None, "pending flags queried before binding a live thread")
        return end
    a, b = flag_clock(first)
    c, d = flag_clock(last)
    check(previous <= a <= b <= start <= end <= c <= d, "pending flags outside scheduler query order")
    return d


def validate_flag_source(samples):
    # API resolution and the retained handle's access are fixed before the first sample.
    outcomes = {(f["status"], f["win32_error"]) for sample in samples
                for f in (sample["pending_before"], sample["pending_after"]) if f is not None}
    unavailable = {o for o in outcomes if o[0] in ("api_unavailable", "access_unavailable")}
    check(not unavailable or len(outcomes) == 1, "pending flag source changed on one retained handle")
    check(all(status != "api_unavailable" or error == 127 for status, error in unavailable), "inconsistent missing pending API")


def journal_lines(raw, prefix):
    """Keep the byte extents of the original committed lines, including their actual terminators."""
    result, offset = [], 0
    for line, row in enumerate(prefix, 1):
        end = raw.index(b"\n", offset) + 1
        result.append(dict(line=line, kind=row["kind"], generation=row["generation"], byte_offset=offset,
                           byte_length=end-offset, line_sha256=sha(raw[offset:end])))
        offset = end
    return result


def dequeues(journal):
    if not journal:
        return []
    requests = {r["generation"]: r for r in journal["requests"]}
    members = {}
    for gen, request in requests.items():
        op = request["handle_observations"]
        lines = op["observation_lines"]
        pending = next((s["evidence_lines"][0] for s in op["states"] if s["state"] == "PendingObserved"), None)
        members[gen] = dict(generation=gen, admit_line=lines.get("admit"), association_line=lines.get("associate"),
                            submit_line=lines.get("submit"), pending_probe_line=pending)
    groups = []
    for call in journal["waits"]:
        selected = call["joined_generation"]
        request = requests.get(selected)
        selected_lines = request["handle_observations"]["observation_lines"] if request else {}
        outcome = request["correspondence"] if request else None
        port_matches = (journal["port_open"]["ok"] and call["port_handle"] == journal["port_open"]["port_handle"] and
                        journal["port_close_matches_open"] is not False)
        corroborated = (port_matches and request and outcome == "packet_and_result_agree" and
                        request["dequeue_line"] == call["evidence_line"] and request["cancellation_bound"] is not False)
        groups.append(dict(wait_line=call["evidence_line"], phase=call["phase"], phase_line=call["phase_line"],
                           port_open_line=call["port_open_line"], port_matches_open=port_matches,
                           start_tick_ms=str(call["start_tick"]), end_tick_ms=str(call["end_tick"]), timeout_ms=call["timeout_ms"],
                           members=[members[g] for g in call["outstanding_generations"]], dequeue_relation=call["relation"],
                           reported_generation=call["reported_generation"], joined_generation=selected,
                           result_correspondence=outcome, corroborated_return_generation=selected if corroborated else None,
                           packet_outcome=request["packet_outcome"] if request else None,
                           association_line=selected_lines.get("associate"), submit_line=selected_lines.get("submit"),
                           cancel_line=selected_lines.get("cancel"), result_line=selected_lines.get("result"),
                           inside_samples=[], waiting_samples=[], paired_flag_samples=[], waiting_with_pending_samples=[]))
    return groups


def flag_link(flag, calls, live):
    if flag is None or not live:
        return None
    lo, hi = int(flag["start_tick_ms"]), int(flag["end_tick_ms"])
    line = next((c["wait_line"] for c in calls if int(c["start_tick_ms"]) < lo and hi < int(c["end_tick_ms"])), None)
    raw = flag["pending_flag_le"]
    return dict(dequeue_line=line, pending=None if raw is None else bool(int.from_bytes(bytes.fromhex(raw), "little")))


def attach_flags(calls, samples, links, bound):
    by_line = {c["wait_line"]: c for c in calls}
    complete_flags = True
    for sample, link in zip(samples, links, strict=True):
        live = bound and sample["before"]["result"] == sample["after"]["result"] == 258
        first = flag_link(sample.get("pending_before"), calls, live)
        last = flag_link(sample.get("pending_after"), calls, live)
        link.update(before_io_flag=first, after_io_flag=last, pending_flag_pair=None)
        if not live:
            continue
        if not first or not last or first["pending"] is None or last["pending"] is None:
            complete_flags = False
            continue
        # Both flag queries and the state query must be strictly inside the same call.
        line = link["wait_line"]
        if line is None or first["dequeue_line"] != line or last["dequeue_line"] != line:
            continue
        before, after = first["pending"], last["pending"]
        if before == after:
            pair = "pending_at_both" if before else "clear_at_both"
        else:
            pair = "became_clear" if before else "became_pending"
        link["pending_flag_pair"] = pair
        by_line[line]["paired_flag_samples"].append(sample["slot"])
        if pair == "pending_at_both" and link["relation"] == "waiting_inside_call":
            by_line[line]["waiting_with_pending_samples"].append(sample["slot"])
    opportunities = paired = waiting_and_pending = waits_with_return = 0
    for call in calls:
        opportunity = int(call["end_tick_ms"]) - int(call["start_tick_ms"]) > 1
        call["has_interior_clock_tick"] = opportunity
        opportunities += opportunity
        paired += bool(call["paired_flag_samples"])
        waiting_and_pending += len(call["waiting_with_pending_samples"])
        call["waiting_then_returned_generation"] = call["corroborated_return_generation"] if call["waiting_samples"] else None
        waits_with_return += call["waiting_then_returned_generation"] is not None
    return complete_flags, dict(dequeues_with_interior_clock_tick=opportunities, dequeues_with_flag_pair=paired,
                                waiting_samples_with_both_flags_pending=waiting_and_pending,
                                waiting_dequeues_with_corroborated_return=waits_with_return)
