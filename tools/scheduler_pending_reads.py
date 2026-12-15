"""Link one controlled pending READ run to recorded Windows scheduling episodes."""

from pathlib import Path
import runpy

from mutex_scheduler_evidence import bind_launch
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, fields, sha, uint
from saved_etl_comparison import digest
from scheduler_phases import times


BATCHES = (("first", "pending", "retired"), ("drain-first", "drain-pending", "drained"))


def load(path, pin, acquire):
    """Read only the fixed siblings under the same leases as the launch and ETL."""
    from pending_page_audit import headers
    source, raw = acquire(path, pin, 4096)
    launch = decode(raw)
    fields(launch, "schema command_utf16le_sha256 trace_launch_child trace_launch_created before_qpc "
           "trace_launch_ready_qpc trace_launch_close_qpc retired_by_qpc trace_launch_callers", "issuer launch")
    check(launch["schema"] == "kn.pending_io_launch.v1" and sha(raw) == digest(pin.lower()), "invalid issuer launch")
    digest(launch["command_utf16le_sha256"])
    pins = launch["trace_launch_callers"]
    check(type(pins) is list and len(pins) == 2, "expected two caller pins")
    child = launch["trace_launch_child"]
    fields(child, "pid tids", "issuer child")
    check(type(child["tids"]) is list and len(child["tids"]) == 2, "expected two issuer threads")
    roots = [(uint(child["pid"]), uint(t)) for t in child["tids"]]
    before, admitted, closing, retired = [tick(launch[key]) for key in
        ("before_qpc", "trace_launch_ready_qpc", "trace_launch_close_qpc", "retired_by_qpc")]
    check(before <= admitted < closing <= retired, "reversed issuer lifetime")

    replay = runpy.run_path(str(Path(__file__).with_name("replay-pending-io-trace.py")))
    history, batches = [], []
    previous = admitted
    common_clock = None
    for index, names in enumerate(BATCHES):
        caller = source.parent / (names[-1] + ".kniocaller")
        _, raw = acquire(caller, digest(pins[index]), replay["MAX_WAIT_BYTES"])
        record = decode(raw)
        check(type(record) is dict and record.get("schema") in ("kn.pending_io_callers.v3", "kn.pending_io_callers.v4"),
              "issuer launch requires worker samples")
        pages = record["trace_caller_pages"]
        check(type(pages) is list and len(pages) == 3, "expected three page pins")
        limit = replay["MAX_PAGES"] * replay["PAGE_BYTES"]
        cuts = [(acquire(source.parent / (name + ".kniotrace"), digest(p), limit)[1], p)
                for name, p in zip(names, pages)]
        batch = replay["replay_callers"](cuts, raw, pins[index])
        capture = record["trace_wait_capture"]
        check((record["trace_caller_cancel"] is None) == bool(index)
              and record["trace_caller_child"] == child and capture["trace_process_created"] == launch["trace_launch_created"],
              "wrong issuer or batch")
        evidence = batch["trace_wait_evidence"]
        check(not evidence["trace_wait_clock_issue"] and evidence["trace_qualified_holds"] == 3
              and evidence["trace_shared_hold_samples"] == 2 and evidence["trace_qualified_controls"] == 3,
              "incomplete issuer samples or conflicting clocks")
        hz = batch["qpc_frequency"]
        rows = batch["trace_read_timing"]["trace_timed_reads"]
        window = replay["check_clock_envelopes"](record, rows, hz)
        _, limits, _ = replay["schedule_window"](record, batch["requests"][-2:], hz, window)
        if batches:
            prior = batches[0]["trace_caller_record"]
            check(prior["schema"] == record["schema"], "inconsistent READ event capture")
            if "trace_event_cut" in record:
                def roster(item):
                    return [s["trace_event_key"] for s in item["trace_event_cut"]["trace_event_samples"]]

                check(roster(prior) == roster(record), "issuer completion events changed")
            first = prior["trace_wait_capture"]
            check(first["trace_worker_bindings"] == capture["trace_worker_bindings"], "issuer generation changed")
            last_ms = first["trace_worker_samples"][-1]["trace_native_sample"]["end_tick_ms"]
            next_ms = capture["trace_worker_samples"][0]["trace_native_sample"]["start_tick_ms"]
            check(prior["trace_caller_clock"][-1] <= record["trace_caller_clock"][0] and int(last_ms) <= int(next_ms),
                  "issuer observations reordered")
        common_clock = limits if common_clock is None else intersection(common_clock, limits)
        check(common_clock[0] <= common_clock[1], "incompatible issuer clock offsets")
        sent = record["trace_control_clock"]["trace_send_qpc"][0]
        end = capture["trace_worker_samples"][-1]["trace_sample_qpc"][1]
        check(previous <= sent < end <= closing, "batch outside launch or reordered")
        previous = end
        history.extend(cuts)
        batches.append(batch)
    # Replay the shared prefix too. Two internally consistent batches can belong to different connections.
    union = replay["replay_history"](history)
    return dict(launch=launch, roots=roots, batches=batches, launch_sha256=pin.lower(),
                capture_epoch=union["capture_epoch"], hz=union["qpc_frequency"],
                page_headers=[headers(raw) for raw, _ in history],
                page_count=sum(len(raw) // replay["PAGE_BYTES"] for raw, _ in history),
                wire_version=union.get("trace_wire_version", replay["VERSION"]))


def intersection(left, right):
    return max(left[0], right[0]), min(left[1], right[1])


def overlap_bounds(app, etl, delta):
    """Extrema of half-open overlap for one unknown integer ETL-to-application translation."""
    a, b = app
    x, y = etl
    lo, hi = delta
    # Both ends move together. The two alignments bound the plateau of maximum overlap.
    candidates = (lo, hi, a - x, b - y)
    durations = [max(0, min(b, y + d) - max(a, x + d)) for d in candidates if lo <= d <= hi]
    return [str(min(durations)), str(max(durations))]


def episode_match(view, generation, delta, record, link, span):
    if link["trace_observed_state"] != 5:
        return None, "sample_not_waiting"
    phase = link["trace_sample_api"]
    if phase not in ("read_file", "get_overlapped_result"):
        return None, "sample_outside_single_read_api"
    call = record["trace_read_api"]["trace_submit_qpc" if phase == "read_file" else "trace_result_qpc"]
    return match_call(view, generation, delta, span, link["trace_wait_reason"], call)


def match_call(view, generation, delta, span, reason, call):
    """Match a qualified Waiting sample and its enclosing API over the entire clock range."""
    lo, hi = delta
    start, stop = generation["process_records"]
    for index, episode in enumerate(view["episodes"]):
        a, b, c = times(episode)
        if not a + hi < span[0] <= span[1] < b + lo:
            continue
        # The reader already checked ordered, non-overlapping episodes and a single dispatchable Ready.
        out, ready, incoming = [episode[key] for key in ("switch_out", "ready_event", "switch_in")]
        if (episode["thread_records"] != generation["thread_records"] or out["logger_id"] != generation["logger"]
                or not start < out["record_ordinal"] < incoming["record_ordinal"] < stop):
            return None, "episode_generation_mismatch"
        if episode.get("sdk_status", "matched") != "matched":
            return None, "episode_sdk_unconfirmed"
        if reason != out["old_wait_reason"]:
            return None, "sample_reason_mismatch"
        # The caller itself took these QPC marks. It cannot have returned to user code
        # while still off CPU, even if a sample agrees with the middle of that episode.
        if not call[0] <= a + lo < c + hi <= call[1]:
            return None, "episode_outside_call_brackets"
        return dict(episode_index=index, scheduler_records=[r["record_ordinal"] for r in (out, ready, incoming)],
                    call_qpc=call, waiting_qpc=[str(a), str(b)], ready_qpc=[str(b), str(c)],
                    waiting_ticks=str(b - a), ready_ticks=str(c - b)), None
    return None, "sample_waiting_interval_unconfirmed"


def compare_batch(batch, views, bindings, delta):
    record = batch["trace_caller_record"]
    samples = record["trace_wait_capture"]["trace_worker_samples"]
    evidence = batch["trace_wait_evidence"]
    reads, app, waits = [], [], []
    for slot, view in enumerate(views):
        request = batch["trace_caller_bindings"][slot]
        reply = record["trace_caller_replies"][request["trace_caller_reply_index"]]
        timed = batch["trace_read_timing"]["trace_timed_reads"][slot]
        hold = timed["trace_latency"]["trace_pending_span"]
        # Only the two queries made while both requests were held are candidates.
        link = evidence["trace_sample_links"][2 + slot]
        span = samples[2 + slot]["trace_sample_qpc"]
        match, gap = episode_match(view, bindings[slot], delta, reply, link, span)
        if match:
            interval = intersection(hold, match["call_qpc"])
            waiting, ready = [tuple(map(int, match[key])) for key in ("waiting_qpc", "ready_qpc")]
            app.append(interval)
            waits.append(waiting)
            match.update(held_api_qpc=interval, held_waiting_ticks=overlap_bounds(interval, waiting, delta),
                         held_ready_ticks=overlap_bounds(interval, ready, delta))
        reads.append(dict(sample=link, trace_sample_qpc=span, trace_pending_span=hold,
                          trace_caller_pending_sequence=request["trace_caller_pending_sequence"],
                          trace_disposition_sequence=timed["trace_disposition_sequence"], episode=match, gap=gap))
    simultaneous = None
    if len(waits) == 2:
        simultaneous = overlap_bounds(intersection(*app), intersection(*waits), delta)
    return dict(trace_caller_record_sha256=batch["trace_caller_record_sha256"], trace_caller_pages=record["trace_caller_pages"],
                reads=reads, shared_held_waiting_ticks=simultaneous)


def bind_issuers(report, launch, roots, hz, result):
    """Bind both worker generations with a single ETL-to-application translation."""
    views = report["actors"]
    result["gaps"] = sorted(set(report["scheduler_phases"]["scope_gaps"]) | set(report["scope_gaps"]))
    if result["gaps"]:
        return None
    check([(v["pid"], v["tid"]) for v in views] == roots, "different issuer selection")
    if tick(report["qpc_hz"]) != hz:
        result["gaps"].append("issuer_frequency_mismatch")
        return None
    if not all(v["log_mode"] & 0x02000001 == 0x02000001 and not v["log_mode"] & 0x0001000E for v in views):
        result["gaps"].append("original_system_logger_unconfirmed")
        return None
    bindings = result["process_bindings"]
    for view in views:
        bindings.append(bind_launch(launch, view["pid"], view["tid"], launch["trace_launch_ready_qpc"],
                                    tick(launch["trace_launch_close_qpc"]), view["lifetimes"]))
    if not all(bindings):
        result["gaps"].append("issuer_launch_or_thread_unconfirmed")
        return None
    left, right = bindings

    def process_rows(view):
        return [row for row in view["lifetimes"]["boundaries"] if row["payload_tid"] is None]

    if (process_rows(views[0]) != process_rows(views[1])
            or left["process_records"] != right["process_records"] or left["logger"] != right["logger"]
            or any(not b["process_records"][0] < b["thread_records"][0] < b["thread_records"][1]
                   < b["process_records"][1] for b in bindings)):
        result["gaps"].append("inconsistent_issuer_lifetime")
        return None
    delta = intersection(*[tuple(map(int, b["offset_ticks"])) for b in bindings])
    if delta[0] > delta[1]:
        result["gaps"].append("issuer_clock_conflict")
        return None
    result["offset_ticks"] = list(map(str, delta))
    return delta


def measure(report, inputs, *, clock=None):
    launch = inputs["launch"]
    views = report["actors"]
    result = dict(status="partial", trace_launch_sha256=inputs["launch_sha256"], capture_epoch=inputs["capture_epoch"],
                  trace_launch_callers=launch["trace_launch_callers"], gaps=[], process_bindings=[],
                  offset_ticks=None, batches=None, wait_cause_established=False)
    delta = bind_issuers(report, launch, inputs["roots"], inputs["hz"], result)
    if clock is not None:
        from pipe_scheduler_clock import align
        (note, pin), source, reader = clock
        result.update(trace_read_clock=None, trace_read_clock_sha256=pin)
        if delta is not None:
            delta = align(result, delta, note, source, reader)
    if delta is None:
        return result
    bindings = result["process_bindings"]
    batches = [compare_batch(batch, views, bindings, delta) for batch in inputs["batches"]]
    result["batches"] = batches
    result["gaps"] = sorted({r["gap"] for b in batches for r in b["reads"] if r["gap"]})
    if not result["gaps"]:
        result["status"] = "evaluated"
    return result


def counts(result):
    batches = result["batches"]
    return dict(matched_read_episodes=sum(r["episode"] is not None for b in batches for r in b["reads"]) if batches else None,
                measured_read_pairs=sum(b["shared_held_waiting_ticks"] is not None for b in batches) if batches else None)


def queue_intervals(graph, matched, offsets):
    """Use the observed queue interval on wire v3 and bound an unobserved dequeue on older wires."""
    path = graph["trace_queue_path"]
    known = path.get("trace_queue_span", path["trace_fifo_qpc"])
    possible = [known[0], graph["reads"][1]["trace_queue_end_bounds"][1]]
    episodes = [r["episode"] for r in matched["reads"]] if matched else [None, None]
    first, second = episodes

    def bounds(interval):
        if not interval:
            return None
        # Increasing the dequeue time never reduces overlap. The lower
        # bound uses the earliest dequeue, the upper uses the latest.
        return [overlap_bounds(known, interval, offsets)[0], overlap_bounds(possible, interval, offsets)[1]]

    def span(item, key):
        return list(map(int, item[key])) if item else None

    waiting = span(second, "waiting_qpc")
    ready = span(second, "ready_qpc")
    # Waiting and Ready share a boundary, but their separate maxima
    # can require different offsets. Bound their union in one pass.
    off_cpu = [waiting[0], ready[1]] if second else None
    both = intersection(span(first, "waiting_qpc"), waiting) if first and second else None
    # Intersect on the ETL clock before translating. The two workers
    # cannot choose independent translations to increase their overlap.
    chain = path["trace_chain_qpc"]
    common = overlap_bounds(chain, both, offsets) if both and chain is not None else None
    return dict(scheduler_records=[e["scheduler_records"] if e else None for e in episodes],
                trace_queue_waiting_ticks=bounds(waiting), trace_queue_ready_ticks=bounds(ready),
                trace_queue_off_cpu_ticks=bounds(off_cpu), trace_queue_joint_ticks=bounds(both),
                trace_chain_waiting_ticks=common)


def signal_timing(read, episode, offsets):
    """Bound scheduler marks relative to an unknown instant within the notification call."""
    signal = read["trace_first_signal"]
    if not signal:
        return None
    item = dict(request=read["request"], trace_signal_sequences=signal["trace_signal_sequences"],
                trace_signal_span=signal["trace_signal_span"], trace_signal_vs_episode=None,
                trace_ready_minus_signal_ticks=None, trace_dispatch_minus_signal_ticks=None)
    if episode is None:
        return item
    begin, end = signal["trace_signal_span"]
    lo, hi = offsets
    out, ready = map(int, episode["waiting_qpc"])
    incoming = int(episode["ready_qpc"][1])

    def delta(tick):
        return [str(tick + lo - end), str(tick + hi - begin)]

    if end < out + lo:
        relation = "before_switch_out"
    elif begin > incoming + hi:
        relation = "after_switch_in"
    elif out + hi < begin and end < ready + lo:
        relation = "inside_waiting"
    elif ready + hi < begin and end < incoming + lo:
        relation = "inside_ready"
    else:
        relation = "overlaps_or_ties"
    item.update(trace_signal_vs_episode=relation, trace_ready_minus_signal_ticks=delta(ready),
                trace_dispatch_minus_signal_ticks=delta(incoming))
    return item


def queue_graphs(inputs, comparison):
    import pending_read_graph

    batches = []
    gaps = set(comparison["gaps"])
    for index, batch in enumerate(inputs["batches"]):
        graph = pending_read_graph.build(batch)
        gaps.update(graph["scope_gaps"])
        matched = comparison["batches"][index] if comparison["batches"] else None
        offsets = tuple(map(int, comparison["offset_ticks"])) if matched else None
        item = dict(graph=graph, graph_sha256=pending_read_graph.digest(graph),
                    **queue_intervals(graph, matched, offsets))
        if "trace_first_signal" in graph["reads"][0]:
            item["trace_signal_timing"] = [
                signal_timing(read, matched["reads"][slot]["episode"] if matched else None, offsets)
                for slot, read in enumerate(graph["reads"])]
        batches.append(item)
    return dict(status="partial" if gaps else "evaluated", gaps=sorted(gaps),
                offset_ticks=comparison["offset_ticks"], batches=batches, wait_cause_established=False)


def queue_counts(result):
    batches = result["batches"]
    counts = dict(trace_fifo_pairs=sum(b["graph"]["trace_queue_path"]["trace_queue_ticks"][0] > 0 for b in batches),
                  trace_queue_comparisons=(sum(b["trace_queue_joint_ticks"] is not None for b in batches)
                                           if result["offset_ticks"] is not None else None))
    if batches and "trace_signal_timing" in batches[0]:
        signals = [s for batch in batches for s in batch["trace_signal_timing"] if s is not None]
        counts.update(trace_signal_calls=len(signals),
                      trace_signal_comparisons=(sum(s["trace_signal_vs_episode"] is not None for s in signals)
                                                if result["offset_ticks"] is not None else None))
    return counts


def completion_events(inputs, comparison):
    """Compare a bounded state change with Ready, retaining unmatched application observations."""
    batches = []
    gaps = set(comparison["gaps"])
    for i, batch in enumerate(inputs["batches"]):
        local = batch["trace_event_evidence"]
        gaps.update(local["gaps"])
        rows = []
        for slot, event in enumerate(local["reads"]):
            item = dict(event, scheduler_records=None, trace_ready_minus_event_ticks=None)
            matched = comparison["batches"]
            episode = matched[i]["reads"][slot]["episode"] if matched else None
            change = event["trace_event_change_qpc"]
            if episode and change:
                lo, hi = map(int, comparison["offset_ticks"])
                ready = int(episode["ready_qpc"][0])
                item.update(scheduler_records=episode["scheduler_records"],
                            trace_ready_minus_event_ticks=[str(ready + lo - change[1]), str(ready + hi - change[0])])
            rows.append(item)
        batches.append(dict(trace_caller_record_sha256=batch["trace_caller_record_sha256"], reads=rows))
    return dict(status="partial" if gaps else "evaluated", gaps=sorted(gaps), batches=batches,
                offset_ticks=comparison["offset_ticks"], wait_cause_established=False)


def event_counts(result):
    events = [r for b in result["batches"] for r in b["reads"]]
    return dict(trace_event_changes=sum(r["trace_event_change_qpc"] is not None for r in events),
                trace_event_comparisons=(sum(r["scheduler_records"] is not None for r in events)
                                         if result["offset_ticks"] is not None else None))
