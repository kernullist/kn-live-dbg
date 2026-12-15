"""Validate the fixed two-round pipe control without inferring a filter or IRP lifetime."""

from pathlib import Path
import runpy

from io_port_waits import validate_flag_source
from mutex_wait_evidence import decode, tick
from owned_module_benchmark import check, fields, sha, uint
from saved_etl_comparison import digest

TRACE = runpy.run_path(str(Path(__file__).with_name("replay-pending-io-trace.py")))
LIMIT = 128 << 10
PHASES = ("first", "both", "separated", "final")


def pair(value):
    check(type(value) is list and len(value) == 2, "two pipe observations required")
    return value


def order(*marks):
    check(all(uint(t, (1 << 63) - 1) for t in marks) and TRACE["ordered_ticks"](marks), "pipe QPC order")


def event_state(item):
    if all(error in (0, 1656) for _, error in item["trace_event_matches"]):
        raw = item["trace_event_basic"]
        if raw and raw.startswith("00000000"):
            return raw.endswith("01000000")
    return None


def check_reply(reply, slot, cancelled, tid, hz, entry, sent, admitted, released, done, constrain):
    failed = slot == cancelled
    fields(reply, "kind slot started finished ok error bytes trace_read_api trace_event_reset trace_event_return"
           + ("" if failed else " data_matches"), "pipe reply")
    check(reply["kind"] == "io" and uint(reply["slot"]) == slot and reply["ok"] is (not failed)
          and uint(reply["error"]) == (995 if failed else 0) and uint(reply["bytes"]) == (0 if failed else 4096)
          and (failed or reply["data_matches"] is True), "unexpected pipe result")
    TRACE["check_read_api"](reply, tid)
    api = reply["trace_read_api"]
    check(api["trace_worker_hz"] == hz and api["trace_submit_error"] == 997, "unconfirmed pending submission")
    wait = api["trace_result_qpc"]
    fields(entry, "kind slot tid trace_pipe_ack_qpc", "pending acknowledgement")
    check(entry["kind"] == "pending" and uint(entry["slot"]) == slot and uint(entry["tid"]) == tid,
          "different pending call")
    reset, final = [reply[k]["trace_event_qpc"] for k in ("trace_event_reset", "trace_event_return")]
    probe = api["trace_event_probe"]
    # The command thread acknowledges the issuer's mark. The acknowledgement
    # alone does not establish when Windows put the worker into Waiting.
    check(uint(entry["trace_pipe_ack_qpc"]) == wait[0], "different result-call bracket")
    order(sent, *reset, *api["trace_submit_qpc"], *probe["trace_probe_qpc"], wait[0], admitted,
          released, wait[1], *final, done)
    order(reply["started"], reply["finished"])
    constrain(reply["started"], sent, reset[0])
    constrain(reply["finished"], final[1], done)
    return not api["trace_reset_error"] and probe["trace_probe_state"] == 258


def examine(launch, record, cancelled, previous, constrain):
    observer = launch["schema"] == "kn.pipe_read_control.v2"
    fields(record, "trace_send_qpc trace_pipe_pending trace_pipe_admitted_qpc trace_event_cut trace_pipe_cancel_qpc "
           "trace_caller_cancel trace_pipe_separated trace_pipe_write_qpc trace_pipe_written trace_pipe_done_qpc "
           "trace_caller_replies trace_wait_capture" + (" trace_pipe_observer" if observer else ""), "pipe round")
    child = launch["trace_launch_child"]
    sent, admitted, cancel, write, entries, replies = [pair(record[key]) for key in (
        "trace_send_qpc", "trace_pipe_admitted_qpc", "trace_pipe_cancel_qpc", "trace_pipe_write_qpc",
        "trace_pipe_pending", "trace_caller_replies")]
    done = record["trace_pipe_done_qpc"]
    check(uint(record["trace_pipe_written"]) == 4096, "pipe write length")
    ack = record["trace_caller_cancel"]
    fields(ack, "kind slot started finished ok error" + (" trace_pipe_action_qpc" if observer else ""), "pipe cancellation")
    check(ack["kind"] == "cancel" and uint(ack["slot"]) == cancelled and ack["ok"] is True
          and uint(ack["error"]) == 0, "pipe cancellation failed")
    order(ack["started"], ack["finished"])
    for name in ("started", "finished"):
        constrain(ack[name], *cancel)

    capture = record["trace_wait_capture"]
    samples = TRACE["worker_samples"](dict(record, trace_caller_child=child), phases=PHASES)
    check(capture["trace_process_created"] == launch["trace_launch_created"], "different issuer generation")
    slots = {cancelled: 0, 1 - cancelled: 1}
    cuts = [record["trace_event_cut"], record["trace_pipe_separated"]]
    for cut in cuts:
        TRACE["check_event_cut"](dict(record, trace_event_cut=cut), slots, event_round=cancelled + 1)
        begin, end = cut["trace_event_cut_qpc"]
        first, second = cut["trace_event_samples"]
        order(begin, *first["trace_event_qpc"], *second["trace_event_qpc"], end)
    spans = [s["trace_sample_qpc"] for s, _ in samples]
    order(previous, sent[0], admitted[0], *spans[0], *spans[1], sent[1], admitted[1], *spans[2], *spans[3],
          *cuts[0]["trace_event_cut_qpc"], *cancel, *spans[4], *spans[5],
          *cuts[1]["trace_event_cut_qpc"], *write, done, *spans[6], *spans[7])

    gaps, reads = [], []
    for slot, tid in enumerate(child["tids"]):
        failed = slot == cancelled
        index = slots[slot]
        reply = replies[index]
        if not check_reply(reply, slot, cancelled, tid, launch["trace_control_hz"], entries[slot], sent[slot],
                           admitted[slot], cancel[0] if failed else write[0], cancel[1] if failed else done, constrain):
            gaps.append("initial_state_unconfirmed")
        states = [event_state(reply["trace_event_reset"]),
                  *(event_state(cut["trace_event_samples"][slot]) for cut in cuts),
                  event_state(reply["trace_event_return"])]
        # Samples are ordered by operation here. The cancelled call already
        # returned before the separated cut. The survivor returns after it.
        if states != [False, False, failed, True]:
            gaps.append("event_separation_unconfirmed")
        observed = []
        for i in range(slot, len(samples), 2):
            sample, status = samples[i]
            native = sample["trace_native_sample"]
            state = reason = None
            expected = i in (0, 2, 3) or (i in (4, 5) and not failed)
            if status == "observed":
                state = native["thread_row"]["thread_state"]
                if state == 5:
                    reason = native["thread_row"]["raw_wait_reason"]
            else:
                gaps.append("worker_observation_unconfirmed")
            phase = TRACE["sample_phase"](reply["trace_read_api"], spans[i])
            if expected and phase != "get_overlapped_result":
                gaps.append("result_interval_unconfirmed")
            # A thread can be Ready with pending I/O, or Waiting between
            # commands with none. Never use scheduler state as the flag.
            flags = [bool(int(f["pending_flag_le"], 16)) if f and f["status"] == "read" else None
                     for f in (native["pending_before"], native["pending_after"])]
            if flags != [expected, expected]:
                gaps.append("pending_flags_unconfirmed")
            observed.append(dict(trace_sample_index=i, trace_observed_state=state, trace_wait_reason=reason,
                                 trace_sample_api=phase if expected else None, trace_io_flags=flags))
        reads.append(dict(trace_caller_slot=slot, trace_caller_reply_index=index, trace_event_states=states,
                          trace_sample_links=observed))
    result = dict(trace_pipe_cancelled=cancelled, trace_pipe_reads=reads, trace_pipe_before_write_ticks=str(write[0] - cancel[1]))
    if observer:
        import pipe_event_waits
        result["trace_pipe_waits"], issues = pipe_event_waits.assess(launch, record, cancelled, reads, constrain)
        gaps.extend(issues)
    return dict(status="partial" if gaps else "observed", gaps=sorted(set(gaps)), **result)


def load(raw, pin):
    check(0 < len(raw) <= LIMIT and sha(raw) == digest(pin), "pipe recording size or digest mismatch")
    launch = decode(raw)
    fields(launch, "schema command_utf16le_sha256 trace_launch_child trace_launch_created before_qpc "
           "trace_launch_ready_qpc trace_launch_close_qpc retired_by_qpc trace_control_hz trace_pipe_client "
           "trace_pipe_rounds", "pipe recording")
    check(launch["schema"] in ("kn.pipe_read_control.v1", "kn.pipe_read_control.v2"), "expected a pipe recording")
    digest(launch["command_utf16le_sha256"])
    child = launch["trace_launch_child"]
    fields(child, "pid tids", "pipe child")
    tids = pair(child["tids"])
    check(uint(child["pid"], 0xfffffffe) == uint(launch["trace_pipe_client"]) > 0 and tids[0] != tids[1]
          and all(uint(t, 0xfffffffe) for t in tids), "invalid pipe issuer identities")
    hz = uint(launch["trace_control_hz"], (1 << 63) - 1)
    before, ready, close, retired = [tick(launch[k]) for k in
        ("before_qpc", "trace_launch_ready_qpc", "trace_launch_close_qpc", "retired_by_qpc")]
    check(hz and before <= ready < close <= retired, "invalid pipe launch clock")

    # Every observed perf_counter_ns call must admit the same QPC origin.
    limits = []

    def constrain(ns, lower, upper):
        order(lower, upper)
        limits.append((lower * 10**9 - ns * hz - hz, upper * 10**9 - ns * hz + hz))

    first, second = pair(launch["trace_pipe_rounds"])
    results = []
    previous = ready
    for slot, record in enumerate((first, second)):
        results.append(examine(launch, record, slot, previous, constrain))
        previous = record["trace_wait_capture"]["trace_worker_samples"][-1]["trace_sample_qpc"][1]
    check(previous <= close and max(lo for lo, _ in limits) <= min(hi for _, hi in limits), "pipe clock conflict")
    a, b = [r["trace_wait_capture"] for r in (first, second)]
    check(a["trace_worker_bindings"] == b["trace_worker_bindings"], "worker continuity")
    rows = [s["trace_native_sample"] for sample in (a, b) for s in sample["trace_worker_samples"]]
    for slot in range(2):
        thread = rows[slot::2]
        validate_flag_source(thread)
        check(not any(s["after"]["result"] == 0 or s["before"]["result"] == 0 for s in thread[:4]),
              "terminated worker reused in second round")
    left, right = rows[7:9]
    check(int((left["pending_after"] or left)["end_tick_ms"]) <= int((right["pending_before"] or right)["start_tick_ms"]),
          "reordered worker queries")
    keys = [[s["trace_event_key"] for s in r["trace_event_cut"]["trace_event_samples"]] for r in (first, second)]
    check(keys[0] == keys[1], "different pipe event roster")
    report = dict(schema="kn.pipe_read_report.v1", trace_pipe_sha256=pin, trace_pipe_results=results,
                  status="partial" if any(r["gaps"] for r in results) else "evaluated", wait_cause_established=False)
    if launch["schema"] == "kn.pipe_read_control.v2":
        import pipe_event_waits
        pipe_event_waits.continuity(first, second)
        report["schema"] = "kn.pipe_read_report.v2"
    return dict(launch=launch, report=report, roots=[(child["pid"], tid) for tid in tids])


def replay(raw, pin):
    return load(raw, pin)["report"]


def compare(report, control, *, clock=None):
    """Did one measured Waiting interval cover both observations of the surviving READ?"""
    from scheduler_pending_reads import bind_issuers, episode_match

    launch = control["launch"]
    evidence = control["report"]
    result = dict(status="partial", trace_pipe_report=evidence, gaps=[], process_bindings=[], offset_ticks=None,
                  trace_pipe_intervals=None, wait_cause_established=False)
    delta = bind_issuers(report, launch, control["roots"], launch["trace_control_hz"], result)
    if clock is not None:
        from pipe_scheduler_clock import align
        (note, pin), source, reader = clock
        result.update(trace_pipe_clock=None, trace_pipe_clock_sha256=pin)
        if delta is not None:
            delta = align(result, delta, note, source, reader)
    if delta is None:
        return result

    gaps, rounds = set(), []
    for record, local in zip(launch["trace_pipe_rounds"], evidence["trace_pipe_results"]):
        cancelled = local["trace_pipe_cancelled"]
        interval = dict(trace_pipe_cancelled=cancelled, trace_pipe_matches=[], trace_pipe_across_cancel=None)
        rounds.append(interval)
        if local["gaps"]:
            gaps.update(local["gaps"])
            if set(local["gaps"]) - {"first_event_unconfirmed", "all_events_unconfirmed",
                                     "observer_sample_unconfirmed", "observer_exit_unconfirmed"}:
                continue
        samples = record["trace_wait_capture"]["trace_worker_samples"]
        for slot, read in enumerate(local["trace_pipe_reads"]):
            reply = record["trace_caller_replies"][read["trace_caller_reply_index"]]
            # Both issuers before cancellation, then only the surviving issuer
            # between the cancelled reply and the write. Never bridge a gap.
            matches = []
            stop = 2 if slot == cancelled else 3
            for link in read["trace_sample_links"][1:stop]:
                index = link["trace_sample_index"]
                span = samples[index]["trace_sample_qpc"]
                episode, gap = episode_match(report["actors"][slot], result["process_bindings"][slot],
                                             delta, reply, link, span)
                if gap:
                    gaps.add(gap)
                matches.append(episode)
                interval["trace_pipe_matches"].append(dict(trace_sample_index=index, episode=episode, gap=gap))
            if slot != cancelled and all(matches):
                interval["trace_pipe_across_cancel"] = matches[0]["episode_index"] == matches[1]["episode_index"]
        if "trace_pipe_waits" in local:
            import pipe_event_waits
            interval["trace_pipe_wait_alignment"] = pipe_event_waits.align(interval, local["trace_pipe_waits"], delta)
    result.update(trace_pipe_intervals=rounds, gaps=sorted(gaps), status="partial" if gaps else "evaluated")
    return result


def counts(comparison):
    rounds = comparison["trace_pipe_intervals"]
    observed = [r["trace_pipe_across_cancel"] for r in rounds or [] if r["trace_pipe_across_cancel"] is not None]
    result = dict(trace_pipe_matched_samples=None if rounds is None else sum(
        m["episode"] is not None for r in rounds for m in r["trace_pipe_matches"]),
        trace_pipe_compared_waits=None if rounds is None else len(observed),
        trace_pipe_continuous_waits=sum(observed) if observed else None)
    if comparison["trace_pipe_report"]["schema"] == "kn.pipe_read_report.v2":
        result["trace_pipe_aligned_waits"] = None if rounds is None else sum(
            item["scheduler_records"] is not None for r in rounds for item in r.get("trace_pipe_wait_alignment", ()))
    return result
