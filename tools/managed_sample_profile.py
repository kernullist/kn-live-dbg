"""Compare a separate, unsigned ETL with one supervised arithmetic replay."""
from collections import Counter
from dataclasses import replace

from etl_clr_windows import bracket
from owned_module_benchmark import check


PROFILE_RESULT = "kn.managed_sample_replay.v8"


def observations(events):
    """Key observations by the generation and the event within it."""
    rows = {}
    for window in events.windows:
        rows[window.serial, "window"] = window
    for (serial, phase), point in events.code_reads.items():
        rows[serial, "read", phase] = point
    for serial, methods in events.methods.items():
        for method in methods:
            key = serial, "method", method.event_id
            check(key not in rows, "duplicate CLR event")
            rows[key] = method
    return rows


def check_transition(checkpoints, generation, life, other=None):
    """All JIT starts must precede every load within the same signed transition."""
    i = 6*generation["index"]
    started, ready, run, done, retiring, released = checkpoints[i:i+6]
    starts = [life.jit.tick, generation["jit"]["tick"], generation["auxiliary_jit"]["tick"]]
    loads = [life.load.tick, generation["load"]["tick"], generation["auxiliary_load"]["tick"]]
    if other is not None:
        starts.append(other.jit.tick)
        loads.append(other.load.tick)
    w = life.window
    check(started[3] < min(starts) and max(starts) < min(loads) and max(loads) < ready[2] and
          run[3] < w.begin and w.tick < done[2] and retiring[3] < life.unload.tick < released[2],
          "ETW event outside EventPipe transition")
    return run[3], done[2]


def actor_bounds(control, profile):
    """Require explicit process and thread boundaries inside the supervised launch and stop."""
    pid, tid = control["target_pid"], control["target_tid"]
    first = profile.methods[1][0]
    processes, threads = profile.processes.get(pid, []), profile.threads.get(tid, [])
    process = bracket(processes, first, profile.methods[6][-1], pid)
    thread = bracket(threads, first, profile.code_reads[6, 2], pid)
    if not process or not thread:
        return None
    (ps, pt), (ts, tt) = process, thread
    launch, exit_seen = control["launch_qpc"], control["exit_observed_qpc"]
    # The closest bracket alone can hide a duplicate start or an early
    # reuse of the identifier elsewhere in the signed launch interval.
    if any(sum(launch <= p[1] <= exit_seen for p in points) != 2 for points in (processes, threads)):
        return None
    if not (ps[0] < ts[0] < tt[0] < pt[0] and
            launch < ps[1] < ts[1] < control["supervisor_ready_qpc"] <= control["session_start_qpc"] and
            control["stopped_qpc"] < tt[1] < pt[1] < exit_seen):
        return None
    return dict(process_start_record=ps[0], thread_start_record=ts[0], thread_end_record=tt[0],
                process_end_record=pt[0], process_start_qpc=ps[1], thread_start_qpc=ts[1],
                thread_end_qpc=tt[1], process_end_qpc=pt[1])


def witness(profile, sample, ordinal, generation):
    """These two samples can differ in both time and location within the same generation."""
    cpu = profile.samples[ordinal-1]
    index = generation["index"]
    w = profile.windows[index]
    body = generation["method"]
    offset = cpu.ip - body["start_address"]
    check(cpu.ordinal == ordinal and cpu.tid == sample["tid"] == w.tid and
          sample["method_generation"] == index and w.serial == index+1 and
          w.begin < cpu.tick < w.end and w.begin < sample["tick"] < w.end and
          0 <= offset < body["size"] and
          0 <= sample["method_offset"] == sample["leaf_pc"]-body["start_address"] < body["size"],
          "sample outside the signed calculation")
    return dict(method_generation=index, cpu_profile_ordinal=ordinal, cpu_sample_record=cpu.record,
                cpu_sample_qpc=cpu.tick, processor=cpu.cpu, cpu_method_offset=offset,
                eventpipe_ordinal=sample["ordinal"], eventpipe_qpc=sample["tick"],
                eventpipe_method_offset=sample["method_offset"],
                jit_code_sha256=generation["reads"][0]["jit_code_sha256"])


def compare_profile(control, result, private, profile, report, checkpoints):
    """Use the signed file's denominator even if the second source is incomplete."""
    signed = result["arithmetic_etl"]
    check(signed["etl_sha256"] != report["etl_sha256"] and
          signed["reader_sha256"] == report["reader_sha256"] and
          signed["tracerpt_sha256"] == report["tracerpt_sha256"], "profile source or reader conflict")
    check(private.run == profile.run and profile.width == 8 and
          int(report["source_clock"]["header_perf_frequency"]) == control["qpc_frequency"],
          "different arithmetic run, architecture or frequency")
    expected, observed = observations(private), observations(profile)
    common = expected.keys() & observed.keys()
    # Two sessions can timestamp a single emission differently. Compare every
    # embedded QPC exactly. Check header times against the signed intervals below.
    check(common and all(replace(observed[k], record=expected[k].record, tick=expected[k].tick) == expected[k]
                         for k in common), "different arithmetic observations")
    deltas = [abs(observed[k].tick - expected[k].tick) for k in common]
    gaps = Counter(report["gaps"])
    pairs = []
    out = dict(merged_etl_signed=False, producer_authenticated=False, matching_arithmetic_events=len(common),
               profile_clock_checked=False, shifted_event_timestamps=sum(bool(d) for d in deltas),
               max_event_delta_qpc=max(deltas),
               signed_reused_starts=signed["observed_reused_starts"], matched_profile_pairs=pairs,
               profile_actor_bounds=None, gaps=gaps, status="partial")
    if len(common) != 36:
        gaps["incomplete_common_events"] += 36-len(common)
    if result["unload_issues"] or result["matching_observer_reads"] != 12:
        gaps["unresolved_signed_observations"] += 1
    if result["status"] != "matched":
        gaps["managed_witness_unavailable"] += 1
    # The ETL analyzer withholds all windows on source loss, unsupported
    # records or clock reversal. Never reuse a partial set of named events.
    if len(common) != 36 or "unresolved_signed_observations" in gaps or not report["arithmetic_windows"]:
        return out
    frequency = control["qpc_frequency"]
    for generation, a, b in zip(result["method_generations"], private.lifetimes(frequency),
                                profile.lifetimes(frequency), strict=True):
        _, done = check_transition(checkpoints, generation, b, a)
        # The initial tick precedes the embedded calculation start and the
        # window tick precedes the final read in each ETL (CodeRead.verify).
        check(profile.code_reads[b.window.serial, 2].tick < done, "late profile code marker")
    out["profile_clock_checked"] = True
    out["profile_actor_bounds"] = actor_bounds(control, profile)
    if not out["profile_actor_bounds"]:
        gaps["unconfirmed_profile_lifetimes"] += 1
        return out
    samples = {row["ordinal"]: row for row in result["samples"] if row["method_generation"] is not None}
    for thread, cpu in zip(result["thread_reuse_pairs"], report["sampled_reuse_pairs"], strict=True):
        i, j = thread["before_generation"], thread["after_generation"]
        check((i+1, j+1) == (cpu["previous_window"], cpu["next_window"]), "different reuse sequence")
        if cpu["status"] != "matched" or not cpu["samples_between_reads"]:
            continue
        if cpu["reuse_hashes_equal"] is not False or not thread["sampled_digest_change"]:
            gaps["missing_sampled_digest_change"] += 1
            continue
        before, after = (witness(profile, samples[thread[side+"_eventpipe_ordinal"]],
                                 cpu[side+"_sample_ordinal"], result["method_generations"][index])
                         for side, index in (("first", i), ("second", j)))
        check(before["jit_code_sha256"] != after["jit_code_sha256"], "no signed code change")
        pairs.append(dict(before=before, after=after, pair_page_sha256=cpu["pair_page_sha256"],
                          same_method_id=cpu["same_method_id"]))
    if not gaps and len(pairs) == out["signed_reused_starts"] > 0:
        out["status"] = "matched"
    return out
