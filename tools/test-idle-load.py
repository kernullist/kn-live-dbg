"""Exercise idle-load replay with controlled clocks and optional owned receipts."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

SCRIPT = Path(__file__).with_name("analyze-analysis-load.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["SCHED"]["Oracle"]
ARRIVALS = {"pressure-short-ready": 0, "pressure-short-late": 384, "pressure-short-writing": "writing",
            "pressure-short-writing-192": "writing", "pressure-short-writing-100ms": "writing",
            "pressure-short-writing-runtime": "writing", "pressure-short-writing-notify": "writing",
               "pressure-short-writing-workers": "writing"}
EARLY_MODES = ("pressure-early", "pressure-early-state", "pressure-held-state", "pressure-pages-192",
               "pressure-requests-4", *ARRIVALS)
RECHECK_MODES = ("pressure-recheck-direct", "pressure-recheck-routed")
PRESSURE_MODES = ("pressure", "pressure-midpoint", "pressure-cycles", "pressure-state", *EARLY_MODES, *RECHECK_MODES)


def reject(oracle, operation, why):
    try:
        operation()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError):
        oracle.check(True, why)
    else:
        raise AssertionError("accepted " + why)


def mutations(oracle, verify, cases):
    for row, key, invalid in cases:
        original, row[key] = row[key], invalid
        reject(oracle, verify, str(key))
        row[key] = original


def cycle_controls(oracle):
    def sample(i, cycles):
        return dict(start_us=str(i * 6000 + 100), end_us=str(i * 6000 + 101),
                    win32_status="5" if cycles is None else "0",
                    consumer_cycles=str(cycles) if cycles is not None else None)

    raw = [sample(i, v) for i, v in enumerate([8, 10, 10, None, 15, 27, 39])]
    profile = dict(schema="kn.consumer_cycles.v1", open_win32="0", close_win32="0", interval_ms="5",
                   start_us="0", end_us="37000", capacity="8192", capacity_reached=False, samples=raw)

    def read():
        return M["cycle_readings"](oracle, profile, 20, 36800)

    rows = read()
    starts = [r[0] for r in rows]

    def measure(a, b):
        return M["cycle_interval"](rows, starts, a, b)

    oracle.check(measure(100, 36101) == dict(
        duration_us=36001, observation="increase", interior_samples=5, unchanged_pairs=1, failed_pairs=2,
        cycle_increases=[dict(first_sample=5, start_offset_us=24000, end_offset_us=30001, added_cycles=12)]),
        "ignore both tied endpoints and never cross a failed read")
    oracle.check(measure(100, 24102)["observation"] == "unchanged" and
                 measure(6100, 30101)["observation"] == "unmeasured" and
                 measure(12099, 24102)["failed_pairs"] == 2 and
                 measure(100, 6101)["interior_samples"] == 0 and
                 measure(36099, 36102)["observation"] == "unmeasured" and
                 measure(37, 37)["observation"] == "unmeasured", "absence is not a zero cycle delta")
    mutations(oracle, read, [
        (profile, "schema", "kn.consumer_cycles.v2"), (profile, "interval_ms", "4"),
        (profile, "capacity", "8191"), (profile, "capacity_reached", 0), (profile, "capacity_reached", True),
        (profile, "open_win32", "5"), (profile, "close_win32", "5"),
        (profile, "start_us", "21"), (profile, "end_us", "36799"),
        (raw[0], "end_us", "99"), (raw[1], "start_us", "5100"), (raw[-1], "end_us", "37001"),
        (raw[0], "consumer_cycles", None), (raw[3], "consumer_cycles", "10"),
        (raw[4], "consumer_cycles", "9"), (raw[0], "win32_status", False),
        (raw[3], "win32_status", "4294967296"), (raw[6], "consumer_cycles", str(2**64))])
    unavailable = dict(profile, open_win32="5", close_win32=None, samples=[])
    oracle.check(not M["cycle_readings"](oracle, unavailable, 20, 36800), "unavailable handle yields no samples")
    reject(oracle, lambda: M["cycle_readings"](oracle, dict(unavailable, samples=raw), 20, 36800),
           "unopened handle with readings")
    full = dict(profile, end_us="50000000", samples=[sample(i, i) for i in range(8192)], capacity_reached=True)
    oracle.check(len(M["cycle_readings"](oracle, full, 20, 49999999)) == 8192, "capped observation")
    full["samples"].append(sample(8192, 8192))
    reject(oracle, lambda: M["cycle_readings"](oracle, full, 20, 49999999), "too many cycle queries")
    oracle.check(read() == rows, "restored cycle profile")

    # Exercise partial intersections and the terminal event without relying
    # on a particular thread schedule in a native recording.
    readings = [sample(i, v) for i, v in enumerate([9, 10, 10, 13, 14, 15, 15])]
    record = dict(pop_number="2", record_begin_us="22200", record_end_us="36500",
                  record_cost=dict(record_stage_ends_us=dict(state_copy="24200", filter="36300")))
    jobs = [dict(schema="kn.page_io.v1", reporting=dict(first_wait_us=str(a), consumer_wait=dict(resumed_us=str(b))))
            for a, b in ((0, 2000), (5800, 14000), (8100, 8100), (20000, 21000))]
    trial = dict(consumer_cycle_profile=dict(profile, samples=readings),
                 consumer_activities=[dict(task="writer_start", begin_us="20")],
                 shutdown_queue=dict(after_drain=dict(at_us="36900")), jobs=jobs,
                 idle_windows=[dict(after_turn="1", deadline_ms="100", idle_entry_queue=dict(after_drains="0"),
                                    wait_requests=[
                                        dict(reason="notice", wake="timeout", deadline_us="2000",
                                             notice_handoff=dict(wake_us="20000")),
                                        dict(reason="due", wake="expired"),
                                        dict(reason="end", wake="timeout", deadline_us="36500", end_wake_us="36600")])],
                 analysis_turns=[{}, dict(decisions=[dict(selected="pipeline_events")])],
                 drain_batches=[dict(drain_end_us="36500", removals=[{}, record])])
    summary = M["consumer_cycles"](oracle, trial, dict(eligible_records=1, samples=[]))
    notice, end = summary["late_wakes"]
    overlap, = notice["writer_overlaps"]
    last, = summary["last_records"]
    oracle.check(notice["observation"] == "increase" and overlap["writer_page"] == 2 and
                 overlap["duration_us"] == 8200 and overlap["observation"] == "unchanged" and
                 end["observation"] == "unmeasured" and not end["writer_overlaps"],
                 "positive intersections use their own limits and stop at wake")
    oracle.check(last["switch_delta"] is None and last["pop_number"] == 2 and last["observation"] == "increase"
                 and last["state_copy_to_filter"]["observation"] == "unchanged",
                 "the filter interval can differ from the surrounding record")
    state_controls(oracle, trial)


def state_controls(oracle, trial):
    raw = [dict(start_us=str(i * 6000 + 110), end_us=str(i * 6000 + 160),
                win32_status="31" if value is None else "0", scheduler_state=None if value is None else str(value))
           for i, value in enumerate((2, 5, 1, None, 3, 0, 4294967295))]
    profile = dict(schema="kn.consumer_states.v1", state_readings=raw)
    trial["consumer_state_profile"] = profile
    hand = trial["idle_windows"][0]["wait_requests"][0]["notice_handoff"]
    hand.update(observed_at_wake=True, first_post=dict(notify_us="12110"))

    def analyze():
        return M["consumer_cycles"](oracle, trial, dict(eligible_records=1, samples=[]))

    report = analyze()
    summary = report["state_queries"]
    oracle.check(summary["state_counts"] == dict(ready=1, running=1, standby=1, waiting=1, failed=1, other=2)
                 and summary["late_state_counts"] == dict(ready=1, running=0, standby=0, waiting=1, failed=1, other=0)
                 and summary["late_wakes_with_state"] == summary["late_wakes_without_state"] == 1,
                 "independent state counts, including unknown codes, failed attempts and missing coverage")
    notice, end = [w["state_observations"] for w in report["late_wakes"]]
    oracle.check([(r["sample"], r["relative_to_notify"]) for r in notice["interior_state_samples"]] ==
                 [(2, "before"), (3, "overlap"), (4, "after")] and not end["interior_state_samples"],
                 "notify ties are ambiguous, an unsampled end wait has no evidence")
    hand["observed_at_wake"] = False
    oracle.check(all(r["relative_to_notify"] == "unobserved" for r in
                     analyze()["late_wakes"][0]["state_observations"]["interior_state_samples"]),
                 "posts during relock do not split a gate wait")
    interval = M["state_interval"]
    rows = [(int(r["start_us"]), int(r["end_us"]),
             None if r["scheduler_state"] is None else int(r["scheduler_state"])) for r in raw]
    starts = [a for a, _, _ in rows]
    for a, b in ((6110, 18160), (6160, 18110), (6120, 18120)):
        span = interval(rows, starts, a, b, None)
        oracle.check(span["state_boundary_queries"] == [2, 4] and len(span["interior_state_samples"]) == 1
                     and span["state_counts"]["ready"] == 1,
                     "queries spanning or touching a boundary excluded")
    mutations(oracle, analyze, [
        (profile, "state_readings", raw[1:]), (profile, "schema", "kn.consumer_states.v2"),
        (raw[0], "start_us", "100"), (raw[0], "end_us", "1101"), (raw[1], "end_us", "6109"),
        (raw[-1], "end_us", "37001"), (raw[0], "scheduler_state", None), (raw[0], "scheduler_state", True),
        (raw[3], "scheduler_state", "5"), (raw[3], "win32_status", "1"), (raw[0], "win32_status", "01"),
        (raw[-1], "scheduler_state", "4294967296"), (raw, 0, dict(raw[0], extra=1))])
    for status in ("8", "13", "31", "122", "127", "1168"):
        profile["state_readings"] = [dict(r, win32_status=status, scheduler_state=None) for r in raw]
        failed = analyze()["state_queries"]
        oracle.check(failed["late_wakes_with_state"] == 0 and failed["late_state_counts"]["failed"] == 3,
                     "failed queries cannot establish a state")
    profile["state_readings"] = []
    trial["consumer_cycle_profile"].update(samples=[], open_win32="5", close_win32=None)
    oracle.check(analyze()["state_queries"]["late_wakes_without_state"] == 2, "missing cycle handle")


def native_observer_timing(oracle, trial, summary):
    profile = trial["consumer_state_profile"]
    timed = profile["schema"] == "kn.consumer_states.v2"
    oracle.check(("observer_timing_us" in summary) == timed, "only clocked state profiles report timings")
    if not timed:
        return
    rows = profile["state_readings"]
    calls = [r["state_call"] for r in rows if r["state_call"]]
    waits = [r["sampler_wait"] for r in rows if r["sampler_wait"]]
    stopped = int(0 < len(rows) < 8192)
    oracle.check(len(waits) == min(len(rows), 8191) and sum(w["stopped"] for w in waits) == stopped,
                 "capacity skips one wait and a stop returns on the last attempt")
    metrics = summary["observer_timing_us"]
    for name, start, end in [("system_query", "request_us", "response_us"),
                             ("response_handling", "response_us", "clear_us"),
                             ("buffer_clear", "clear_us", "cleared_us")]:
        durations = [int(c[end]) - int(c[start]) for c in calls]
        oracle.check(metrics[name]["samples"] == len(calls) and metrics[name]["sum_us"] == sum(durations) and
                     metrics[name]["max_us"] == max(durations, default=None), "native state call durations")
    elapsed = [int(w["return_us"]) - int(w["start_us"]) for w in waits if not w["stopped"]]
    oracle.check(len(elapsed) == max(0, len(rows) - 1) and all(t >= 5000 for t in elapsed) and
                 metrics["sampler_period"]["sum_us"] == 5000 * len(elapsed) and
                 metrics["past_sampler_period"]["sum_us"] == sum(t - 5000 for t in elapsed) and
                 metrics["stop_wait"]["samples"] == stopped, "native predicate waits and time past period")


def native_cycles(oracle, data, report):
    t = data["runs"][1]
    states = data["mode"] in ("pressure-state", "pressure-early-state", "pressure-held-state")
    sampled = states or data["mode"] == "pressure-cycles"
    oracle.check(("consumer_cycle_observations" in report) == sampled, "only the sampled mode has cycle observations")
    if not sampled:
        return
    profile, stats = t["consumer_cycle_profile"], report["consumer_cycle_observations"]
    samples = profile["samples"]
    oracle.check(("state_queries" in stats) == states, "state summary belongs only to the state workload")
    if states:
        readings = t["consumer_state_profile"]["state_readings"]
        native_observer_timing(oracle, t, stats["state_queries"])
        oracle.check(len(readings) == len(samples) == sum(stats["state_queries"]["state_counts"].values()),
                     "every cycle query has one state attempt")
        covered = 0
    oracle.check(stats["samples"] == len(samples) and stats["failed_samples"] ==
                 sum(r["consumer_cycles"] is None for r in samples), "complete query and error counts")

    def compare(row, lo, hi):
        positive, same, failed, count = [], 0, 0, 0
        for index, r in enumerate(samples):
            if not lo < int(r["start_us"]) <= int(r["end_us"]) < hi:
                continue
            count += 1
            if not index or int(samples[index-1]["start_us"]) <= lo:
                continue
            old, new = samples[index-1]["consumer_cycles"], r["consumer_cycles"]
            if old is None or new is None:
                failed += 1
            elif old == new:
                same += 1
            else:
                positive.append(dict(first_sample=index, start_offset_us=int(samples[index-1]["start_us"]) - lo,
                                     end_offset_us=int(r["end_us"]) - lo, added_cycles=int(new) - int(old)))
        oracle.check(row["interior_samples"] == count and row["duration_us"] == hi - lo and
                     row["cycle_increases"] == positive and row["failed_pairs"] == failed and
                     row["unchanged_pairs"] == same and row["observation"] ==
                     ("increase" if positive else "unchanged" if same else "unmeasured"), "interior query pairs")

    calls = iter(stats["late_wakes"])
    pages = [j["reporting"] for j in t["jobs"] if j["schema"] == "kn.page_io.v1"]
    for wi, w in enumerate(t["idle_windows"], 1):
        for ri, r in enumerate(w["wait_requests"], 1):
            if r["wake"] == "expired":
                continue
            due = int(r["deadline_us"])
            wake = int(r["end_wake_us"] if "end_wake_us" in r else r["notice_handoff"]["wake_us"])
            if due >= wake:
                continue
            observed = next(calls)
            oracle.check((wi, ri, r["reason"]) == (observed["window"], observed["request"], observed["reason"]),
                         "exact late request")
            compare(observed, due, wake)
            if states:
                hand = r.get("notice_handoff", {})
                notify = int(hand["first_post"]["notify_us"]) if hand.get("observed_at_wake") else None
                attempts, boundary = [], []
                for i, reading in enumerate(readings, 1):
                    a, b = int(reading["start_us"]), int(reading["end_us"])
                    if due < a and b < wake:
                        value = reading["scheduler_state"]
                        phase = "unobserved"
                        if notify is not None:
                            phase = "overlap" if a <= notify <= b else "before" if b < notify else "after"
                        attempts.append(dict(sample=i, start_offset_us=a - due, end_offset_us=b - due,
                                             scheduler_state=None if value is None else int(value),
                                             relative_to_notify=phase))
                    elif a <= wake and b >= due:
                        boundary.append(i)
                section = observed["state_observations"]
                covered += any(s["scheduler_state"] is not None for s in attempts)
                oracle.check(attempts == section["interior_state_samples"] and
                             boundary == section["state_boundary_queries"], "raw state intervals at late wake")
            affected = iter(observed["writer_overlaps"])
            for n, p in enumerate(pages, 1):
                if not p["consumer_wait"]:
                    continue
                a, b = max(due, int(p["first_wait_us"])), min(wake, int(p["consumer_wait"]["resumed_us"]))
                if a < b:
                    overlap = next(affected)
                    oracle.check(overlap["writer_page"] == n, "exact writer page")
                    compare(overlap, a, b)
            oracle.check(next(affected, None) is None, "no duplicate page overlaps")
    oracle.check(next(calls, None) is None, "no extra late waits")
    if states:
        oracle.check(stats["state_queries"]["late_wakes_with_state"] == covered and
                     stats["state_queries"]["late_wakes_without_state"] == len(stats["late_wakes"]) - covered,
                     "observed and unobserved waits")
        saved = t.pop("consumer_state_profile")
        reject(oracle, lambda: M["analyze"](data), "missing state profile")
        t["consumer_state_profile"] = data["runs"][0]["consumer_state_profile"] = saved
        reject(oracle, lambda: M["analyze"](data), "state profile in control")
        del data["runs"][0]["consumer_state_profile"]
        if readings:
            mutations(oracle, lambda: M["analyze"](data), [(saved, "state_readings", readings[1:]),
                                                           (readings[0], "win32_status", "4294967296")])
    removals = [r for b in t["drain_batches"] for r in b["removals"]]
    for row in stats["last_records"]:
        r = removals[row["pop_number"] - 1]
        ends = r["record_cost"]["record_stage_ends_us"]
        compare(row, int(r["record_begin_us"]), int(r["record_end_us"]))
        compare(row["state_copy_to_filter"], int(ends["state_copy"]), int(ends["filter"]))
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "mode", "pressure"), (data, "mode", "pressure-midpoint"),
        (data, "mode", "pressure-cycles" if states else "pressure-state"),
        (profile, "interval_ms", "6"), (profile, "capacity_reached", not profile["capacity_reached"])])
    del t["consumer_cycle_profile"]
    reject(oracle, lambda: M["analyze"](data), "missing cycle probe")
    t["consumer_cycle_profile"] = profile
    data["runs"][0]["consumer_cycle_profile"] = profile
    reject(oracle, lambda: M["analyze"](data), "cycle probe on control")
    del data["runs"][0]["consumer_cycle_profile"]


def dispatch_controls(oracle):
    def capture(pop, a, b, start):
        sample = dict(pop_number=str(pop),
                      before=dict(start_us=str(start), end_us=str(start + 1), win32_status="0", context_switches=str(a)),
                      after=dict(start_us=str(start + 9), end_us=str(start + 10), win32_status="0", context_switches=str(b)))
        row = dict(pop_number=str(pop), removed_us=str(start),
                   record_cost=dict(record_thread_cpu=dict(start_us=str(start + 1), finish_us=str(start + 9))))
        return sample, dict(removals=[dict(pop_number="1"), row], drain_end_us=str(start + 10))

    pair, batch = capture(2, 4, 6, 10)
    next_pair, second = capture(4, 9, 9, 40)
    profile = dict(schema="kn.last_record_dispatch.v1", enable_win32="0", disable_win32="0",
                   samples=[pair, next_pair])
    turns = [dict(decisions=[dict(selected=kind)]) for kind in
             ("pipeline_events", "live_events", "pipeline_events", "pipeline_events")]
    trial = dict(last_record_dispatch=profile, analysis_turns=turns,
                 idle_windows=[dict(deadline_ms="90", after_turn=str(i), idle_entry_queue=dict(after_drains=str(j)))
                               for i, j in enumerate((0, 1, 1, 2))],
                 drain_batches=[batch, dict(removals=[]), second])

    def read():
        return M["last_record_dispatch"](oracle, trial)

    oracle.check(read() == dict(enable_win32=0, eligible_records=2, with_switch=1, without_switch=1, unavailable=0,
                                samples=[dict(pop_number=2, switch_delta=2, dispatch_bracket_us=10),
                                         dict(pop_number=4, switch_delta=0, dispatch_bracket_us=10)]),
                 "final records only, equal ticks, no empty or peer-only calls")
    mutations(oracle, read, [
        (profile, "schema", "unknown"), (profile, "disable_win32", None), (profile, "disable_win32", "5"),
        (profile, "samples", [pair]), (profile, "samples", [pair, pair]), (profile, "samples", [next_pair, pair]),
        (pair, "pop_number", "1"), (pair["before"], "start_us", "9"), (pair["before"], "end_us", "12"),
        (pair["after"], "start_us", "18"), (pair["after"], "end_us", "21"),
        (pair["after"], "context_switches", "3"), (next_pair["before"], "context_switches", "5"),
        (pair["before"], "context_switches", None), (pair["after"], "win32_status", "5"),
        (next_pair["after"], "context_switches", "4294967296"), (pair["before"], "win32_status", False)])
    final = batch["removals"][-1]
    final["pop_handoff"] = dict(pop_return_us="10", completion_check_us="20")
    oracle.check(read()["with_switch"] == 1, "dispatch brackets can touch both checks")
    mutations(oracle, read, [(final["pop_handoff"], "pop_return_us", "11"),
                             (final["pop_handoff"], "completion_check_us", "19")])
    for key in ("before", "after"):
        original = pair[key]
        pair[key] = dict(original, win32_status="5", context_switches=None)
        failed = read()
        oracle.check(failed["unavailable"] == 1 and failed["without_switch"] == 1 and
                     failed["samples"][0]["switch_delta"] is None, "failed endpoint contributes no zero")
        pair[key] = original
    profile.update(enable_win32="5", disable_win32=None, samples=[])
    oracle.check(read() == dict(enable_win32=5, eligible_records=2, with_switch=0, without_switch=0,
                                unavailable=2, samples=[]), "unavailable profiler preserves denominator")
    mutations(oracle, read, [(profile, "samples", [pair]), (profile, "disable_win32", "0"),
                             (profile, "enable_win32", "4294967296")])


def drain_budget_controls(oracle):
    def select(depth, due, elapsed, deadline, allowance, *, extended=True, stage="pipeline_events"):
        turn = M["Rotation"](oracle, idle_budget=extended)
        turn.begin(["100", *[str(100 + elapsed)] * 4], 2, None if deadline is None else 100 + deadline)
        choice = dict(status_due=due, events=str(depth), live=str(int(stage == "live_events")), ti="0",
                      images="0", selected=stage, allowance_ms=str(allowance), peer_left="0")
        turn.choose(0, choice)
        return turn.extended_drains

    for depth, due, elapsed, deadline, expect in (
            (383, True, 0, 200, 25), (384, False, 0, 200, 50), (385, True, 125, 200, 50),
            (384, True, 126, 200, 25), (512, False, 32, 50, 18), (384, True, 0, None, 25)):
        oracle.check(select(depth, due, elapsed, deadline, expect) == int(expect == 50),
                     "borrow from idle time only at real writer pressure")
        reject(oracle, lambda: select(depth, due, elapsed, deadline, 25 if expect == 50 else 50),
               "wrong allowance at the pressure or time boundary")
    oracle.check(select(384, False, 0, 200, 25, stage="live_events") == 0, "other stages keep their slice")
    reject(oracle, lambda: select(384, False, 0, 200, 50, stage="live_events"), "loan to another stage")
    oracle.check(select(384, False, 0, 200, 25, extended=False) == 0, "old workload has a fixed slice")
    reject(oracle, lambda: select(384, False, 0, 200, 50, extended=False), "legacy extension")
    for invalid in (26, 49, 51):
        reject(oracle, lambda: select(384, False, 0, 200, invalid), "undeclared diagnostic slice")
    budget = M["DRAIN"]["idle_drain_budget"]
    for wrong in (None, {}, dict(minimum_depth="383", minimum_remaining_ms="75", slice_ms="50"),
                  dict(minimum_depth="384", minimum_remaining_ms="75", slice_ms=50)):
        reject(oracle, lambda: budget(dict(diagnostic_idle_budget=wrong)), "invalid extension declaration")


def controls(oracle):
    cycle_controls(oracle)
    dispatch_controls(oracle)
    drain_budget_controls(oracle)
    # Separate, deliberately offset clocks. The second check can service
    # work, but no more time remains once the scheduler sees its inputs.
    def hist(count):
        return dict(samples=str(count), max_ms="0", p95_upper_ms="0")

    def turn(a, b, tick):
        return dict(begin_us=str(a), end_us=str(b), selection_ms=[str(tick)] * 3)

    def file(ready, taken):
        return dict(ready_us=str(ready), taken_us=str(taken))

    first = dict(after_turn="1", start_us="1000", return_us="201000", start_ms="800", return_ms="1000",
                 deadline_ms=None, checks=[])
    last = dict(after_turn="2", start_us="208000", return_us="420000", start_ms="1010", return_ms="1220",
                deadline_ms=None, checks=[])
    h = dict(schema="kn.analysis_idle.v1", clock_domain="GetTickCount64_ms", maximum_extra_turns_per_window="1",
             hard_deadline_enforced=False, waiting=False, windows="2", completed="2", interrupted="0", turns="0",
             suppressed="0", stale="0", metadata_signals="0", content_signals="0", coalesced="0", claims="0",
             late="0", cancelled="0", faults="0", overruns="0", service=hist(0), wait=dict(samples="2", max_ms="210", p95_upper_ms="255"),
             signal_to_claim=hist(0))
    t = dict(analysis_turns=[turn(30, 900, 780), turn(203000, 207000, 1001)],
             idle_windows=[first, last], idle_report=h, analysis_report=dict(deadline_limited_turns="0"),
             preparation_waves=[
                 dict(metadata=file(5, 7), content=file(8, 10)),
                 dict(metadata=file(11, 30), content=file(35, 50)),
                 dict(metadata=file(80, 90), content=file(100, 120)),
                 dict(metadata=file(190, 230), content=file(300000, 425002))])
    polls = [(20, 25), (202000, 202900), (425000, 425020)]

    def verify(mode="signal"):
        return M["idle_plan"](oracle, t, mode, polls)

    offered, resumes, metrics = verify("timer")
    oracle.check(not offered and resumes == {0: 202000, 1: 425000} and metrics["windows"] == 2 and
                 metrics["end_to_ordinary_poll_us"]["max_us"] == 218000, "two regular returns")
    mutations(oracle, lambda: verify("timer"), [(h, "wait", hist(2)), (first, "return_us", "1000"),
                                                (t["analysis_report"], "deadline_limited_turns", "1")])
    stale = dict(hint="3", checked_ms="853", current=False)
    fresh = dict(hint="2", checked_ms="1209", current=True)
    first["checks"].append(stale)
    last["checks"].append(fresh)
    h.update(claims="2", stale="1", metadata_signals="4", content_signals="4", signal_to_claim=hist(2),
             late="1", coalesced="5")
    oracle.check(verify()[2]["late"] == 1 and not verify()[0], "late claim leaves the ordinary turn intact")
    t["preparation_waves"][-1]["content"]["taken_us"] = "411000"
    last["deadline_ms"] = "1210"
    t["analysis_report"]["deadline_limited_turns"] = "1"
    h.update(late="0", turns="1", overruns="1", service=dict(samples="1", max_ms="2", p95_upper_ms="3"))
    t["analysis_turns"].append(turn(411000, 412000, 1211))
    polls.insert(2, (409000, 410000))
    offered, resumes, metrics = verify()
    oracle.check(offered == {2: 1210} and resumes[2] == resumes[1] == 425000 and
                 metrics["ordinary_poll_gap_us"]["sum_us"] == 424980, "extra poll does not advance cadence")
    reject(oracle, lambda: verify("timer"), "notified recording relabeled as timer")
    mutations(oracle, verify, [
        (last, "after_turn", "3"), (last, "start_ms", "995"), (last, "return_ms", "1209"),
        (first, "checks", [fresh]), (first, "return_us", "202001"), (stale, "current", True),
        (fresh, "checked_ms", "1059"), (last, "checks", [fresh, fresh]), (fresh, "hint", "1"),
        (fresh, "current", False), (last, "deadline_ms", "1209"), (last, "deadline_ms", "1221"),
        (last, "deadline_ms", None), (last, "return_us", "411999"), (h, "windows", "3"),
        (h, "overruns", "0"), (h, "stale", "0"), (h, "claims", "3"), (h, "coalesced", "6"),
        (h, "interrupted", "1"), (h, "waiting", True), (h, "service", hist(0)),
        (h, "metadata_signals", "0"), (h, "signal_to_claim", hist(3)), (h["service"], "p95_upper_ms", "0"),
        (t["analysis_report"], "deadline_limited_turns", "0")])
    row = dict(status_due=False, live="0", ti="0", events="0", images="1", peer_left="0",
               selected=None, allowance_ms="0")
    r = M["Rotation"](oracle)
    r.begin(["1211"] * 3, 1, offered[2])
    oracle.check(r.choose(0, row) is None and r.exhausted == r.deferred[M["IMAGES"]] == 1,
                 "no new allowance after the borrowed deadline")
    r.begin(["1212", "1214", "1221", "1221", "1221"], 2, 1220)
    choose = dict(row, selected="image_sweeps", allowance_ms="6")
    oracle.check(r.choose(0, choose) == M["IMAGES"] and r.late[M["IMAGES"]] == 1,
                 "two milliseconds checking pending work count against the deadline")
    oracle.check(r.choose(1, row) is None and r.exhausted == 2, "one late callback cannot extend the turn")
    r.begin(["1222"] * 5, 2)
    oracle.check(r.choose(0, dict(choose, allowance_ms="25")) == M["IMAGES"], "next ordinary turn recovers")

    # The last metadata result is taken inside the preceding ordinary
    # turn. No file result remains queued at the extra poll. Only a
    # correctly matched deferral can make this check current.
    for i, wave in enumerate(t["preparation_waves"]):
        wave["handoff_no_budget"] = i == 3
        wave["metadata"]["ticket"] = str(i + 1)
    wave = t["preparation_waves"][-1]
    wave["metadata"].update(ready_us="205500", taken_us="206000")
    wave["content"].update(queued_us="409300", ready_us="409555")
    stale["deferred_metadata_ticket"] = "0"
    fresh.update(hint="1", deferred_metadata_ticket="4")
    oracle.check(verify("pressure")[0] == {2: 1210}, "one borrowed turn for an already applied ticket")
    mutations(oracle, lambda: verify("pressure"), [
        (wave, "handoff_no_budget", False), (wave["metadata"], "taken_us", "202100"),
        (fresh, "deferred_metadata_ticket", "0"), (fresh, "deferred_metadata_ticket", "3"),
        (fresh, "hint", "2"), (fresh, "current", False), (stale, "deferred_metadata_ticket", "4")])

    # The queue can use the same slot after a stale claim, or with
    # no notices at all. It cannot consume a current claim as well.
    h.update(schema="kn.analysis_idle.v2", backlog_windows="1", backlog_turns="1",
             blocking_waits=dict(writer_interrupts="0"))
    for wait in (first, last):
        wait.update(idle_entry_queue={}, window_tick_ms=wait["start_ms"], wait_requests=[], backlog_turn_ms=None)
    stale.update(claimed_ms="851", held_file_hints="0")
    fresh.update(claimed_ms="1208", held_file_hints="0")
    last["backlog_turn_ms"] = "1209"
    reject(oracle, lambda: verify("pressure"), "local and current in the same window")
    wave["handoff_no_budget"] = False
    last["checks"] = []
    h.update(claims="1", signal_to_claim=hist(1))
    oracle.check(verify("pressure")[0] == {2: 1210}, "turn without a notice or a claim sample")
    mutations(oracle, lambda: verify("pressure"), [(last, "backlog_turn_ms", None),
              (last, "backlog_turn_ms", "1009"), (last, "backlog_turn_ms", "1210"),
              (last, "deadline_ms", None), (h, "signal_to_claim", hist(2))])
    last["checks"] = [dict(stale, claimed_ms="1207", checked_ms="1208")]
    h.update(claims="2", stale="2", signal_to_claim=hist(2), coalesced="3")
    oracle.check(verify("pressure")[2]["stale"] == 2, "local after stale claims")
    mutations(oracle, lambda: verify("pressure"), [(last, "backlog_turn_ms", "1207")])


def notice_controls(oracle):
    def wave(ready, taken):
        return {key: dict(ready_us=str(ready), taken_us=str(taken)) for key in ("metadata", "content")}

    notice = dict(checks_before="0", reason="notice", wake="notice", decided_us="101", return_us="151")
    claim = dict(hint="3")
    first = dict(start_us="100", return_us="180", deadline_ms=None, checks=[claim], wait_requests=[notice])
    trial = dict(preparation_waves=[wave(30, 80), wave(150, 200)], idle_windows=[first])

    def verify():
        M["wait_notices"](oracle, trial, [])

    reject(oracle, verify, "notice wait despite both pending bootstrap queues")
    notice.update(checks_before="1", decided_us="140")
    verify()
    mutations(oracle, verify, [(claim, "hint", "1"), (notice, "return_us", "149")])
    second = dict(start_us="210", return_us="300", deadline_ms=None, checks=[], wait_requests=[])
    trial["idle_windows"].append(second)
    # A result whose publication raced the prior claim is ambiguous.
    # Moving both Ready stamps past the claim proves the pending bits.
    notice["wake"] = "timeout"
    second["wait_requests"].append(dict(notice, checks_before="0", decided_us="220"))
    verify()
    trial["preparation_waves"][-1] = wave(181, 200)
    reject(oracle, verify, "delivery completed strictly after the last possible claim")


def split_controls(oracle):
    # The writer arrives during a file wait. Both file hints must
    # survive the early claim and the following extra turn.
    request = dict(checks_before="0", reason="due", wake="writer", decided_us="101", return_us="124")
    early = dict(hint="4", held_file_hints="3")
    later = dict(hint="3", held_file_hints="0")
    first = dict(after_turn="1", start_us="100", return_us="180", deadline_ms="200",
                 checks=[early], wait_requests=[request])
    second = dict(start_us="200", return_us="400", deadline_ms=None, checks=[later], wait_requests=[])
    trial = dict(idle_windows=[first, second],
                 idle_report=dict(metadata_signals="1", content_signals="1", coalesced="0"))
    sources = [(1, [(20, 40)]), (2, [(60, 80)]), (4, [(120, 153)])]

    def verify():
        M["split_notices"](oracle, trial, [(0, 0), (140, 141)], sources)

    verify()
    first["backlog_turn_ms"] = "123"
    reject(oracle, verify, "local work skipped a held file notice")
    del first["backlog_turn_ms"]
    mutations(oracle, verify, [(early, "hint", "1"), (early, "held_file_hints", "2"),
                              (later, "hint", "1"), (request, "return_us", "119"),
                              (request, "reason", "notice")])
    sources[0][1][0] = (90, 150)
    sources[1][1][0] = (91, 156)
    verify()
    # A notice outcome alone permits either source. A recorded first
    # publication must still be present at the claim, including held bits.
    request.update(reason="notice", wake="notice", notice_handoff=dict(first_post=dict(kind="file")))
    verify()
    mutations(oracle, verify, [(early, "held_file_hints", "0")])
    request["notice_handoff"]["first_post"]["kind"] = "writer"
    verify()
    mutations(oracle, verify, [(early, "hint", "3")])
    del request["notice_handoff"]
    request.update(reason="due", wake="writer")
    mutations(oracle, verify, [(early, "held_file_hints", "0"), (later, "hint", "2")])
    trial["idle_windows"] = [first]
    verify()
    mutations(oracle, verify, [(trial["idle_report"], "coalesced", "1")])
    trial["idle_report"]["blocking_waits"] = dict(writer_interrupts="1")
    trial["preparation_waves"] = [dict(metadata=dict(ready_us="20", taken_us="40"),
                                       content=dict(ready_us="60", taken_us="80"))]
    trial["jobs"] = [dict(schema="kn.page_io.v1", reporting=dict(first_wait_us="120",
                          consumer_wait=dict(wait_crossings="0", resumed_us="153")))]
    early["writer_check"] = dict(wait_crossings="0", raised_us="121")

    def posted():
        M["wait_notices"](oracle, trial, [(0, 0), (140, 141)], True)

    posted()
    mutations(oracle, posted, [(early["writer_check"], "raised_us", "125")])
    parts = M["writer_wait_parts"]([(10, dict(resumed_us="61")), (65, dict(resumed_us="97"))],
        [dict(wait_requests=[dict(reason=k, entry_us=str(a), deadline_us=str(d), return_us=str(b), wake=w)
                             for k, a, d, b, w in (("notice", 5, 20, 25, "notice"), ("due", 30, 48, 50, "writer"),
                                                    ("end", 60, 70, 100, "timeout"), ("end", 110, 109, 110, "expired"))])])
    oracle.check(parts == dict(notice=dict(before_us=10, late_us=5), due=dict(before_us=18, late_us=2),
                               end=dict(before_us=6, late_us=27)), "intersections on each side of all three deadlines")


def wait_handoff_controls(oracle):
    # The deadline is at 40. The first writer notice arrives after it.
    post = dict(kind="writer", posted_us="45", notify_us="50", wait_crossings="6")
    handoff = dict(wake_us="70", observed_at_wake=True, first_post=post)
    request = dict(reason="due", wake="writer", entry_us="20", deadline_us="40", return_us="80",
                   notice_handoff=handoff)
    claim = dict(wait_crossings="6", raised_us="45")
    window = dict(queue_fill=None, after_turn="7", wait_requests=[request], checks=[dict(writer_check=claim)])
    cursor = dict(wait_crossings="6", resumed_us="90")
    job = dict(schema="kn.page_io.v1", reporting=dict(first_wait_us="42", consumer_wait=cursor))
    file = dict(ready_us="39", taken_us="65")
    trial = dict(idle_windows=[window], jobs=[job], preparation_waves=[dict(metadata=file, content=file)])

    def run():
        return M["notice_handoffs"](oracle, trial, "pressure")

    row = run()["samples"][0]
    oracle.check(row == dict(after_turn=7, request=1, reason="due", wake="writer", first_source="writer",
                             observed_at_wake=True, before_post_us=25, post_to_notify_us=5, notify_to_wake_us=20,
                             timeout_wait_us=0, notice_relock_us=10, wake_late_us=30, relock_late_us=10),
                 "separate posting delay, wake and state relock")
    clip = M["notice_parts"]
    oracle.check(clip(request, 43, 72) == dict(before_post_us=2, post_to_notify_us=5, notify_to_wake_us=20,
                                              timeout_wait_us=0, notice_relock_us=2),
                 "charge only time shared with the writer")
    mutations(oracle, run, [(request, "notice_handoff", None), (handoff, "observed_at_wake", 1),
                            (handoff, "wake_us", "49"), (handoff, "wake_us", "81"), (handoff, "first_post", None),
                            (handoff, "first_post", dict(post, extra=1)), (handoff, "observed_at_wake", False),
                            (post, "kind", "file"), (post, "wait_crossings", "7"), (post, "posted_us", "19"),
                            (post, "notify_us", "44"), (claim, "raised_us", "46"), (cursor, "resumed_us", "49"),
                            (window, "wait_requests", [request, request]), (request, "wake", "timeout")])
    handoff.update(wake_us="41", observed_at_wake=False)
    late = run()
    oracle.check(late["posts_during_relock"] == 1 and late["notify_to_wake_us"] == M["dist"]([]) and
                 late["samples"][0]["timeout_wait_us"] == 21 and late["samples"][0]["notice_relock_us"] == 39 and
                 clip(request, 42, 72)["notice_relock_us"] == 30, "a late post did not wake the thread")
    handoff["wake_us"] = "50"
    oracle.check(run()["posts_during_relock"] == 1, "tied notify after timeout")
    handoff["observed_at_wake"] = True
    oracle.check(run()["notify_to_wake_us"] == M["dist"]([0]), "tied notify before wake")
    window["checks"] = []
    handoff.update(wake_us="40", observed_at_wake=False, first_post=None)
    request["wake"] = "timeout"
    oracle.check(run()["samples"][0]["timeout_wait_us"] == 20, "no post even after relock")
    mutations(oracle, run, [(handoff, "wake_us", "39"), (handoff, "observed_at_wake", True)])
    handoff.update(wake_us="55", observed_at_wake=True, first_post=post)
    del post["wait_crossings"]
    post.update(kind="file")
    request.update(reason="notice", wake="notice")
    trial["jobs"] = []
    oracle.check(run()["samples"][0]["first_source"] == "file", "post while file queue holds the result")
    mutations(oracle, run, [(file, "ready_us", "46"), (file, "taken_us", "49"), (request, "reason", "due"),
                            (request, "wake", "fill"), (window, "queue_fill", dict(posted_us="41"))])
    post.update(kind="fill")
    window["queue_fill"] = dict(posted_us="45")
    oracle.check(run()["samples"][0]["first_source"] == "fill", "a second source may win at relock")
    request.update(wake="fill")
    oracle.check(run()["samples"][0]["wake"] == "fill", "fill wins alone")
    mutations(oracle, run, [(window, "queue_fill", None), (post, "posted_us", "44"), (post, "kind", "lost")])


def wait_controls(oracle):
    # Separate scheduler and publication origins, with a notice before
    # the due time, one extra turn and a late return from the remainder.
    def hist(n, middle, upper, high):
        return dict(samples=str(n), max_us=str(high), p50_upper_us=str(middle),
                    p95_upper_us=str(upper), p99_upper_us=str(upper))

    def request(reason, outcome, checks, now, until, back, decided, entry, deadline, returned):
        return dict(reason=reason, wake=outcome, checks_before=str(checks), decided_ms=str(now),
                    until_ms=str(until), return_ms=str(back), decided_us=str(decided), entry_us=str(entry),
                    deadline_us=str(deadline), return_us=str(returned))

    notice = request("notice", "notice", 0, 701, 901, 731, 1000, 1025, 201000, 31000)
    due = request("due", "timeout", 0, 732, 750, 751, 32000, 33000, 50000, 51000)
    end = request("end", "timeout", 1, 772, 901, 911, 72000, 75000, 201000, 211000)
    expired = request("notice", "expired", 0, 930, 1130, 1130, 230000, 430001, 430000, 430001)
    first = dict(after_turn="1", start_us="950", return_us="218000", start_ms="700", window_tick_ms="701",
                 return_ms="919", deadline_ms="901", checks=[dict(checked_ms="752", current=True)],
                 wait_requests=[notice, due, end])
    second = dict(after_turn="3", start_us="229000", return_us="431000", start_ms="930", window_tick_ms="930",
                  return_ms="1131", deadline_ms=None, checks=[], wait_requests=[expired])
    report = dict(schema="kn.analysis_waits.v1", for_due="1", for_notice="2", for_end="1", timeouts="2",
                  notices="1", stops="0", expired_at_entry="1", blocked_us=hist(3, 32767, 262143, 136000),
                  return_lag_us=hist(4, 1, 16383, 10000))
    trial = dict(analysis_turns=[{}, dict(end_us="70000", selection_ms=["770"]), {}],
                 idle_windows=[first, second], idle_report=dict(blocking_waits=report))
    polls = [(0, 1), (52500, 52501), (220000, 220001), (432000, 432001)]

    def run():
        return M["wait_breakdown"](oracle, trial, "handoff", polls)

    result = run()
    oracle.check(result["post_turn_blocked_us"]["sum_us"] == 136000 and
                 result["post_turn_outside_us"]["sum_us"] == 12000 and
                 result["return_lag_us"]["sum_us"] == 11001 and result["wait_overrun_us"]["sum_us"] == 11000 and
                 result["longest"] == dict(after_turn=1, gap_us=220000, before_window_us=950, blocked_us=183975,
                                          outside_waits_us=33075, after_window_us=2000, extra=True, wait_overrun_us=11000),
                 "request latency, late return and time outside the condition variable stay distinct")
    mutations(oracle, run, [
        (first, "window_tick_ms", "700"), (first, "deadline_ms", "900"), (first, "wait_requests", []),
        (second, "wait_requests", [expired] * 33), (notice, "deadline_us", "201025"),
        (notice, "reason", "end"), (notice, "entry_us", "999"), (notice, "wake", "stop"),
        (notice, "return_ms", "733"), (due, "until_ms", "751"), (due, "checks_before", "1"),
        (due, "decided_us", "30999"), (due, "return_us", "49999"), (due, "return_ms", "753"),
        (end, "reason", "notice"), (end, "wake", "notice"), (end, "checks_before", "0"),
        (end, "entry_us", "201000"), (end, "return_us", "218001"), (end, "decided_ms", "769"),
        (expired, "wake", "timeout"), (expired, "return_us", "430002"), (expired, "entry_us", "429999"),
        (expired, "deadline_us", False), (report, "schema", ""), (report, "for_end", "0"),
        (report, "notices", "2"), (report["blocked_us"], "samples", "4"),
        (report["blocked_us"], "p50_upper_us", "16383"), (report["return_lag_us"], "max_us", "9999")])
    # Keep all counts and histograms intact but move the last wait into
    # the extra callback. Replaying just the summary would accept this.
    end.update(decided_us="69999", entry_us="72999", deadline_us="198999", return_us="208999")
    reject(oracle, run, "condition wait overlaps an executing callback")
    end.update(decided_us="72000", entry_us="75000", deadline_us="201000", return_us="211000")
    oracle.check(run() == result, "same wait trace accepted after all malformed controls")

    # An entry hold and the post-service wait can both have zero
    # intervening claims. Separate them using the local turn boundary.
    held = request("notice", "timeout", 0, 701, 801, 801, 1000, 1000, 101000, 101000)
    tail = request("end", "timeout", 0, 821, 901, 901, 121000, 121000, 201000, 201000)
    window = dict(first, checks=[], entry_backlog=True, queue_fill=None, backlog_turn_ms="801",
                  wait_requests=[held, tail])
    counters = dict(report, for_due="0", for_notice="1", notices="0", expired_at_entry="0",
                    blocked_us=hist(2, 131071, 131071, 100000), return_lag_us=hist(2, 0, 0, 0))
    held_trial = dict(diagnostic_not_before_ms="100", idle_windows=[window],
                      idle_report=dict(blocking_waits=counters, page_pressure=dict(signals="0")),
                      analysis_turns=[{}, dict(end_us="120000", selection_ms=["820"])])
    held_polls = [(0, 1), (102000, 102001), (220000, 220001)]

    def delayed():
        return M["wait_breakdown"](oracle, held_trial, "pressure", held_polls)

    oracle.check(delayed()["post_turn_blocked_us"]["sum_us"] == 80000, "entry hold precedes the only turn")
    mutations(oracle, delayed, [(window, "entry_backlog", False), (window, "backlog_turn_ms", "800"),
                                (window, "queue_fill", dict(seen_us="999")), (held, "wake", "fill"),
                                (held_trial, "diagnostic_not_before_ms", "99")])
    window.update(entry_backlog=False, queue_fill=dict(seen_us="999"))
    oracle.check(delayed()["post_turn_blocked_us"]["sum_us"] == 80000, "fresh fill and entry use the same deadline")
    mutations(oracle, delayed, [(window["queue_fill"], "seen_us", "1001")])

    # A writer can also be reported when scheduler time is already past
    # the due tick by the time the waiter reacquires the lock.
    trial["idle_report"]["page_pressure"] = dict(signals="1")
    report.update(schema="kn.analysis_waits.v2", writer_interrupts="1", timeouts="1")
    due["wake"] = "writer"
    claim = first["checks"][0]
    claim["claimed_ms"] = "751"

    def interrupt():
        return M["wait_breakdown"](oracle, trial, "pressure", polls)

    # A file can end the shorter wait, followed by an ordinary due
    # wait interrupted by a writer. Use both clock domains.
    first.update(queue_fill=dict(seen_us="1000"), backlog_turn_ms=None)
    notice.update(until_ms="801", deadline_us="101000")
    reject(oracle, interrupt, "legacy wait shortened to the midpoint")
    trial["fill_not_before_ms"] = "100"
    oracle.check(interrupt()["writer_interrupts"] == 1, "file and writer can preempt a held fill")
    mutations(oracle, interrupt, [(first, "queue_fill", None), (first["queue_fill"], "seen_us", "1001"),
                                  (notice, "wake", "fill"), (trial, "fill_not_before_ms", "99")])
    del trial["fill_not_before_ms"]
    trial["diagnostic_not_before_ms"] = "100"
    first.update(queue_fill=None, entry_backlog=True)
    oracle.check(interrupt()["writer_interrupts"] == 1, "file and writer can preempt a held entry")
    del first["entry_backlog"], trial["diagnostic_not_before_ms"]
    trial["fill_not_before_ms"] = "100"
    first["queue_fill"] = dict(seen_us="1000")
    notice.update(until_ms="800", deadline_us="100000")
    reject(oracle, interrupt, "shorter wait even with matching steady clock")
    del trial["fill_not_before_ms"], first["queue_fill"], first["backlog_turn_ms"]
    notice.update(until_ms="901", deadline_us="201000")
    oracle.check(interrupt()["writer_interrupts"] == 1, "due interruption counted separately")
    reject(oracle, run, "writer wake without a writer")
    mutations(oracle, interrupt, [(due, "wake", "notice"), (notice, "wake", "writer"),
                                  (claim, "claimed_ms", "750"), (report, "writer_interrupts", "0")])

    # Timeout at 201000, leave the stop wait at 204000 and reacquire
    # the state at 211000. No change to the original 136000 us total.
    report.update(schema="kn.analysis_waits.v3", end_wait_us=hist(1, 131071, 131071, 129000),
                  end_relock_us=hist(1, 8191, 8191, 7000))
    reject(oracle, interrupt, "missing end wake")
    end["end_wake_us"] = "204000"
    split = interrupt()
    oracle.check(split["end_wait_us"] == M["dist"]([129000]) and
                 split["end_wait_late_us"] == M["dist"]([3000]) and
                 split["end_relock_us"] == M["dist"]([7000]), "return from wait precedes state reacquisition")
    overlaps = M["writer_end_parts"]([(100000, dict(resumed_us="203000")), (203700, dict(resumed_us="207000"))],
                                      [first, second])
    oracle.check(overlaps == dict(end_wait_us=103300, end_wait_late_us=2300,
                                  end_relock_us=3000, end_relock_late_us=3000),
                 "two writer waits crossing different boundaries")
    mutations(oracle, interrupt, [(end, "end_wake_us", "200999"), (end, "end_wake_us", "211001"),
                                  (end, "end_wake_us", "204001"), (end, "end_wake_us", True),
                                  (report["end_wait_us"], "samples", "0"), (report["end_relock_us"], "max_us", "6999")])
    for other in (expired, notice, due):
        other["end_wake_us"] = other["return_us"]
        reject(oracle, interrupt, "wake endpoint outside a stop-only call")
        del other["end_wake_us"]
    end["end_wake_us"] = "211000"
    report.update(end_wait_us=hist(1, 262143, 262143, 136000), end_relock_us=hist(1, 0, 0, 0))
    oracle.check(interrupt()["end_relock_us"] == M["dist"]([0]), "tied relock clock remains a sample")

    # With no claims, both a pre-turn notice wait and a post-turn
    # stop-only wait carry checks_before=0. Keep the periods distinct.
    notice.update(wake="fill")
    end.update(checks_before="0")
    first.update(checks=[], backlog_turn_ms="742", queue_fill={}, wait_requests=[notice, end])
    trial["idle_report"]["fill_windows"] = "1"
    report.update(schema="kn.analysis_waits.v4", writer_interrupts="0", fill_wakes="1",
                  notices="0", for_due="0", blocked_us=hist(2, 32767, 262143, 136000),
                  return_lag_us=hist(3, 1, 16383, 10000))
    observed = interrupt()
    oracle.check(observed["fill_wakes"] == 1 and observed["post_turn_blocked_us"]["sum_us"] == 136000,
                 "fill wake without a claim, no pre-turn time charged to the tail")
    mutations(oracle, interrupt, [(report, "fill_wakes", "2"), (first, "backlog_turn_ms", "730"),
                                  (notice, "wake", "notice"), (trial["idle_report"], "fill_windows", "0")])


def writer_interval_controls(oracle):
    # An already late consumer, a refill at the same tick as relief,
    # then a second wait spanning the return to the idle mutex.
    cursor = dict(wait_crossings="0", resume_crossings="2", relief_us="35", resumed_us="60")
    report = dict(consumer_wait=cursor, first_wait_us="10", pressure_waits="3", pressure_sleep_us="19")
    jobs = [dict(schema="kn.page_io.v1", reporting=dict(consumer_wait=None)),
            dict(schema="kn.other.v1"), dict(schema="kn.page_io.v1", reporting=report)]
    calls = [dict(reason="notice", wake="timeout", entry_us="2", deadline_us="8", return_us="20"),
             dict(reason="end", wake="expired"),
             dict(reason="end", wake="timeout", entry_us="40", deadline_us="52",
                  end_wake_us="50", return_us="69")]
    pops = [dict(removed_us="31", depth_before_pop="385"),
            dict(removed_us="35", depth_before_pop="384"), dict(removed_us="35", depth_before_pop="384")]
    trial = dict(jobs=jobs, idle_windows=[dict(wait_requests=calls)], drain_batches=[dict(removals=pops)])
    counts = dict(writer_wait_parts=dict(notice=dict(before_us=0, late_us=10), due=dict(before_us=0, late_us=0),
                                         end=dict(before_us=12, late_us=8)),
                  writer_end_parts=dict(end_wait_us=10, end_wait_late_us=0, end_relock_us=10, end_relock_late_us=8),
                  writer_wait_us=M["dist"]([50]), first_crossing_us=M["dist"]([25]))

    def read():
        return M["writer_intervals"](trial, counts)["episodes"]

    expected = dict(writer_page=2, pressure_waits=3, pressure_sleep_us=19, wait_to_resume_us=50,
                    to_first_relief_us=25, between_reliefs_us=0, additional_reliefs=1, last_relief_to_resume_us=25,
                    condition_intersections=[
                        dict(window=1, request=1, reason="notice", wake="timeout", overlap_begin_us=0, overlap_end_us=10,
                             writer_start_minus_deadline_us=2, consumer_return_lag_us=12, before_us=0, late_us=10),
                        dict(window=1, request=3, reason="end", wake="timeout", overlap_begin_us=30, overlap_end_us=50,
                             writer_start_minus_deadline_us=-42, consumer_return_lag_us=17, before_us=12, late_us=8,
                             end_relock_us=10, end_relock_late_us=8)])
    oracle.check(read() == [expected], "page ordinal, distinct crossings, signed offsets and clipped return")
    mutations(oracle, read, [(cursor, "resume_crossings", "3"), (cursor, "relief_us", "36"),
                             (calls[-1], "entry_us", "19"), (calls[-1], "end_wake_us", "51"),
                             (calls[0], "deadline_us", "18"), (counts, "first_crossing_us", M["dist"]([26]))])
    oracle.check(read() == [expected], "writer breakdown recovered after invalid observations")
    jobs.clear()
    none = dict(writer_wait_parts=M["writer_wait_parts"]([], []), writer_end_parts=M["writer_end_parts"]([], []),
                writer_wait_us=M["dist"]([]), first_crossing_us=M["dist"]([]))
    oracle.check(not M["writer_intervals"](trial, none)["episodes"], "an unthrottled run has no episode")


def pressure_controls(oracle):
    def job(start, resumed, generation):
        wait = dict(wait_crossings=str(generation), wait_pops=str(generation), wait_depth="384",
                    resumed_us=str(resumed), relief_pop=str(generation + 1))
        return dict(schema="kn.page_io.v1", reporting=dict(first_wait_us=str(start), consumer_wait=wait))

    def window(index, generation, start, end, raised, checked, fresh):
        probe = dict(wait_crossings=str(generation), raised_us=str(raised), checked_us=str(checked),
                     depth="384", pops="1", crossings="1", file_ready=False)
        request = dict(checks_before="0", entry_us=str(start + 1), return_us=str(checked - 1), wake="notice")
        return dict(after_turn=str(index), start_us=str(start), return_us=str(end), wait_requests=[request],
                    deadline_ms="200" if fresh else None, checks=[dict(hint="4", current=fresh, writer_check=probe)])

    past = window(1, 0, 26, 38, 12, 31, False)
    live = window(2, 1, 39, 95, 44, 55, True)
    # A real crossing already relieved the first wait. At the two probes
    # the depth is identical, but only the second one may wake the consumer.
    report = dict(signals="2", claims="2", replaced="0", page_only_turns="1")
    jobs = [job(10, 22, 0), job(40, 90, 1)]
    removals = [dict(removed_us=str(at), depth_before_pop="384") for at in (20, 70)]
    event = dict(selected=M["STAGES"][M["EVENTS"]])
    turn = dict(begin_us="61", end_us="75", decisions=[event])
    t = dict(jobs=jobs, idle_report=dict(page_pressure=report), idle_windows=[past, live],
             analysis_turns=[dict(decisions=[event]), dict(decisions=[]), turn],
             drain_batches=[dict(removals=removals[:1]), dict(removals=removals[1:]), dict(removals=[])])
    polls = [(0, 0), (38, 38), (60, 60)]

    def run(mode="pressure"):
        return M["writer_wakeups"](oracle, t, mode, polls)

    s = run()
    oracle.check(s["current"] == s["stale"] == s["first_relief_in_turn"] == s["page_only_relief"] == 1 and
                 s["writer_wait_us"]["sum_us"] == 62 and s["wait_in_condition_us"]["sum_us"] == 14 and
                 s["first_crossing_us"]["sum_us"] == 40, "one actual relief despite two checks at depth 384")
    following = deepcopy(t)
    later = following["analysis_turns"][-1]
    later["decisions"] = []
    following["analysis_turns"].append(dict(begin_us="75", end_us="85", decisions=[event]))
    following["drain_batches"][1]["removals"][0]["removed_us"] = "75"
    following["idle_windows"][1]["return_us"] = "75"
    tied = M["writer_wakeups"](oracle, following, "pressure", polls)
    oracle.check(tied["pressure_turns"] == 1 and tied["first_relief_in_turn"] == tied["page_only_relief"] == 0,
                 "a pop in the next turn can share the end timestamp")
    older = deepcopy(t)
    earlier = older["idle_windows"][0]
    earlier.update(start_us="96", return_us="115", wait_requests=[])
    earlier["checks"][0]["writer_check"].update(pops="2", crossings="2", checked_us="99", depth="383")
    older["idle_windows"] = [earlier]
    older["analysis_turns"] = [dict(decisions=[event])]
    older["drain_batches"] = [dict(removals=removals),
                               dict(removals=[dict(removed_us="125", depth_before_pop="383")])]
    older["idle_report"]["page_pressure"].update(claims="1", page_only_turns="0")

    def supersession():
        return M["writer_wakeups"](oracle, older, "pressure", polls)

    reject(oracle, supersession, "older signal still pending after two completed waits")
    later_wait = older["jobs"][1]["reporting"]["consumer_wait"]
    later_wait["resumed_us"] = "104"
    oracle.check(supersession()["pending"] == 1, "the newer notice may arrive after the earlier claim")
    later_wait["resumed_us"] = "90"
    earlier["checks"][0]["writer_check"].update(wait_crossings="1", raised_us="44")
    older["idle_report"]["page_pressure"]["replaced"] = "1"
    oracle.check(supersession()["stale"] == 1, "only the most recent stale notice survives")
    mutations(oracle, supersession, [(earlier["checks"][0]["writer_check"], "depth", "382")])
    reject(oracle, lambda: run("handoff"), "writer signal in the file-only control")
    a, b = (w["checks"][0] for w in (past, live))
    probe = b["writer_check"]
    mutations(oracle, run, [
        (a, "current", True), (b, "current", False), (probe, "depth", "383"), (probe, "depth", "385"),
        (probe, "raised_us", "39"), (probe, "checked_us", "61"), (probe, "checked_us", "53"),
        (probe, "pops", "0"), (probe, "pops", "2"), (probe, "wait_crossings", "0"),
        (probe, "crossings", "2"), (probe, "file_ready", 0), (report, "signals", "1"),
        (report, "claims", "1"), (report, "replaced", "1"), (report, "page_only_turns", "0"),
        (jobs[1]["reporting"]["consumer_wait"], "wait_crossings", "0"), (removals[0], "depth_before_pop", "383")])
    report.update(claims="1", replaced="1")
    past["checks"] = []
    oracle.check(run()["first_relief_in_turn"] == 1, "a newer signal replaces an unclaimed prior episode")
    report["replaced"] = "0"
    reject(oracle, run, "unexplained earlier pressure signal")
    report["replaced"] = "1"
    b["hint"] = "5"
    report["page_only_turns"] = "0"
    probe["file_ready"] = True
    joint = run()
    oracle.check(joint["pressure_turns"] == 1 and joint["page_only_relief"] == 0,
                 "shared file and writer notice cannot claim a dedicated wake")


def handoff_controls(oracle):
    def batch(first, end, spent=False):
        return dict(drain_start_us=str(first), prepared_us=str(end), shutdown=False,
                    exit_reason="budget" if spent else "empty", removals=[])

    def wave(take, submit):
        return dict(metadata=dict(ready_us=str(take - 1), taken_us=str(take)), content=dict(queued_us=str(submit)),
                    eligible_us=str(submit + 20))

    report = dict(schema="kn.image_content_handoff.v1", candidates="3", queued="1", busy="0", no_slot="1",
                  no_budget="1", not_due="0", refused="0", faults="0")
    trial = dict(content_handoff=report, preparation_waves=[{}, wave(10, 11), wave(40, 54), wave(80, 92)],
                 drain_batches=[batch(9, 13), batch(38, 45), batch(79, 88, True)],
                 sweeps=[dict(manifest_end_us="50"), dict(manifest_end_us="76")])
    polls = [(51, 55), (90, 95)]

    def run(mode="handoff"):
        return M["content_handoff"](oracle, trial, mode, polls)

    result = run()
    oracle.check(result["content_origins"] == ["drain", "later_poll", "later_poll"] and
                 result["drain_to_request_us"]["sum_us"] == 27, "immediate submission and two bounded deferrals")
    for i, w in enumerate(trial["preparation_waves"]):
        w["handoff_no_budget"] = i == 3
    oracle.check(run() == result, "explicit deferral agrees with the complete handoff ledger")
    mutations(oracle, run, [(trial["preparation_waves"][3]["metadata"], "ready_us", "50")])
    mutations(oracle, run, [(trial["preparation_waves"][i], "handoff_no_budget", i != 3) for i in range(1, 4)])
    polls.insert(1, (88, 89))
    reject(oracle, run, "a later request cannot skip the next poll after the spent budget")
    polls.pop(1)
    for w in trial["preparation_waves"]:
        del w["handoff_no_budget"]
    reject(oracle, lambda: run("signal"), "unexpected early work")
    mutations(oracle, run, [
        (report, "candidates", "2"), (report, "queued", "2"), (report, "busy", "1"),
        (report, "queued", True), (report, "faults", "1"), (report, "schema", ""),
        (trial["drain_batches"][0], "shutdown", True), (trial["drain_batches"][0], "prepared_us", "10"),
        (trial["drain_batches"][2], "removals", [1]), (trial["sweeps"][0], "manifest_end_us", "39"),
        (trial["preparation_waves"][1]["content"], "queued_us", "8"),
        (trial["preparation_waves"][2]["content"], "queued_us", "47")])
    # Both possible explanations fall on wave two. They cannot also
    # account for wave three, which has neither pressure nor a spent budget.
    trial["drain_batches"][1]["exit_reason"] = "budget"
    trial["drain_batches"][2]["exit_reason"] = "empty"
    reject(oracle, run, "one stalled interval counted as two deferrals")
    trial["drain_batches"][1]["exit_reason"] = "empty"
    trial["drain_batches"][2]["exit_reason"] = "budget"
    report.update(candidates="0", queued="0", no_slot="0", no_budget="0")
    trial["preparation_waves"][1] = wave(10, 21)
    polls.append((20, 22))
    oracle.check(run("signal")["content_origins"] == ["later_poll"] * 3, "ordinary poll fallback")
    trial["preparation_waves"][1] = wave(21, 21)
    oracle.check(run("timer")["content_origins"][0] == "same_poll", "same poll at equal timestamps")
    reject(oracle, run, "handoff mode requires counts even when nothing queued")


def deferred_controls(oracle):
    wave = dict(handoff_no_budget=True, metadata=dict(ticket="2", queued_us="20", taken_us="30"),
                content=dict(queued_us="60", ready_us="65"))
    waves = [{}, wave]
    claim = dict(deferred_metadata_ticket="2")

    def verify(mask=1, ready=True):
        return M["deferred_claim"](oracle, waves, claim, mask, 15, 40, ready)

    oracle.check(verify() == verify(5) == 2, "metadata with or without a combined writer claim")
    reject(oracle, lambda: verify(4), "pressure alone cannot consume deferred metadata")
    reject(oracle, lambda: verify(1, False), "deferred ticket must make the file check current")
    mutations(oracle, verify, [(claim, "deferred_metadata_ticket", v) for v in ("0", "3", 2, "02")] + [
        (wave, "handoff_no_budget", False), (wave["metadata"], "taken_us", "41"),
        (wave["metadata"], "taken_us", "14"), (wave["content"], "queued_us", "39")])
    claim["deferred_metadata_ticket"] = "0"
    oracle.check(not verify(4, False), "pressure-only check preserves the metadata opportunity")
    claim["deferred_metadata_ticket"] = "2"

    def action(name, a, b):
        return dict(task=name, begin_us=str(a), end_us=str(b), after_drains="0")

    first = dict(checks=[claim], deadline_ms="200")
    trial = dict(consumer_activities=[action("bundle", 1, 12), action("admit", 18, 21), action("bundle", 80, 82)],
                 preparation_waves=waves, idle_windows=[first])

    def intervals():
        row = dict(page_to_admit_us=10, page_to_read_us=70)
        M["image_admission_intervals"](oracle, trial, [row])
        return row

    result = intervals()
    oracle.check(list(result["admission_intervals_us"].values()) == [4, 6, 2, 10, 30, 5, 13] and
                 result["deferred_metadata_claim"] == "extra_poll", "complete page-to-read partition")
    first["deadline_ms"] = None
    oracle.check(intervals()["deferred_metadata_claim"] == "late", "late check before the next ordinary poll")
    mutations(oracle, intervals, [(first, "checks", [claim, claim]), (wave["content"], "ready_us", "79"),
                                   (wave["metadata"], "queued_us", "16")])
    first["checks"] = []
    oracle.check(intervals()["deferred_metadata_claim"] == "unclaimed", "no claim does not create a turn")


def refill_controls_after_turn(oracle):
    # Both samples at a boundary tick can fall on either side of the
    # depth check. In between they restrict, but do not fix, the count.
    for n in range(5):
        def select():
            M["check_selection_depth"](oracle, ["4", "6", "6", "9"], n, 6, 6)
        if n in (1, 2, 3):
            select()
        else:
            reject(oracle, select, "selection misses an earlier push or counts a future one")
    reject(oracle, lambda: M["check_selection_depth"](oracle, ["4", "6"], 1, 7, 8),
           "an admission before the turn cannot be omitted from its first decision")
    # Two insertions share the turn tick and two share the deadline.
    # A repeated end request does not charge the same turn twice.
    ticks = [4, 6, 7, 10, 10, 11, 12, 13, 13, 14, 17, 18]
    attempt = dict(reason="end", wake="timeout", entry_us="11", deadline_us="13", end_wake_us="14")
    again = dict(attempt, entry_us="15", deadline_us="17", end_wake_us="19")
    interval = dict(after_turn="1", deadline_ms="20", idle_entry_queue=dict(pops="1", after_drains="0"),
                    wait_requests=[dict(reason="end", wake="expired"), attempt, again])
    t = dict(diagnostic_admissions=dict(inserted_us=list(map(str, ticks))), idle_windows=[interval],
             analysis_turns=[{}, dict(end_us="10", decisions=[dict(selected="pipeline_events")])],
             drain_batches=[dict(removals=[{}, {}])])

    def read():
        return M["refill_timing"](oracle, t)

    expected = dict(reason="end", wait_request=2, remaining_us=3, at_turn_end=2, admitted_before_deadline=2,
                    at_deadline=2, queued_before_deadline=4)
    oracle.check(read() == dict(insertions=12, extra_turns=1, measured_turns=1, admitted_before_deadline=2,
                                extra_turn_refills=[dict(after_turn=1, end_attempts=2, skipped_requests=1,
                                                        first_end=expected)], final_interval=expected),
                 "one deadline after each extra turn with both ties excluded")
    mutations(oracle, read, [(attempt, "entry_us", "9"), (attempt, "end_wake_us", "12"),
                             (interval["idle_entry_queue"], "pops", "6")])
    interval["wait_requests"] = interval["wait_requests"][:1]
    oracle.check(not read()["measured_turns"] and read()["final_interval"] is None and
                 read()["extra_turn_refills"][0]["first_end"] is None, "expired request never waited")
    interval.update(deadline_ms=None, wait_requests=[dict(reason="notice", wake="fill", deadline_us="13",
                                                       return_us="14")])
    t["analysis_turns"][0] = dict(end_us="10")
    oracle.check(read()["extra_turns"] == 0 and
                 read()["final_interval"] == dict(expected, wait_request=1, queued_before_deadline=6, reason="notice"),
                 "final window reached the deadline without service")
    interval["wait_requests"][0]["return_us"] = "12"
    oracle.check(read()["final_interval"] is None, "a deadline after return cannot contribute a measurement")

    # Of four events at entry, two have since been removed.
    # The remaining FIFO suffix holds two old, one extra and two newer events.
    t = dict(idle_windows=[dict(deadline_ms="10")], shutdown_queue={})
    q = t["shutdown_queue"]
    for key, pops, depth in [("before_idle", 1, 4), ("last_event_return", 3, 3), ("completion_poll", 3, 5),
                             ("capture_joined", 3, 5), ("writer_joined", 3, 5)]:
        q[key] = dict(pops=str(pops), depth=str(depth))
    origin = M["shutdown_origin"](oracle, t, 5)
    oracle.check(origin["refill_timing"] is None and origin["final_extra_turn"] and
                 origin["shutdown_origin_totals"] == dict(carried_into_idle=2, through_extra_callback=1,
                     through_completion_poll=2, through_capture_join=0, through_writer_join=0), "retained FIFO suffix")
    reject(oracle, lambda: M["shutdown_origin"](oracle, t, 4), "one missing shutdown event")
    q["last_event_return"] = dict(pops="1", depth="0")
    q["before_idle"] = dict(pops="3", depth="2")
    t["idle_windows"][-1]["deadline_ms"] = None
    oracle.check(M["shutdown_origin"](oracle, t, 5)["shutdown_origin_totals"]["through_completion_poll"] == 3,
                 "earlier callback cannot move the final idle boundary back")


def shutdown_controls(oracle):
    def mark(calls, pops, depth, tick):
        return dict(after_drains=str(calls), pops=str(pops), depth=str(depth), at_us=str(tick))

    def pop(sequence, depth, tick):
        return dict(record_cost=dict(event_sequence=str(sequence)), depth_before_pop=str(depth), removed_us=str(tick))

    def action(task, begin, end, calls):
        return dict(task=task, begin_us=str(begin), end_us=str(end), after_drains=str(calls))

    # Both final counters become visible *before* their events. Two
    # identical clock readings do not erase either intervening arrival.
    q = dict(last_service_poll=mark(0, 0, 2, 12), before_idle=mark(1, 3, 0, 18),
             last_event_return=mark(1, 3, 0, 17), completion_poll=mark(1, 3, 1, 31),
             capture_joined=mark(1, 3, 2, 31), writer_joined=mark(1, 3, 3, 39),
             after_drain=mark(2, 6, 0, 55), capture_result_sequence="8", last_receipt_sequence="9")
    a = [action("poll", 11, 12, 0), action("poll", 30, 31, 1),
         action("worker_join", 31, 31, 1), action("writer_join", 31, 38, 1)]
    page = dict(schema="kn.page_io.v1", queued_us="8", dispatched_us="20", writer_return_us="30",
                reporting=dict(push_start_us="27", push_end_us="28", capture_depth_before="0", consumer_wait=None))
    image = dict(schema="kn.artifact_io.v1", family="image_reads", id="10", dispatched_us="5", writer_return_us="10")
    sweep = dict(trigger_read_set_id="10", interleaved_family=None, manifest_start_us="12", manifest_end_us="13")
    normal = dict(drain_tail=dict(post_drain_ends_us=dict(drain_accounting="16")),
                  removals=[pop(3, 2, 13), pop(4, 2, 14), pop(5, 1, 15)])
    final = dict(drain_tail=dict(consumer_entry_us="40", post_drain_ends_us=dict(status_record="54")),
                 removals=[pop(7, 3, 41), pop(8, 2, 42), pop(9, 1, 43)])
    turn = dict(end_us="17", decisions=[dict(selected="pipeline_events")])
    check = dict(pops="3", depth="0", checked_us="20")
    window = dict(start_us="19", after_turn="1", deadline_ms=None, checks=[dict(writer_check=check)])
    t = dict(shutdown_queue=q, consumer_activities=a, jobs=[image, page], sweeps=[sweep],
             analysis_turns=[turn], idle_windows=[window], drain_batches=[normal, final])

    def verify():
        return M["shutdown_timing"](oracle, t, 3)

    result = verify()
    oracle.check(result["late_capture_result"] and result["late_writer_receipt"] and
                 result["last_ordinary_turn"] == dict(arrivals=1, removals=3, elapsed_us=6) and
                 result["final_idle_window"] == dict(arrivals=1, removals=0, elapsed_us=13) and
                 result["through_capture_join"] == dict(arrivals=1, removals=0, elapsed_us=0) and
                 result["through_writer_join"] == dict(arrivals=1, removals=0, elapsed_us=8) and
                 result["completion_to_status_us"] == 24, "late events in distinct join intervals")
    mutations(oracle, verify, [
        (q, "last_receipt_sequence", "8"), (q, "capture_result_sequence", "9"),
        (q["capture_joined"], "depth", "1"), (q["completion_poll"], "depth", "0"),
        (q["before_idle"], "depth", "1"), (q["completion_poll"], "at_us", "29"),
        (q["last_event_return"], "at_us", "18"), (q["writer_joined"], "pops", "4"),
        (q["after_drain"], "at_us", "53"), (q["after_drain"], "depth", "1"),
        (q["last_service_poll"], "after_drains", "1"), (q["last_service_poll"], "depth", True),
        (page["reporting"], "capture_depth_before", "1"), (page, "writer_return_us", "32"),
        (sweep, "manifest_end_us", "18"), (q, "completion_poll", dict(q["completion_poll"], extra=1))])
    reject(oracle, lambda: M["shutdown_timing"](oracle, t, 2), "backlog omits a late event")
    # The third insertion and the first pop share a clock tick. The
    # receipt's depth puts the third insertion after that removal.
    profile = dict(schema="kn.diagnostic_admissions.v1", inserted_us=["7", "10", "13", "27", "31", "34"],
                   depth_before=["0", "1", "1", "0", "1", "2"])
    t["diagnostic_admissions"] = profile
    oracle.check(verify() == result, "extra clocks preserve the shutdown samples")
    mutations(oracle, verify, [(profile["depth_before"], 2, "2"), (profile["depth_before"], 3, "1"),
                               (profile["inserted_us"], 2, "12"), (profile["inserted_us"], 3, "26"),
                               (profile["inserted_us"], 4, "30"), (profile["inserted_us"], 4, "32"),
                               (profile["inserted_us"], 1, 10), (profile["depth_before"], 1, "01"),
                               (profile, "inserted_us", None), (profile, "depth_before", ["0"] * 7)])
    del t["diagnostic_admissions"]
    oracle.check(M["shutdown_origin"](oracle, t, 3)["shutdown_origin_totals"] ==
                 dict(carried_into_idle=0, through_extra_callback=0, through_completion_poll=1,
                      through_capture_join=1, through_writer_join=1), "two final arrivals at separate joins")
    # At 20 the previous drain is over and the next push cannot start
    # until 27. The pop prefix alone permits the impossible depth of one.
    mutations(oracle, verify, [(check, "depth", "1")])
    window["checks"] = []
    window["idle_entry_queue"] = dict(q["before_idle"])
    verify()
    mutations(oracle, verify, [(window["idle_entry_queue"], "depth", "1")])
    del window["idle_entry_queue"]
    # An extra turn can drain a full last batch during the wait.
    t["analysis_turns"].insert(0, dict(end_us="12", decisions=[]))
    a.insert(1, action("poll", 12, 12, 0))
    window.update(start_us="12", deadline_ms="1")
    q["before_idle"] = mark(0, 0, 2, 12)
    q["completion_poll"]["depth"] = q["capture_joined"]["depth"] = "3"
    extra = verify()
    oracle.check(not extra["late_capture_result"] and not extra["late_writer_receipt"] and
                 extra["final_idle_window"] == dict(arrivals=4, removals=3, elapsed_us=19) and
                 extra["after_last_callback"]["arrivals"] == 3, "optional turn consumes existing work")
    mutations(oracle, verify, [(q["before_idle"], "depth", "1"), (q["capture_joined"], "depth", "2")])
    # Already empty at writer join. No shutdown pop is invented.
    normal["removals"].extend([pop(7, 3, 31), pop(8, 2, 31), pop(9, 1, 31)])
    final["removals"] = []
    normal["drain_tail"]["post_drain_ends_us"]["drain_accounting"] = turn["end_us"] = "31"
    a[2]["begin_us"] = "31"
    for key, tick in (("last_event_return", 31), ("completion_poll", 31), ("capture_joined", 31), ("writer_joined", 39)):
        q[key] = mark(1, 6, 0, tick)
    empty = M["shutdown_timing"](oracle, t, 0)
    oracle.check(empty["final_cleanup"]["removals"] == empty["through_writer_join"]["arrivals"] == 0,
                 "empty shutdown retains its timing")


def retry_controls(oracle):
    event = dict(selected=M["STAGES"][M["EVENTS"]])
    batch = dict(exit_reason="budget", removals=[1, 2])
    entry = dict(after_drains="1", pops="2", depth="256", at_us="11")
    w = dict(idle_entry_queue=entry, after_turn="1", start_us="12", backlog_turn_ms="31",
             deadline_ms="230", wait_requests=[])
    ledger = dict(backlog_windows="1", backlog_turns="1")
    t = dict(idle_report=ledger, idle_windows=[w], shutdown_queue=dict(before_idle=entry),
             analysis_turns=[dict(decisions=[event], end_us="10"), dict(decisions=[event], end_us="20")],
             drain_batches=[batch, dict(exit_reason="budget", removals=[3]), dict(removals=[4])])

    def verify(mode="pressure"):
        return M["backlog_retry"](oracle, t, mode)

    oracle.check(verify() == dict(eligible_windows=1, backlog_turns=1, notice_turns=0, expired_windows=0,
                 retry_pops=1, retry_windows=[dict(after_turn=1, pending=256, service="backlog",
                                                  event_calls=1, removals=1)]), "half full, one local retry")
    reject(oracle, lambda: verify("handoff"), "local turn outside pressure mode")
    mutations(oracle, verify, [(entry, "depth", "255"), (entry, "depth", "513"), (entry, "at_us", "9"),
              (entry, "at_us", "13"), (entry, "after_drains", "0"), (entry, "pops", "1"),
              (ledger, "backlog_windows", "0"), (ledger, "backlog_turns", "0"),
              (batch, "exit_reason", "empty"), (w, "backlog_turn_ms", None),
              (w, "wait_requests", [dict(reason="notice")]),
              (t["shutdown_queue"], "before_idle", dict(entry, depth="257"))])
    # Identical queue history. An empty exit could not grant a retry
    # on v3. A v4 ordinary return can, even without a budget exit.
    ledger.update(schema="kn.analysis_idle.v4", backlog_policy="ordinary_return")
    w["entry_backlog"] = True
    for reason in ("empty", "limit", "budget"):
        batch["exit_reason"] = reason
        replay = verify()
        oracle.check(replay["entry_without_budget"] == int(reason != "budget") and
                     replay["retry_windows"][0]["ordinary_drain_exit"] == reason and
                     replay["retry_pops"] == 1, "retry reason and queue position")
    mutations(oracle, verify, [(ledger, "backlog_policy", "budget"), (ledger, "schema", "kn.analysis_idle.v3"),
                              (w, "entry_backlog", False), (w, "entry_backlog", 1), (entry, "depth", "255")])
    t["diagnostic_fill_depth"] = "128"
    entry["depth"] = "128"
    oracle.check(verify()["retry_pops"] == 1, "early entry is inclusive at 128")
    mutations(oracle, verify, [(entry, "depth", "127"), (w, "entry_backlog", False)])
    t["diagnostic_not_before_ms"] = "100"
    w.update(window_tick_ms="30", backlog_turn_ms="130", wait_requests=[dict(reason="notice", until_ms="130")])
    oracle.check(verify()["retry_pops"] == 1, "entry hold permits the midpoint")
    mutations(oracle, verify, [(w, "backlog_turn_ms", "129"), (w["wait_requests"][0], "until_ms", "230"),
                               (w["wait_requests"][0], "until_ms", "129")])
    del t["diagnostic_not_before_ms"]
    reject(oracle, verify, "entry hold needs a registered policy")
    w.update(backlog_turn_ms="31", wait_requests=[])
    del t["diagnostic_fill_depth"]
    reject(oracle, verify, "default entry must wait at 128")
    entry["depth"] = "256"
    del w["entry_backlog"]
    reject(oracle, verify, "missing locked entry decision")
    del ledger["schema"], ledger["backlog_policy"]
    w["backlog_turn_ms"] = None
    ledger["backlog_turns"] = "0"
    oracle.check(verify()["notice_turns"] == 1 and not verify()["retry_pops"], "notice uses the slot")
    w["deadline_ms"] = None
    oracle.check(verify()["expired_windows"] == 1, "no turn after expiry")
    entry["depth"] = "255"
    ledger["backlog_windows"] = "0"
    oracle.check(not verify()["retry_windows"], "below half waits normally")
    entry.update(depth="300", at_us="21", pops="3", after_drains="2")
    t["analysis_turns"].append(dict(decisions=[], end_us="21"))
    w.update(after_turn="3", start_us="22")
    oracle.check(not verify()["eligible_windows"], "earlier budget exit cannot rearm a later ordinary window")
    ledger.update(schema="kn.analysis_idle.v4", backlog_policy="ordinary_return", backlog_windows="1")
    w["entry_backlog"] = True
    replay = verify()
    oracle.check(replay["expired_windows"] == replay["entry_without_budget"] == 1 and
                 replay["retry_windows"][0]["ordinary_drain_exit"] is None, "no event dispatch before entry")
    ledger["backlog_windows"] = "0"
    w["entry_backlog"] = False
    oracle.check(not verify("handoff")["eligible_windows"], "entry disabled outside the pressure workload")


def pop_admission_controls(oracle):
    row = dict(depth_before_pop="1", pop_lock=dict(lock_acquired_us="10"), removed_us="14")
    batch = dict(removals=[row], empty_pop_lock=dict(lock_acquired_us="18"))
    trial = dict(jobs=[], idle_windows=[], drain_batches=[batch], pop_handoff_schema="kn.pop_handoff.v2")

    def replay(first=10, observed=10, following=18):
        bounds = [(first, first, 0), (following, following, 0)]
        M["check_admissions"](oracle, trial, [row], bounds, dict(locked=(0, 1, observed), next=(1, 1, 20)))

    replay()
    reject(oracle, lambda: replay(11, 11), "a later producer cannot contribute to locked depth")
    reject(oracle, lambda: replay(observed=11), "a locked sample cannot enter during removal")
    reject(oracle, lambda: replay(following=17), "a completed refill contradicts the empty attempt")


def refill_controls(oracle):
    entry = dict(after_drains="0", pops="0", depth="255", at_us="10")
    fill = dict(pops="0", inserted_us="17", posted_us="19", seen_us="21")
    wait = dict(reason="notice", wake="fill", decided_us="11", entry_us="12", return_us="20")
    w = dict(idle_entry_queue=entry, queue_fill=fill, after_turn="1", start_us="11", return_us="50",
             backlog_turn_ms="101", deadline_ms="300", wait_requests=[wait], checks=[])
    ledger = dict(fill_windows="1", fill_turns="1")
    trial = dict(jobs=[], idle_report=ledger, idle_windows=[w],
                 analysis_turns=[{}, dict(decisions=[dict(selected="pipeline_events")])],
                 drain_batches=[dict(removals=[1, 2])])
    polls = [(0, 1), (23, 24)]

    def replay(mode="pressure"):
        return M["queue_refill"](oracle, trial, mode, polls)

    def ordered(prior=255):
        # Only the final push can explain this crossing. Its producer returns at 19.
        bounds = [(1, 9, None)] * prior + [(15, 19, prior)]
        M["check_admissions"](oracle, trial, [], bounds, {}, True)

    ordered()
    stats = replay()
    oracle.check(stats["crossings"] == [dict(after_turn=1, entry_depth=255, woke_wait=True,
                 service="fill", insert_to_post_us=2, post_to_seen_us=2, post_to_poll_us=4,
                 event_calls=1, removals=2)] and stats["fill_turns"] == stats["fill_wakes"] == 1 and
                 stats["fill_pops"] == 2, "one insertion enables service before the next poll")
    reject(oracle, lambda: replay("handoff"), "fill outside pressure mode")
    mutations(oracle, replay, [(entry, "depth", "256"), (fill, "pops", "1"), (entry, "pops", "1"),
              (fill, "inserted_us", "9"), (fill, "posted_us", "16"), (fill, "seen_us", "19"),
              (fill, "seen_us", "24"), (wait, "entry_us", "20"), (wait, "return_us", "18"),
              (wait, "wake", "timeout"), (wait, "reason", "due"), (w, "queue_fill", None),
              (w, "queue_fill", dict(fill, extra="1")), (w, "wait_requests", [wait, wait]),
              (ledger, "fill_turns", "0"), (ledger, "fill_windows", True)])
    mutations(oracle, ordered, [(fill, "inserted_us", "14"), (fill, "posted_us", "20"),
                                (w, "queue_fill", None)])
    trial["diagnostic_fill_depth"] = "128"
    entry["depth"] = "127"
    ordered(127)
    oracle.check(replay()["crossings"][0]["entry_depth"] == 127, "quarter-capacity crossing")
    reject(oracle, ordered, "the 256th insertion cannot explain the earlier notification")
    mutations(oracle, replay, [(entry, "depth", "128"), (fill, "pops", "1")])
    mutations(oracle, lambda: ordered(127), [(fill, "posted_us", "20"), (w, "queue_fill", None)])
    del trial["diagnostic_fill_depth"]
    entry["depth"] = "255"
    trial["fill_not_before_ms"] = "100"
    w.update(window_tick_ms="100", backlog_turn_ms="200")
    wait["until_ms"] = "300"
    held = dict(wait, decided_us="21", entry_us="21", return_us="22", until_ms="200", wake="timeout")
    w["wait_requests"].append(held)
    oracle.check(replay()["fill_turns"] == 1, "the exact midpoint admits a local turn")
    mutations(oracle, replay, [(w, "backlog_turn_ms", "199"), (held, "until_ms", "300"),
                               (held, "wake", "fill")])
    del trial["fill_not_before_ms"]
    reject(oracle, replay, "no held crossing in immediate mode")
    w.update(backlog_turn_ms=None, wait_requests=[])
    ledger["fill_turns"] = "0"
    oracle.check(replay()["notice_turns"] == 1 and not replay()["fill_pops"], "a notice has priority")
    w["deadline_ms"] = None
    oracle.check(replay()["expired_windows"] == 1, "crossing observed without a turn")
    # The posting can finish between sampling the queue and entering
    # Window. Even an expired first decision must observe it.
    w["start_us"] = "20"
    ordered()
    mutations(oracle, ordered, [(w, "queue_fill", None)])
    w["start_us"] = "11"
    fill.update(inserted_us="15", posted_us="15", seen_us="15")
    w["wait_requests"] = [dict(wait, reason="due", wake="timeout", entry_us="16", decided_us="15")]
    oracle.check(replay()["fill_wakes"] == 0, "a pending file can keep its due wait")
    ordered()


def application_controls(oracle):
    def wave(i, at, queued, slot=None, elapsed=None):
        ticket, episode = str(i + 1), str(10 + i)
        application = dict(ticket=ticket, episode=episode, take_return_us=str(at + 1), matched_us=str(at + 3),
                           disposition_us=str(at + 6), installed_us=str(at + 10), slot_open=slot,
                           slot_checked_us=None if slot is None else str(at + 15),
                           handoff_elapsed_ms=None if elapsed is None else str(elapsed), apply_end_us=str(at + 28))
        return dict(metadata=dict(taken_us=str(at), ticket=ticket, episode=episode),
                    handoff_no_budget=elapsed == 25, content=dict(queued_us=str(queued)), metadata_apply=application)

    def batch(start, elapsed):
        return dict(shutdown=False, drain_start_us=str(start), prepared_us=str(start + 40),
                    budget_ms="25", first_check_ms=str(elapsed))

    status = dict(worker_signals=dict(schema="kn.preparation_worker_signals.v1", after_submit="4",
                                     after_take="0", after_cancel="0", after_expiry="0", after_abandon="0"),
                  worker_waiters="2", running="0", admitted="4", expired_ready="0", abandoned="0",
                  discarded_ready="0", normal=dict(cancelled="0"))
    waves = [wave(0, 1, 33), wave(1, 100, 121, True, 0), wave(2, 200, 260, True, 25), wave(3, 300, 360, False)]
    calls = [batch(100, 2), batch(200, 26), batch(300, 0)]
    trial = dict(preparation_waves=waves, metadata_preparation=status, content_preparation=deepcopy(status),
                 consumer_activities=[dict(task="image", begin_us="0", end_us="80", after_drains="0")],
                 drain_batches=calls)

    def read():
        return M["metadata_application"](Oracle(), trial, "pressure")["applications"]

    rows = read()
    oracle.check([r["outcome"] for r in rows] == ["ordinary", "queued", "budget", "full"] and
                 rows[1]["metadata_parts_us"] == dict(release=1, match=2, disposition=3, install=4,
                                                      eligibility=5, submit=6, finish=7) and
                 rows[2]["remaining_setup_us"] == 12 and rows[0]["remaining_setup_us"] is None,
                 "separate ownership return, matching, disposition, installation, eligibility and submission")
    a, b, c, d = [w["metadata_apply"] for w in waves]
    mutations(oracle, read, [(a, "ticket", "2"), (a, "episode", "0"), (a, "take_return_us", "0"),
                            (b, "matched_us", "100"), (b, "disposition_us", "102"),
                            (b, "installed_us", "105"), (b, "slot_checked_us", "109"),
                            (b, "slot_checked_us", "122"), (b, "slot_open", 1),
                            (b, "handoff_elapsed_ms", "3"), (b, "apply_end_us", "120"),
                            (c, "handoff_elapsed_ms", "24"), (c, "apply_end_us", "241"),
                            (d, "handoff_elapsed_ms", "0"), (d, "slot_open", True),
                            (status, "worker_waiters", "3"), (status["worker_signals"], "after_submit", "3"),
                            (status["worker_signals"], "after_take", "1")])
    trial["drain_summary"] = dict(schema="kn.diagnostic_drain.v3")
    reject(oracle, read, "15 us of setup cannot exhaust 25 ms on the steady clock")
    old = waves[2]
    waves[2] = wave(2, 200, 221, True, 0)
    oracle.check(read()[2]["outcome"] == "queued", "steady slot decision precedes the first removal")
    mutations(oracle, read, [(b, "handoff_elapsed_ms", "1")])
    waves[2] = old
    del trial["drain_summary"]
    trial["consumer_activities"].append(dict(task="poll", begin_us="350", end_us="400", after_drains="0"))
    waves[3] = wave(3, 351, 380)
    oracle.check(read()[-1]["owner"] == "poll", "ordinary polling owns the entire application")
    mutations(oracle, read, [(waves[3]["metadata_apply"], "slot_open", False),
                            (waves[3]["metadata_apply"], "apply_end_us", "381")])


def native_refill(oracle, data, timing):
    trial = data["runs"][1]
    ledger, windows = trial["idle_report"], trial["idle_windows"]
    fills = [w for w in windows if w["queue_fill"] is not None]
    local = [w for w in fills if w["backlog_turn_ms"] is not None]
    stats = timing["queue_refill"]
    removed = sum(len(b["removals"]) for w in local for b in trial["drain_batches"]
                  if int(w["start_us"]) <= int(b["drain_start_us"]) <= int(w["return_us"]))
    oracle.check(stats["fill_turns"] == len(local) and stats["fill_pops"] == removed and
                 stats["observed_windows"] == len(fills) == len(local) + stats["notice_turns"] + stats["expired_windows"]
                 and stats["fill_wakes"] == sum(r["wake"] == "fill" for w in windows for r in w["wait_requests"]),
                 "replay actual fill waits, turn intervals and removals")
    cases = [(data, "schema", "kn.idle_load_test.v7"), (ledger, "schema", "kn.analysis_idle.v2"),
             (ledger["blocking_waits"], "schema", "kn.analysis_waits.v3"), (ledger["blocking_waits"], "fill_wakes", "999"),
             (ledger, "fill_windows", "999"), (ledger, "fill_turns", "999")]
    if fills:
        sample = fills[0]["queue_fill"]
        cases.extend([(fills[0], "queue_fill", None), (sample, "pops", "9999"), (sample, "posted_us", "0"),
                      (sample, "inserted_us", "0"), (sample, "seen_us", "0")])
    if local:
        cases.append((local[0], "backlog_turn_ms", None))
    mutations(oracle, lambda: M["analyze"](data), cases)
    saved = windows[0].pop("queue_fill")
    reject(oracle, lambda: M["analyze"](data), "absent fill field")
    windows[0]["queue_fill"] = saved


def native_retry(oracle, data, timing):
    trial = data["runs"][1]
    windows, ledger = trial["idle_windows"], trial["idle_report"]
    stats = timing["backlog_retry"]
    batches = trial["drain_batches"]
    local = [i for i, w in enumerate(windows) if w["backlog_turn_ms"] is not None and w.get("queue_fill") is None]
    removed = 0
    for i in local:
        first = int(windows[i]["idle_entry_queue"]["after_drains"])
        following = windows[i + 1]["idle_entry_queue"] if i + 1 < len(windows) else trial["shutdown_queue"]["completion_poll"]
        end = int(following["after_drains"])
        if i + 1 < len(windows):
            ordinary = trial["analysis_turns"][int(windows[i + 1]["after_turn"]) - 1]
            end -= sum(d["selected"] == M["STAGES"][M["EVENTS"]] for d in ordinary["decisions"])
        removed += sum(len(b["removals"]) for b in batches[first:end])
    oracle.check(stats["backlog_turns"] == len(local) and stats["retry_pops"] == removed and
                 stats["eligible_windows"] == len(local) + stats["notice_turns"] + stats["expired_windows"],
                 "actual drain prefix between local and subsequent ordinary polls")
    entry = windows[0]["idle_entry_queue"]
    if ledger["schema"] == "kn.analysis_idle.v4":
        ordinary = []
        for w in windows:
            threshold = 128 if data["mode"] in EARLY_MODES else 256
            expected = data["mode"] in PRESSURE_MODES and int(w["idle_entry_queue"]["depth"]) >= threshold
            oracle.check(w["entry_backlog"] is expected, "locked depth and workload enable entry retry")
            if expected:
                index = int(w["after_turn"])
                choices = trial["analysis_turns"][index - 1]["decisions"]
                count = int(w["idle_entry_queue"]["after_drains"])
                dispatched = any(d["selected"] == "pipeline_events" for d in choices)
                ordinary.append((index, batches[count - 1]["exit_reason"] if dispatched else None))
        oracle.check(ordinary == [(r["after_turn"], r["ordinary_drain_exit"]) for r in stats["retry_windows"]] and
                     stats["entry_without_budget"] == sum(reason != "budget" for _, reason in ordinary),
                     "every eligible window bound to its own ordinary turn")
        mutations(oracle, lambda: M["analyze"](data), [
            (ledger, "schema", "kn.analysis_idle.v3"), (ledger, "backlog_policy", "other"),
            (windows[0], "entry_backlog", not windows[0]["entry_backlog"]),
            (windows[0], "entry_backlog", int(windows[0]["entry_backlog"]))])
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "schema", "kn.idle_load_test.v6"), (ledger, "schema", "kn.analysis_idle.v1"),
        (ledger, "backlog_windows", "9999"), (ledger, "backlog_turns", "9999"),
        (windows[0], "backlog_turn_ms", "0"), (entry, "after_drains", "9999"),
        (entry, "pops", "9999"), (entry, "depth", "513"), (entry, "at_us", "0")])
    if local:
        mutations(oracle, lambda: M["analyze"](data), [(windows[local[0]], "backlog_turn_ms", None)])


def native_shutdown(oracle, data, report):
    trial = data["runs"][1]
    samples = trial["shutdown_queue"]
    tail = report["shutdown_timing"]
    batches, actions = trial["drain_batches"], trial["consumer_activities"]
    last = int(batches[-1]["drain_tail"]["post_drain_ends_us"]["status_record"])
    count = len(batches[-1]["removals"])
    late = count - int(samples["completion_poll"]["depth"])
    oracle.check(tail["completion_to_status_us"] == last - int(actions[-3]["begin_us"]) and
                 tail["final_cleanup"]["removals"] == count and
                 sum(tail[k]["arrivals"] for k in ("through_capture_join", "through_writer_join")) == late ==
                 tail["late_capture_result"] + tail["late_writer_receipt"], "actual shutdown spans and events")
    for name in tail["queue_depths"]:
        row = samples[name]
        removed = sum(len(b["removals"]) for b in batches[:int(row["after_drains"])])
        oracle.check(tail["queue_depths"][name] == int(row["depth"]) and int(row["pops"]) == removed,
                     "snapshot depth and drain prefix")
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "schema", "kn.idle_load_test.v5"), (samples, "capture_result_sequence", "0"),
        (samples, "last_receipt_sequence", "0"), (samples["completion_poll"], "depth", "513"),
        (samples["capture_joined"], "at_us", "0"), (samples["after_drain"], "pops", "2068")])
    saved = trial.pop("shutdown_queue")
    reject(oracle, lambda: M["analyze"](data), "absent queue evidence")
    trial["shutdown_queue"] = saved


def native_admissions(oracle, data, report):
    t = data["runs"][1]
    waits, turns = t["idle_windows"], t["analysis_turns"]
    if data["schema"] in ("kn.idle_load_test.v11", "kn.routed_pressure_test.v1") and data["mode"] in PRESSURE_MODES:
        origin = report["shutdown_origin"]
        oracle.check(sum(origin["shutdown_origin_totals"].values()) == report["shutdown_pops"],
                     "all diagnostic events left for cleanup")
        if "diagnostic_admissions" in t:
            profile = t["diagnostic_admissions"]
            inserted = list(map(int, profile["inserted_us"]))
            depth = list(map(int, profile["depth_before"]))
            # At removal i, exactly i + depth_before_pop events have arrived.
            # Expand this prefix one insertion at a time independently.
            prior = 0
            for i, row in enumerate(p for batch in t["drain_batches"] for p in batch["removals"]):
                end = i + int(row["depth_before_pop"])
                oracle.check(all(depth[j] == j - i and inserted[j] <= int(row["removed_us"])
                                 for j in range(prior, end)), "FIFO depth of each locked admission")
                prior = end
            timing = origin["refill_timing"]
            expected = 2070 if data["mode"] in ARRIVALS else 2072 if data["mode"] == "pressure-requests-4" else 2069
            oracle.check(prior == len(depth) == len(inserted) == timing["insertions"] == expected,
                         "one insertion for every removal")
            scheduled = [w for w in waits if w["deadline_ms"] is not None]
            amounts = []
            for w, row in zip(scheduled, timing["extra_turn_refills"], strict=True):
                finish = int(turns[int(w["after_turn"])]["end_us"])
                calls = [c for c in w["wait_requests"] if c["reason"] == "end" and c["wake"] != "expired"]
                oracle.check(len(calls) == row["end_attempts"] and (row["first_end"] is None) == (not calls),
                             "only attempted end requests have deadlines")
                if calls:
                    due = int(calls[0]["deadline_us"])
                    amounts.append(sum(finish < tick < due for tick in inserted))
                    oracle.check(row["first_end"]["admitted_before_deadline"] == amounts[-1],
                                 "independent strict interval count")
            oracle.check(len(amounts) == timing["measured_turns"] and
                         sum(amounts) == timing["admitted_before_deadline"], "no repeated service or skipped clocks")
            mutations(oracle, lambda: M["analyze"](data), [
                (profile, "schema", "kn.diagnostic_admissions.v2"), (profile, "inserted_us", []),
                (profile, "depth_before", profile["depth_before"][:-1]),
                (profile["inserted_us"], 0, "0"), (profile["depth_before"], 0, "1")])
            control = data["runs"][0]
            control["diagnostic_admissions"] = profile
            reject(oracle, lambda: M["analyze"](data), "clock on an unrelated trial")
            del control["diagnostic_admissions"]
            del t["diagnostic_admissions"]
            if data["mode"] != "pressure":
                reject(oracle, lambda: M["analyze"](data), "pressure variant requires measured admissions")
            else:
                older = M["analyze"](data)["shutdown_origin"]
                oracle.check(older == dict(origin, refill_timing=None), "no reconstructed insertion times")
            t["diagnostic_admissions"] = profile
        else:
            oracle.check(origin["refill_timing"] is None, "unmeasured pressure run")
    else:
        oracle.check("shutdown_origin" not in report, "diagnostic admission profile requires v11 pressure")


def page_depth_controls(oracle):
    for depth in (192, 384):
        # Dispatch timestamps follow removal. The first replacement can
        # start before that stamp, the next replacement must not.
        pages = [dict(read_start_us=str(i), read_end_us=str(i), queued_us=str(i),
                      dispatched_us=str(i + depth + 1), close_end_us=str(i + depth + 2)) for i in range(1024)]
        status = dict(persistence_queue_peak=str(depth), capture_backpressure_waits="2",
                      capture_backpressure_relieved="1", capture_backpressure_timeouts="1", capture_backpressure_us="1")
        start = dict(task="writer_start", begin_us=str(depth))
        trial = dict(status=status, consumer_activities=[start])

        def costs():
            return M["page_depth_costs"](trial, pages, depth)

        result = costs()
        oracle.check(result["capture_queue_p99_us"] == depth + 1 and
                     result["writer_to_last_close_us"] == 1025 and
                     result["first_read_to_last_read_us"] == 1023, "depth-specific producer times")
        mutations(oracle, costs, [(pages[0], "dispatched_us", str(depth + 2)),
                                  (start, "begin_us", str(depth - 2)), (start, "begin_us", str(depth + 1)),
                                  (status, "capture_backpressure_relieved", "2"),
                                  (status, "capture_backpressure_us", "0"),
                                  (status, "capture_backpressure_timeouts", "0"),
                                  (status, "persistence_queue_peak", "512")])
        oracle.check(costs() == result, "restored wait and release boundaries")


def worker_activity_controls(oracle):
    # The second query in the first round straddles release. In the
    # last round both calls straddle or follow return. Keep those samples
    # outside the inner deltas, including the one at the very end.
    def reading(t, value):
        return dict(start_us=str(t), end_us=str(t + 2), kernel_100ns=str(value),
                    user_100ns="0", cycles=str(value * 3), times_win32="0", cycles_win32="0")

    def pair(t, value):
        return [reading(t, value), reading(t + 2, 0)]

    rows, windows = [], []
    for i in range(4):
        t = 100 * (i + 1)
        key = dict(ticket=str(i + 1), episode=str(i + 9))
        rows.append(dict(key, queued_us=str(t), notify_begin_us=str(t + 6), release_us=str(t + 10),
                         wait_return_us=str(t + 80), picked_us=str(t + 88), worker="0", waiter_mask="3"))
        windows.append(dict(key, before=pair(t, i * 10), after=pair(t + 82, i * 10 + 9)))
    rounds = [dict(ticket="1", claimed_us=str(t), workers=pair(t, value))
              for t, value in [(107, 1), (120, 2), (150, 5), (179, 7)]]
    pool = dict(start_us="80", end_us="500", capacity="1024", period_ms="2", capacity_reached=False,
                round_count="4", rounds=rounds, windows=windows)
    profile = dict(schema="kn.preparation_worker_activity.v1", clock_domain="collector_steady_us",
                   metadata=pool, content=deepcopy(pool))
    trial = dict(worker_delivery_profile=dict(metadata=rows, content=rows), worker_activity_profile=profile,
                 consumer_activities=[dict(task="image", begin_us="50", end_us="200", after_drains="0")],
                 preparation_waves=[dict(metadata=dict(taken_us="490"), content=dict(taken_us="492"))])
    read = lambda: M["worker_activity"](oracle, trial)["metadata"]["requests"]
    first, empty = read()[:2]
    a, b = first["selected"], first["peer"]
    oracle.check(a["inside_samples"] == b["inside_samples"] == 2 and
                 a["excluded_samples"] == b["excluded_samples"] == 2 and
                 a["cycles"] == dict(enclosing_delta=27, inside_delta=9, successful_inside=2,
                                     between_queries_us=28, outside_pair_us=42, failed_reads=0) and
                 a["cpu_100ns"]["inside_delta"] == 3 and b["cycles"]["inside_delta"] == 0 and
                 empty["peer"]["cycles"]["inside_delta"] is None, "whole calls, measured zero and unsampled wait")
    bad = rounds[1]["workers"][0]
    mutations(oracle, read, [(profile, "clock_domain", "ticks"), (pool, "capacity_reached", 0),
                             (pool, "round_count", "5"), (pool, "period_ms", "0"),
                             (pool, "windows", windows[1:]), (pool, "rounds", rounds[1:]),
                             (windows[0], "episode", "0"), (windows[0], "before", pair(99, 0)),
                             (windows[0], "after", pair(179, 9)), (rounds[1], "ticket", "2"),
                             (rounds[1], "claimed_us", "0"), (rounds[1], "workers", [bad]),
                             (bad, "cycles_win32", "5"), (bad, "cycles", "0"), (bad, "kernel_100ns", "12345"),
                             (bad, "start_us", "0"), (bad, "end_us", str(1 << 64))])
    bad.update(cycles=None, cycles_win32="5")
    windows[0]["after"][0].update(kernel_100ns=None, user_100ns=None, times_win32="5")
    revised = read()[0]["selected"]
    oracle.check(revised["cycles"]["inside_delta"] is None and revised["cycles"]["enclosing_delta"] == 27 and
                 revised["cycles"]["failed_reads"] == 1 and revised["cpu_100ns"]["inside_delta"] == 3 and
                 revised["cpu_100ns"]["enclosing_delta"] is None, "failed inner and outer counters stay independent")


def activity_receipt_controls(oracle, data, report):
    sampled = data["mode"] == "pressure-short-writing-workers"
    trial = data["runs"][1]
    key = "worker_activity_profile"
    oracle.check(("worker_activity_observations" in report) == sampled, "worker counter profile is opt-in")
    if not sampled:
        trial[key] = {}
        reject(oracle, lambda: M["analyze"](data), "unexpected worker counters")
        del trial[key]
        return
    trace = trial.pop(key)
    reject(oracle, lambda: M["analyze"](data), "missing worker counters")
    trial[key] = trace
    data["runs"][0][key] = trace
    reject(oracle, lambda: M["analyze"](data), "misplaced worker counters")
    del data["runs"][0][key]
    read = lambda: M["worker_activity"](oracle, trial)
    for phase in ("metadata", "content"):
        pool = trace[phase]
        edge = pool["windows"][0]["before"][0]
        mutations(oracle, read, [(pool, "end_us", "0"), (pool, "windows", pool["windows"][1:]),
                                 (edge, "cycles_win32", str(2**32)), (edge, "start_us", "0")])
        result = report["worker_activity_observations"][phase]
        oracle.check(result["rounds"] == len(pool["rounds"]) ==
                     sum(r["claimed_rounds"] for r in result["requests"]), "every round accounted for")
        for job, d in zip(result["requests"], trial["worker_delivery_profile"][phase], strict=True):
            duration = int(d["wait_return_us"]) - int(d["release_us"])
            oracle.check(job["release_to_return_us"] == duration and job["selected"]["worker"] == int(d["worker"]) and
                         job["peer"]["worker"] != job["selected"]["worker"], "selected worker and peer")
            for worker in (job["selected"], job["peer"]):
                oracle.check(worker["inside_samples"] + worker["excluded_samples"] == job["claimed_rounds"] and
                             all(worker[k]["outside_pair_us"] + worker[k]["between_queries_us"] == duration
                                 for k in ("cycles", "cpu_100ns")), "counter coverage")
    oracle.check(read() == report["worker_activity_observations"], "restoring the receipt restores its counters")


def delivery_ties(oracle):
    # Worker 1 is waiting when worker 0 arrives and takes the first request.
    # All later waits see both workers registered. All four durations tie.
    trace = dict(schema="kn.preparation_worker_delivery.v1", clock_domain="collector_steady_us")
    waves = [{} for _ in range(4)]
    trial = dict(worker_delivery_profile=trace, preparation_waves=waves,
                 consumer_activities=[dict(task="image", begin_us="10", end_us="98", after_drains="0")])
    for kind, base in (("metadata", 20), ("content", 60)):
        trace[kind] = []
        for i, wave in enumerate(waves):
            t = base + 100 * i
            item = dict(ticket=str(i + 1), episode=str(i + 2), queued_us=str(t), started_us=str(t + 10))
            trace[kind].append(dict(item, worker="0", waiter_mask="3" if i else "2", run_us=str(base + 5),
                                    wait_enter_us=str(t - 20 if i else t + 6),
                                    last_false_us=str(t) if i else None, notify_begin_us=str(t),
                                    notify_end_us=str(t + 2), release_us=str(t + 2), wait_return_us=str(t + 8),
                                    picked_us=str(t + 8)))
            wave[kind] = dict(item, ready_us=str(t + 11), taken_us=str(t + 12))
        longest = dict(ticket="1", episode="2", waiters="1", sole_request=True, signalled=True,
                       queue_to_release_us="2", release_to_pick_us="6", pick_to_start_us="2")
        record = dict(schema="kn.preparation_dispatch.v1", clock_domain=trace["clock_domain"],
                      samples="4", invalid="0", sole_requests="4", signalled="4", with_waiters="4",
                      queue_to_release_us="8", release_to_pick_us="24", pick_to_start_us="8", longest=longest)
        trial[kind + "_preparation"] = dict(workers="2", worker_dispatch=record)
    replay = lambda: M["worker_delivery"](oracle, trial)
    for rows in replay().values():
        first = rows[0]
        oracle.check(not first["registered"] and first["waiters"] == 1 and first["release_to_run_us"] == 3 and
                     first["release_to_wait_enter_us"] == 4 and first["parts_us"]["release_to_return"] == 6 and
                     all(r["registered"] and r["release_to_wait_enter_us"] == 0 for r in rows[1:]),
                     "registration of a peer cannot establish a wait by the selected worker")
    later = trace["content"][1]
    mutations(oracle, replay, [(record, "longest", dict(longest, ticket="2", episode="3", waiters="2")),
                               (later, "run_us", "66"), (later, "wait_enter_us", "70"),
                               (later, "last_false_us", "161"), (later, "waiter_mask", "2")])


def delivery_controls(oracle, data, report):
    trial = data["runs"][1]
    sampled = data["mode"] in ("pressure-short-writing-notify", "pressure-short-writing-workers")
    oracle.check(("worker_delivery_observations" in report) == sampled, "delivery sampling is opt-in")
    if not sampled:
        trial["worker_delivery_profile"] = {}
        reject(oracle, lambda: M["analyze"](data), "unrequested delivery trace")
        del trial["worker_delivery_profile"]
        return
    profile = trial.pop("worker_delivery_profile")
    reject(oracle, lambda: M["analyze"](data), "missing delivery trace")
    trial["worker_delivery_profile"] = profile
    data["runs"][0]["worker_delivery_profile"] = profile
    reject(oracle, lambda: M["analyze"](data), "delivery trace on pages trial")
    del data["runs"][0]["worker_delivery_profile"]
    mutations(oracle, lambda: M["analyze"](data), [(data, "mode", "pressure-short-writing")])
    verify = lambda: M["worker_delivery"](oracle, trial)
    mutations(oracle, verify, [(profile, "schema", "kn.preparation_worker_delivery.v2"),
                               (profile, "clock_domain", "GetTickCount64_ms")])
    for phase in ("metadata", "content"):
        rows = profile[phase]
        record = trial[phase + "_preparation"]["worker_dispatch"]
        sample = report["worker_delivery_observations"][phase]
        for i, (r, cost) in enumerate(zip(rows, sample, strict=True)):
            wave = trial["preparation_waves"][i][phase]
            parts = cost["parts_us"]
            oracle.check(cost["wave"] == i and cost["worker"] == int(r["worker"]) and
                         cost["registered"] == (r["last_false_us"] is not None) and
                         cost["waiters"] == bin(int(r["waiter_mask"])).count("1") and
                         sum(parts.values()) == cost["queue_us"] == int(wave["started_us"]) - int(wave["queued_us"]) and
                         parts["notify"] == int(r["notify_end_us"]) - int(r["notify_begin_us"]) and
                         parts["release_to_return"] == int(r["wait_return_us"]) - int(r["release_us"]) and
                         0 <= cost["release_to_run_us"] <= cost["release_to_wait_enter_us"] <= parts["release_to_return"],
                         "one partition of the queued interval per transfer")
            mutations(oracle, verify, [(r, "worker", "2"), (r, "worker", True), (r, "waiter_mask", "4"),
                                       (r, "waiter_mask", str(int(r["waiter_mask"]) ^ (1 << int(r["worker"])))),
                                       (r, "ticket", "0"), (r, "episode", rows[(i + 1) % 4]["episode"]),
                                       (r, "queued_us", "0"), (r, "notify_begin_us", "0"),
                                       (r, "notify_end_us", str(2**64)), (r, "release_us", "0"),
                                       (r, "run_us", "1"), (r, "wait_enter_us", "0"),
                                       (r, "last_false_us", "0"), (r, "wait_return_us", "0"),
                                       (r, "picked_us", "0"), (r, "started_us", "0")])
        mutations(oracle, verify, [(profile, phase, rows[:-1]), (profile, phase, rows + rows[:1]),
                                   (profile, phase, rows[::-1]), (profile, phase, [dict(rows[0], extra="1"), *rows[1:]]),
                                   (record, "release_to_pick_us", str(int(record["release_to_pick_us"]) + 1)),
                                   (record, "with_waiters", str(int(record["with_waiters"]) ^ 1)),
                                   (record["longest"], "sole_request", 1),
                                   (record["longest"], "ticket", str(1 + int(record["longest"]["ticket"]) % 4))])
    oracle.check(verify() == report["worker_delivery_observations"], "restored worker trace replays")


def writer_runtime_controls(oracle, data, report):
    trial = data["runs"][1]
    runtime = data["mode"] == "pressure-short-writing-runtime"
    oracle.check(("writer_runtime_observations" in report) == runtime, "writer sampling is opt-in")
    if not runtime:
        trial["writer_runtime_profile"] = {}
        reject(oracle, lambda: M["analyze"](data), "unrequested writer readings")
        del trial["writer_runtime_profile"]
        return
    profile = trial.pop("writer_runtime_profile")
    reject(oracle, lambda: M["analyze"](data), "missing writer readings")
    trial["writer_runtime_profile"] = profile
    data["runs"][0]["writer_runtime_profile"] = profile
    reject(oracle, lambda: M["analyze"](data), "readings on the pages trial")
    del data["runs"][0]["writer_runtime_profile"]
    rows = profile["spans"]
    verify = lambda: M["analyze"](data)
    mutations(oracle, verify, [(data, "mode", "pressure-short-writing"), (profile, "schema", "kn.writer_runtime.v2"),
                               (profile, "spans", rows[1:]), (profile, "spans", [*rows, rows[-1]]),
                               (rows[0], "phase", "other"), (rows[0], "after", rows[-1]["after"]),
                               (rows[1], "before", rows[0]["before"]),
                               (rows[0]["after"], "start_us", "0"), (rows[0]["before"], "end_us", 1),
                               (rows[0]["before"], "times_win32", str(1 << 32)),
                               (rows[0]["before"], "cycles", str(1 << 64))])
    stats = report["writer_runtime_observations"]
    for phase, count in (("flush", 1024), ("manifest", 4), ("image_reads", 4), ("evidence_bundle", 4)):
        summary = stats[phase]
        selected = [r for r in rows if r["phase"] == phase]
        oracle.check(summary["operations"] == count == len(selected), "one pair per file operation")
        reads = [r[key] for r in selected for key in ("before", "after")]
        oracle.check(sum(int(r["end_us"]) - int(r["start_us"]) for r in reads) == summary["reading_us"],
                     "elapsed time inside the counter reads")
        for counter, fields, coverage in (("cpu_100ns", ("kernel_100ns", "user_100ns"), "timed_operations"),
                                          ("cycles", ("cycles",), "cycle_operations")):
            valid = [r for r in selected if all(r[p][k] is not None for p in ("before", "after") for k in fields)]
            delta = sum(int(r["after"][k]) - int(r["before"][k]) for r in valid for k in fields)
            oracle.check(summary[coverage] == len(valid) and summary[counter] == (delta if valid else None),
                         "counter totals exclude missing endpoints")

    # Even if every real query succeeded, replay partial and total counter loss.
    def change(phase, before, after):
        spans = [dict(r, before=dict(r["before"], **before), after=dict(r["after"], **after))
                 if r["phase"] == phase else r for r in rows]
        return M["writer_runtime"](oracle, dict(trial, writer_runtime_profile=dict(profile, spans=spans)))[phase]

    no_times = dict(times_win32="5", kernel_100ns=None, user_100ns=None)
    no_cycles = dict(cycles_win32="5", cycles=None)
    partial = change("flush", no_times, {})
    oracle.check(partial["timed_operations"] == partial["timed_elapsed_us"] == 0 and
                 partial["cpu_100ns"] is None and partial["cycles"] == stats["flush"]["cycles"],
                 "failed CPU query leaves cycles usable")
    lost = change("manifest", no_cycles, no_times)
    oracle.check(lost["cpu_100ns"] is None and lost["cycles"] is None and lost["operations"] == 4,
                 "independent failures never become zero")
    for bad in (dict(no_times, user_100ns="0"), dict(no_cycles, cycles="0"), dict(no_times, times_win32="0")):
        reject(oracle, lambda: change("image_reads", bad, {}), "inconsistent failure payload")
    reject(oracle, lambda: change("flush", dict(cycles_win32="0", cycles="99"),
                                  dict(cycles_win32="0", cycles="98")), "decreasing cycle counter")


def request_controls(oracle, data, report):
    t = data["runs"][1]
    arrival = data["mode"] in ARRIVALS
    multiple = arrival or data["mode"] == "pressure-requests-4"
    oracle.check(("request_fairness" in report) == multiple, "only the split recording supplies request bounds")
    if not multiple:
        t["capture_request_profile"] = None
        reject(oracle, lambda: M["analyze"](data), "unsolicited request profile")
        del t["capture_request_profile"]
        return
    profile = t.pop("capture_request_profile")
    reject(oracle, lambda: M["analyze"](data), "absent request profile")
    t["capture_request_profile"] = profile
    data["runs"][0]["capture_request_profile"] = profile
    reject(oracle, lambda: M["analyze"](data), "profile on the pages control")
    del data["runs"][0]["capture_request_profile"]
    rows = profile["requests"]
    result = report["request_fairness"]
    pages = [p for p in t["jobs"] if p["schema"] == "kn.page_io.v1"]
    oracle.check(("short_arrival" in result) == arrival, "arrival comparison only")
    if ARRIVALS.get(data["mode"]) == "writing":
        limit = 192 if data["mode"] == "pressure-short-writing-192" else 384
        wrong_mode = "pressure-short-writing" if limit == 192 else "pressure-short-writing-192"
        short, = [a for a in t["consumer_activities"] if a["task"] == "short_request"]
        gate = profile["short_submission"]
        before, after = gate["before"], gate["after"]
        service = result["short_arrival"]
        start, end = int(rows[1]["begin_us"]), int(rows[1]["end_us"])
        order = [1 if p["id"].startswith("1:") else 2 for p in pages]
        times = [int(p["read_start_us"]) for p in pages]
        next_long = next(i for i in range(1024) if order[i] == 1 and times[i] > end)
        prior = max(i for i in range(next_long) if order[i] == 1)
        oracle.check(result["page_order"] == order and int(rows[1]["id"]) > 2 and
                     result["requests"][1]["capture_id"] == int(rows[1]["id"]) and
                     service["short_first_page"] == order.index(2) + 1 and service["long_next_page"] == next_long + 1
                     and service["long_revisit_us"] == times[next_long] - int(pages[prior]["read_end_us"]),
                     "actual capture IDs and request ordinals")
        for sample, name in ((before, "progress_before"), (after, "progress_after")):
            oracle.check(service[name] == {k: int(v) for k, v in sample.items()} and
                         128 <= int(sample["completed_pages"]) and int(sample["queued_pages"]) <= limit,
                         "writer progress retained on each side of admission")
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "mode", "pressure-short-late"), (profile, "schema", "kn.capture_requests.v2"),
            (gate, "before", None), (gate, "after", None), (short, "task", "poll"), (rows[1], "id", "2"),
            (data, "mode", wrong_mode), (before, "completed_pages", "127"),
            (before, "read_pages", str(limit - 1)), (before, "queued_pages", str(limit + 1)),
            (after, "queued_pages", str(limit + 1)),
            (after, "completed_pages", "1024"), (after, "read_pages", "960"), (after, "throttle_waits", "0"),
            (before, "end_us", str(start + 1)), (after, "begin_us", str(end - 1))])
    elif arrival:
        after = ARRIVALS[data["mode"]]
        gate = profile["short_submission"]
        wanted = result["short_arrival"]
        oracle.check(int(gate["read_pages"]) == int(gate["queued_pages"]) == wanted["read_pages"] ==
                     wanted["queued_pages"] == after and int(gate["throttle_waits"]) == wanted["throttle_waits"]
                     and bool(wanted["throttle_waits"]) == bool(after), "actual fill and worker wait")
        first = next(i for i, p in enumerate(pages) if p["id"] == "2:0")
        following = next(i for i, p in enumerate(pages) if p["id"] == f"1:{after * 4096}")
        tick = int(pages[following]["read_start_us"])
        prior = tick - int(pages[383]["read_end_us"]) if after else None
        oracle.check(wanted["long_revisit_us"] == prior and wanted["short_first_page"] == first + 1 and
                     wanted["long_next_page"] == following + 1 and wanted["long_pages_before_short"] == first - after
                     and wanted["short_pages_before_long"] == following - after and
                     wanted["long_next_read_us"] == dict(lower=tick - int(rows[1]["end_us"]),
                                                         upper=tick - int(rows[1]["begin_us"])),
                     "adjacent long reads and intervening pages at the short request boundary")
        short, = [a for a in t["consumer_activities"] if a["task"] == "short_request"]
        other = "pressure-short-ready" if after else "pressure-short-late"
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "mode", other), (profile, "schema", "kn.capture_requests.v1"),
            (profile, "short_submission", None), (gate, "read_pages", str(after + 1)),
            (gate, "queued_pages", str(after + 1)), (gate, "throttle_waits", "0" if after else "1"),
            (gate, "throttle_waits", str(int(t["status"]["capture_backpressure_waits"]) + 1)),
            (short, "task", "poll"), (rows[0], "pages", "64"), (rows[1], "pages", "960"),
            (rows[1], "end_us", str(int(short["end_us"]) + 1))])
        # Matching both counters to the opposite arm still conflicts with
        # the real consumer action and the first 384 page identities.
        saved = profile["short_submission"]
        profile["short_submission"] = dict(read_pages=str(384 - after), queued_pages=str(384 - after),
                                            throttle_waits="0" if after else "1")
        mutations(oracle, lambda: M["analyze"](data), [(data, "mode", other)])
        profile["short_submission"] = saved
    for i, (row, summary) in enumerate(zip(rows, result["requests"], strict=True), 1):
        indices = [j for j, p in enumerate(pages) if p["id"].startswith(row["id"] + ":")]
        gap, a, b = max(((int(pages[b]["read_start_us"]) - int(pages[a]["read_end_us"]), a, b)
                         for a, b in zip(indices, indices[1:])), key=lambda g: g[0])
        size = (960 if i == 1 else 64) if arrival else 256
        oracle.check(len(indices) == size and summary["revisit_gaps"] == size - 1 and
                     (summary["longest_gap_us"], summary["gap_after_page"], summary["gap_before_page"]) ==
                     (gap, a + 1, b + 1) and summary["max_intervening_pages"] ==
                     max(b - a for a, b in zip(indices, indices[1:])) - 1, "request revisit interval and ordinal")
        for name, ordinal, key in (("first_read", 0, "read_start_us"), ("last_read", -1, "read_end_us"),
                                   ("first_close", 0, "close_end_us"), ("last_close", -1, "close_end_us")):
            tick = int(pages[indices[ordinal]][key])
            oracle.check(summary["from_admission_us"][name] == dict(lower=max(0, tick - int(row["end_us"])),
                                                                     upper=tick - int(row["begin_us"])),
                         "admission bounded by the native submission")
    swapped = deepcopy(rows)
    swapped[0]["result_sequence"], swapped[1]["result_sequence"] = rows[1]["result_sequence"], rows[0]["result_sequence"]
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "mode", "pressure-early"),
        (profile, "schema", "kn.capture_requests.v4" if ARRIVALS.get(data["mode"]) == "writing" else "kn.capture_requests.v3"),
        (profile, "requests", rows[:-1]), (profile, "requests", swapped), (rows[0], "pages", "0256"),
        (rows[1], "id", "1"), (rows[1], "begin_us", str(int(rows[0]["end_us"]) - 1)),
        (rows[-1], "end_us", str(2 ** 64 - 1)), (rows[0], "result_sequence", rows[1]["result_sequence"]),
        (rows[0], "result_sequence", "0"), (t["status"], "capture_requests_queued", "3"),
        (t["status"], "capture_requests_traversed", "3"), (pages[0], "id", "5:0"),
        (t["reopened"][0], "sha256", t["reopened"][1]["sha256"])])


def native_rechecks(oracle, data, report):
    recheck = data["mode"] in RECHECK_MODES
    oracle.check(("reference_recheck" in report) == recheck, "only recheck arms have a first lookup")
    if not recheck:
        return
    trial = data["runs"][1]
    waves = trial["preparation_waves"]
    oracle.check("reference_recheck" not in waves[0] and len(waves) == 4, "bootstrap stays separate")
    for i, (wave, row) in enumerate(zip(waves[1:], report["reference_recheck"], strict=True), 1):
        lookup = wave["reference_recheck"]
        opened = lookup["cached_open"]
        prior = report["idle_timing"]["content_handoff"]["content_origins"][i - 1] == "drain"
        oracle.check(row == dict(wave=i, prequeued=prior, deferred=opened is None,
                                 lookup_us=int(lookup["lookup_end_us"]) - int(lookup["lookup_begin_us"]),
                                 cached_open_us=None if opened is None else
                                 int(opened["open_end_us"]) - int(opened["open_begin_us"]),
                                 compare_us=int(wave["compare_end_us"]) - int(wave["compare_start_us"]),
                                 apply_to_compare_end_us=int(wave["compare_end_us"]) -
                                 int(wave["metadata_apply"]["apply_end_us"])), "raw clocks and submission origin")
    middle = waves[2]
    lookup = middle["reference_recheck"]
    queued = int(middle["content"]["queued_us"])
    a, b = int(lookup["lookup_begin_us"]), int(lookup["lookup_end_us"])
    direct = data["mode"] == "pressure-recheck-direct"
    oracle.check(lookup["prequeued"] is False and
                 (b <= queued and lookup["cached_open"] is not None if direct else a <= queued <= b),
                 "middle request binds submission to lookup order")
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "schema", "kn.idle_load_test.v11"), (data, "mode", "pressure"),
        (lookup, "prequeued", True), (lookup, "lookup_begin_us", "0"),
        (lookup, "lookup_end_us", "0"), (lookup, "cached_open", {})])


def native(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=M["GAP"]["LOAD"]["unique_object"])
    t = data["runs"][1]
    report = M["analyze"](data)
    native_rechecks(oracle, data, report)
    delivery_controls(oracle, data, report)
    activity_receipt_controls(oracle, data, report)
    writer_runtime_controls(oracle, data, report)
    request_controls(oracle, data, report)
    events = 2070 if data["mode"] in ARRIVALS else 2072 if data["mode"] == "pressure-requests-4" else 2069
    cli = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--input", str(path)],
                         capture_output=True, check=True, timeout=120)
    oracle.check(json.loads(cli.stdout) == dict(report, receipt_sha256=hashlib.sha256(raw).hexdigest()) and
                 report["schema"] == data["schema"].replace("_test.", "_analysis."), "exact replay through the file reader")
    oracle.check(("page_volume_space" in report) == ("page_volume_space" in t), "retain optional storage context")
    if "page_volume_space" in t:
        capture = t["page_volume_space"]
        for key in ("before", "after"):
            expected = {k: int(v) for k, v in capture[key].items()} if capture[key] is not None else None
            oracle.check(report["page_volume_space"][key] == expected, "exact free space reading")
        del t["page_volume_space"]
        legacy = M["analyze"](data)
        oracle.check(legacy == {k: v for k, v in report.items() if k != "page_volume_space"},
                     "optional space observations cannot change the workload")
        data["runs"][0]["page_volume_space"] = capture
        reject(oracle, lambda: M["analyze"](data), "space on the wrong trial")
        del data["runs"][0]["page_volume_space"]
        t["page_volume_space"] = capture
    elif data["mode"] not in PRESSURE_MODES:
        t["page_volume_space"] = dict(schema="kn.page_volume_space.v1", before=None, after=None)
        reject(oracle, lambda: M["analyze"](data), "space on the wrong workload")
        del t["page_volume_space"]
    ledger, waits, turns = t["idle_report"], t["idle_windows"], t["analysis_turns"]
    timing = report["idle_timing"]
    held = data["mode"] == "pressure-held-state"
    early = data["mode"] in EARLY_MODES
    shallow = data["mode"] in ("pressure-pages-192", "pressure-short-writing-192")
    short_window = data["mode"] == "pressure-short-writing-100ms"
    oracle.check(("idle_window_ms" in report) == short_window, "only the 100 ms trial needs a marker")
    if short_window:
        oracle.check(report["idle_window_ms"] == 100, "shorter ordinary window")
        mutations(oracle, lambda: M["analyze"](data), [
            (t, "idle_window_ms", "200"), (t, "idle_window_ms", 100),
            (t, "idle_window_ms", "0100"), (data, "mode", "pressure-short-writing")])
        marker = t.pop("idle_window_ms")
        reject(oracle, lambda: M["analyze"](data), "missing window marker")
        t["idle_window_ms"] = marker
        for w in waits:
            end = int(w["window_tick_ms"]) + 100
            oracle.check(int(w["return_ms"]) >= end and
                         (w["deadline_ms"] is None or int(w["deadline_ms"]) == end) and
                         all(int(call["until_ms"]) <= end for call in w["wait_requests"]),
                         "every wait and extra turn uses the registered end")
        mutations(oracle, lambda: M["analyze"](data), [
            (waits[0], "return_ms", str(int(waits[0]["window_tick_ms"]) + 99))])
    wrong = data["runs"][0] if short_window else t
    wrong["idle_window_ms"] = "100"
    reject(oracle, lambda: M["analyze"](data), "window marker in another trial")
    del wrong["idle_window_ms"]
    oracle.check(("capture_queue_limit" in report) == shallow, "only the shallow capture trial carries a limit")
    if shallow:
        oracle.check(report["capture_queue_limit"] == 192 and
                     report["capture_backpressure_waits"] == int(t["status"]["capture_backpressure_waits"]),
                     "producer costs on the reduced queue")
        mutations(oracle, lambda: M["analyze"](data), [
            (t, "capture_queue_limit", "384"), (t, "capture_queue_limit", 192),
            (t, "capture_queue_limit", "0192"), (data, "mode", "pressure-early"),
            (t["status"], "persistence_queue_peak", "384")])
        marker = t.pop("capture_queue_limit")
        reject(oracle, lambda: M["analyze"](data), "shallow receipt missing its marker")
        t["capture_queue_limit"] = marker
    other = data["runs"][0] if shallow else t
    other["capture_queue_limit"] = "192"
    reject(oracle, lambda: M["analyze"](data), "misplaced capture marker")
    del other["capture_queue_limit"]
    oracle.check(("diagnostic_fill_depth" in report) == early, "report marks only the early fixture")
    if held or data["mode"] == "pressure-early-state":
        profile = t.pop("consumer_dispatch_profile")
        reject(oracle, lambda: M["analyze"](data), "missing sampled early counter profile")
        t["consumer_dispatch_profile"] = profile
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "mode", "pressure-state"), (data, "mode", "pressure-early"),
            (profile, "dispatch_readings", profile["dispatch_readings"] + [{}])])
    if early:
        oracle.check(report["diagnostic_fill_depth"] == 128, "fixed early depth")
        mutations(oracle, lambda: M["analyze"](data), [
            (t, "diagnostic_fill_depth", "256"), (t, "diagnostic_fill_depth", 128),
            (t, "diagnostic_fill_depth", "0128"), (data, "mode", "pressure"),
            (data, "mode", "pressure-midpoint"), (ledger, "schema", "kn.analysis_idle.v3")])
        marker = t.pop("diagnostic_fill_depth")
        reject(oracle, lambda: M["analyze"](data), "early receipt missing its marker")
        t["diagnostic_fill_depth"] = marker
        data["runs"][0]["diagnostic_fill_depth"] = marker
        reject(oracle, lambda: M["analyze"](data), "early trigger in the control trial")
        del data["runs"][0]["diagnostic_fill_depth"]
    oracle.check(("diagnostic_not_before_ms" in report) == held, "report marks only the backlog and fill hold")
    if held:
        oracle.check(report["diagnostic_not_before_ms"] == 100, "both triggers share the midpoint")
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "mode", "pressure-early-state"), (t, "diagnostic_not_before_ms", 100),
            (t, "diagnostic_not_before_ms", "99"), (t["consumer_state_profile"], "schema", "kn.consumer_states.v1")])
        marker = t.pop("diagnostic_not_before_ms")
        reject(oracle, lambda: M["analyze"](data), "missing hold marker")
        t["diagnostic_not_before_ms"] = marker
        for target, field in ((data["runs"][0], "diagnostic_not_before_ms"), (t, "fill_not_before_ms")):
            target[field] = marker
            reject(oracle, lambda: M["analyze"](data), "misplaced or ambiguous hold marker")
            del target[field]
        for w in waits:
            start = int(w["window_tick_ms"])
            if w["backlog_turn_ms"] is not None:
                oracle.check(int(w["backlog_turn_ms"]) >= start + 100, "no early entry or crossing turn")
                mutations(oracle, lambda: M["analyze"](data), [(w, "backlog_turn_ms", str(start + 99))])
            for r in w["wait_requests"]:
                if r["reason"] != "notice" or int(r["until_ms"]) == start + 200:
                    continue
                oracle.check(int(r["until_ms"]) == start + 100 and r["wake"] != "fill" and
                             (w["entry_backlog"] or int(w["queue_fill"]["seen_us"]) <= int(r["decided_us"])),
                             "a registered hold follows an eligible trigger")
                saved = dict(r)
                r.update(until_ms=str(start + 99), deadline_us=str(int(r["deadline_us"]) - 1000))
                reject(oracle, lambda: M["analyze"](data), "shifted entry or fill hold")
                r.update(saved)
    midpoint = data["mode"] == "pressure-midpoint"
    oracle.check(report["mode"] == data["mode"] and ("fill_not_before_ms" in report) == midpoint,
                 "report retains the selected fill policy")
    if midpoint:
        oracle.check(report["fill_not_before_ms"] == 100, "fixed midpoint")
        mutations(oracle, lambda: M["analyze"](data), [
            (t, "fill_not_before_ms", "99"), (t, "fill_not_before_ms", 100), (data, "mode", "pressure")])
        marker = t.pop("fill_not_before_ms")
        reject(oracle, lambda: M["analyze"](data), "missing midpoint marker")
        t["fill_not_before_ms"] = marker
        for w in waits:
            start = int(w["window_tick_ms"])
            if w["queue_fill"] is not None and w["backlog_turn_ms"] is not None:
                oracle.check(int(w["backlog_turn_ms"]) >= start + 100, "no early local fill")
            for r in w["wait_requests"]:
                if r["reason"] != "notice" or int(r["until_ms"]) == start + 200:
                    continue
                oracle.check(int(r["until_ms"]) == start + 100 and r["wake"] != "fill" and
                             int(w["queue_fill"]["seen_us"]) <= int(r["decided_us"]), "held crossing")
                old = r["until_ms"], r["deadline_us"]
                r.update(until_ms=str(start + 99), deadline_us=str(int(r["deadline_us"]) - 1000))
                reject(oracle, lambda: M["analyze"](data), "shifted midpoint in both clocks")
                r["until_ms"], r["deadline_us"] = old
    elif data["mode"] == "pressure":
        mutations(oracle, lambda: M["analyze"](data), [(data, "mode", "pressure-early"),
                                                       (data, "mode", "pressure-midpoint"),
                                                       (data, "mode", "pressure-cycles"),
                                                       (data, "mode", "pressure-state")])
    if "wait_handoff_schema" in t:
        measured = timing["wait_breakdown"]["notice_handoffs"]
        calls = [(w, i, r) for w in waits for i, r in enumerate(w["wait_requests"], 1)
                 if r["reason"] != "end" and r["wake"] != "expired"]
        for (w, i, r), row in zip(calls, measured["samples"], strict=True):
            first = r["notice_handoff"]["first_post"]
            seen = r["notice_handoff"]["observed_at_wake"]
            entry, wake, back = int(r["entry_us"]), int(r["notice_handoff"]["wake_us"]), int(r["return_us"])
            oracle.check((row["after_turn"], row["request"]) == (int(w["after_turn"]), i)
                         and row["first_source"] == (first["kind"] if first else None)
                         and row["notice_relock_us"] == back - wake
                         and row["wake_late_us"] + row["relock_late_us"] == max(0, back - int(r["deadline_us"]))
                         and row["timeout_wait_us"] == (0 if seen else wake - entry)
                         and row["notify_to_wake_us"] == (wake - int(first["notify_us"]) if seen else 0),
                         "raw handoff matches both parts of the returned interval")
        mutations(oracle, lambda: M["analyze"](data), [(t, "wait_handoff_schema", "kn.wait_handoff.v2")])
        control = data["runs"][0]
        control["wait_handoff_schema"] = t["wait_handoff_schema"]
        reject(oracle, lambda: M["analyze"](data), "handoff outside the mixed fixture")
        del control["wait_handoff_schema"]
        if calls:
            request = calls[0][2]
            saved = request.pop("notice_handoff")
            reject(oracle, lambda: M["analyze"](data), "missing notice trace")
            request["notice_handoff"] = saved
            marker = t.pop("wait_handoff_schema")
            reject(oracle, lambda: M["analyze"](data), "notice trace without a matching schema")
            t["wait_handoff_schema"] = marker
            mutations(oracle, lambda: M["analyze"](data), [
                (saved, "observed_at_wake", "true"), (saved, "wake_us", str(int(request["return_us"]) + 1))])
        oracle.check(M["analyze"](data) == report, "same handoff accepted again after restoring the receipt")
    else:
        oracle.check("notice_handoffs" not in timing.get("wait_breakdown", {}), "no reconstructed wake on older data")
    native_admissions(oracle, data, report)
    native_cycles(oracle, data, report)
    if "last_record_dispatch" in t:
        profile, summary = t["last_record_dispatch"], report["last_record_dispatch"]
        extra = {int(w["after_turn"]) for w in waits if w["deadline_ms"] is not None}
        drains = iter(t["drain_batches"][:-1])
        pops = []
        for n, turn in enumerate(turns):
            for step in turn["decisions"]:
                if step["selected"] == "pipeline_events":
                    batch = next(drains)
                    if n in extra and batch["removals"]:
                        pops.append(int(batch["removals"][-1]["pop_number"]))
        oracle.check(summary["eligible_records"] == len(pops) ==
                     summary["with_switch"] + summary["without_switch"] + summary["unavailable"] and
                     [row["pop_number"] for row in summary["samples"]] ==
                     ([] if int(profile["enable_win32"]) else pops), "exact nonempty extra-drain population")
        if data["mode"] in ("pressure-cycles", "pressure-state", "pressure-early-state", "pressure-held-state"):
            oracle.check([r["pop_number"] for r in report["consumer_cycle_observations"]["last_records"]] == pops,
                         "all terminal records have a cycle window")
        mutations(oracle, lambda: M["analyze"](data), [(profile, "disable_win32", "234")])
        if profile["samples"]:
            first = profile["samples"][0]
            mutations(oracle, lambda: M["analyze"](data),
                      [(first, "pop_number", "0"), (profile, "samples", profile["samples"][1:]),
                       (first["before"], "end_us", "0")])
        data["runs"][0]["last_record_dispatch"] = profile
        reject(oracle, lambda: M["analyze"](data), "dispatch readings on a control trial")
        del data["runs"][0]["last_record_dispatch"]
    else:
        oracle.check("last_record_dispatch" not in report, "no claim for an older or unprofiled trial")
    if "diagnostic_idle_budget" in t:
        limits = t["diagnostic_idle_budget"]
        expected = []
        ends = {int(w["after_turn"]): int(w["deadline_ms"]) for w in waits if w["deadline_ms"] is not None}
        for index, turn in enumerate(t["analysis_turns"]):
            for position, row in enumerate(turn["decisions"]):
                if row["selected"] == "pipeline_events":
                    remaining = ends.get(index, 0) - int(turn["selection_ms"][2 * position + 1])
                    expected.append(index in ends and remaining >= 75 and int(row["events"]) >= 384)
        oracle.check([int(b["budget_ms"]) == 50 for b in t["drain_batches"][:-1]] == expected and
                     report["diagnostic_idle_budget"] == dict(limits, extended_drains=sum(expected)),
                     "each pressure slice matches its ordinary or borrowed selection")
        mutations(oracle, lambda: M["analyze"](data), [(limits, "slice_ms", "51"), (limits, "minimum_depth", "383"),
                                                       (limits, "minimum_remaining_ms", "74")])
        control = data["runs"][0]
        control["diagnostic_idle_budget"] = limits
        reject(oracle, lambda: M["analyze"](data), "policy on the control run")
        del control["diagnostic_idle_budget"]
        if any(expected):
            decisions = [d for turn in turns for d in turn["decisions"] if d["selected"] == "pipeline_events"]
            index = expected.index(True)
            decision, batch = decisions[index], t["drain_batches"][index]
            decision["allowance_ms"] = batch["budget_ms"] = "25"
            reject(oracle, lambda: M["analyze"](data), "both counters agree on a false budget")
            decision["allowance_ms"] = batch["budget_ms"] = "50"
            del t["diagnostic_idle_budget"]
            reject(oracle, lambda: M["analyze"](data), "undeclared long drain")
            t["diagnostic_idle_budget"] = limits
    else:
        oracle.check("diagnostic_idle_budget" not in report, "legacy receipt keeps its original report")
    if "page_pressure" in ledger:
        wake = timing["writer_wakeups"]
        episodes = list(M["writer_waits"](t))
        overlaps = []
        for start, record in episodes:
            end = int(record["resumed_us"])
            overlaps.append(sum(max(0, min(end, int(row["return_us"])) - max(start, int(row["entry_us"])))
                                for window in waits for row in window["wait_requests"]))
        oracle.check(wake["signals"] == (len(episodes) if data["mode"] in PRESSURE_MODES else 0) and
                     wake["wait_in_condition_us"] == M["dist"](overlaps) and
                     wake["writer_wait_us"] == report["writer_wait"], "all actual waits and condition overlaps")
        mutations(oracle, lambda: M["analyze"](data), [
            (ledger["page_pressure"], "signals", "1025"), (ledger["page_pressure"], "page_only_turns", "1025")])
        if data["mode"] in PRESSURE_MODES:
            missing = ledger.pop("page_pressure")
            reject(oracle, lambda: M["analyze"](data), "missing pressure ledger")
            ledger["page_pressure"] = missing
            for c in [c for window in waits for c in window["checks"] if "writer_check" in c][:1]:
                mutations(oracle, lambda: M["analyze"](data), [
                    (c["writer_check"], "crossings", "5000"), (c["writer_check"], "depth", "513"),
                    (c["writer_check"], "raised_us", "0"), (c["writer_check"], "checked_us", "0")])
    # The separate recheck schema carries the complete v11 idle ledgers.
    version = 11 if data["schema"] == "kn.routed_pressure_test.v1" else int(data["schema"].split(".v")[-1])
    oracle.check(("metadata_application" in report) == (version >= 11), "versioned metadata observations")
    if version >= 11:
        rows = report["metadata_application"]["applications"]
        for i, (wave, row) in enumerate(zip(t["preparation_waves"], rows, strict=True)):
            a = wave["metadata_apply"]
            taken = int(wave["metadata"]["taken_us"])
            end = int(a["apply_end_us"])
            parts = row["metadata_parts_us"]
            caller = next((b for b in t["drain_batches"] if int(b["drain_start_us"]) <= taken <=
                           int(b["prepared_us"])), None)
            owner = "bootstrap" if not i else "drain" if caller else "poll"
            oracle.check(row["wave"] == i and owner == row["owner"] and
                         sum(parts.values()) == row["apply_us"] == end - taken and
                         parts["release"] == int(a["take_return_us"]) - taken and
                         parts["install"] == int(a["installed_us"]) - int(a["disposition_us"]) and
                         row["remaining_setup_us"] == (int(caller["prepared_us"]) - end if caller else None),
                         "metadata application and residual setup match raw endpoints")
        first_apply = t["preparation_waves"][0]["metadata_apply"]
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "schema", "kn.idle_load_test.v10"), (first_apply, "ticket", "0"),
            (first_apply, "installed_us", "0"), (first_apply, "slot_open", False),
            (t["content_preparation"]["worker_signals"], "after_take", "1")])
    oracle.check(("first_budget_check" in report) == (version >= 10), "versioned first budget checks")
    if version >= 10:
        for phase in ("normal", "shutdown"):
            group = [b for b in t["drain_batches"] if b["shutdown"] == (phase == "shutdown")]
            before = [int(b["first_check_us"]) - int(b["prepared_us"]) for b in group]
            removed = [int(b["removals"][0]["removed_us"]) - int(b["first_check_us"])
                       for b in group if b["removals"]]
            spent = [int(b["drain_end_us"]) - int(b["first_check_us"]) for b in group
                     if int(b["first_check_ms"]) >= int(b["budget_ms"])]
            oracle.check(report["first_budget_check"][phase] == dict(
                calls=len(group), nonempty=len(removed), first_budget_exits=len(spent),
                from_prepared=M["dist"](before), to_first_pop=M["dist"](removed),
                budget_to_return=M["dist"](spent)), "first decision and outcomes by phase")
        selected = next(b for b in t["drain_batches"] if b["removals"])
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "schema", "kn.idle_load_test.v9"),
            (t["drain_summary"], "schema", "kn.diagnostic_drain.v1"),
            (selected, "first_check_ms", selected["budget_ms"]),
            (selected, "first_check_us", str(int(selected["removals"][0]["removed_us"]) + 1)),
            (t["drain_summary"]["normal"]["to_first_check"], "samples", "0"),
            (t["drain_summary"]["shutdown"], "first_budget_exits", "1")])
        original = selected.pop("first_check_ms")
        reject(oracle, lambda: M["analyze"](data), "missing first budget check")
        selected["first_check_ms"] = original
        if t["drain_summary"]["schema"] == "kn.diagnostic_drain.v3":
            for batch in t["drain_batches"]:
                start = int(batch["drain_start_us"])
                cutoff = start + 1000 * int(batch["budget_ms"])
                for r in batch["removals"]:
                    oracle.check(start <= int(r["pop_check_us"]) < cutoff, "every admission within its slice")
                if batch["exit_reason"] == "budget":
                    oracle.check(cutoff <= int(batch["exit_check_us"]) <= int(batch["drain_end_us"]),
                                 "budget exits cannot precede the steady deadline")
            mutations(oracle, lambda: M["analyze"](data), [
                (selected["removals"][0], "pop_check_us", None),
                (t["drain_batches"][-1], "exit_check_us", "0"),
                (t["drain_summary"], "schema", "kn.diagnostic_drain.v2")])
    oracle.check(("ring_publication" in report) == (version >= 9), "versioned publication timing")
    if version >= 9:
        for phase in ("normal", "shutdown"):
            stages = [r["record_cost"]["record_stage_ends_us"] for b in t["drain_batches"]
                      if b["shutdown"] == (phase == "shutdown") for r in b["removals"]]
            view = report["ring_publication"][phase]
            for name, start, end in (("ring_prepare", "filter", "ring_prepare"),
                                     ("ring_lock", "ring_prepare", "ring_lock"),
                                     ("ring_publish", "ring_lock", "ring_publish"),
                                     ("ring_unlock", "ring_publish", "ring_unlock"),
                                     ("lock_to_unlock", "ring_lock", "ring_unlock"),
                                     ("filter_to_release", "filter", "ring_unlock")):
                oracle.check(view[name] == M["dist"]([int(s[end]) - int(s[start]) for s in stages]),
                             "independent queue recording interval " + name)
            oracle.check(view["ring_retire"] == view["ring_detach"] == M["dist"]([]),
                         "the mixed fixture never fills the event ring")
        first = next(r["record_cost"]["record_stage_ends_us"] for b in t["drain_batches"] for r in b["removals"])
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "schema", "kn.idle_load_test.v8"), (first, "ring_publish", "0"),
            (t["drain_summary"]["normal"]["record_cost"], "schema", "kn.record_cost.v2")])
    if version >= 8:
        native_refill(oracle, data, timing)
    if version >= 7:
        native_retry(oracle, data, timing)
    if version >= 6:
        native_shutdown(oracle, data, report)
    if version >= 5:
        waves = t["preparation_waves"]
        probes = [(data, "schema", "kn.idle_load_test.v4"), (waves[0], "handoff_no_budget", True),
                  (waves[1], "handoff_no_budget", not waves[1]["handoff_no_budget"])]
        oracle.check(sum(w["handoff_no_budget"] for w in waves) == int(t["content_handoff"]["no_budget"]),
                     "per-wave budget decisions account for the native total")
        for row, wave in zip(report["scheduled_images"], waves[1:], strict=True):
            parts = row["admission_intervals_us"]
            oracle.check(sum(parts.values()) == row["page_to_read_us"] and
                         parts["prior_bundle_us"] + parts["wait_for_admission_us"] == row["page_to_admit_us"] and
                         parts["pickup_to_request_us"] == int(wave["content"]["queued_us"]) - int(wave["metadata"]["taken_us"]) and
                         row["handoff_no_budget"] == (row["deferred_metadata_claim"] is not None),
                         "each reported interval belongs to this wave")
        for w in waits:
            if w["checks"]:
                c = w["checks"][0]
                probes.append((c, "deferred_metadata_ticket", "0" if int(c["deferred_metadata_ticket"]) else "5"))
                break
        mutations(oracle, lambda: M["analyze"](data), probes)
    if version >= 4:
        detail = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--writer-waits", "--input", str(path)],
                                capture_output=True, check=True, timeout=120)
        extended = json.loads(detail.stdout)
        ledger_detail = extended.pop("writer_intervals")
        oracle.check(extended == json.loads(cli.stdout) and ledger_detail["schema"] == "kn.writer_intervals.v1",
                     "requesting private writer details preserves the ordinary replay")
        pages = [j["reporting"] for j in t["jobs"] if j["schema"] == "kn.page_io.v1"]
        affected = [i for i, p in enumerate(pages, 1) if p["consumer_wait"]]
        for number, row in zip(affected, ledger_detail["episodes"], strict=True):
            p = pages[number - 1]
            c = p["consumer_wait"]
            start, end = int(p["first_wait_us"]), int(c["resumed_us"])
            last = int(c["relief_us"])
            oracle.check(row["writer_page"] == number and row["last_relief_to_resume_us"] == end - last and
                         row["to_first_relief_us"] + row["between_reliefs_us"] == last - start and
                         row["wait_to_resume_us"] == end - start and row["pressure_waits"] == int(p["pressure_waits"]),
                         "each page retains its own relief and return endpoints")
            for part in row["condition_intersections"]:
                r = waits[part["window"] - 1]["wait_requests"][part["request"] - 1]
                length = min(end, int(r["return_us"])) - max(start, int(r["entry_us"]))
                oracle.check(0 < length == part["before_us"] + part["late_us"] and
                             start - part["writer_start_minus_deadline_us"] == int(r["deadline_us"]),
                             "positive intersection with the original request only")
                oracle.check(("notice_handoff" in part) == ("notice_handoff" in r), "only traced intersections split")
                if "notice_handoff" in part:
                    raw_post = r["notice_handoff"]["first_post"]
                    handoff = part["notice_handoff"]
                    phases = ("before_post_us", "post_to_notify_us", "notify_to_wake_us",
                              "timeout_wait_us", "notice_relock_us")
                    oracle.check(sum(handoff[k] for k in phases) == length and min(handoff[k] for k in phases) >= 0 and
                                 handoff["wake_minus_writer_start_us"] == int(r["notice_handoff"]["wake_us"]) - start and
                                 handoff["post_minus_writer_start_us"] ==
                                 (int(raw_post["posted_us"]) - start if raw_post else None),
                                 "writer intersection and signed offsets from the original wait")
        step = timing["wait_breakdown"]
        rows = [r for w in waits for r in w["wait_requests"] if r["reason"] == "end" and r["wake"] != "expired"]
        before = [int(r["end_wake_us"]) - int(r["entry_us"]) for r in rows]
        after = [int(r["return_us"]) - int(r["end_wake_us"]) for r in rows]
        excess = [int(r["end_wake_us"]) - int(r["deadline_us"]) for r in rows]
        oracle.check(step["end_wait_us"] == M["dist"](before) and step["end_relock_us"] == M["dist"](after)
                     and step["end_wait_late_us"] == M["dist"](excess), "two stages of every actual end wait")
        sections = wake["writer_end_parts"]
        total = wake["writer_wait_parts"]["end"]
        oracle.check(sections["end_wait_us"] + sections["end_relock_us"] == sum(total.values())
                     and sections["end_wait_late_us"] + sections["end_relock_late_us"] == total["late_us"],
                     "writer end overlap components")
        probes = [(data, "schema", "kn.idle_load_test.v3"), (ledger["blocking_waits"], "schema", "kn.analysis_waits.v2"),
                  (ledger["blocking_waits"]["end_relock_us"], "samples", "99999")]
        if rows:
            probes.extend([(rows[0], "end_wake_us", str(int(rows[0]["deadline_us"]) - 1)),
                           (rows[0], "end_wake_us", str(int(rows[0]["return_us"]) + 1))])
        mutations(oracle, lambda: M["analyze"](data), probes)
    if version >= 3:
        step = timing["wait_breakdown"]
        parts = wake["writer_wait_parts"]
        oracle.check(sum(sum(v.values()) for v in parts.values()) == sum(overlaps) and
                     step["writer_interrupts"] == sum(r["wake"] == "writer" for w in waits for r in w["wait_requests"]),
                     "writer interruption counts and complete deadline split")
        probes = [(data, "schema", "kn.idle_load_test.v2"), (ledger["blocking_waits"], "writer_interrupts", "9999"),
                  (turns[0]["decisions"][0], "image_check_ms", "0")]
        for w in waits:
            if w["checks"]:
                c = w["checks"][0]
                probes.extend([(c, "claimed_ms", "0"), (c, "held_file_hints", "4")])
                break
        for w in waits:
            if w["deadline_ms"] is not None:
                for d in turns[int(w["after_turn"])]["decisions"]:
                    if int(d["image_check_ms"]) < int(w["start_ms"]) + 50:
                        oracle.check(d["images"] == "0", "no early image selection")
                        probes.append((d, "images", "1"))
                        break
        mutations(oracle, lambda: M["analyze"](data), probes)
    if version >= 2:
        step = timing["wait_breakdown"]
        rows = [r for w in waits for r in w["wait_requests"]]
        durations = [int(r["return_us"]) - int(r["entry_us"]) for r in rows if r["wake"] != "expired"]
        lag = [max(0, int(r["return_us"]) - int(r["deadline_us"])) for r in rows]
        oracle.check(step["blocked_us"] == M["dist"](durations) and step["return_lag_us"] == M["dist"](lag)
                     and step["longest"]["gap_us"] == timing["ordinary_poll_gap_us"]["max_us"],
                     "independent duration and deadline endpoints")
        if rows:
            mutations(oracle, lambda: M["analyze"](data), [
                (rows[0], "deadline_us", str(int(rows[0]["deadline_us"]) + 1)),
                (rows[0], "return_us", "0"), (rows[0], "wake", "stop")])
        mutations(oracle, lambda: M["analyze"](data), [
            (data, "schema", "kn.idle_load_test.v1"), (ledger["blocking_waits"], "stops", "1"),
            (waits[0], "window_tick_ms", "0"), (waits[0], "wait_requests", None)])
        saved = ledger.pop("blocking_waits")
        reject(oracle, lambda: M["analyze"](data), "missing final wait summary")
        ledger["blocking_waits"] = saved
    if "record_preparation" in report:
        phases = report["record_preparation"]
        oracle.check(set(phases) == {"normal", "shutdown"} and
                     sum(v["prepare_part_metrics"]["identity"]["samples"] for v in phases.values()) == events,
                     "every recorded event has one preparation stage sequence")
        raw = [r for b in t["drain_batches"] for r in b["removals"]]
        parts = report["wait_during_record"]
        windows = [(a, int(c["resumed_us"])) for a, c in M["writer_waits"](t)]
        oracle.check(("pop_handoff_schema" in t) == ("pop_handoff_metrics" in report),
                     "earlier measurements have no notification timing")
        if "pop_handoff_schema" in t:
            handoffs = report["pop_handoff_metrics"]
            waits_by_pop = handoffs["writer_handoffs"]
            oracle.check(len(waits_by_pop) == len(windows) and
                         sum(v["sum_us"] for v in handoffs["entry_parts"].values()) ==
                         sum(int(r["record_begin_us"]) - int(r["removed_us"]) for r in raw),
                         "one handoff per resolved wait and all entry times")
            for item, (start, c) in zip(waits_by_pop, M["writer_waits"](t), strict=True):
                n = int(c["wait_pops"])
                prev = raw[n - 1] if n else None
                end = int(raw[n]["removed_us"])
                us = max(0, int(prev["record_begin_us"]) - start) if n else 0
                oracle.check(item["previous_pop"] == (n or None) and sum(item["previous_entry_us"].values()) == us
                             and item["other_to_first_pop_us"] == end - start - us, "clipped previous entry")
                deferred = raw[int(c["relief_pop"]) - 1]["pop_handoff"]["deferred_crossing"]
                oracle.check((item["deferred_notice"] is not None) is deferred, "match by last crossing ordinal")
            mutations(oracle, lambda: M["analyze"](data), [
                (raw[0], "pop_handoff", None), (raw[-1]["pop_handoff"], "space_notice", "entry"),
                (t, "pop_handoff_schema", None)])
            if t["pop_handoff_schema"] == "kn.pop_handoff.v2":
                observed = handoffs["pop_lock_parts_us"]
                oracle.check(sum(v["sum_us"] for v in observed.values()) ==
                             sum(int(r["removed_us"]) - int(r["pop_check_us"]) for r in raw),
                             "all mixed workload attempts agree with successful pop clocks")
                mutations(oracle, lambda: M["analyze"](data), [
                    (raw[0], "pop_lock", {}), (raw[-1]["pop_lock"], "lock_request_us", True),
                    (t, "pop_handoff_schema", "kn.pop_handoff.v1")])
        tagged = "classification_schema" in t
        oracle.check(("wait_during_classification" in report) == tagged, "only recorded timings are reported")
        if tagged:
            times = []
            for r in raw:
                outer = r["record_cost"]["prepare_ends_us"]
                inner = r["record_cost"]["classification_ends_us"]
                times.append(list(map(int, [outer["observation"], inner["category_lookup"], inner["event_category"],
                                            inner["maliciousness"], outer["classification"]])))
            for i, key in enumerate(("category_lookup", "event_category", "maliciousness", "assessment_policy")):
                expected = [sum(max(0, min(b, row[i+1]) - max(a, row[i])) for row in times) for a, b in windows]
                oracle.check(M["dist"](expected) == report["wait_during_classification"][key] and
                             sum(v["classification_metrics"][key]["sum_us"] for v in phases.values()) ==
                             sum(row[i+1] - row[i] for row in times), "classification and writer waits for " + key)
        for name, start, end in [("observation", "identity", "observation"),
                                 ("after_prepare", "watch_write", None)]:
            spans = [(int(r["record_cost"]["prepare_ends_us"][start]),
                      int(r["record_cost"]["prepare_ends_us"][end] if end else r["record_end_us"])) for r in raw]
            expected = [sum(max(0, min(b, d) - max(a, c)) for c, d in spans) for a, b in windows]
            oracle.check(M["dist"](expected) == parts[name], "independent writer overlap with " + name)
        mutations(oracle, lambda: M["analyze"](data), [
            (raw[0]["record_cost"], "prepare_ends_us", {}), (raw[-1]["record_cost"], "record_thread_cpu", {}),
            (t["drain_summary"]["normal"]["record_cost"], "record_cpu_samples", {})])
    # Classify callbacks by containment in the publication clock. Do not
    # use the scheduler or the reported after_turn/deadline to assign them.
    def within(at):
        return any(int(w["start_us"]) < at < int(w["return_us"]) for w in waits)

    calls = t["consumer_activities"]
    polls = [int(c["begin_us"]) for c in calls if c["task"] == "poll" and
             int(c["begin_us"]) >= int(waits[0]["start_us"])]
    oracle.check(len(polls) == len(turns) and timing["windows"] + timing["extra_turns"] == len(turns),
                 "one following poll per turn")
    pops = [int(r["removed_us"]) for b in t["drain_batches"] for r in b["removals"]]
    oracle.check(len(pops) == report["events_popped"] == events and report["diagnostic_drops"] == 0 and
                 report["shutdown_pops"] == len(t["drain_batches"][-1]["removals"]) and
                 all(report["stage_opportunities"][k]["items"] == 1920 for k in ("live_events", "ti_events")),
                 "all peer and event work accounted for")
    images = [int(j["first_read_start_us"]) for j in t["jobs"] if j.get("family") == "image_reads"][1:]
    oracle.check(len(images) == 3 and all(not within(int(c["begin_us"])) for c in calls if c["task"] == "admit"),
                 "admissions only on ordinary turns")
    # Times equal to a boundary are inherently ambiguous at microsecond precision.
    def enclosed(at):
        return any(int(w["start_us"]) <= at <= int(w["return_us"]) for w in waits)

    for values, count in ((pops, "extra_pops"), (images, "extra_images"), (polls, "extra_turns")):
        oracle.check(sum(map(within, values)) <= timing[count] <= sum(map(enclosed, values)), count)
    for i, image in enumerate(images):
        row, costs = report["scheduled_images"][i], report["preparation_waves"][i]
        wave = t["preparation_waves"][i + 1]
        oracle.check(within(image) <= row["in_extra_turn"] <= enclosed(image) and
                     costs["ready_to_read_us"] == image - int(wave["content"]["ready_us"]) and
                     costs["between_phases_us"] == int(wave["content"]["queued_us"]) - int(wave["metadata"]["taken_us"]),
                     "owned read, phase handoff and actual turn")
    if "content_handoff" in t:
        stats = timing["content_handoff"]
        queued = pickup = 0
        for i, wave in enumerate(t["preparation_waves"][1:]):
            take, submit = int(wave["metadata"]["taken_us"]), int(wave["content"]["queued_us"])
            batches = t["drain_batches"]
            in_drain = lambda at: any(int(b["drain_tail"]["consumer_entry_us"]) <= at <= int(b["prepared_us"])
                                      for b in batches if not b["shutdown"])
            origin = "drain" if in_drain(submit) else "later_poll" if in_drain(take) else "same_poll"
            oracle.check(origin == stats["content_origins"][i], "actual metadata and content caller")
            pickup += in_drain(take)
            queued += in_drain(submit)
        oracle.check(queued == stats["queued"] and pickup == stats["metadata_in_drain"],
                     "handoff counters use actual transfers")
        mutations(oracle, lambda: M["analyze"](data),
                  [(t["content_handoff"], "candidates", "4"), (t["content_handoff"], "queued", "4")])
        if data["mode"] == "handoff":
            saved = t.pop("content_handoff")
            reject(oracle, lambda: M["analyze"](data), "missing handoff ledger")
            t["content_handoff"] = saved
    original = deepcopy(waits)
    first = waits[0]
    mutations(oracle, lambda: M["analyze"](data), [
        (data, "mode", "signal" if data["mode"] == "timer" else "timer"),
        (data, "schema", "kn.preparation_load_test.v1"), (t, "idle_windows", waits[:-1]),
        (first, "after_turn", "0"), (first, "start_us", "0"), (first, "return_ms", first["start_ms"]),
        (ledger, "interrupted", "1"),
        (ledger, "turns", "999"), (t["analysis_report"], "deadline_limited_turns", "999"),
        (t["preparation_waves"][1]["content"], "ready_us", "0"),
        (turns[0]["decisions"][0], "allowance_ms", "26")])
    oracle.check(waits == original and M["analyze"](data) == report, "positive control after mutations")
    return report["checks"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", nargs="+", type=Path, default=[])
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    handoff_controls(oracle)
    deferred_controls(oracle)
    shutdown_controls(oracle)
    refill_controls_after_turn(oracle)
    retry_controls(oracle)
    refill_controls(oracle)
    pop_admission_controls(oracle)
    application_controls(oracle)
    pressure_controls(oracle)
    page_depth_controls(oracle)
    delivery_ties(oracle)
    worker_activity_controls(oracle)
    writer_interval_controls(oracle)
    wait_controls(oracle)
    wait_handoff_controls(oracle)
    notice_controls(oracle)
    split_controls(oracle)
    replay = sum(native(oracle, path) for path in args.input)
    print(f"idle load controls={oracle.checks} replay_checks={replay} files={len(args.input)}")


if __name__ == "__main__":
    main()
