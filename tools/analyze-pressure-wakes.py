"""Replay pinned owned pressure recordings to locate delayed wakeups and final admissions."""
import argparse
from bisect import bisect_left, bisect_right
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve()
S = runpy.run_path(str(HERE.with_name("analyze-pressure-shutdown.py")))
B, R, C = S["B"], S["R"], S["C"]
A = B["ANALYSIS"]
u, check = B["u"], C["check"]
PROFILE = "pressure-short-writing-wakes"
UNLOCK = "pressure-short-writing-unlock"
RESUME = "pressure-short-writing-resume"
PROFILES = ("consumer_cycle_profile", "consumer_state_profile", "consumer_dispatch_profile")
BASE = "pressure-short-writing-notify"
LEGACY = (BASE, "pressure-short-writing-workers")
GATE_FIELDS = "gate_request_us gate_acquired_us posted_at_entry notify_return_us"
STOP_FIELDS = "capture_stop_begin_us capture_stop_end_us writer_stop_begin_us writer_stop_end_us"
PROBE_KEYS = frozenset(["wait_gate", "stop_stores", "gate_released_us", *PROFILES,
                        *GATE_FIELDS.split(), *STOP_FIELDS.split()])
# Fixed development references. These reports do not register or score an evaluation.
LIMITS = dict(poll_gap_us=1_000_000, page_to_read_us=2_000_000, writer_wait_us=250_000,
              shutdown_pops=256, run_wait_us=250_000, read_to_close_us=2_000_000)


def gate_parts(call, sample):
    """Classify the serialized predicate before comparing potentially tied clock readings."""
    hand = call.get("notice_handoff") or {}
    post = hand.get("first_post")
    seen = hand.get("observed_at_wake", False)
    entry, wake, back = u(call["entry_us"]), B["gate_wake"](call), u(call["return_us"])
    notify = u(post["notify_us"]) if post else None
    parts = {}
    report = dict(first_source=post["kind"] if post else None, observed_at_wake=seen)
    if sample is not None:
        release = "gate_released_us" in sample
        C["fields"](sample, GATE_FIELDS + (" gate_released_us" if release else ""), "wait gate")
        request, locked = u(sample["gate_request_us"]), u(sample["gate_acquired_us"])
        ready = sample["posted_at_entry"]
        check(type(ready) is bool and (not ready or seen) and entry <= request <= locked <= wake <= back,
              "gate observation outside wait")
        returned = sample["notify_return_us"]
        check((returned is None) == (post is None), "notification return without matching post")
        if release:
            check((sample["gate_released_us"] is None) == (post is None), "missing or unpaired unlock")
        measured = dict(posted_at_entry=ready, gate_request_delay_us=request - entry,
                        gate_acquisition_us=locked - request, gate_to_wake_us=wake - locked)
        if post:
            returned = u(returned)
            # If the consumer observed the post on relock only, the gate was
            # released before the publisher could issue the notification.
            low, high = (entry, locked) if ready else (locked, wake) if seen else (wake, back)
            check(low <= notify <= returned <= high, "notification outside serialized gate order")
            measured["notify_call_us"] = returned - notify
            if release:
                released = u(sample["gate_released_us"])
                check(returned <= released <= back, "unlock outside notification and relock")
                measured.update(notify_unlock_us=released - returned, wake_minus_release_us=wake - released)
            if seen:
                parts["notify_call"] = (notify, returned)
                end = returned
                if release:
                    # The post-unlock stamp is an upper bound. The consumer's
                    # gate acquisition or wake can supply an earlier upper bound.
                    end = min(released, locked if ready else wake)
                    parts["unlock_bracket"] = (returned, end)
                if ready:
                    parts["before_gate_acquired"] = (end, locked)
                parts["released_to_wake" if release else "after_notify_return"] = (locked if ready else end, wake)
        report["wait_gate"] = measured
    elif seen:
        parts["unprofiled"] = (notify, wake)
    return report, parts


def writer_spans(trial):
    pops = [p for b in trial["drain_batches"] for p in b["removals"]]
    elapsed = 0
    for start, cursor in A["writer_waits"](trial):
        first = u(pops[u(cursor["wait_pops"])]["removed_us"])
        yield start, first, start + max(0, LIMITS["run_wait_us"] - elapsed)
        elapsed += u(cursor["resumed_us"]) - start


def notice_costs(parts, spans):
    def overlap(a, b, excess):
        return sum(max(0, min(b, end) - max(a, limit if excess else start)) for start, end, limit in spans)
    return {name: dict(duration_us=b - a, writer_overlap_us=overlap(a, b, False),
                       writer_excess_overlap_us=overlap(a, b, True)) for name, (a, b) in parts.items()}


def observer(trial):
    """Validate the owned sampler against the mixed writer and its last-record reader."""
    oracle = A["SCHED"]["Oracle"]()
    profile = trial["consumer_cycle_profile"]
    start = next(u(op["begin_us"]) for op in trial["consumer_activities"] if op["task"] == "writer_start")
    finish = u(trial["shutdown_queue"]["after_drain"]["at_us"])
    cycles = A["cycle_readings"](oracle, profile, start, finish)
    state_profile = trial["consumer_state_profile"]
    check(state_profile["schema"] == A["TIMED_STATES"], "missing state query timing")
    states = A["state_readings"](oracle, state_profile, cycles, u(profile["end_us"]))
    switches = A["dispatch_readings"](trial, cycles, states, check)
    A["observer_timing"](trial, cycles, states, switches, check)
    report = dict(open_win32=u(profile["open_win32"]), capacity_reached=profile["capacity_reached"],
                  enable_win32=u(trial["last_record_dispatch"]["enable_win32"]),
                  cycle_attempts=len(cycles), failed_cycles=sum(x is None for _, _, x in cycles),
                  dispatch_attempts=len(switches), failed_switches=sum(bool(r[3]) for r in switches),
                  state_counts=A["state_counts"](x for _, _, x in states),
                  state_query_us=A["dist"](b - a for a, b, _ in states))

    def index(rows):
        return rows, [r[0] for r in rows]
    return report, (index(cycles), index(states), index([r[:3] for r in switches]))


def progress_interval(indexed, low, high):
    """Only wholly interior queries count. A pair brackets a change, not the instant of dispatch."""
    cycles, states, switches = indexed
    result = A["state_interval"](*states, low, high, None)
    for row in result["interior_state_samples"]:
        del row["relative_to_notify"]
    result["cycles"] = A["cycle_interval"](*cycles, low, high)
    dispatch = A["cycle_interval"](*switches, low, high)
    changes = dispatch.pop("cycle_increases")
    for row in changes:
        row["added_switches"] = row.pop("added_cycles")
    result["dispatch"] = dict(dispatch, switch_increases=changes)
    return result


def progress_window(call, sample, seen):
    wake = B["gate_wake"](call)
    if seen and not sample["posted_at_entry"]:
        # Both clocks follow unlock, but the consumer can run first.
        return "post_release", min(wake, u(sample["gate_released_us"])), wake
    if call["reason"] == "end":
        # The stop-only predicate is unrelated to a diagnostic notification.
        start = max(u(call["deadline_us"]), u(sample["gate_acquired_us"]))
        return "end_deadline", min(start, wake), wake
    return None


def resume_window(basis, low, high, spans, indexed):
    cost = notice_costs({basis: (low, high)}, spans)[basis]
    result = dict(cost, basis=basis, writer_excess_intervals=[])
    if indexed is not None:
        result["consumer_progress"] = progress_interval(indexed, low, high)
    # A reading inside a late wait may precede the writer's cumulative
    # limit. Check each intersection again without crossing its edges.
    for _, end, limit in spans:
        left, right = max(low, limit), min(high, end)
        if left < right:
            interval = dict(start_offset_us=left - low, end_offset_us=right - low)
            if indexed is not None:
                interval["consumer_progress"] = progress_interval(indexed, left, right)
            result["writer_excess_intervals"].append(interval)
    return result


def gates(trial, samples, projection, indexed=None):
    spans = list(writer_spans(trial))
    result = []
    for i, window in enumerate(trial["idle_windows"]):
        for number, call in enumerate(window["wait_requests"], 1):
            if call["wake"] == "expired":
                continue
            sample = samples.get((i, number))
            row, parts = gate_parts(call, sample)
            if sample is not None and "gate_released_us" in sample:
                interval = progress_window(call, sample, row["observed_at_wake"])
                if interval:
                    row["resume_window"] = resume_window(*interval, spans, indexed)
            result.append(dict(row, after_turn=u(window["after_turn"]), wait_request=number,
                               reason=call["reason"], wake=call["wake"], notify_parts=notice_costs(parts, spans)))
    for key, reference in (("writer_overlap_us", "writer_blocked_us"),
                           ("writer_excess_overlap_us", "cumulative_excess_us")):
        total = sum(p[key] for row in result for p in row["notify_parts"].values())
        check(total == projection[reference].get("notify_to_wake", 0), "writer overlap disagrees with timeline")
    return result


def stop_range(ticks, begin, end, before, after):
    """A tied insertion cannot be placed inside or outside the store by clocks alone."""
    low = max(before, bisect_left(ticks, begin))
    high = min(after, bisect_right(ticks, end))
    check(low <= high, "stop contradicts locked admission counts")
    return dict(bracket_us=end - begin, retained_before_min=low, retained_before_max=high)


def stops(trial, stores, ticks):
    if stores is None:
        return None
    C["fields"](stores, STOP_FIELDS, "stop stores")
    q = trial["shutdown_queue"]
    poll, capture, writer = list(A["stream"](trial))[-3:]
    check([poll[0], capture[0], writer[0]] == ["poll", "worker_join", "writer_join"], "missing joins")
    a, b, c, d = (u(stores[f"{key}_stop_{edge}_us"]) for key in ("capture", "writer") for edge in ("begin", "end"))
    joined = u(q["capture_joined"]["at_us"])
    check(poll[2] <= a <= b <= capture[1] and joined <= c <= d <= writer[1], "stop outside join sequence")
    done, captured = (u(q[k]["depth"]) for k in ("completion_poll", "capture_joined"))
    return dict(capture=stop_range(ticks, a, b, done, captured), writer=stop_range(ticks, c, d, captured, len(ticks)),
                poll_to_stop_us=a - u(q["completion_poll"]["at_us"]), capture_join_to_stop_us=c - joined)


def final_wait(trial, projection, ticks):
    """Compare the actual FIFO suffix against one attempted final wait."""
    boundary = projection["terminal_backlog"]["shutdown_boundaries"]
    if boundary is None:
        return None
    window = trial["idle_windows"][-1]
    request = boundary["wait_request"]
    call = window["wait_requests"][request - 1]
    entry, deadline, wake = u(call["entry_us"]), u(call["deadline_us"]), B["gate_wake"](call)
    extra = window["deadline_ms"] is not None
    turn = u(window["after_turn"]) - 1 + extra
    finished = u(trial["analysis_turns"][turn]["end_us"])
    check(finished <= entry and extra == (call["reason"] == "end"), "unexpected final wait")
    # Even if the threshold was reached, there is no inference that a
    # second turn would have finished in the remaining time.
    def position(rank):
        if rank > len(ticks):
            return None
        tick = ticks[rank - 1]
        return dict(after_turn_us=tick - finished, after_wait_entry_us=tick - entry,
                    before_deadline_us=deadline - tick, before_wake_us=wake - tick)
    return dict(after_turn=turn + 1, wait_request=request, reason=call["reason"], turn_spent=extra,
                fill_member=position(u(trial["diagnostic_fill_depth"])),
                over_limit_member=position(LIMITS["shutdown_pops"] + 1))


def extract(data, profiled, release):
    """Remove only the owned additions before running the existing strict v11 reader."""
    trial = data["runs"][1]
    check(all(("stop_stores" in run) == (profiled and run is trial) for run in data["runs"]),
          "missing or misplaced stop clocks")
    stores = trial.pop("stop_stores", None)
    samples = {}
    if profiled:
        check(type(stores) is dict, "missing stop stores")
    for i, window in enumerate(trial["idle_windows"]):
        for number, call in enumerate(window["wait_requests"], 1):
            expected = profiled and call["wake"] != "expired"
            check(("wait_gate" in call) == expected, "wrong gate clock coverage")
            if expected:
                sample = call.pop("wait_gate")
                check(type(sample) is dict, "invalid wait gate")
                check(("gate_released_us" in sample) == release, "wrong unlock coverage")
                samples[i, number] = sample
    check(not profiled or samples, "no gate observations")
    return trial, stores, samples


def analyze(raw, known):
    # The shared reader tolerates some additional trial annotations.
    # Account for every reserved key, even on controls or nested objects.
    counts = {}

    def unique(items):
        value = B["LOAD"]["unique_object"](items)
        for key in PROBE_KEYS.intersection(value):
            counts[key] = counts.get(key, 0) + 1
        return value

    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    mode = data["mode"]
    release, sampled = mode in (UNLOCK, RESUME), mode == RESUME
    profiled = release or mode == PROFILE
    check((release and data["schema"] == "kn.pressure_wakes_test.v2") or
          (mode == PROFILE and data["schema"] == "kn.pressure_wakes_test.v1") or
          (mode in LEGACY and data["schema"] == "kn.idle_load_test.v11"), "wrong pressure fixture")
    trial, stores, samples = extract(data, profiled, release)
    expected = {}
    if profiled:
        expected.update(dict.fromkeys(["stop_stores", *STOP_FIELDS.split()], 1))
        expected.update(dict.fromkeys(["wait_gate", *GATE_FIELDS.split()], len(samples)))
    if release:
        expected["gate_released_us"] = len(samples)
    if sampled:
        expected.update(dict.fromkeys(PROFILES, 1))
        check(all(key in trial for key in PROFILES), "missing consumer profiles")
    check(counts == expected, "misplaced or missing wake probe fields")
    profiles = {key: trial.pop(key) for key in PROFILES} if sampled else {}
    base = dict(data, schema="kn.idle_load_test.v11", mode=BASE) if profiled else data
    report = A["analyze"](base)
    extra, indexed = {}, None
    if sampled:
        extra["consumer_probe"], indexed = observer(dict(trial, **profiles))
    values, _ = C["measurements"](A, trial, report)
    values["read_to_close_us"] = [u(p["close_end_us"]) - u(p["read_start_us"])
                                  for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
    values["run_wait_us"] = [sum(values["writer_wait_us"])]
    R["register_page_times"](trial, known)
    maxima = {k: max(v, default=None) for k, v in values.items()}
    exceeded = [k for k, value in maxima.items() if value is not None and value > LIMITS[k]]
    projection = S["project"](trial, dict(maxima, exceeded=exceeded), LIMITS)
    removed = u(trial["shutdown_queue"]["writer_joined"]["pops"])
    ticks = list(map(u, trial["diagnostic_admissions"]["inserted_us"][removed:]))
    check(len(ticks) == maxima["shutdown_pops"], "wrong shutdown population")
    return dict(receipt_sha256=C["sha"](raw), mode=mode, pressure_maxima=maxima, exceeded=exceeded,
                expired_requests=sum(r["wake"] == "expired" for w in trial["idle_windows"] for r in w["wait_requests"]),
                gate_observations=gates(trial, samples, projection, indexed), stop_bounds=stops(trial, stores, ticks),
                final_wait_members=final_wait(trial, projection, ticks), terminal_backlog=projection["terminal_backlog"],
                **extra)


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"),
                        help="repeat for each private development recording")
    inputs = parser.parse_args(args).input
    check(len(inputs) <= C["MAX_ATTEMPTS"], "too many recordings")
    known, results = set(), []
    for path, digest in inputs:
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        check(C["sha"](raw) == C["pin"](digest), "wrong recording digest")
        results.append(analyze(raw, known))
    v2 = any(row["mode"] in (UNLOCK, RESUME) for row in results)
    result = dict(schema="kn.pressure_wakes.v2" if v2 else "kn.pressure_wakes.v1",
                  reference_limits=LIMITS, wake_recordings=results)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"pressure wake analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
