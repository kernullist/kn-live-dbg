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
COUNTERS = "pressure-short-writing-counters"
NORMAL = "pressure-short-writing-normal"
ABOVE = "pressure-short-writing-above"
PRIORITY_FIELDS = ("process_class level_before level_applied level_at_return level_restored "
                   "priority_apply_begin_us priority_apply_end_us priority_restore_begin_us priority_restore_end_us")
PROFILES = ("consumer_cycle_profile", "consumer_state_profile", "consumer_dispatch_profile")
COUNTER_PROFILES = ("consumer_cycle_profile", "consumer_counter_waits", "consumer_dispatch_profile")
BASE = "pressure-short-writing-notify"
LEGACY = (BASE, "pressure-short-writing-workers")
GATE_FIELDS = "gate_request_us gate_acquired_us posted_at_entry notify_return_us"
STOP_FIELDS = "capture_stop_begin_us capture_stop_end_us writer_stop_begin_us writer_stop_end_us"
PROBE_KEYS = frozenset(["wait_gate", "stop_stores", "gate_released_us", *PROFILES, *COUNTER_PROFILES,
                        *GATE_FIELDS.split(), *STOP_FIELDS.split(), "consumer_priority", *PRIORITY_FIELDS.split()])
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


def counter_timing(trial, cycles, switches, finish, close):
    """Validate the wait following the last counter, including stop and capacity."""
    waits = trial["consumer_counter_waits"]
    check(type(waits) is list and len(waits) == len(cycles), "wrong number of sampler waits")
    for i, wait in enumerate(waits):
        tail = (switches or cycles)[i][1]
        if i + 1 == 8192:
            check(wait is None, "sampler waited after capacity")
            continue
        check(type(wait) is dict, "missing counter wait")
        C["fields"](wait, "start_us return_us stopped", "counter wait")
        begin, end = u(wait["start_us"]), u(wait["return_us"])
        last = i + 1 == len(cycles)
        right = close if last else cycles[i + 1][0]
        check(tail <= begin <= end <= right and wait["stopped"] is last, "invalid sampler lifetime")
        check(end >= (finish if last else begin + 5000), "early sampler return")
    return waits


def sampler_schedule(opened, close, cycles, states, tails, waits):
    """Partition the observer clock even where no pair fits inside the target."""
    rows = []
    cursor = opened

    def through(label, end):
        nonlocal cursor
        check(cursor <= end <= close, "overlapping sampler phases")
        if cursor < end:
            rows.append((cursor, end, label))
        cursor = end

    for i, (cycle, tail, wait) in enumerate(zip(cycles, tails, waits, strict=True)):
        through("to_next_attempt" if i else "before_first_sample", cycle[0])
        if states is not None:
            through("counter_batch", states[i][0])
            through("state_query", states[i][1])
        through("counter_batch", tail[1])
        if wait is None:
            through("after_capacity", close)
        else:
            begin, end = u(wait["start_us"]), u(wait["return_us"])
            through("to_sampler_wait", begin)
            if wait["stopped"]:
                through("stop_wait", end)
            else:
                through("sampler_period", begin + 5000)
                through("past_sampler_period", end)
    through("observer_close" if cycles else "no_counter_samples", close)
    return rows, [r[1] for r in rows]


def sampler_elapsed(schedule, low, high):
    rows, ends = schedule
    parts = {}
    for i in range(bisect_right(ends, low), len(rows)):
        a, b, label = rows[i]
        if a >= high or low == high:
            break
        parts[label] = parts.get(label, 0) + min(b, high) - max(a, low)
    check(sum(parts.values()) == high - low, "incomplete observer interval")
    return parts


def observer(trial, coverage):
    """Validate the owned sampler against the mixed writer and its last-record reader."""
    oracle = A["SCHED"]["Oracle"]()
    profile = trial["consumer_cycle_profile"]
    start = next(u(op["begin_us"]) for op in trial["consumer_activities"] if op["task"] == "writer_start")
    finish = u(trial["shutdown_queue"]["after_drain"]["at_us"])
    cycles = A["cycle_readings"](oracle, profile, start, finish)
    close = u(profile["end_us"])
    states = None
    if "consumer_state_profile" in trial:
        state_profile = trial["consumer_state_profile"]
        check(state_profile["schema"] == A["TIMED_STATES"], "missing state query timing")
        states = A["state_readings"](oracle, state_profile, cycles, close)
    # The common dispatch validator uses the population and end time of
    # the immediately preceding queries. Without state queries these are cycles.
    preceding = cycles if states is None else states
    switches = A["dispatch_readings"](trial, cycles, preceding, check)
    report = dict(open_win32=u(profile["open_win32"]), capacity_reached=profile["capacity_reached"],
                  enable_win32=u(trial["last_record_dispatch"]["enable_win32"]),
                  cycle_attempts=len(cycles), failed_cycles=sum(x is None for _, _, x in cycles),
                  dispatch_attempts=len(switches), failed_switches=sum(bool(r[3]) for r in switches))
    if states is None:
        waits = counter_timing(trial, cycles, switches, finish, close)
    else:
        A["observer_timing"](trial, cycles, states, switches, check)
        waits = [r["sampler_wait"] for r in state_profile["state_readings"]]
        report.update(state_counts=A["state_counts"](x for _, _, x in states),
                      state_query_us=A["dist"](b - a for a, b, _ in states))
    schedule = None
    if coverage:
        schedule = sampler_schedule(u(profile["start_us"]), close, cycles, states, switches or preceding, waits)
        report.update(counter_attempt_us=A["dist"](tail[1] - cycle[0]
                                                   for cycle, tail in zip(cycles, switches or preceding, strict=True)),
                      counter_start_gap_us=A["dist"](b[0] - a[0] for a, b in zip(cycles, cycles[1:])),
                      sampler_overrun_us=A["dist"](u(w["return_us"]) - u(w["start_us"]) - 5000 for w in waits[:-1]))

    def index(rows):
        return (rows, [r[0] for r in rows]) if rows is not None else None
    return report, (index(cycles), index(states), index([r[:3] for r in switches])), schedule


def counter_interval(index, low, high, coverage):
    result = A["cycle_interval"](*index, low, high)
    if not coverage:
        return result
    # Count only the gap from the end of one successful read to the
    # start of the next. Neither query's own duration is covered.
    rows, starts = index
    first = bisect_right(starts, low)
    stop = first + result["interior_samples"]
    paired = unchanged = longest = 0
    cursor = low
    for i in range(first + 1, stop):
        _, end, earlier = rows[i - 1]
        begin, _, later = rows[i]
        if earlier is None or later is None or end == begin:
            continue
        longest = max(longest, end - cursor)
        paired += begin - end
        if earlier == later:
            unchanged += begin - end
        cursor = begin
    result.update(paired_span_us=paired, unchanged_span_us=unchanged, longest_unpaired_us=max(longest, high - cursor))
    return result


def progress_interval(indexed, low, high, schedule=None):
    """Only wholly interior queries count. A pair brackets a change, not the instant of dispatch."""
    cycles, states, switches = indexed
    result = {}
    if states is not None:
        result = A["state_interval"](*states, low, high, None)
        for row in result["interior_state_samples"]:
            del row["relative_to_notify"]
    if schedule is not None:
        result["sampler_elapsed_us"] = sampler_elapsed(schedule, low, high)
    result["cycles"] = counter_interval(cycles, low, high, schedule is not None)
    dispatch = counter_interval(switches, low, high, schedule is not None)
    changes = dispatch.pop("cycle_increases")
    for row in changes:
        row["added_switches"] = row.pop("added_cycles")
    result["dispatch"] = dict(dispatch, switch_increases=changes)
    return result


def progress_window(call, sample, seen, coverage=False):
    wake = B["gate_wake"](call)
    if seen and not sample["posted_at_entry"]:
        # Both clocks follow unlock, but the consumer can run first.
        return "post_release", min(wake, u(sample["gate_released_us"])), wake
    if call["reason"] == "end" or (coverage and not seen and call["wake"] == "timeout"):
        # Keep timeouts without an observed post separate from notified waits.
        start = max(u(call["deadline_us"]), u(sample["gate_acquired_us"]))
        return call["reason"] + "_deadline", min(start, wake), wake
    return None


def resume_window(basis, low, high, spans, indexed, schedule=None):
    cost = notice_costs({basis: (low, high)}, spans)[basis]
    result = dict(cost, basis=basis, writer_excess_intervals=[])
    if indexed is not None:
        result["consumer_progress"] = progress_interval(indexed, low, high, schedule)
    # A reading inside a late wait may precede the writer's cumulative
    # limit. Check each intersection again without crossing its edges.
    for _, end, limit in spans:
        left, right = max(low, limit), min(high, end)
        if left < right:
            interval = dict(start_offset_us=left - low, end_offset_us=right - low)
            if indexed is not None:
                interval["consumer_progress"] = progress_interval(indexed, left, right, schedule)
            result["writer_excess_intervals"].append(interval)
    return result


def gates(trial, samples, projection, indexed, schedule):
    spans = list(writer_spans(trial))
    result = []
    for i, window in enumerate(trial["idle_windows"]):
        for number, call in enumerate(window["wait_requests"], 1):
            if call["wake"] == "expired":
                continue
            sample = samples.get((i, number))
            row, parts = gate_parts(call, sample)
            if sample is not None and "gate_released_us" in sample:
                interval = progress_window(call, sample, row["observed_at_wake"], schedule is not None)
                if interval:
                    row["resume_window"] = resume_window(*interval, spans, indexed, schedule)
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


def priority_profile(trial, mode, stores, stamp, report, ticks, order):
    check(type(stamp) is dict, "missing consumer priority")
    C["fields"](stamp, PRIORITY_FIELDS, "consumer priority")
    target = "1" if mode == ABOVE else "0"
    check(stamp["process_class"] == "normal" and stamp["level_before"] == stamp["level_restored"] == "0"
          and stamp["level_applied"] == stamp["level_at_return"] == target, "incorrect consumer priority")
    a, b, c, d = (u(stamp[f"priority_{op}_{edge}_us"]) for op in ("apply", "restore") for edge in ("begin", "end"))
    actions = list(A["stream"](trial))
    # Earlier polls belong to setup. The rotation starts after writer creation.
    writer = next(i for i, action in enumerate(actions) if action[0] == "writer_start")
    first, last = actions[writer + 1], actions[-3]
    check(first[0] == last[0] == "poll" and
          actions[writer][2] <= a <= b <= first[1] <= last[2] <= c <= d <= u(stores["capture_stop_begin_us"]),
          "consumer priority does not bracket the rotation")
    end = u(trial["analysis_turns"][-1]["end_us"])
    requests = report["request_fairness"]["requests"]
    check(len(requests) == 2, "wrong priority request count")
    if order is not None:
        order.append((actions[0][1], actions[-1][2]))
    return dict(level_applied=int(target), priority_apply_us=b - a, priority_restore_us=d - c,
                first_to_last_poll_us=last[2] - first[1], retained_before_turn_end=bisect_left(ticks, end),
                retained_through_turn_end=bisect_right(ticks, end),
                request_close_bounds_us={key: req["from_admission_us"]["last_close"]
                                         for key, req in zip(("long", "short"), requests)})


def priority_comparison(rows, order):
    """Compare adjacent runs in supplied chronological ABBA blocks. No campaign decision."""
    check(len(rows) == len(order) and 4 <= len(rows) <= 32 and len(rows) % 4 == 0,
          "supply one to eight complete priority blocks")
    check(all(a[1] < b[0] for a, b in zip(order, order[1:])), "priority recordings not in order")
    pairs = []
    counts = {k: dict(normal_only=0, above_only=0, both=0, neither=0) for k in LIMITS}
    for i in range(0, len(rows), 2):
        n, h = (i, i + 1) if i % 4 == 0 else (i + 1, i)
        normal, above = rows[n], rows[h]
        check((normal["mode"], above["mode"]) == (NORMAL, ABOVE), "expected normal, above, above, normal")
        deltas = {}
        for key in LIMITS:
            left, right = normal["pressure_maxima"][key], above["pressure_maxima"][key]
            deltas[key] = None if left is None or right is None else right - left
            over = (key in normal["exceeded"], key in above["exceeded"])
            counts[key][("neither", "above_only", "normal_only", "both")[2 * over[0] + over[1]]] += 1
        close = {}
        for key in ("long", "short"):
            left, right = (r["consumer_priority"]["request_close_bounds_us"][key] for r in (normal, above))
            close[key] = dict(lower=right["lower"] - left["upper"], upper=right["upper"] - left["lower"])
        pairs.append(dict(normal_recording=n + 1, above_recording=h + 1, priority_delta=deltas,
                          request_close_delta_us=close))
    return dict(priority_order="ABBA", priority_pairs=pairs, priority_limits=counts)


def analyze(raw, known, coverage=False, priority_order=None):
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
    counters = mode == COUNTERS
    coverage = coverage or counters
    required = COUNTER_PROFILES if counters else PROFILES if mode == RESUME else ()
    check(not coverage or required, "counter coverage requires resume or counters")
    priority = mode in (NORMAL, ABOVE)
    release = priority or counters or mode in (UNLOCK, RESUME)
    profiled = release or mode == PROFILE
    check((priority and data["schema"] == "kn.pressure_wakes_test.v4") or
          (counters and data["schema"] == "kn.pressure_wakes_test.v3") or
          (mode in (UNLOCK, RESUME) and data["schema"] == "kn.pressure_wakes_test.v2") or
          (mode == PROFILE and data["schema"] == "kn.pressure_wakes_test.v1") or
          (mode in LEGACY and data["schema"] == "kn.idle_load_test.v11"), "wrong pressure fixture")
    trial, stores, samples = extract(data, profiled, release)
    expected = {}
    if profiled:
        expected.update(dict.fromkeys(["stop_stores", *STOP_FIELDS.split()], 1))
        expected.update(dict.fromkeys(["wait_gate", *GATE_FIELDS.split()], len(samples)))
    if release:
        expected["gate_released_us"] = len(samples)
    if priority:
        expected.update(dict.fromkeys(["consumer_priority", *PRIORITY_FIELDS.split()], 1))
        check("consumer_priority" in trial, "missing consumer priority")
        stamp = trial.pop("consumer_priority")
    expected.update(dict.fromkeys(required, 1))
    check(all(key in trial for key in required), "missing consumer profiles")
    check(counts == expected, "misplaced or missing wake probe fields")
    profiles = {key: trial.pop(key) for key in required}
    base = dict(data, schema="kn.idle_load_test.v11", mode=BASE) if profiled else data
    report = A["analyze"](base)
    extra, indexed, schedule = {}, None, None
    if required:
        extra["consumer_probe"], indexed, schedule = observer(dict(trial, **profiles), coverage)
    if coverage:
        extra["counter_coverage"] = True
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
    if priority:
        extra["consumer_priority"] = priority_profile(trial, mode, stores, stamp, report, ticks, priority_order)
    return dict(receipt_sha256=C["sha"](raw), mode=mode, pressure_maxima=maxima, exceeded=exceeded,
                expired_requests=sum(r["wake"] == "expired" for w in trial["idle_windows"] for r in w["wait_requests"]),
                gate_observations=gates(trial, samples, projection, indexed, schedule),
                stop_bounds=stops(trial, stores, ticks),
                final_wait_members=final_wait(trial, projection, ticks), terminal_backlog=projection["terminal_backlog"],
                **extra)


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"),
                        help="repeat for each private development recording")
    parser.add_argument("--counter-coverage", action="store_true",
                        help="compare counter sampling gaps on resume and counters recordings only")
    parser.add_argument("--compare-priority", action="store_true",
                        help="pair chronological normal, above, above, normal blocks on one development host")
    options = parser.parse_args(args)
    inputs = options.input
    check(len(inputs) <= C["MAX_ATTEMPTS"], "too many recordings")
    known, results, order = set(), [], []
    for path, digest in inputs:
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        check(C["sha"](raw) == C["pin"](digest), "wrong recording digest")
        results.append(analyze(raw, known, options.counter_coverage, order))
    v2 = any(row["mode"] in (UNLOCK, RESUME) for row in results)
    schema = "kn.pressure_wakes.v2" if v2 else "kn.pressure_wakes.v1"
    if any(row.get("counter_coverage") for row in results):
        schema = "kn.pressure_wakes.v3"
    if order:
        schema = "kn.pressure_wakes.v4"
    result = dict(schema=schema, reference_limits=LIMITS, wake_recordings=results)
    if options.compare_priority:
        result["priority_comparison"] = priority_comparison(results, order)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"pressure wake analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
