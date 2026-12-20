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
BASE = "pressure-short-writing-notify"
LEGACY = (BASE, "pressure-short-writing-workers")
GATE_FIELDS = "gate_request_us gate_acquired_us posted_at_entry notify_return_us"
STOP_FIELDS = "capture_stop_begin_us capture_stop_end_us writer_stop_begin_us writer_stop_end_us"
PROBE_KEYS = frozenset(["wait_gate", "stop_stores", *GATE_FIELDS.split(), *STOP_FIELDS.split()])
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
        C["fields"](sample, GATE_FIELDS, "wait gate")
        request, locked = u(sample["gate_request_us"]), u(sample["gate_acquired_us"])
        ready = sample["posted_at_entry"]
        check(type(ready) is bool and (not ready or seen) and entry <= request <= locked <= wake <= back,
              "gate observation outside wait")
        returned = sample["notify_return_us"]
        check((returned is None) == (post is None), "notification return without matching post")
        measured = dict(posted_at_entry=ready, gate_request_delay_us=request - entry,
                        gate_acquisition_us=locked - request, gate_to_wake_us=wake - locked)
        if post:
            returned = u(returned)
            # If the consumer observed the post on relock only, the gate was
            # released before the publisher could issue the notification.
            low, high = (entry, locked) if ready else (locked, wake) if seen else (wake, back)
            check(low <= notify <= returned <= high, "notification outside serialized gate order")
            measured["notify_call_us"] = returned - notify
            if seen:
                parts["notify_call"] = (notify, returned)
                if ready:
                    parts["before_gate_acquired"] = (returned, locked)
                parts["after_notify_return"] = (locked if ready else returned, wake)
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


def gates(trial, samples, projection):
    spans = list(writer_spans(trial))
    result = []
    for i, window in enumerate(trial["idle_windows"]):
        for number, call in enumerate(window["wait_requests"], 1):
            if call["wake"] == "expired":
                continue
            row, parts = gate_parts(call, samples.get((i, number)))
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


def extract(data, profiled):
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
    profiled = mode == PROFILE
    check((profiled and data["schema"] == "kn.pressure_wakes_test.v1") or
          (mode in LEGACY and data["schema"] == "kn.idle_load_test.v11"), "wrong pressure fixture")
    trial, stores, samples = extract(data, profiled)
    expected = {}
    if profiled:
        expected.update(dict.fromkeys(["stop_stores", *STOP_FIELDS.split()], 1))
        expected.update(dict.fromkeys(["wait_gate", *GATE_FIELDS.split()], len(samples)))
    check(counts == expected, "misplaced or missing wake probe fields")
    base = dict(data, schema="kn.idle_load_test.v11", mode=BASE) if profiled else data
    report = A["analyze"](base)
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
                gate_observations=gates(trial, samples, projection), stop_bounds=stops(trial, stores, ticks),
                final_wait_members=final_wait(trial, projection, ticks), terminal_backlog=projection["terminal_backlog"])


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
    result = dict(schema="kn.pressure_wakes.v1", reference_limits=LIMITS, wake_recordings=results)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"pressure wake analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
