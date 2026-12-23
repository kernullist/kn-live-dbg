"""Locate owned writer state and pending I/O observations inside individual page flushes."""
import argparse
from bisect import bisect_right
from collections import Counter, namedtuple
import json
from pathlib import Path
import runpy
import sys


BACKLOG = runpy.run_path(str(Path(__file__).with_name("analyze-page-backlog.py")))
C, LOAD, ANALYSIS = (BACKLOG[k] for k in ("C", "LOAD", "ANALYSIS"))
check, fields, u = C["check"], C["fields"], LOAD["unsigned"]
MODE = "pressure-recheck-writer"
CAPACITY = 2048
Call = namedtuple("Call", "begin end value")
READ_TO_CLOSE_US = 2_000_000


def dword(value):
    result = u(value)
    check(result < (1 << 32), "out of range status or state")
    return result


def pending(row):
    fields(row, "begin_us end_us io_win32 io_pending", "I/O query")
    begin, end = u(row["begin_us"]), u(row["end_us"])
    error, value = dword(row["io_win32"]), row["io_pending"]
    check(begin <= end and (value is None if error else type(value) is bool), "invalid I/O result")
    return Call(begin, end, value)


def observations(profile, launched, first, last, joined):
    fields(profile, "schema start_us writer_enter_us writer_leave_us observer_joined_us sample_count capped views",
           "writer observer")
    start, enter, leave, stop = (u(profile[k]) for k in
                                ("start_us", "writer_enter_us", "writer_leave_us", "observer_joined_us"))
    views = profile["views"]
    check(profile["schema"] == "kn.writer_flush_samples.v1" and type(views) is list and
          len(views) == u(profile["sample_count"]) <= CAPACITY and profile["capped"] is (len(views) == CAPACITY),
          "wrong writer sample population")
    check(launched <= start <= enter <= first <= last <= leave <= stop <= joined, "writer lifetime mismatch")
    previous = start - 1
    for row in views:
        fields(row, "before_io state_begin_us state_end_us state_win32 writer_state after_io", "writer sample")
        before = pending(row["before_io"])
        c, d = u(row["state_begin_us"]), u(row["state_end_us"])
        after = pending(row["after_io"])
        # Stop may arrive during a view. Join bounds its last call.
        # The native pause between views also rules out duplicate clocks.
        check(previous < before.begin and before.end <= c <= d <= after.begin and after.end <= stop,
              "overlapping or misplaced writer observations")
        previous = after.end
        state = row["writer_state"]
        if dword(row["state_win32"]):
            check(state is None, "failed state query with a value")
        else:
            state = dword(state)
        yield before, Call(c, d, state), after


def late_windows(pages):
    # Use the deadline of the blocked page, which need not be the one flushing.
    intervals = sorted((max(u(p["queued_us"]), u(p["read_start_us"]) + READ_TO_CLOSE_US),
                        u(p["dispatched_us"])) for p in pages)
    windows = []
    for left, right in intervals:
        if left >= right:
            continue
        if windows and left <= windows[-1][1]:
            windows[-1] = (windows[-1][0], max(right, windows[-1][1]))
        else:
            windows.append((left, right))
    return windows


def containing(intervals):
    """Return a unique index only when both boundaries are strictly inside."""
    ends = [end for _, end in intervals]
    check(all(a <= b and (not i or ends[i - 1] <= a) for i, (a, b) in enumerate(intervals)),
          "overlapping writer intervals")

    def find(begin, end):
        i = bisect_right(ends, begin)
        if i < len(ends) and intervals[i][0] < begin and end < ends[i]:
            return i
        return None

    return find


def classify(samples, flushes, late):
    flush, overdue = containing(flushes), containing(late)
    hits, late_hits, states, late_states = set(), set(), Counter(), Counter()
    failures, io_counts, late_io = Counter(), Counter(), Counter()
    unassigned = 0
    for first, middle, last in samples:
        for key, call in (("state", middle), ("before_io", first), ("after_io", last)):
            if call.value is None:
                failures[key] += 1
        # A state query may span several flushes. Retain individually
        # attributable I/O calls without pairing them across pages.
        for call in (first, last):
            if flush(call.begin, call.end) is not None:
                key = "unavailable" if call.value is None else "pending" if call.value else "clear"
                io_counts[key] += 1
                if overdue(call.begin, call.end) is not None:
                    late_io[key] += 1
        index = flush(first.begin, last.end)
        if index is None:
            unassigned += 1
            continue
        hits.add(index)
        state, before, after = middle.value, first.value, last.value
        status = ("unavailable" if state is None else
                  {1: "ready", 2: "running", 3: "standby", 5: "waiting"}.get(state, "other"))
        io = ("unavailable" if before is None or after is None else
              "changed" if before != after else "both_pending" if before else "both_clear")
        states[status, io] += 1
        if overdue(first.begin, last.end) is not None:
            late_states[status, io] += 1
            late_hits.add(index)

    def queries(counts):
        return dict(pending=counts["pending"], clear=counts["clear"], unavailable=counts["unavailable"])

    def table(counts):
        return [dict(state=s, pending_io=i, samples=n) for (s, i), n in sorted(counts.items())]

    usable = sum(n for key, n in states.items() if "unavailable" not in key)
    return dict(flush_views=sum(states.values()), observed_flushes=len(hits),
                unassigned_views=unassigned, usable_flush_views=usable,
                overdue_flush_views=sum(late_states.values()), overdue_observed_flushes=len(late_hits),
                observer_query_failures=dict(failures),
                flush_io_queries=queries(io_counts), overdue_io_queries=queries(late_io),
                flush_state_counts=table(states), overdue_state_counts=table(late_states))


def analyze(data):
    fields(data, "schema mode clock_domain driver_loaded passed runs", "flush observation")
    runs = data["runs"]
    check(data["schema"] == "kn.flush_observer_test.v1" and data["mode"] == MODE and
          data["clock_domain"] == "collector_steady_us" and data["driver_loaded"] is False and
          data["passed"] is True and type(runs) is list and len(runs) == 4, "wrong workload")
    # Preserve the legacy receipt contract. Validate every ordinary field
    # as a routed run, without allowing another observer through that path.
    mixed = runs[1].copy()
    profile = mixed.pop("writer_flush_observer")
    routed = dict(data, schema="kn.routed_pressure_test.v1", mode="pressure-recheck-routed",
                  runs=[runs[0], mixed, *runs[2:]])
    base = ANALYSIS["analyze"](routed)
    rows, work, _, backlog = BACKLOG["account"](mixed, READ_TO_CLOSE_US)
    pages = [p for p in mixed["jobs"] if p["schema"] == "kn.page_io.v1"]
    check(len(pages) == len(rows) == 1024, "wrong page count")
    flushes = [(u(p["flush_start_us"]), u(p["flush_end_us"])) for p in pages]
    windows = late_windows(pages)
    totals = backlog["late_queue_totals"]
    check(sum(b - a for a, b in windows) == totals["union_us"] and
          sum(b - a for a, b in flushes) == work["flush"], "queue or flush totals disagree")
    activities = mixed["consumer_activities"]
    launch, = (u(v["begin_us"]) for v in activities if v["task"] == "writer_start")
    join, = (u(v["end_us"]) for v in activities if v["task"] == "writer_join")
    first = u(mixed["jobs"][0]["dispatched_us"])
    last = max(u(mixed["jobs"][-1]["writer_return_us"]), u(mixed["sweeps"][-1]["manifest_end_us"]))
    views = classify(observations(profile, launch, first, last, join), flushes, windows)
    count = u(profile["sample_count"])
    check(views["flush_views"] + views["unassigned_views"] == count, "missing observations")
    status = ("unobserved" if not views["usable_flush_views"] else
              "partial" if profile["capped"] or views["observer_query_failures"] else "sampled")
    return dict(schema="kn.flush_observer_analysis.v1", mode=MODE, observation_status=status,
                sample_count=count, capped=profile["capped"], **views,
                page_flushes=len(pages), flush_us=work["flush"], read_to_close_limit_us=READ_TO_CLOSE_US,
                late_pages=sum(r["read_to_close_us"] > READ_TO_CLOSE_US for r in rows),
                late_queue_union_us=totals["union_us"], late_queue_flush_us=totals["flush_us"],
                reference_recheck=base["reference_recheck"])


def read(raw):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"])
    return dict(analyze(data), receipt_sha256=C["sha"](raw))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True, help="private pressure-recheck-writer recording")
    args = parser.parse_args()
    try:
        report = read(C["read_bytes"](args.input, C["MAX_BYTES"]))
    except (AssertionError, AttributeError, IndexError, KeyError, OSError, OverflowError,
            RecursionError, TypeError, ValueError) as error:
        print(f"writer observation replay failed ({type(error).__name__})", file=sys.stderr)
        return 1
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["observation_status"] == "sampled" else 2


if __name__ == "__main__":
    sys.exit(main())
