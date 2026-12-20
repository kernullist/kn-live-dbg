"""Reconcile the paced page producer against completed diagnostic drains in the owned fixture."""
import argparse
from bisect import bisect_left, bisect_right
import json
from pathlib import Path
import runpy
import sys


W = runpy.run_path(str(Path(__file__).with_name("analyze-pressure-wakes.py")))
A, C, R, B = (W[name] for name in ("A", "C", "R", "B"))
u, check, LIMITS = W["u"], W["check"], W["LIMITS"]
FREE = "pressure-short-writing-unpaced"
PACED = "pressure-short-writing-paced"
INITIAL, LEAD, PAGES = 192, 96, 1024
EVENTS = 2 * PAGES + 22
PROFILE = "page_lead drain_releases read_permits"
KEYS = {"page_pacing", *PROFILE.split(), "pops_before", "pops_after"}
RESERVED = KEYS | W["PROBE_KEYS"]


def releases(trial, records, actions):
    """One cumulative release per nonempty event call, before leaving its turn."""
    batches = trial["drain_batches"]
    ends = [u(turn["end_us"]) for turn in trial["analysis_turns"]
            for decision in turn["decisions"] if decision["selected"] == "pipeline_events"]
    calls = [i for i, action in enumerate(actions) if action[0] == "events"]
    check(type(records) is list and len(calls) == len(ends) == len(batches) - 1, "wrong drain coverage")
    times, counts = [], [0]
    for i, batch, end in zip(calls, batches[:-1], ends, strict=True):
        count = len(batch["removals"])
        if not count:
            continue
        check(len(times) < len(records), "missing release")
        row = records[len(times)]
        C["fields"](row, "pops at_us", "drain release")
        tick, total = u(row["at_us"]), u(row["pops"])
        check(actions[i][2] <= tick <= min(end, actions[i + 1][1]) and total == counts[-1] + count,
              "release outside the completed event stage")
        times.append(tick)
        counts.append(total)
    check(len(times) == len(records) and counts[-1] + len(batches[-1]["removals"]) == EVENTS, "wrong release count")
    return times, counts


def permits(pages, records, times, counts, paced):
    """An observation tied with a release may precede or follow that release."""
    check(type(records) is list and len(records) == PAGES - INITIAL and len(pages) == PAGES, "wrong permit count")
    position = {total: i for i, total in enumerate(counts)}
    previous = blocked = elapsed = longest = spent = 0

    def observed(tick, pops):
        return pops in position and bisect_left(times, tick) <= position[pops] <= bisect_right(times, tick)

    for number, row in enumerate(records, INITIAL + 1):
        C["fields"](row, "start_us pops_before finish_us pops_after", "read permit")
        start, end = u(row["start_us"]), u(row["finish_us"])
        before, after = u(row["pops_before"]), u(row["pops_after"])
        check(u(pages[number - 2]["queued_us"]) <= start <= end <= u(pages[number - 1]["read_start_us"]),
              "permit outside successive page operations")
        check(previous <= before <= after and observed(start, before) and observed(end, after),
              "permit did not observe completed drains")
        need = 2 * (number - LEAD)
        if paced and before < need:
            check(after >= need, "read released too soon")
            blocked += 1
            elapsed += end - start
            longest = max(longest, end - start)
        else:
            check(before == after, "cursor advanced inside a nonwaiting permit")
        previous = after
        spent += end - start
    return dict(permit_checks=len(records), permit_elapsed_us=spent, paced_waits=blocked,
                paced_wait_us=elapsed, longest_paced_wait_us=longest, last_permit_pops=previous)


def analyze(raw, known):
    occurrences = {}

    def unique(items):
        obj = B["LOAD"]["unique_object"](items)
        for key in RESERVED.intersection(obj):
            occurrences[key] = occurrences.get(key, 0) + 1
        return obj

    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    mode = data["mode"]
    check(mode in (FREE, PACED) and data["schema"] == "kn.page_pacing_test.v1", "wrong pacing fixture")
    expected = dict.fromkeys(KEYS, 1)
    expected.update(pops_before=PAGES - INITIAL, pops_after=PAGES - INITIAL)
    check(occurrences == expected, "missing or misplaced pacing fields")
    trial = data["runs"][1]
    check("page_pacing" in trial and type(trial["page_pacing"]) is dict, "missing mixed pacing")
    profile = trial.pop("page_pacing")
    C["fields"](profile, PROFILE, "page pacing")
    paced = mode == PACED
    check(profile["page_lead"] == ("96" if paced else "0"), "wrong page lead")
    # Keep the frozen campaign controller intact. Replay all the ordinary
    # workload rules before accepting any additional pacing observations.
    base = dict(data, schema="kn.idle_load_test.v11", mode="pressure-short-writing-192")
    report = A["analyze"](base)
    actions = list(A["stream"](trial))
    pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
    times, counts = releases(trial, profile["drain_releases"], actions)
    pacing = permits(pages, profile["read_permits"], times, counts, paced)
    values, _ = C["measurements"](A, trial, report)
    close = sorted(u(p["close_end_us"]) - u(p["read_start_us"]) for p in pages)
    values.update(read_to_close_us=close, run_wait_us=[sum(values["writer_wait_us"])])
    maxima = {key: max(items, default=None) for key, items in values.items()}
    exceeded = [k for k, v in maxima.items() if v is not None and v > LIMITS[k]]
    check(maxima["shutdown_pops"] == EVENTS - counts[-1] and
          (not paced or maxima["shutdown_pops"] <= EVENTS - 2 * (PAGES - LEAD)), "shutdown population mismatch")
    bounds = {name: req["from_admission_us"]["last_close"] for name, req in
              zip(("long", "short"), report["request_fairness"]["requests"], strict=True)}
    pacing.update(page_lead=u(profile["page_lead"]), drain_releases=len(times),
                  page_close_p99_us=close[(99 * len(close) - 1) // 100],
                  capture_backpressure_us=report["capture_backpressure_us"],
                  first_read_to_last_close_us=report["first_read_to_last_close_us"])
    R["register_page_times"](trial, known)
    result = dict(receipt_sha256=C["sha"](raw), mode=mode, page_pacing=pacing, pressure_maxima=maxima,
                  exceeded=exceeded, request_close_bounds_us=bounds)
    return result, (actions[0][1], actions[-1][2])


def compare(rows, order):
    check(len(rows) == len(order) and 4 <= len(rows) <= 32 and len(rows) % 4 == 0, "incomplete pacing block")
    check(all(a[1] < b[0] for a, b in zip(order, order[1:])), "pacing recordings out of order")
    pairs = []
    for i in range(0, len(rows), 2):
        left, right = (i, i + 1) if i % 4 == 0 else (i + 1, i)
        free, paced = rows[left], rows[right]
        check((free["mode"], paced["mode"]) == (FREE, PACED), "expected unpaced, paced, paced, unpaced")
        changes = {}
        for key in LIMITS:
            a, b = free["pressure_maxima"][key], paced["pressure_maxima"][key]
            changes[key] = None if a is None or b is None else b - a
        for key in ("page_close_p99_us", "capture_backpressure_us", "paced_wait_us", "first_read_to_last_close_us"):
            changes[key] = paced["page_pacing"][key] - free["page_pacing"][key]
        close = {}
        for name in ("long", "short"):
            a, b = (row["request_close_bounds_us"][name] for row in (free, paced))
            close[name] = dict(lower=b["lower"] - a["upper"], upper=b["upper"] - a["lower"])
        pairs.append(dict(unpaced_recording=left + 1, paced_recording=right + 1, pacing_delta=changes,
                          request_close_delta_us=close))
    return pairs


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"),
                        help="one private recording or chronological unpaced, paced, paced, unpaced blocks")
    inputs = parser.parse_args(args).input
    check(len(inputs) == 1 or (len(inputs) <= 32 and len(inputs) % 4 == 0), "expected one record or complete blocks")
    known, rows, order = set(), [], []
    for path, digest in inputs:
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        check(C["sha"](raw) == C["pin"](digest), "wrong pacing digest")
        row, span = analyze(raw, known)
        rows.append(row)
        order.append(span)
    pairs = compare(rows, order) if len(rows) > 1 else []
    result = dict(schema="kn.page_pacing.v1", reference_limits=LIMITS, pacing_recordings=rows, pacing_pairs=pairs)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"page pacing analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
