"""Check page delays, wait overruns and subsequent analysis polls in private owned recordings."""
import argparse
import json
from pathlib import Path
import runpy
import sys

P = runpy.run_path(str(Path(__file__).with_name("analyze-page-pacing.py")))
A, C, R, B = (P[k] for k in ("A", "C", "R", "B"))
check, u = C["check"], P["u"]
MODE = "pressure-short-writing-delays"
PROGRESS = "pressure-short-writing-progress"
RESUME = "analysis_resume_json"
PEAKS = P["PEAKS"]
PAGE, WAIT = PEAKS["PAGE"], PEAKS["WAIT"]
page_peaks, wait_peak = PEAKS["page_peaks"], PEAKS["wait_peak"]


def resume_summary(windows, polls):
    """Resolve one subsequent poll per return using turn order, including clock ties."""
    names = ("posted_at_wake", "no_post_at_wake", "expired_at_entry")
    groups = {name: dict(wait_returns=0, wait_again=0, stopped_before_poll=0, poll_timing_errors=0,
                         ordinary_polls=0, idle_polls=0, max_return_to_poll_us=None, worst_late_poll=None)
              for name in names}
    count = 0
    for window in windows:
        extra = window["deadline_ms"] is not None
        first = u(window["after_turn"])
        check(0 < first and first + extra < len(polls), "missing poll after idle")
        calls = window["wait_requests"]
        for i, call in enumerate(calls):
            count += 1
            expired = call["wake"] == "expired"
            end = call["reason"] == "end"
            hand = call.get("notice_handoff") or {}
            post = hand["first_post"] if hand.get("observed_at_wake") else None
            name = names[2] if expired else names[0] if post else names[1]
            group = groups[name]
            group["wait_returns"] += 1
            # Only a wait for the remainder can follow the in-window
            # poll. Two waits on the same side share no intervening poll.
            if i + 1 < len(calls) and (calls[i + 1]["reason"] == "end") == end:
                group["wait_again"] += 1
                continue
            idle = extra and not end
            poll = polls[first + int(extra and end)]
            back, due = u(call["return_us"]), u(call["deadline_us"])
            check(back <= poll and (not end or extra), "invalid wait to poll order")
            group["idle_polls" if idle else "ordinary_polls"] += 1
            group["max_return_to_poll_us"] = max(group["max_return_to_poll_us"] or 0, poll - back)
            prior = group["worst_late_poll"]
            if poll > due and (prior is None or poll - due > u(prior["poll_lag_us"])):
                group["worst_late_poll"] = dict(
                    wait_ordinal=str(count), poll_kind="idle" if idle else "ordinary", deadline_us=str(due),
                    notify_us=post["notify_us"] if post else None,
                    wake_us=None if expired else call["end_wake_us"] if end else hand["wake_us"],
                    return_us=str(back), poll_entry_us=str(poll), return_to_poll_us=str(poll - back),
                    poll_lag_us=str(poll - due))
    for group in groups.values():
        for key, value in group.items():
            if type(value) is int:
                group[key] = str(value)
    return dict(schema="kn.analysis_resume.v1", clock_domain=PEAKS["DOMAIN"],
                requests=str(count), pending_wait_ordinal=None, **groups)


def progress_for(run):
    if not run.get("idle_windows"):
        return resume_summary([], [])
    calls = list(A["stream"](run))
    first = next(i for i, call in enumerate(calls) if call[0] == "writer_start")
    polls = [begin for kind, begin, _ in calls[first:] if kind == "poll"]
    check(len(polls) == len(run["analysis_turns"]) + 1, "missing final completion poll")
    return resume_summary(run["idle_windows"], polls)


def permit_at_peak(trial, mode, row):
    """Find the first later update too tight for this already granted ordinal."""
    initial = 128 if mode in P["WINDOWS"] else P["STARTS"][mode]
    n = u(row["page_attempt"])
    if n <= initial:
        return None
    profile = trial["page_pacing"]
    grant = profile["read_permits"][n - initial - 1]
    closed = u(grant["closed_after"])
    updates = profile["flush_updates"]
    cap = u(updates[closed - 1]["ahead_limit"]) if closed else 112
    check(n <= closed + cap, "invalid adaptive grant")
    later = next((dict(published_closes=k, ahead_limit=u(update["ahead_limit"]),
                       flush_post_us=u(update["flush_post_us"]))
                  for k, update in enumerate(updates[closed:n - 1], closed + 1)
                  if k + u(update["ahead_limit"]) < n), None)
    return dict(permit_finish_us=u(grant["finish_us"]), published_closes=closed,
                ahead_limit=cap, pages_ahead_at_grant=n - closed, first_tighter_update=later)


def verify(raw, known, *, progress=False):
    occurrences = {PAGE: 0, WAIT: 0, RESUME: 0}

    def unique(items):
        obj = B["LOAD"]["unique_object"](items)
        for key in occurrences.keys() & obj.keys():
            occurrences[key] += 1
        return obj

    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    mode = data["mode"]
    current = mode == PROGRESS
    windows = mode in P["WINDOWS"]
    measured = current or mode == MODE
    check((mode == MODE and data["schema"] == "kn.pipeline_delay_test.v1") or
          (current and data["schema"] == "kn.pipeline_delay_test.v2") or
          (progress and windows and data["schema"] == "kn.page_pacing_test.v4") or
          (mode in P["STARTS"] and data["schema"] == "kn.page_pacing_test.v3"), "wrong delay workload")
    expected = 4 if measured or windows else 0
    check(len(data["runs"]) == 4 and occurrences == {PAGE: expected, WAIT: expected, RESUME: 4 if current else 0},
          "wrong status population")
    trial = data["runs"][1]
    if current:
        snapshots = [r["status"].pop(RESUME) for r in data["runs"]]
    if measured:
        # Strip just the additional status fields before ordinary workload checks.
        saved = [(r["status"].pop(PAGE), r["status"].pop(WAIT)) for r in data["runs"]]
        A["analyze"](dict(data, schema="kn.idle_load_test.v11", mode="pressure-short-writing"))
        R["register_page_times"](trial, known)
        activities = list(A["stream"](trial))
        span = (activities[0][1], activities[-1][2])
    else:
        _, span = P["analyze"](raw, known)
    page, wait = PEAKS["reconcile"](data, saved if measured else None)
    peak = page["normal"]["slowest_read"]
    check(peak is not None, "missing mixed live page")
    grant = None if measured else permit_at_peak(trial, mode, peak)
    row = dict(receipt_sha256=C["sha"](raw), mode=mode, status_verified=measured or windows,
               mixed_page_peak=page, mixed_wait_peak=wait, peak_permit=grant)
    if progress or current:
        observed = [progress_for(r) for r in data["runs"]]
        if current:
            check(observed == snapshots, "poll status differs from the recorded timeline")
        row.update(mixed_resume=observed[1], resume_verified=current)
    return row, span


def family(mode):
    if mode in P["STARTS"]:
        return "initial"
    if mode in P["WINDOWS"]:
        return "windows"
    return mode


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"),
                        help="one to 32 chronological records of the same workload family")
    parser.add_argument("--progress", action="store_true",
                        help="also reconstruct progress in delay, initial-fill or flush-window recordings")
    options = parser.parse_args(args)
    inputs = options.input
    check(len(inputs) <= 32, "too many delay recordings")
    rows, known, last = [], set(), None
    for path, digest in inputs:
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        check(C["sha"](raw) == C["pin"](digest), "wrong delay digest")
        row, span = verify(raw, known, progress=options.progress)
        check(last is None or (last < span[0] and family(rows[0]["mode"]) == family(row["mode"])),
              "out of order or mixed sources")
        rows.append(row)
        last = span[1]
    schema = "kn.pipeline_delay_report.v2" if "mixed_resume" in rows[0] else "kn.pipeline_delay_report.v1"
    print(json.dumps(dict(schema=schema, delay_recordings=rows),
                     separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"pipeline delay analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
