"""Rebuild pipeline status from the original ordered page calls and analysis waits."""
from pathlib import Path
import runpy


W = runpy.run_path(str(Path(__file__).with_name("analyze-pressure-wakes.py")))
check, u = W["check"], W["u"]
PAGE = "page_delay_peak_json"
WAIT = "analysis_wait_peak_json"
DOMAIN = "collector_steady_us"


def page_peaks(pages, collection):
    """Use the complete ledger to identify the winning attempt before clipping earlier flushes."""
    peaks = dict(schema="kn.page_delay_peak.v1", clock_domain=DOMAIN, collection_id=collection)
    previous = 0
    for p in pages:
        check(previous <= u(p["dispatched_us"]), "overlapping writer attempts")
        previous = u(p["writer_return_us"])
    for name in ("normal", "shutdown"):
        group = [(i, p) for i, p in enumerate(pages)
                 if (p["writer_shutdown"] or p["capture_shutdown"]) == (name == "shutdown")]
        rows = [(u(p["close_end_us"]) - u(p["read_start_us"]), i, p) for i, p in group
                if p["read_source"] is not None and p["outcome"] == "published"]
        item = dict(page_attempts=str(len(group)), eligible_reads=str(len(rows)), slowest_read=None)
        peaks[name] = item
        if not rows:
            continue
        elapsed, i, p = max(rows, key=lambda r: r[0])
        a, b = u(p["queued_us"]), u(p["dispatched_us"])
        intervals = [(u(y["flush_start_us"]), u(y["flush_end_us"])) for y in pages[:i]
                     if y["flush_start_us"] is not None and u(y["flush_start_us"]) < u(y["flush_end_us"])]
        # Earlier flushes can belong to either cohort, including pages
        # without a live read. Count only strictly positive intersections.
        overlap = [min(b, y) - max(a, x) for x, y in intervals if min(b, y) > max(a, x)]
        known = len(intervals) <= 512 or intervals[-513][1] <= a
        check(sum(overlap) <= b - a, "overlapping flush intervals")
        item["slowest_read"] = dict(page_attempt=str(i + 1), read_start_us=p["read_start_us"],
                                    queued_us=p["queued_us"], dispatched_us=p["dispatched_us"],
                                    close_end_us=p["close_end_us"], read_to_close_us=str(elapsed),
                                    queue_wait_us=str(b - a), own_flush_us=str(u(p["flush_end_us"]) - u(p["flush_start_us"])),
                                    flush_history="complete" if known else "evicted",
                                    earlier_flushes=str(len(overlap)) if known else None,
                                    earlier_flush_us=str(sum(overlap)) if known else None)
    return peaks


def wait_peak(windows):
    requests = [call for window in windows for call in window["wait_requests"]]
    late = [(u(call["return_us"]) - u(call["deadline_us"]), i, call)
            for i, call in enumerate(requests, 1) if u(call["return_us"]) > u(call["deadline_us"])]
    peak = dict(schema="kn.analysis_wait_peak.v1", clock_domain=DOMAIN, requests=str(len(requests)),
                late_returns=str(len(late)), worst_late_return=None)
    if not late:
        return peak
    lag, i, w = max(late, key=lambda r: r[0])
    end, due = u(w["return_us"]), u(w["deadline_us"])
    skipped = before = after = unposted = relock = 0
    wake = post = None
    if w["wake"] == "expired":
        skipped = lag
    else:
        if w["reason"] == "end":
            wake = w["end_wake_us"]
        else:
            hand = w["notice_handoff"]
            wake = hand["wake_us"]
            if hand["observed_at_wake"]:
                post = hand["first_post"]
                check(post is not None and u(post["notify_us"]) <= u(wake), "post missing at wake")
        relock = min(lag, end - u(wake))
        if post is None:
            unposted = lag - relock
        else:
            before = max(0, u(post["notify_us"]) - due)
            after = lag - relock - before
    check(min(skipped, before, after, unposted, relock) >= 0 and
          skipped + before + after + unposted + relock == lag, "unexplained wait lag")
    peak["worst_late_return"] = dict(wait_ordinal=str(i), reason=w["reason"], wake=w["wake"],
                                     deadline_us=w["deadline_us"], entry_us=w["entry_us"], return_us=w["return_us"],
                                     wake_us=wake, post_at_wake=post["kind"] if post else None,
                                     notify_us=post["notify_us"] if post else None, return_lag_us=str(lag),
                                     skipped_lag_us=str(skipped), no_post_lag_us=str(unposted),
                                     before_notify_lag_us=str(before), after_notify_lag_us=str(after),
                                     relock_lag_us=str(relock))
    return peak


def reconcile(data, saved=None):
    """Check all four workload snapshots and return the two mixed-run peaks."""
    results = []
    for index, run in enumerate(data["runs"]):
        pages = [job for job in run["jobs"] if job["schema"] == "kn.page_io.v1"]
        stats = run["status"]["page_publication_json"]
        page = page_peaks(pages, stats["collection_id"])
        wait = wait_peak(run.get("idle_windows", []))
        for name in ("normal", "shutdown"):
            group = stats[name]
            check(page[name]["page_attempts"] == group["attempts"] and
                  page[name]["eligible_reads"] == group["read_start_to_close"]["samples"], "wrong page cohort")
        if saved is not None:
            check(saved[index] == (page, wait), "status differs from the recorded timeline")
        results.append((page, wait))
    return results[1]
