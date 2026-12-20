"""Rebuild pipeline status from the original ordered page calls and analysis waits."""
from pathlib import Path
import runpy


W = runpy.run_path(str(Path(__file__).with_name("analyze-pressure-wakes.py")))
check, u = W["check"], W["u"]
PAGE = "page_delay_peak_json"
WAIT = "analysis_wait_peak_json"
RESUME = "analysis_resume_json"
WORK = "analysis_work_json"
DOMAIN = "collector_steady_us"


def resume_summary(windows, polls, *, linked=None):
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
            index = first + int(extra and end)
            poll = polls[index]
            if linked is not None:
                check(index not in linked, "more than one direct return for a poll")
                linked[index] = str(count)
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
    return dict(schema="kn.analysis_resume.v1", clock_domain=DOMAIN,
                requests=str(count), pending_wait_ordinal=None, **groups)


def progress_for(run, *, linked=None):
    if not run.get("idle_windows"):
        return resume_summary([], [])
    calls = list(W["A"]["stream"](run))
    first = next(i for i, call in enumerate(calls) if call[0] == "writer_start")
    polls = [begin for kind, begin, _ in calls[first:] if kind == "poll"]
    check(len(polls) == len(run["analysis_turns"]) + 1, "missing final completion poll")
    return resume_summary(run["idle_windows"], polls, linked=linked)


def work_for(run, linked):
    """Replay the first handler and first diagnostic record in each resolved poll."""
    def counters():
        return dict(no_dispatch=0, dispatch_without_drain=0, drain_without_record=0, polls_with_record=0,
                    stopped_polls=0, faulted_polls=0, work_timing_errors=0,
                    slowest_dispatch=None, slowest_drain=None, slowest_record=None)

    turns = run.get("analysis_turns", [])
    groups = dict(ordinary=counters(), idle=counters())
    rows = []
    if turns:
        ops = iter(W["A"]["stream"](run))
        next(op for op in ops if op[0] == "writer_start")
        calls = list(ops)
        polls = [i for i, op in enumerate(calls) if op[0] == "poll"]
        check(len(polls) == len(turns) + 1, "wrong work population")
        extra = {u(w["after_turn"]) for w in run["idle_windows"] if w["deadline_ms"] is not None}
        batches = iter(run["drain_batches"])
        stages = {"live": "live_events", "ti": "ti_events", "image": "image_sweeps", "events": "pipeline_events"}
        for i, begin in enumerate(polls):
            _, entry, end = calls[begin]
            kind = "idle" if i in extra else "ordinary"
            check(entry <= end, "poll clock reversal")
            row = dict(poll_ordinal=str(i + 1), poll_kind=kind, wait_ordinal=linked.get(i),
                       poll_entry_us=str(entry), poll_exit_us=str(end), turn_entry_us=None, first_decision_us=None,
                       first_stage=None, first_dispatch_us=None, first_drain_us=None, first_record_us=None)
            rows.append(row)
            if i == len(turns):
                check(kind == "ordinary" and not any(t in stages for t, _, _ in calls[begin + 1:]),
                      "work after completion")
                row["outcome"] = "completion"
                break
            turn = turns[i]
            start, finish = u(turn["begin_us"]), u(turn["end_us"])
            check(end <= start <= finish <= calls[polls[i + 1]][1], "poll outside its turn")
            row["turn_entry_us"] = str(start)
            decisions = [d for d in turn["decisions"] if d["selected"] is not None]
            actions = [op for op in calls[begin + 1:polls[i + 1]] if op[0] in stages]
            for d, (task, at, done) in zip(decisions, actions, strict=True):
                check(d["selected"] == stages[task] and start <= u(d["at_us"]) <= at <= done <= finish,
                      "unmatched stage entry")
                if row["first_stage"] is None:
                    row.update(first_stage=d["selected"], first_decision_us=d["at_us"], first_dispatch_us=str(at))
                if task == "events":
                    batch = next(batches)
                    check(row["first_drain_us"] is None and not batch["shutdown"] and
                          at == u(batch["drain_tail"]["consumer_entry_us"]), "misplaced event drain")
                    row["first_drain_us"] = str(at)
                    if batch["removals"]:
                        tick = batch["removals"][0]["record_begin_us"]
                        check(at <= u(tick) <= done, "record outside event drain")
                        row["first_record_us"] = tick
            group = groups[kind]
            outcome = "polls_with_record"
            for field, absent in (("dispatch", "no_dispatch"), ("drain", "dispatch_without_drain"),
                                  ("record", "drain_without_record")):
                tick = row["first_" + field + "_us"]
                if tick is None:
                    outcome = absent
                    break
                elapsed = u(tick) - entry
                prior = group["slowest_" + field]
                if prior is None or elapsed > u(prior["elapsed_us"]):
                    peak = {k: row[k] for k in ("poll_ordinal", "poll_entry_us", "first_stage", "first_dispatch_us",
                                                "first_drain_us", "first_record_us")}
                    group["slowest_" + field] = dict(peak, elapsed_us=str(elapsed))
            row["outcome"] = outcome
            group[outcome] += 1
        final, = batches
        check(final["shutdown"] and final["final"], "missing shutdown drain")
    for group in groups.values():
        for key, value in group.items():
            if type(value) is int:
                group[key] = str(value)
    return dict(schema="kn.analysis_work.v1", clock_domain=DOMAIN, resolved_polls=str(len(turns)), **groups), rows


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
