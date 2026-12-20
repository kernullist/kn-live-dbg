"""Replay private diagnostic drains and page waits against the same collector clock."""
import argparse
from bisect import bisect_left, bisect_right
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

REPORT = runpy.run_path(str(Path(__file__).with_name("analyze-page-reporting.py")))
LOAD = REPORT["LOAD"]
CHECK = REPORT["CHECK"]
unsigned = REPORT["unsigned"]
distribution = REPORT["distribution"]
histogram = CHECK["page_histogram"]
CLASSIFICATION = ("category_lookup", "event_category", "maliciousness", "assessment_policy")
EAGER_CLASSIFICATION = "kn.record_classification.v1"
COMPACT_CLASSIFICATION = "kn.record_classification.v2"
ENTRY_PARTS = ("through_unlock", "pop_policy", "to_cpu_query", "cpu_query_to_check", "entry_policy")
LOCK_PARTS = ("check_to_lock", "lock_acquisition", "acquired_to_removal")
LOCK_SCHEMA = "kn.pop_handoff.v2"
NOTICE_REASONS = ("low_water", "unlock_deadline", "entry_deadline", "completion_deadline", "drain_exit")
LOW_WATER = 256
NOTICE_DELAY_US = 1000
THRESHOLD = 384
LIMIT = 512
UNLIMITED = (1 << 64) - 1
BATCH_INTERVALS = ("between_drains", "drain_setup", "to_first_pop", "record_calls", "drain_elapsed")
WAIT_INTERVALS = ("wait_to_first_pop", "first_pop_to_relief", "wait_to_relief", "relief_to_resume",
                  "wait_to_resume", "resume_to_push", "outside_drain", "preparing", "recording", "other_drain")


def classification_spans(cost):
    """The final write boundary is already the end of classification."""
    ends = cost["classification_ends_us"]
    if not isinstance(ends, dict) or set(ends) != set(CLASSIFICATION[:-1]):
        raise ValueError("classification needs exactly three internal boundaries")
    outer = cost["prepare_ends_us"]
    ticks = [unsigned(outer["observation"]), *(unsigned(ends[k]) for k in CLASSIFICATION[:-1]),
             unsigned(outer["classification"])]
    if any(a > b for a, b in zip(ticks, ticks[1:])):
        raise ValueError("unordered classification boundaries")
    return dict(zip(CLASSIFICATION, zip(ticks, ticks[1:])))


def entry_spans(row):
    """Five wall intervals. The first reading after unlocking may itself be delayed."""
    hand = row["pop_handoff"]
    ticks = list(map(unsigned, (row["removed_us"], hand["unlocked_us"], hand["pop_return_us"],
                                row["record_cost"]["record_thread_cpu"]["start_us"],
                                hand["entry_check_us"], row["record_begin_us"])))
    if ticks != sorted(ticks):
        raise ValueError("unordered pop handoff")
    return dict(zip(ENTRY_PARTS, zip(ticks, ticks[1:])))


def batch_notices(oracle, batch):
    """One deferred notification can cover multiple registered crossings."""
    check = oracle.check
    pending = []
    origin = None
    rows = batch["removals"]
    end = unsigned(batch["drain_end_us"])
    limit = unsigned(batch["exit_check_us"]) if batch["exit_check_us"] is not None else end
    for i, row in enumerate(rows):
        hand = row["pop_handoff"]
        check(isinstance(hand, dict) and set(hand) == {
            "unlocked_us", "pop_return_us", "entry_check_us", "completion_check_us", "completion_return_us",
            "deferred_crossing", "space_notice"} and type(hand["deferred_crossing"]) is bool,
            "complete private pop handoff")
        pop, depth = unsigned(row["pop_number"]), unsigned(row["depth_before_pop"])
        if hand["deferred_crossing"]:
            check(not batch["shutdown"] and depth == THRESHOLD, "only a normal registered crossing can defer")
            if not pending:
                origin = unsigned(row["removed_us"])
            pending.append(pop)
        unlocked, returned = unsigned(hand["unlocked_us"]), unsigned(hand["pop_return_us"])
        ready, entered = unsigned(hand["entry_check_us"]), unsigned(row["record_begin_us"])
        done, back = unsigned(hand["completion_check_us"]), unsigned(hand["completion_return_us"])
        cpu = row["record_cost"]["record_thread_cpu"]
        following = unsigned(rows[i + 1]["pop_check_us"]) if i + 1 < len(rows) else limit
        check(unsigned(row["record_end_us"]) <= unsigned(cpu["finish_us"]) <= done <= back <= following,
              "completion check stays between CPU sample and next decision")
        sent = "none"
        if pending:
            if depth - 1 <= LOW_WATER or unlocked - origin >= NOTICE_DELAY_US:
                sent, a, b = "pop", unlocked, returned
                reason = "low_water" if depth - 1 <= LOW_WATER else "unlock_deadline"
            elif ready - origin >= NOTICE_DELAY_US:
                sent, a, b, reason = "entry", ready, entered, "entry_deadline"
            elif done - origin >= NOTICE_DELAY_US:
                sent, a, b, reason = "completion", done, back, "completion_deadline"
        check(hand["space_notice"] == sent and (sent == "entry" or ready == entered) and
              (sent == "completion" or done == back), "first eligible check must release exactly once")
        if sent != "none":
            yield pending, reason, a, b
            pending = []
    check(batch["exit_space_notice"] is bool(pending), "a pending notice must be flushed on exit")
    if pending:
        # Empty and budget exits have an exit check. A full batch
        # flushes after its last completion without an extra check.
        start = limit if batch["exit_check_us"] is not None else unsigned(rows[-1]["pop_handoff"]["completion_return_us"])
        yield pending, "drain_exit", start, end


def pop_lock_spans(lock, decision, stop, *, empty=False):
    """The acquisition interval includes scheduling on both sides of the mutex call."""
    if not isinstance(lock, dict) or set(lock) != {"lock_request_us", "lock_acquired_us"}:
        raise ValueError("incomplete pop lock clocks")
    request, acquired = unsigned(lock["lock_request_us"]), unsigned(lock["lock_acquired_us"])
    if not decision <= request <= acquired <= stop:
        raise ValueError("pop lock clocks outside the attempt")
    marks = (decision, request, acquired) if empty else (decision, request, acquired, stop)
    return dict(zip(LOCK_PARTS, zip(marks, marks[1:])))


def pop_handoffs(oracle, trial, pages):
    """Relate the last locked crossing to resume without assuming wake causality."""
    locked = trial.get("pop_handoff_schema") == LOCK_SCHEMA
    locks, empty_locks = [], []
    for batch in trial["drain_batches"]:
        if ("empty_pop_lock" in batch) != locked or any(
                ("pop_lock" in row) != locked for row in batch["removals"]):
            raise ValueError("pop lock clocks must match the handoff version")
        if locked:
            if batch["exit_reason"] == "empty":
                empty_locks.append(pop_lock_spans(batch["empty_pop_lock"], unsigned(batch["exit_check_us"]),
                                                  unsigned(batch["drain_end_us"]), empty=True))
            elif batch["empty_pop_lock"] is not None:
                raise ValueError("only an empty exit attempts another pop")
            locks.extend(pop_lock_spans(row["pop_lock"], unsigned(row["pop_check_us"]), unsigned(row["removed_us"]))
                         for row in batch["removals"])
    if "pop_handoff_schema" not in trial:
        return {}
    notices, rows, spans = {}, [], []
    normal_crossings = set()
    counts = dict.fromkeys(NOTICE_REASONS, 0)
    for batch in trial["drain_batches"]:
        if not batch["shutdown"]:
            normal_crossings.update(unsigned(r["pop_number"]) for r in batch["removals"]
                                    if unsigned(r["depth_before_pop"]) == THRESHOLD)
        rows.extend(batch["removals"])
        spans.extend(entry_spans(r) for r in batch["removals"])
        for crossings, reason, a, b in batch_notices(oracle, batch):
            counts[reason] += 1
            for pop in crossings:
                notices[pop] = (crossings[0], reason, a, b)
    covered, waits = set(), []
    for page, job in enumerate(pages, 1):
        report = job["reporting"]
        cursor = report["consumer_wait"]
        if not cursor:
            continue
        before = unsigned(cursor["wait_pops"])
        if report["stop_observed"]:
            covered.update(n for n in notices if n > before and
                           unsigned(rows[n - 1]["removed_us"]) <= unsigned(report["push_start_us"]))
            continue
        after = unsigned(cursor["resume_pops"])
        start, resume = unsigned(report["first_wait_us"]), unsigned(cursor["resumed_us"])
        sleep = unsigned(report["pressure_sleep_us"])
        # The first failed predicate and resume are sampled under the
        # same lock as removals. Zero can also mean immediate success.
        registered = resume - sleep
        observed = False
        for n in range(before + 1, after + 1):
            if n not in normal_crossings:
                continue
            when = unsigned(rows[n - 1]["removed_us"])
            if n in notices:
                oracle.check(when >= registered, "deferred crossing predates writer registration")
                covered.add(n)
                observed = True
            else:
                oracle.check(not observed and when <= registered and
                             not (sleep and n == unsigned(cursor["relief_pop"])),
                             "registered writer missing its deferred crossing")
        first = unsigned(rows[before]["removed_us"])
        previous = spans[before - 1] if before else {k: (start, start) for k in ENTRY_PARTS}
        overlap = {k: max(0, min(b, first) - max(a, start)) for k, (a, b) in previous.items()}
        relief, sent = unsigned(cursor["relief_pop"]), None
        if relief in notices:
            origin, reason, a, b = notices[relief]
            released = unsigned(cursor["relief_us"])
            oracle.check(released <= a <= b and released <= resume, "notice and resume follow the matched crossing")
            sent = dict(origin_pop=origin, reason=reason, to_notice_us=a - released, notice_bracket_us=b - a,
                        resume_position="before" if resume < a else "after" if resume > b else "within_or_tied",
                        after_notice_us=max(0, resume - b))
        oracle.check(sum(overlap.values()) <= first - start, "entry overlap stays inside wait to first pop")
        waits.append(dict(writer_page=page, previous_pop=before or None, relief_pop=relief, deferred_notice=sent,
                          previous_entry_us=overlap, other_to_first_pop_us=first - start - sum(overlap.values())))
    oracle.check(covered == set(notices), "every registered crossing belongs to a writer wait")
    def parts(samples, keys):
        return {key: distribution(r[key][1] - r[key][0] for r in samples) for key in keys}

    metrics = dict(entry_parts=parts(spans, ENTRY_PARTS), deferred_crossings=len(notices),
                   notice_counts=counts, writer_handoffs=waits)
    if locked:
        metrics.update(pop_lock_parts_us=parts(locks, LOCK_PARTS),
                       empty_lock_parts_us=parts(empty_locks, LOCK_PARTS[:2]))
    return dict(pop_handoff_metrics=metrics)


def idle_drain_budget(trial):
    # An older recording has the original 25 ms ceiling. Never infer an
    # extension from the observed duration or a reported allowance.
    if "diagnostic_idle_budget" not in trial:
        return False
    if trial["diagnostic_idle_budget"] != dict(minimum_depth="384", minimum_remaining_ms="75", slice_ms="50"):
        raise ValueError("unknown diagnostic idle budget")
    return True


def drains(oracle, trial, collection, controlled, *, record_fixture=False, allowances=None):
    name = trial["name"]
    summary = trial["drain_summary"]
    batches = trial["drain_batches"]
    steady = summary["schema"] == "kn.diagnostic_drain.v3"
    timed = steady or summary["schema"] == "kn.diagnostic_drain.v2"
    classified = "classification_schema" in trial
    handoff = "pop_handoff_schema" in trial
    if handoff:
        oracle.check(classified and trial["pop_handoff_schema"] in ("kn.pop_handoff.v1", LOCK_SCHEMA),
                     "pop handoff requires a classified trial")
    if classified:
        version = trial["classification_schema"]
        # Both versions time the same four boundaries. In v2 a compact
        # event finalizes a field by discarding any producer override.
        oracle.check(steady and version in (EAGER_CLASSIFICATION, COMPACT_CLASSIFICATION) and
                     (version != COMPACT_CLASSIFICATION or trial.get("pop_handoff_schema") == LOCK_SCHEMA) and
                     all(summary[p]["record_cost"]["schema"] == "kn.record_cost.v4" for p in ("normal", "shutdown")),
                     "classification version requires compatible steady, recording and pop clocks")
    if steady and "diagnostic_idle_budget" in trial:
        raise ValueError("the extended idle slice predates the steady drain clock")
    oracle.check((timed or summary["schema"] == "kn.diagnostic_drain.v1") and
                 summary["collection_id"] == collection and
                 summary["clock_domain"] == "collector_steady_us" and
                 summary["percentiles"] == "log2_bucket_upper_bounds" and isinstance(batches, list) and batches,
                 "drain summary identifies the collection, clock and units")
    if allowances is not None:
        # The caller replays each selection against its own pending
        # depths and absolute deadline, including the exact 50 ms case.
        extended = idle_drain_budget(trial)
        oracle.check(name == "mixed" and not controlled and not record_fixture and
                     len(allowances) + 1 == len(batches) and
                     all(0 < v <= 25 or (extended and v == 50) for v in allowances),
                     "only scheduled mixed calls use the assigned turn budget")
    previous = None
    pops = []
    runs = []
    for i, b in enumerate(batches):
        if record_fixture:
            # A single pre-filled FIFO with no worker and no final drain.
            final = False
            shutdown = name in ("stop_open", "stop_closed")
            budget = 10
        else:
            final = i == len(batches) - 1
            # The initial zero-budget probe cannot remove the queued request.
            # The stop trial has just this probe, the held drain and finalization.
            shutdown = final or (name == "stop_waiting" and i > 0)
            budget = (0 if controlled and i == 0 else UNLIMITED if final or
                      (controlled and i == len(batches) - 2) else 10)
        if allowances is not None and not final:
            budget = allowances[i]
        oracle.check(b["final"] is final and b["shutdown"] is shutdown and unsigned(b["budget_ms"]) == budget,
                     "exact phase and allowance of each consumer call")
        start, ready, end = (unsigned(b[k]) for k in ("drain_start_us", "prepared_us", "drain_end_us"))
        oracle.check((previous is None or previous <= start) and start <= ready <= end,
                     "ordered non-overlapping drain calls")
        rows = b["removals"]
        oracle.check(isinstance(rows, list) and len(rows) <= LIMIT, "bounded consumer batch")
        if len(rows) == LIMIT:
            oracle.check(b["exit_check_ms"] is None and b["exit_reason"] == "limit", "limit stops before budget check")
        else:
            checked = unsigned(b["exit_check_ms"])
            oracle.check(b["exit_reason"] == ("budget" if checked >= budget else "empty") and (budget or not rows),
                         "exit agrees with the original millisecond check")
        if ("exit_space_notice" in b) != handoff:
            raise ValueError("exit notification must match the handoff version")
        oracle.check(("exit_check_us" in b) == steady, "exit clock must match the drain version")
        cursor, record = ready, 0
        if timed:
            cursor = unsigned(b["first_check_us"])
            elapsed = unsigned(b["first_check_ms"])
            if steady:
                oracle.check(elapsed == (cursor - start) // 1000, "first decision uses the drain start")
            oracle.check(ready <= cursor <= end and
                         (elapsed < budget if rows else elapsed == checked) and
                         (len(rows) == LIMIT or elapsed <= checked),
                         "the first check permits every nonempty batch and is the exit sample without a pop")
        elif {"first_check_us", "first_check_ms"}.intersection(b):
            raise ValueError("unexpected first check in an older drain")
        for index, row in enumerate(rows):
            tick, begin, finish = (unsigned(row[k]) for k in ("removed_us", "record_begin_us", "record_end_us"))
            if ("pop_handoff" in row) != handoff:
                raise ValueError("missing or undeclared pop handoff")
            cost = row.get("record_cost", {})
            if ("classification_ends_us" in cost) != classified:
                raise ValueError("classification timing must match the trial declaration")
            if classified:
                spans = classification_spans(cost)
                oracle.check(begin <= spans["category_lookup"][0] and spans["assessment_policy"][1] <= finish,
                             "classification stays inside this record")
            oracle.check(("pop_check_us" in row) == steady, "each pop uses the declared budget clock")
            if steady:
                # Admission precedes the queue lock. A delayed removal can
                # complete beyond the allowance without granting another pop.
                decision = unsigned(row["pop_check_us"])
                oracle.check(cursor <= decision <= tick and (index or decision == cursor) and
                             decision - start < budget * 1000, "no pop admitted at or beyond the allowance")
            depth = unsigned(row["depth_before_pop"])
            oracle.check(unsigned(row["pop_number"]) == len(pops) + 1 and
                         cursor <= tick <= begin <= finish <= end and 1 <= depth <= LIMIT and
                         (not pops or depth >= pops[-1][1] - 1), "FIFO removal, locked depth and recording order")
            record += finish - begin
            cursor = finish
            pops.append((tick, depth, begin, finish))
        if steady:
            if len(rows) == LIMIT:
                oracle.check(b["exit_check_us"] is None, "capacity never reads an exit clock")
            else:
                last = unsigned(b["exit_check_us"])
                oracle.check(cursor <= last <= end and (rows or last == cursor) and
                             checked == (last - start) // 1000, "same-clock exit after the last record")
        if b["exit_reason"] == "empty" and pops:
            oracle.check(pops[-1][1] == 1, "empty only after the last item was removed")
        runs.append(dict(shutdown=shutdown, final=final, count=len(rows), reason=b["exit_reason"],
                         crossings=sum(unsigned(r["depth_before_pop"]) == THRESHOLD for r in rows),
                         start=start, prepared=ready, end=end, between_drains=None if previous is None else start - previous,
                         drain_setup=ready - start, to_first_pop=unsigned(rows[0]["removed_us"]) - start if rows else None,
                         record_calls=record, drain_elapsed=end - start))
        if timed:
            runs[-1]["to_first_check"] = unsigned(b["first_check_us"]) - ready
        previous = end
    for phase in ("normal", "shutdown"):
        group = [r for r in runs if r["shutdown"] == (phase == "shutdown")]
        actual = summary[phase]
        values = dict(drain_calls=len(group), events_popped=sum(r["count"] for r in group),
                      relief_crossings=sum(r["crossings"] for r in group), final_calls=sum(r["final"] for r in group),
                      peak_batch=max((r["count"] for r in group), default=0), invalid_timelines=0,
                      record_elapsed_us=sum(r["record_calls"] for r in group))
        for reason in ("limit", "budget", "empty"):
            values[f"{reason}_exits"] = sum(r["reason"] == reason for r in group)
        if timed:
            values["first_budget_exits"] = sum(not r["count"] and r["reason"] == "budget" for r in group)
            record_schema = actual["record_cost"]["schema"]
            oracle.check((not steady or record_schema == "kn.record_cost.v4") and
                         record_schema in ("kn.record_cost.v3", "kn.record_cost.v4") and
                         record_schema == summary["normal"]["record_cost"]["schema"] and
                         actual["to_first_check"] == histogram([r["to_first_check"] for r in group]),
                         "first check histogram and publication version by phase")
        elif "record_cost" in actual and actual["record_cost"]["schema"] == "kn.record_cost.v4":
            raise ValueError("watch decisions require the timed drain format")
        elif {"first_budget_exits", "to_first_check"}.intersection(actual):
            raise ValueError("unexpected first check summary in an older drain")
        oracle.check(all(unsigned(actual[k]) == v for k, v in values.items()), "consumer counts by phase")
        for key in BATCH_INTERVALS:
            oracle.check(actual[key] == histogram([r[key] for r in group if r[key] is not None]),
                         "consumer histogram reconstructed from raw batches")
    return runs, pops


def observed_depth(oracle, pops, ticks, when, count, depth):
    # Removals and writer depth observations share a lock. Equal ticks
    # alone cannot say which action happened first.
    oracle.check(bisect_left(ticks, when) <= count <= bisect_right(ticks, when),
                 "removal count lies between strict and inclusive clock ranks")
    low = pops[count - 1][1] - 1 if count else 0
    high = pops[count][1] if count < len(pops) else 0
    oracle.check(low <= depth <= high, "depth is reachable between the two neighboring removals")


def waits(oracle, pages, summary, runs, pops):
    ticks = [p[0] for p in pops]
    crossings = [i + 1 for i, p in enumerate(pops) if p[1] == THRESHOLD]
    results, windows = [], []
    last_resume = 0
    for phase in ("normal", "shutdown"):
        group = summary[phase]["reporting"]
        members = [p for p in pages if (p["writer_shutdown"] or p["capture_shutdown"]) == (phase == "shutdown")]
        durations, stopped = [], 0
        for page in members:
            report = page["reporting"]
            cursor = report["consumer_wait"]
            if not unsigned(report["pressure_waits"]):
                oracle.check(cursor is None, "no wait means no relief observation")
                continue
            start = unsigned(report["first_wait_us"])
            before, initial = unsigned(cursor["wait_pops"]), unsigned(cursor["wait_depth"])
            seen = bisect_right(crossings, before)
            oracle.check(last_resume <= start and THRESHOLD <= initial <= unsigned(report["pressure_peak"]) and
                         unsigned(cursor["wait_crossings"]) == seen, "begin at observed pressure")
            observed_depth(oracle, pops, ticks, start, before, initial)
            if report["stop_observed"]:
                oracle.check(all(cursor[k] is None for k in ("resumed_us", "relief_us", "relief_pop", "resume_pops",
                                                             "resume_depth", "resume_crossings")),
                             "a stop is not evidence that the consumer made room")
                stopped += 1
                continue
            resume = unsigned(cursor["resumed_us"])
            after, depth = unsigned(cursor["resume_pops"]), unsigned(cursor["resume_depth"])
            observed_depth(oracle, pops, ticks, resume, after, depth)
            reached = bisect_right(crossings, after)
            oracle.check(depth < THRESHOLD and before < after and
                         unsigned(cursor["resume_crossings"]) == reached > seen and
                         unsigned(cursor["relief_pop"]) == crossings[reached - 1],
                         "last downward crossing since this wait started")
            relief = ticks[crossings[reached - 1] - 1]
            first = ticks[before]
            push = unsigned(report["push_start_us"])
            oracle.check(start <= first <= relief == unsigned(cursor["relief_us"]) <= resume <= push and
                         unsigned(report["pressure_sleep_us"]) <= resume - start and
                         unsigned(report["pressure_peak"]) <= max(p[1] for p in pops[before:after]),
                         "sleep, first removal, last relief, recheck and push in order")
            last_resume = resume
            values = dict(wait_to_first_pop=first - start, first_pop_to_relief=relief - first,
                          wait_to_relief=relief - start, relief_to_resume=resume - relief,
                          wait_to_resume=resume - start, resume_to_push=push - resume,
                          refilled=reached > seen + 1)
            windows.append((start, resume))
            durations.append(values)
            results.append(values)
        oracle.check(unsigned(group["wait_stopped"]) == stopped and group["wait_invalid"] == "0" and
                     unsigned(group["wait_refilled"]) == sum(r["refilled"] for r in durations) and
                     unsigned(group["throttled_pages"]) == len(durations) + stopped,
                     "all throttled pages including global stops")
        for key in ("wait_to_relief", "relief_to_resume"):
            oracle.check(group[key] == histogram([r[key] for r in durations]), "reconstructed relief histogram")

    # Intersect each half-open writer wait with consumer activity. Clipping
    # matters for calls in progress and for waits spanning several batches.
    covered = LOAD["covered"]
    inside = covered(windows, [(b["start"], b["end"]) for b in runs])
    setup = covered(windows, [(b["start"], b["prepared"]) for b in runs])
    recording = covered(windows, [(p[2], p[3]) for p in pops])
    for row, active, prep, calls in zip(results, inside, setup, recording):
        oracle.check(0 <= prep + calls <= active <= row["wait_to_resume"], "consumer time partition")
        row.update(outside_drain=row["wait_to_resume"] - active, preparing=prep,
                   recording=calls, other_drain=active - prep - calls)
    return results


def controlled_trial(oracle, raw, pages, runs, pops):
    stopping = raw["name"] == "stop_waiting"
    total = 1 + len(raw["captures"]) + len(pages)
    oracle.check(len(pops) == total, "exact request, capture and page receipt count")
    oracle.check(len(runs) >= 3 and runs[0]["reason"] == "budget" and not runs[0]["count"] and
                 runs[0]["end"] <= unsigned(pages[0]["dispatched_us"]) and
                 sum(r["count"] for r in runs[:-1]) == total and pops[total - 1][1] == 1 and
                 runs[-2]["start"] >= unsigned(pages[-1]["writer_return_us"]), "queued request and all page notifications")
    if stopping:
        oracle.check(len(runs) == 3 and runs[1]["reason"] == "limit" and
                     [p[1] for p in pops[:LIMIT]] == list(range(LIMIT, 0, -1)),
                     "stopped writer fills the queue before any removal")
    elif raw["name"] == "resume_waiting":
        oracle.check(unsigned(raw["consumer_action_us"]) <= runs[1]["start"] and
                     [p[1] for p in pops[:2]] == [385, 384], "held until the writer waited at 385 entries")
    ticks = [p[0] for p in pops]
    for i, page in enumerate(pages):
        r = page["reporting"]
        issued = 1 + 2 * i
        before = issued - unsigned(r["capture_depth_before"])
        oracle.check(bisect_left(ticks, unsigned(r["push_start_us"])) <= before <=
                     bisect_right(ticks, unsigned(r["push_end_us"])), "locked insertion depth versus completed removals")
        c = r["consumer_wait"]
        if c is not None:
            oracle.check(unsigned(c["wait_depth"]) + unsigned(c["wait_pops"]) == issued and
                         (stopping or unsigned(c["resume_depth"]) + unsigned(c["resume_pops"]) == issued),
                         "only the consumer changes queue depth while this writer waits")


def analyze(data, *, analysis_budgets=None, mixed_page_limit=384, mixed_requests=1, writer_first=False):
    oracle = CHECK["Oracle"]()
    old = REPORT["analyze"](data, mixed_page_limit=mixed_page_limit,
                            mixed_requests=mixed_requests, writer_first=writer_first)
    controlled = data["schema"] == "kn.page_reporting_test.v1"
    output = []
    trials = data["trials" if controlled else "runs"]
    if len({raw.get("pop_handoff_schema") for raw in trials}) > 1:
        raise ValueError("mixed pop handoff formats")
    if any(raw.get("classification_schema") != trials[0].get("classification_schema") for raw in trials):
        raise ValueError("mixed classification timing formats")
    versions = {raw["drain_summary"]["schema"] for raw in trials}
    if "kn.diagnostic_drain.v3" in versions and len(versions) != 1:
        raise ValueError("mixed drain budget clocks")
    for raw, prior in zip(trials, old["trials"]):
        oracle.check("drain_summary" in raw and "drain_batches" in raw, "missing diagnostic consumer observations")
        if controlled:
            pages, summary, status = raw["io"], raw["summary"], raw["counters"]
        else:
            pages = [p for p in raw["jobs"] if p["schema"] == "kn.page_io.v1"]
            status = raw["status"]
            summary = status["page_publication_json"]
        limits = analysis_budgets if raw["name"] == "mixed" else None
        runs, pops = drains(oracle, raw, summary["collection_id"], controlled, allowances=limits)
        oracle.check(pops and pops[-1][1] == 1 and max(p[1] for p in pops) == unsigned(status["diagnostic_queue_peak"]),
                     "drained queue and locked high-water mark")
        intervals = waits(oracle, pages, summary, runs, pops)
        if controlled:
            controlled_trial(oracle, raw, pages, runs, pops)
        else:
            # Each job has one result and one publication receipt. A live
            # read request and each image manifest also post one event.
            issued = 2 * len(raw["jobs"]) + len(raw["sweeps"]) + unsigned(status["capture_requests_traversed"])
            oracle.check(len(pops) == issued and
                         all(r["count"] or r["reason"] == "budget" or r["final"] or
                             (limits is not None and "status_record" in b["drain_tail"]["post_drain_ends_us"])
                             for r, b in zip(runs, raw["drain_batches"])),
                         "exact load results, receipts, requests and sweep manifests")
        output.append(dict(name=raw["name"], reporting_coverage=prior["reporting_coverage"],
                           **pop_handoffs(oracle, raw, pages),
                           missing_receipts=prior["missing_receipts"], diagnostic_drops=unsigned(status["diagnostic_queue_dropped"]),
                           drain_calls=len(runs), events_popped=len(pops), peak_batch=max(r["count"] for r in runs),
                           budget_exits=sum(r["reason"] == "budget" for r in runs),
                           relief_crossings=sum(r["crossings"] for r in runs),
                           stopped_waits=sum(unsigned(summary[k]["reporting"]["wait_stopped"]) for k in ("normal", "shutdown")),
                           drain_metrics={k: distribution(r[k] for r in runs if r[k] is not None) for k in BATCH_INTERVALS},
                           wait_decomposition={k: distribution(r[k] for r in intervals) for k in WAIT_INTERVALS}))
    return dict(schema="kn.diagnostic_drain_analysis.v1", checks=oracle.checks,
                all_receipts_present=old["all_receipts_present"], trials=output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private UTF-8 JSON from page-reporting or publication-load")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--require-complete", action="store_true",
                        help="exit 3 if any raw page receipts are missing")
    args = parser.parse_args()
    binary = None
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "page-reporting"], timeout=300)
        if hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("executable changed during the run")
    else:
        raw = args.input.read_bytes()
    result = analyze(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"]))
    result.update(receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=binary)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 3 if args.require_complete and not result["all_receipts_present"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"diagnostic drain analysis failed ({reason})", file=sys.stderr)
        sys.exit(1)
