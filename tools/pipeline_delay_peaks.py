"""Rebuild pipeline status from the original ordered page calls and analysis waits."""
from bisect import bisect_right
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


# Private fields belong only to the owned phase fixture. Account for every
# occurrence, including probes hidden on a control or below another object.
ADMISSION = ("admission_poll peer_push_begin_us peer_push_end_us "
             "metadata_submit_begin_us metadata_submit_end_us")
PREDICATE = "predicate_checks predicate_first_us predicate_last_us"
PHASE_KEYS = {"admission_phases", *ADMISSION.split(), *PREDICATE.split()}
PHASE_OUTPUT = {"consumer_phases", "phase_probes_recorded", "consumer_wait_slices", "admission_slices", "writer_slices",
                "phase_totals_us", "phase_parts_us", "pre_deadline_us", "late_to_predicate_us",
                "late_in_predicate_wait_us", "late_predicate_exit_us", "late_unsplit_wake_us", "late_state_lock_us",
                "peer_push_us", "metadata_submit_us", "other_admission_us", "unsplit_admission_us",
                "other_until_first_pop_us", "first_to_relief_us", "relief_to_resume_us"}


def take_probes(trial, recorded, counts):
    """Remove only the v4 extensions before running the existing v11 workload checks."""
    samples, admissions, expected = {}, {}, {}
    if recorded:
        calls = (c for w in trial["idle_windows"] for c in w["wait_requests"])
        for index, call in enumerate(calls, 1):
            if call["wake"] != "expired":
                samples[index] = call.pop("wait_gate")
        waves = trial["preparation_waves"]
        check(len(waves) == 4, "missing admission waves")
        for index, wave in enumerate(waves[1:], 1):
            admissions[index] = wave.pop("admission_phases")
        # A null in the correct position plus relocated child fields
        # can match the global counts. Never treat a v4 probe as legacy.
        check(all(type(v) is dict for v in samples.values()) and
              all(type(v) is dict for v in admissions.values()), "missing phase object")
        expected.update(dict.fromkeys(["admission_phases", *ADMISSION.split()], 3))
        if samples:
            expected.update(dict.fromkeys(["wait_gate", *W["GATE_FIELDS"].split(), *PREDICATE.split()], len(samples)))
    check(counts == expected, "missing or misplaced phase fields")
    return samples, admissions


def consumer_wait_slices(call, sample):
    """Partition a real wait at its deadline, predicate observations and state relock."""
    entry, due, back = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
    if call["wake"] == "expired":
        check(sample is None and due <= entry == back, "expired request entered a wait")
        return []
    wake = W["B"]["gate_wake"](call)
    check(entry < due and entry <= wake <= back, "invalid wait boundary")
    cuts = [("pre_deadline_us", min(due, back))]
    if sample is not None:
        W["C"]["fields"](sample, W["GATE_FIELDS"] + " " + PREDICATE, "predicate observations")
        gate = {k: sample[k] for k in W["GATE_FIELDS"].split()}
        report, _ = W["gate_parts"](call, gate)
        count, first, last = (u(sample[k]) for k in PREDICATE.split())
        check(u(gate["gate_acquired_us"]) <= first <= last <= wake, "predicate outside gate")
        if gate["posted_at_entry"]:
            check(count == 1 and first == last, "latched post must satisfy first check")
        else:
            check(count >= 2, "wait needs a predicate recheck")
            if report["observed_at_wake"]:
                post = call["notice_handoff"]["first_post"]
                check(first <= u(post["notify_us"]) <= u(gate["notify_return_us"]) <= last,
                      "post outside predicate checks")
            else:
                check(due <= last, "timeout predicate before deadline")
        cuts.extend([("late_to_predicate_us", first), ("late_in_predicate_wait_us", last),
                     ("late_predicate_exit_us", wake)])
    else:
        cuts.append(("late_unsplit_wake_us", wake))
    cuts.append(("late_state_lock_us", back))
    parts = []
    for name, tick in cuts:
        stop = max(entry, tick)
        parts.append((name, entry, stop))
        entry = stop
    return parts


def admission_slices(begin, end, ordinal, queued, sample):
    check(begin <= queued <= end, "metadata enqueue outside admission")
    if sample is None:
        return [("unsplit_admission_us", begin, end)]
    W["C"]["fields"](sample, ADMISSION, "admission phases")
    poll, a, b, x, y = (u(sample[k]) for k in ADMISSION.split())
    check(poll == ordinal and begin <= a <= b <= x <= queued <= y <= end,
          "admission outside its poll or metadata submission")
    return [("other_admission_us", begin, a), ("peer_push_us", a, b), ("other_admission_us", b, x),
            ("metadata_submit_us", x, y), ("other_admission_us", y, end)]


def durations(parts):
    values = {}
    for name, begin, end in parts:
        check(begin <= end, "negative phase")
        values[name] = values.get(name, 0) + end - begin
    return values


def writer_slices(trial, parts):
    """Charge consumer intersections only until the first removal in each writer wait."""
    pops = [(b["shutdown"], p) for b in trial["drain_batches"] for p in b["removals"]]
    # A producer may push past 384 before the first removal. Only a
    # removal at exactly 384 updates KmonDiagnosticCursor::ReliefPop.
    crossings = [i for i, (_, pop) in enumerate(pops, 1) if u(pop["depth_before_pop"]) == 384]
    rows = []
    previous = 0
    for start, cursor in W["A"]["writer_waits"](trial):
        before, relief, after = (u(cursor[k]) for k in ("wait_pops", "relief_pop", "resume_pops"))
        resumed = u(cursor["resumed_us"])
        check(before < relief <= after <= len(pops), "invalid relief cursor")
        old, new = u(cursor["wait_crossings"]), u(cursor["resume_crossings"])
        check(old == bisect_right(crossings, before) < new == bisect_right(crossings, after) and
              crossings[new - 1] == relief and u(pops[before][1]["depth_before_pop"]) >= u(cursor["wait_depth"]) >= 384,
              "wrong pressure crossing")
        for index in (before, relief - 1):
            shutdown, pop = pops[index]
            check(not shutdown and u(pop["pop_number"]) == index + 1, "missing pressure removal")
        first, released = (u(pops[i][1]["removed_us"]) for i in (before, relief - 1))
        check(previous <= start <= first <= released == u(cursor["relief_us"]) <= resumed,
              "invalid writer interval")
        previous = resumed
        costs = durations((name, max(start, a), min(first, b)) for name, a, b in parts
                          if max(start, a) < min(first, b))
        residual = first - start - sum(costs.values())
        check(residual >= 0, "double counted writer interval")
        costs.update(other_until_first_pop_us=residual, first_to_relief_us=released - first,
                     relief_to_resume_us=resumed - released)
        rows.append(dict(first_wait_us=str(start), wait_pops=str(before), relief_pop=str(relief),
                         resumed_us=str(resumed), phase_parts_us=costs))
    return rows


def consumer_phases(trial, polls, recorded, probes, total):
    gates, waves = probes
    waits, admissions, parts = [], [], []
    calls = (c for w in trial["idle_windows"] for c in w["wait_requests"])
    for i, call in enumerate(calls, 1):
        segments = consumer_wait_slices(call, gates.get(i))
        parts.extend(segments)
        waits.append(dict(wait_ordinal=str(i), reason=call["reason"], wake=call["wake"],
                          phase_parts_us=durations(segments)))

    # Use action order even if the admission, queue insertion and next
    # action share a tick. No idle or terminal poll can admit a new wave.
    activities = iter(W["A"]["stream"](trial))
    next(op for op in activities if op[0] == "writer_start")
    ordinal = 0
    for task, begin, end in activities:
        if task == "poll":
            ordinal += 1
        if task != "admit":
            continue
        i = len(admissions) + 1
        poll = polls[ordinal - 1]
        check(0 < ordinal < len(polls) and poll["poll_kind"] == "ordinary" and
              u(poll["poll_exit_us"]) <= begin <= end <= u(poll["turn_entry_us"]) and
              (not admissions or ordinal > u(admissions[-1]["poll_ordinal"])), "wrong admission poll")
        wave = trial["preparation_waves"][i]
        queued = u(wave["metadata"]["queued_us"])
        segments = admission_slices(begin, end, ordinal, queued, waves.get(i))
        parts.extend(segments)
        admissions.append(dict(wave=str(i), poll_ordinal=str(ordinal), phase_parts_us=durations(segments)))
    check(len(admissions) == 3, "wrong admission count")
    parts.sort(key=lambda segment: segment[1:])
    check(all(a[2] <= b[1] for a, b in zip(parts, parts[1:])), "overlapping consumer phases")
    writers = writer_slices(trial, parts)
    totals = durations((name, 0, cost) for row in writers for name, cost in row["phase_parts_us"].items())
    check(sum(totals.values()) == total, "writer phases disagree with total wait")
    return dict(phase_probes_recorded=recorded, consumer_wait_slices=waits, admission_slices=admissions,
                writer_slices=writers, phase_totals_us=totals)


# The page-only trial records sleep calls, while the mixed trial also
# records waits with deadlines. Do not infer sleep from a gap in the trace.
CONSUMER_COSTS = ("consumer_sleep_us", "before_wait_deadline_us", "past_wait_deadline_us")
CLOSURE_OUTPUT = {"page_closure", "page_flush_total_us", "slowest_close", "earlier_read_flush_us",
                  "late_closure", "overdue_pages", "peak_overdue_pages", "overdue_page_us",
                  "overdue_wall_us", "during_page_flush", "outside_page_flush",
                  "outside_consumer_wait_us", *CONSUMER_COSTS}


def closure_intervals(windows, flushes, pauses):
    """Partition the union of half-open windows by writer and consumer activity."""
    changes = []
    for name, spans in (("open", windows), ("flush", flushes), *pauses.items()):
        for start, stop in spans:
            check(start <= stop, "reversed closure interval")
            if start < stop:
                changes.extend(((start, 1, name), (stop, -1, name)))

    keys = (*CONSUMER_COSTS, "outside_consumer_wait_us")
    during, outside = dict.fromkeys(keys, 0), dict.fromkeys(keys, 0)
    active = dict.fromkeys(("open", "flush", *CONSUMER_COSTS), 0)
    last = depth = elapsed = exposure = 0
    # At the same tick, expire old ranges before admitting new ones.
    for tick, change, name in sorted(changes):
        if active["open"] and tick > last:
            delta = tick - last
            elapsed += delta
            exposure += delta * active["open"]
            depth = max(depth, active["open"])
            group = during if active["flush"] else outside
            consumer = next((k for k in CONSUMER_COSTS if active[k]), "outside_consumer_wait_us")
            group[consumer] += delta
        active[name] += change
        check(active["flush"] <= 1 and sum(active[k] for k in CONSUMER_COSTS) <= 1,
              "overlapping flushes or consumer waits")
        last = tick
    check(exposure == sum(end - begin for begin, end in windows) and
          elapsed == sum(during.values()) + sum(outside.values()), "inconsistent closure totals")
    return dict(during_page_flush=during, outside_page_flush=outside), elapsed, exposure, depth


def page_closure(run, limit):
    """Measure the first longest read and all strict overruns on the same clock."""
    pages = [job for job in run["jobs"] if job["schema"] == "kn.page_io.v1"]
    actions = run["consumer_activities"]
    begin, end = u(actions[0]["begin_us"]), u(actions[-1]["end_us"])
    pauses = {k: [] for k in CONSUMER_COSTS}
    pauses["consumer_sleep_us"] = [(u(a["begin_us"]), u(a["end_us"])) for a in actions if a["task"] == "sleep"]
    for window in run.get("idle_windows", []):
        for call in window["wait_requests"]:
            entry, due, back = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
            check(begin <= entry <= back <= end, "consumer wait outside trial")
            cut = min(back, max(entry, due))
            pauses["before_wait_deadline_us"].append((entry, cut))
            pauses["past_wait_deadline_us"].append((cut, back))

    previous = begin
    reads, flushes, late = [], [], []
    for p in pages:
        check(p["read_source"] is not None and p["outcome"] == "published" and
              not p["capture_shutdown"] and not p["writer_shutdown"], "incomplete live closure trial")
        read, queue, dispatch, start, stop, close, returned = (u(p[k]) for k in (
            "read_start_us", "queued_us", "dispatched_us", "flush_start_us", "flush_end_us",
            "close_end_us", "writer_return_us"))
        check(begin <= read <= queue <= dispatch <= start <= stop <= close <= returned <= end and
              previous <= dispatch, "invalid page closure order")
        previous = returned
        reads.append((read, close))
        flushes.append((start, stop))
        if close - read > limit:
            late.append((read + limit, close))

    costs = [z - a for a, z in reads]
    longest = max(costs)
    i = costs.index(longest)
    peak, _, _, _ = closure_intervals([reads[i]], flushes, pauses)
    own = flushes[i][1] - flushes[i][0]
    # Include overlaps before enqueue. The native queue peak starts later.
    earlier, = W["B"]["LOAD"]["covered"]([reads[i]], flushes[:i])
    check(earlier + own == sum(peak["during_page_flush"].values()), "peak flush coverage mismatch")
    parts, elapsed, exposure, depth = closure_intervals(late, flushes, pauses)
    return dict(page_flush_total_us=sum(b - a for a, b in flushes),
                slowest_close=dict(page_attempt=i + 1, tied_pages=costs.count(longest),
                                   read_to_close_us=longest, earlier_read_flush_us=earlier,
                                   own_flush_us=own, **peak),
                late_closure=dict(overdue_pages=len(late), peak_overdue_pages=depth,
                                  overdue_wall_us=elapsed, overdue_page_us=exposure, **parts))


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
