"""Check candidate scheduling intervals in one closed, private KMON recording."""

import argparse
from array import array
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import runpy
import sys


INTERVALS = ("first", "revisit", "left_waiting", "left_observed", "invalidated", "tail_waiting", "tail_observed")
TAIL_GROUPS = ("waiting_for_first", "open_histories", "last_successful")
LIMITS = [0, 999, 4999, 29999, 59999]
UNAVAILABLE = ("source_changed", "clock_conflict", "interrupted", "overflow", "inconsistent", "not_run")
ROTATION_COUNT = 5
ROTATION_BYTES = 100 << 20
SCAN_MAX_AGE_MS = 10000


def require(condition):
    if not condition:
        raise ValueError("inconsistent candidate coverage")


def count(value):
    return type(value) is int and 0 <= value < 1 << 64


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    def invalid(_):
        raise ValueError("non-finite JSON number")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def check_tail_group(group, age):
    require(type(group) is dict and set(group) == {"count", "max_ms", "bins"} and count(group["count"]))
    bins, maximum = group["bins"], group["max_ms"]
    require(type(bins) is list and len(bins) == len(LIMITS) + 1 and all(map(count, bins))
            and sum(bins) == group["count"])
    if not group["count"]:
        require(maximum is None)
        return 0, 0
    require(count(maximum) and maximum >= age)
    highest = max(i for i, n in enumerate(bins) if n)
    require(highest == sum(maximum > n for n in LIMITS))
    # Reserve the actual maximum. Bound every other duration by its bucket.
    low = high = maximum
    for i, n in enumerate(bins):
        if not n:
            continue
        n -= int(i == highest)
        floor = max(age, LIMITS[i - 1] + 1 if i else 0)
        ceiling = maximum if i == highest else LIMITS[i]
        require(floor <= ceiling)
        low += n * floor
        high += n * ceiling
    return low, high


def check_end(end):
    require(type(end) is dict and set(end) == {"scope", "status", "batch", "source_epoch", "finished_ms",
            "cutoff_ms", "inventory_complete", "candidates", "unattempted", "bin_upper_ms", *TAIL_GROUPS})
    require(end["scope"] == "last_candidate_queue" and end["bin_upper_ms"] == LIMITS
            and all(map(count, end["bin_upper_ms"])) and count(end["batch"]) and count(end["cutoff_ms"]))
    status = end["status"]
    require(status in ("measured", "incomplete_inventory", "source_changed", "clock_conflict", "interrupted",
                       "not_run") and (status == "not_run") == (end["batch"] == 0))
    epoch, finish = end["source_epoch"], end["finished_ms"]
    if status in ("not_run", "interrupted"):
        require(epoch is None and finish is None and end["inventory_complete"] is None and end["candidates"] is None)
    else:
        require(count(finish) and count(end["candidates"]) and type(end["inventory_complete"]) is bool)
        require(epoch is None if status == "source_changed" else count(epoch) and epoch > 0)
    if status not in ("measured", "incomplete_inventory"):
        require(end["unattempted"] is None and all(end[k] is None for k in TAIL_GROUPS))
        return None
    require(finish <= end["cutoff_ms"] and end["inventory_complete"] == (status == "measured"))
    # All terminal waits and last successes began by the end of
    # the final call. Even the youngest has aged since that tick.
    age = end["cutoff_ms"] - finish
    bounds = [check_tail_group(end[k], age) for k in TAIL_GROUPS]
    require(end["last_successful"]["count"] <= 128)
    require(end["candidates"] == sum(end[k]["count"] for k in TAIL_GROUPS)
            and count(end["unattempted"]) and end["unattempted"] <= end["waiting_for_first"]["count"])
    return bounds


def check_cohort(c, duration, batches, tail_age):
    require(type(c) is dict and set(c) == {"entered", "unattempted", *INTERVALS}
            and count(c["entered"]) and count(c["unattempted"]))
    for key in INTERVALS:
        group = c[key]
        require(type(group) is dict and set(group) == {"count", "total_ms", "max_ms"})
        n, total, peak = group["count"], group["total_ms"], group["max_ms"]
        require(count(n) and count(total))
        if n:
            tail = key in ("tail_waiting", "tail_observed")
            floor, ceiling = (tail_age, duration) if tail else (0, duration - tail_age)
            require(count(peak) and floor <= peak <= ceiling and peak + (n - 1) * floor <= total <= n * peak)
        else:
            require(peak is None and not total)
    seen = c["first"]["count"]
    unseen = c["left_waiting"]["count"] + c["tail_waiting"]["count"]
    require(c["entered"] == seen + unseen and c["unattempted"] <= unseen)
    require(seen == sum(c[k]["count"] for k in ("left_observed", "invalidated", "tail_observed"))
            and c["revisit"]["count"] <= max(0, batches - 1) * seen)
    # Successful residences closed by another batch cannot extend into
    # the interval between the final batch finish and the cutoff.
    active = c["first"]["total_ms"] + c["revisit"]["total_ms"]
    closing = c["left_observed"]["total_ms"] + c["invalidated"]["total_ms"]
    closed = seen - c["tail_observed"]["count"]
    require(active + closing + c["tail_observed"]["total_ms"] <= seen * duration - closed * tail_age)
    total = sum(c[k]["total_ms"] for k in INTERVALS)
    require(total <= c["entered"] * duration)
    return dict(entered=c["entered"], observed=seen, unobserved=unseen, unattempted=c["unattempted"],
                candidate_ms=total, max_gap_ms=max((c[k]["max_ms"] for k in INTERVALS if c[k]["count"]), default=None))


def minimum_interval(group):
    # Even if every other interval attains the peak, this much remains.
    return max(0, group["total_ms"] - (group["count"] - 1) * (group["max_ms"] or 0))


def check_initial_successes(end, gaps, visits=None):
    # All continuing initial residences started together. Their final
    # intervals determine exactly how much time preceded their last successes.
    c = gaps["initial"]
    first, repeat, tail = c["first"], c["revisit"], c["tail_observed"]
    span = gaps["cutoff_ms"] - gaps["started_ms"]
    retained = tail["count"]
    closed = first["count"] - retained
    before_tail = retained * span - tail["total_ms"]
    before_close = first["total_ms"] + repeat["total_ms"] - before_tail
    require(before_close >= 0)
    if visits is None:
        tail_repeats = retained * (gaps["batch"] - 1)
        closed_repeats = closed * max(0, gaps["batch"] - 2)
    else:
        tail_repeats = visits["initial"]["tail"]["repeat_successes"]
        closed_repeats = repeat["count"] - tail_repeats

    # A whole interval must fit in one residence. Each successful
    # residence must also have room for its first wait and final gap.
    age = end["cutoff_ms"] - end["finished_ms"]
    shortest_first = minimum_interval(first)
    largest_prefix = 0
    for group, limit, elapsed, floor in ((tail, span, before_tail, age),
                                         (c["left_observed"], span - age, before_close, 0),
                                         (c["invalidated"], span - age, before_close, 0)):
        if not group["count"]:
            continue
        require(group["max_ms"] + shortest_first <= limit)
        room = limit - max(floor, minimum_interval(group))
        largest_prefix = max(largest_prefix, min(elapsed, room))
    require((first["max_ms"] or 0) <= largest_prefix)
    if repeat["count"]:
        require(repeat["max_ms"] + shortest_first <= largest_prefix)
    for n, repeats, elapsed in ((retained, tail_repeats, before_tail), (closed, closed_repeats, before_close)):
        first_cap = min(first["total_ms"], n * (first["max_ms"] or 0))
        repeat_cap = min(repeat["total_ms"], repeats * (repeat["max_ms"] or 0))
        require(elapsed <= first_cap + repeat_cap)


def check_initial_waits(end, gaps, duration, tail_age):
    # Each pending original wait covers the entire session. Remove these
    # exact entries before bounding the later waits from the remaining bins.
    waiting = gaps["initial"]["tail_waiting"]
    n = waiting["count"]
    require(waiting["total_ms"] == n * duration)
    if n:
        require(waiting["max_ms"] == duration)
        residual = end["waiting_for_first"]["bins"].copy()
        residual[sum(duration > bound for bound in LIMITS)] -= n
        later = gaps["later"]["tail_waiting"]
        low, high = check_tail_group(dict(count=later["count"], max_ms=later["max_ms"], bins=residual), tail_age)
        require(low <= later["total_ms"] <= high)


def analyze(end, gaps, limit=None):
    bounds = check_end(end)
    keys = {"batch", "cutoff_ms", "returned", "incomplete", "no_device", "no_inventory", "failed"}
    require(type(gaps) is dict and set(gaps) == keys | {"scope", "status", "source_epoch", "started_ms",
            "candidate_ms", "initial", "later"} and all(count(gaps[k]) for k in keys))
    batch, status = gaps["batch"], gaps["status"]
    require(gaps["scope"] == "candidate_residence" and batch == end["batch"]
            and gaps["cutoff_ms"] == end["cutoff_ms"] and gaps["incomplete"] <= gaps["returned"] <= batch
            and (status == "not_run") == (not batch))
    require(limit is None or count(limit))
    report = dict(schema="kn.candidate_gaps.v1", end=end, gaps=gaps, cohorts=None, max_gap_ms=None)
    if status in UNAVAILABLE:
        require(all(gaps[k] is None for k in ("started_ms", "candidate_ms", "source_epoch", "initial", "later")))
        if status == "interrupted":
            require(gaps["returned"] < batch)
    else:
        partial = any(gaps[k] for k in ("no_device", "no_inventory", "failed", "incomplete"))
        require(bounds is not None and gaps["returned"] == batch and status == ("partial" if partial else "measured")
                and count(gaps["source_epoch"]) and gaps["source_epoch"] == end["source_epoch"]
                and count(gaps["started_ms"]) and gaps["started_ms"] <= end["finished_ms"]
                and count(gaps["candidate_ms"]) and int(not end["inventory_complete"]) <= gaps["incomplete"]
                <= batch - int(end["inventory_complete"]))
        window = gaps["cutoff_ms"] - gaps["started_ms"]
        cs = [gaps["initial"], gaps["later"]]
        tail_age = gaps["cutoff_ms"] - end["finished_ms"]
        cohorts = {k: check_cohort(gaps[k], window, batch - int(k == "later"), tail_age)
                   for k in ("initial", "later")}
        check_initial_waits(end, gaps, window, tail_age)
        check_initial_successes(end, gaps)
        require(gaps["candidate_ms"] == sum(row["candidate_ms"] for row in cohorts.values()))
        require(gaps["candidate_ms"] >= tail_age * end["candidates"])
        # Each successful pair belongs to one batch. The last queue
        # supplies the exact final count. Earlier batches can each serve
        # at most 128 distinct successes, with only initial members in batch one.
        successes = sum(c["first"]["count"] + c["revisit"]["count"] for c in cs)
        earlier = successes - end["last_successful"]["count"]
        initial_seen, later_seen = (c["first"]["count"] for c in cs)
        capacity = min(128, initial_seen) if batch > 1 else 0
        capacity += max(0, batch - 2) * min(128, initial_seen + later_seen)
        require(end["open_histories"]["count"] <= earlier <= capacity)
        require(sum(c["invalidated"]["count"] for c in cs) <= cs[1]["entered"])
        if batch == 1:
            require(not cs[1]["entered"] and cs[0]["entered"] == end["candidates"]
                    and gaps["candidate_ms"] == window * end["candidates"])
        unattempted = sum(c["unattempted"] for c in cs)
        require(end["unattempted"] <= unattempted <= end["unattempted"] + sum(c["left_waiting"]["count"] for c in cs))
        # The last queue splits previously successful members by whether
        # the last batch missed them. The session reports their union.
        for key, indices in (("tail_waiting", (0,)), ("tail_observed", (1, 2))):
            rows = [end[TAIL_GROUPS[i]] for i in indices]
            groups = [c[key] for c in cs]
            require(sum(g["count"] for g in groups) == sum(r["count"] for r in rows))
            require(max((g["max_ms"] for g in groups if g["count"]), default=None)
                    == max((r["max_ms"] for r in rows if r["count"]), default=None))
            require(sum(bounds[i][0] for i in indices) <= sum(g["total_ms"] for g in groups)
                    <= sum(bounds[i][1] for i in indices))
        report["cohorts"] = cohorts
        report["max_gap_ms"] = max((r["max_gap_ms"] for r in cohorts.values() if r["entered"]), default=None)
    if limit is not None:
        ok = (status == "measured" and report["max_gap_ms"] is not None and report["max_gap_ms"] <= limit
              and not any(c["unobserved"] for c in report["cohorts"].values()))
        report["budget"] = dict(limit_ms=limit, passed=ok)
    return report


def check_revisits(report, visits):
    gaps = report["gaps"]
    binding = {"status", "batch", "cutoff_ms", "source_epoch", "started_ms"}
    require(type(visits) is dict and set(visits) == binding | {"schema", "initial", "later"}
            and visits["schema"] == "kn.candidate_revisits.v1")
    for key in binding:
        require(type(visits[key]) is type(gaps[key]) and visits[key] == gaps[key])
    result = dict(status=gaps["status"], retained=None, waiting_for_first=None,
                  observed_once=None, revisited=None, passed=False)
    if report["cohorts"] is None:
        require(visits["initial"] is None and visits["later"] is None)
        return result

    min_final = 0
    for name in ("initial", "later"):
        cohort, groups = gaps[name], visits[name]
        require(type(groups) is dict and set(groups) == {"left", "invalidated", "tail"})
        batches = gaps["batch"] - int(name == "later")
        total = 0
        for key, interval in (("left", "left_observed"), ("invalidated", "invalidated"), ("tail", "tail_observed")):
            group = groups[key]
            require(type(group) is dict and set(group) == {"revisited", "repeat_successes"})
            revisited, repeats = group["revisited"], group["repeat_successes"]
            observed = cohort[interval]["count"]
            # Neither a departed residence nor a retired lifetime can have
            # succeeded in the batch which closed it.
            slots = batches - int(key != "tail")
            require(count(revisited) and count(repeats) and revisited <= observed
                    and (slots > 0 or not observed)
                    and revisited <= repeats <= revisited * max(0, slots - 1))
            total += repeats
            if key == "tail":
                # At most slots-2 repeats per revisited residence could
                # precede the final batch. First successes also use a slot.
                min_final += observed if slots == 1 else max(0, repeats - revisited * max(0, slots - 2))
        require(total == cohort["revisit"]["count"])
    require(min_final <= report["end"]["last_successful"]["count"])
    check_initial_successes(report["end"], gaps, visits)
    waiting = gaps["initial"]["tail_waiting"]["count"]
    observed = gaps["initial"]["tail_observed"]["count"]
    repeated = visits["initial"]["tail"]["revisited"]
    result.update(retained=waiting + observed, waiting_for_first=waiting, observed_once=observed - repeated,
                  revisited=repeated, passed=gaps["status"] == "measured" and 0 < repeated == waiting + observed)
    return result


SOURCES = ("kernel", "spi", "toolhelp", "cid_table", "handle_owners")
COLLECTORS = ("system_process_information", "toolhelp", "handle_owners", "cid")
STOP_REASONS = ("clock_conflict", "cancelled", "deadline", "parse_limit", "call_limit", "byte_limit")
COLLECTOR_STOPS = (*STOP_REASONS, "source_changed", "receipt_limit")
DEPARTURES = ("left_waiting", "left_unattempted", "left_observed")
ACTIVE = ("reconciled", "auxiliary", "discrepancy")
OUTCOMES = (*ACTIVE, "exit_time", "zero_threads", "exit_and_zero_threads",
            "reconciled_flags_unavailable", "reconciled_transition", "incomplete_comparison",
            "identity_unavailable", "identity_changed", "lifecycle_unavailable",
            "lifecycle_transition", "auxiliary_unavailable", "unclassified")


def evidence(fields, key):
    require(type(fields[key]) is str)
    value = decode(fields[key])
    require(type(value) is dict)
    return value


def check_discovery(d, inventory):
    require(d["schema"] == "kn.process_discovery.v1" and d["measured"] is True and d["unit"] == "unique_pid"
            and d["bits"] == ["kernel", "spi", "toolhelp", "cid_table", "handle_owner", "resolved_hint"])
    flags = d["complete"]
    require(type(flags) is dict and set(flags) == set(SOURCES) and all(type(v) is bool for v in flags.values()))
    hints = d["hint_inputs"]
    require(type(hints) is dict and set(hints) == {"offered", "filtered", "accepted", "unresolved", "unvisited"}
            and all(map(count, hints.values())) and hints["offered"] ==
            sum(hints[k] for k in ("filtered", "accepted", "unresolved", "unvisited")))
    eligible, reserved = d["eligible_by_mask"], d["reserved_by_mask"]
    for bins in (eligible, reserved):
        require(type(bins) is list and len(bins) == 64 and all(map(count, bins)) and not bins[0])
    # Reserved PID values never become candidates. A nonempty mask
    # qualifies unless both kernel and at least one API saw the PID.
    selected = sum(n for i, n in enumerate(eligible) if not (i & 1 and i & 6))
    combined = [a + b for a, b in zip(eligible, reserved)]
    totals = [sum(n for i, n in enumerate(combined) if i & bit) for bit in (1, 2, 4, 8, 16, 32)]
    both = sum(n for i, n in enumerate(combined) if i & 40 == 40)
    require(all(count(d[k]) for k in ("observed", "reserved", "candidates", "cid_table", "resolved_hint", "cid_and_hint"))
            and sum(combined) == d["observed"] and sum(reserved) == d["reserved"] <= 5 and not any(reserved[32:])
            and selected == d["candidates"] and totals[3] == d["cid_table"] and both == d["cid_and_hint"]
            and totals[5] == d["resolved_hint"] <= hints["accepted"] and bool(totals[5]) == bool(hints["accepted"]))
    rows = inventory["collectors"]
    require(inventory["schema"] == "kn.process_inventory_reads.v1" and type(rows) is list
            and len(rows) in (4, 6) and all(type(row) is dict for row in rows))
    # Only discovery built these masks. An optional fresh comparison
    # has its own two API queries and must never supply missing counts.
    for i, row in enumerate(rows):
        require(row["source"] == COLLECTORS[i % 4] and row["phase"] == ("discovery" if i < 4 else "comparison"))
        if i < 4:
            index = (1, 2, 4, 3)[i]
            require(row["stopped"] in ("", *COLLECTOR_STOPS) and type(row["reason"]) is str
                    and all(row[k] is None or type(row[k]) is bool for k in ("collector_succeeded", "collector_complete")))
            complete = (row["collector_succeeded"] is True and row["collector_complete"] is True
                        and not row["reason"] and not row["stopped"])
            # SPI and Toolhelp publish only a complete list. Owners and
            # CID can publish partial hints unless the collector stopped.
            publish = complete or (i >= 2 and not row["stopped"])
            require(row["complete"] is flags[SOURCES[index]] is complete and count(row["observed"])
                    and count(row["published"]) and row["published"] == totals[index]
                    and row["published"] == (row["observed"] if publish else 0))
    return all(flags.values()) and not hints["unvisited"]


def check_arrival_fields(a):
    require(set(a) == {"scope", "batch", "source_epoch", "entered", "reserved", "attempted", "paired",
                       "succeeded", "single_cost"} and a["scope"] == "candidate_arrivals"
            and all(count(a[k]) for k in ("batch", "source_epoch", "reserved", "attempted", "paired", "succeeded"))
            and type(a["single_cost"]) is bool and (not a["single_cost"] or a["reserved"]))


def check_arrivals(b, a):
    check_arrival_fields(a)
    require(a["batch"] == b["batch"] and a["source_epoch"] == b["source_epoch"])
    entered = a["entered"]
    require(entered is None or (count(entered) and entered <= b["candidates"]))
    require(all(b[k] is None for k in DEPARTURES) if entered is None else all(count(b[k]) for k in DEPARTURES))
    require(a["reserved"] in (0, entered) and a["reserved"] <= b["batch_limit"]
            and a["succeeded"] <= a["paired"] <= a["attempted"] <= (entered or 0)
            and a["succeeded"] <= b["timed_successes"] - b["success_revisits"]
            and a["paired"] <= b["completed_boundaries"] and a["attempted"] <= b["attempted"])
    if b["batch"] == 1:
        require(entered is None and not b["open_histories"] and not b["success_revisits"])


def decimal_count(s):
    return type(s) is str and 1 <= len(s) <= 20 and s.isascii() and s.isdecimal() and count(int(s)) and str(int(s)) == s


def check_budget(budget):
    require(budget["schema"] == "kn.process_scan_budget.v1" and budget["clock"] == "windows_tick_count_ms"
            and budget["finished"] is True and type(budget["clock_valid"]) is bool
            and budget["stopped"] in ("", *STOP_REASONS) and (budget["clock_valid"] or budget["stopped"]))
    groups = budget["groups"]
    require(type(groups) is list and len(groups) == 6 and all(type(row) is dict for row in groups)
            and [row["kind"] for row in groups] == ["scalar", "lookup", "supplement", "system", "toolhelp", "handles"])
    for unit, key in (("calls", "total_calls"), ("bytes", "charged_bytes")):
        cap = budget["max_" + unit]
        require(count(cap) and cap and count(budget[key]) and all(count(row[unit]) for row in groups)
                and sum(row[unit] for row in groups) == budget[key] <= cap)
    if budget["stopped"] == "call_limit":
        require(budget["total_calls"] == budget["max_calls"])
    if budget["clock_valid"]:
        ticks = [budget[k] for k in ("due_ms", "dispatched_ms", "started_ms", "ended_ms")]
        require(all(map(decimal_count, ticks)))
        due, dispatch, begin, end = map(int, ticks)
        times = [budget[k] for k in ("queue_ms", "preparation_ms", "execution_ms", "age_ms")]
        require(all(map(count, times)) and times == [dispatch - due, begin - dispatch, end - begin, end - due])
        require(all(count(budget[k]) for k in ("max_age_ms", "max_parse_ms", "parse_ms"))
                and (budget["stopped"] or (end - due < budget["max_age_ms"] and budget["parse_ms"] < budget["max_parse_ms"])))


def check_batch(b, fields):
    require(b["schema"] == "kn.candidate_batch.v1" and count(b["batch"]))
    common = {"schema", "batch", "status"}
    if b["status"] != "measured":
        require(set(b) == common and b["status"] in ("clock_conflict", "source_changed", "not_run")
                and (b["batch"] == 0) == (b["status"] == "not_run"))
        return None
    counters = {"source_epoch", "started_ms", "finished_ms", "candidates", "batch_limit", "attempted", "deferred",
                "completed_boundaries", "timed_successes", "success_revisits", "waiting_for_first", "open_histories"}
    require(set(b) == common | counters | set(DEPARTURES) | {"inventory_complete"}
            and all(count(b[k]) for k in counters) and type(b["inventory_complete"]) is bool and b["batch"]
            and b["source_epoch"] and b["started_ms"] <= b["finished_ms"] and 1 <= b["batch_limit"] <= 128
            and b["success_revisits"] <= b["timed_successes"] <= b["completed_boundaries"]
            <= b["attempted"] <= b["batch_limit"] and b["attempted"] + b["deferred"] == b["candidates"]
            == b["timed_successes"] + b["waiting_for_first"] + b["open_histories"])
    a = evidence(fields, "arrival_reservation_json")
    check_arrivals(b, a)
    d = evidence(fields, "discovery_json")
    inventory = evidence(fields, "inventory_queries_json")
    complete = check_discovery(d, inventory)
    require(d["candidates"] == b["candidates"] and (complete or not b["inventory_complete"])
            and (not b["completed_boundaries"] or len(inventory["collectors"]) == 6))
    reads = evidence(fields, "process_reads_json")
    budget = evidence(fields, "process_budget_json")
    check_budget(budget)
    require(reads["schema"] == "kn.process_reads.v1" and count(reads["refused"]) and decimal_count(reads["connection_epoch"])
            and type(reads["operation_id"]) is str and reads["operation_id"]
            and reads["operation_id"] == budget["operation_id"] == inventory["operation_id"])
    if budget["clock_valid"]:
        require(int(budget["started_ms"]) <= b["started_ms"] <= b["finished_ms"] <= int(budget["ended_ms"]))
    return a, d, reads, budget, inventory["collectors"]


def check_outcomes(b, value):
    base = {"schema", "status", "batch"}
    require(value["schema"] == "kn.candidate_outcomes.v1" and value["status"] == b["status"]
            and count(value["batch"]) and value["batch"] == b["batch"])
    if b["status"] != "measured":
        require(set(value) == base)
        return None
    require(set(value) == base | {"source_epoch", "completed"} and count(value["source_epoch"])
            and value["source_epoch"] == b["source_epoch"])
    counts = value["completed"]
    require(type(counts) is dict and set(counts) == set(OUTCOMES) and all(map(count, counts.values()))
            and sum(counts.values()) == b["completed_boundaries"]
            and sum(counts[k] for k in ACTIVE) == b["timed_successes"])
    # One shared comparison serves the entire batch.
    require(counts["incomplete_comparison"] in (0, b["completed_boundaries"]))
    return counts


class InitialWaits:
    """Bound non-success reasons for initial residences still waiting at cutoff."""

    def __init__(self):
        self.limit = None
        self.batches = 0
        self.paired_batches = 0
        self.anchor = None
        self.max_interval = 0
        reasons = ("deferred", "unpaired", *(name for name in OUTCOMES if name not in ACTIVE))
        self.bounds = {name: (Counter(), Counter()) for name in reasons}

    def add(self, b, a, counts):
        # A residence in the final initial waiting group was present
        # without a success in every batch. Exclude this batch's entrants.
        new_waits = (a["entered"] or 0) - a["succeeded"]
        waiting = b["waiting_for_first"] - new_waits
        slots = waiting + b["open_histories"]
        deferred = b["deferred"] - ((a["entered"] or 0) - a["attempted"])
        unpaired = b["attempted"] - b["completed_boundaries"] - (a["attempted"] - a["paired"])
        new_failures = a["paired"] - a["succeeded"]
        failures = b["completed_boundaries"] - b["timed_successes"] - new_failures
        require(min(waiting, deferred, unpaired, failures) >= 0 and deferred + unpaired + failures == slots)

        # If only new arrivals missed a pair, every initial waiter
        # completed one somewhere in this batch. Bound the time from
        # the earliest previous completion to the latest current one.
        if self.anchor is None:
            self.anchor = b["started_ms"]
        if not deferred and not unpaired:
            self.paired_batches += 1
            self.max_interval = max(self.max_interval, b["finished_ms"] - self.anchor)
            self.anchor = b["started_ms"]

        # Final group size n is known only at cutoff. A reason with
        # [low, high] possible slots gives max(0, n - (slots - low))
        # through min(n, high) hits. Keep thresholds below the smallest
        # waiting count so far. Each is <= 128 or within 128 of that
        # minimum because only deferrals can exceed the admission cap.
        if self.limit is None or waiting < self.limit:
            self.limit = waiting
            for pair in self.bounds.values():
                for hist in pair:
                    for threshold in list(hist):
                        if threshold >= waiting:
                            del hist[threshold]
        self.batches += 1
        for name, (required, excluded) in self.bounds.items():
            if name == "deferred":
                low = high = deferred
            elif name == "unpaired":
                low = high = unpaired
            else:
                # The completed breakdown does not name the new
                # failures. They could occupy any of these positions.
                low = max(0, counts[name] - new_failures)
                high = min(counts[name], failures)
            if slots - low < self.limit:
                required[slots - low] += 1
            if high < self.limit:
                excluded[high] += 1

    def finish(self, n, cutoff):
        require(self.batches and n <= self.limit)
        total = self.batches * n

        def excess(hist):
            return sum(max(0, n - k) * v for k, v in hist.items())

        reasons = {name: dict(minimum=excess(lower), maximum=total - excess(upper))
                   for name, (lower, upper) in self.bounds.items()}
        covered = self.paired_batches if n else 0
        bound = max(self.max_interval, cutoff - self.anchor) if covered else None
        return dict(residences=n, batches=self.batches, slots=total, guaranteed_pair_batches=covered,
                    pair_gap_upper_ms=bound, reasons=reasons)


class BatchCheck:
    """Rebuild session totals in file order, holding only the previous queue."""

    def __init__(self, require_outcomes=False):
        self.seq = self.last = self.area = self.initial = 0
        self.previous = self.start = None
        self.broken = False
        self.require_outcomes = require_outcomes
        self.waits = InitialWaits()
        self.outcomes = dict(rows=0, missing=0, boundaries=0, completed=dict.fromkeys(OUTCOMES, 0),
                             initial_waits=None, passed=False)
        self.result = dict(status="missing", passed=False, batch_rows=0, missing_evidence=0, missing_batches=0, not_run=0,
                           inventory_incomplete=0, incomplete_sources=dict.fromkeys(SOURCES, 0),
                           collectors={k: dict(observed=0, published=0, withheld=0, stops={}) for k in COLLECTORS},
                           budget_stops=dict.fromkeys(STOP_REASONS, 0), unvisited=0, refused=0, epoch_changes=0,
                           candidate_slots=0, attempted=0, deferred=0, first=0, revisit=0, added=0, invalidated=0,
                           left_waiting=0, left_observed=0, left_unattempted=0, candidate_ms=None)

    def record_collectors(self, collectors):
        for row in collectors:
            totals = self.result["collectors"][row["source"]]
            totals["observed"] += row["observed"]
            totals["published"] += row["published"]
            totals["withheld"] += row["observed"] - row["published"]
            if reason := row["stopped"]:
                stops = totals["stops"]
                stops[reason] = stops.get(reason, 0) + 1

    def add(self, row):
        r = self.result
        require(self.seq < row["seq"] and type(row["evidence"]) is dict)
        self.seq = row["seq"]
        fields = row["evidence"]
        if "candidate_batch_json" not in fields:
            r["missing_evidence"] += 1
            return
        b = evidence(fields, "candidate_batch_json")
        data = check_batch(b, fields)
        counts = None
        if "candidate_outcomes_json" in fields:
            counts = check_outcomes(b, evidence(fields, "candidate_outcomes_json"))
        if not b["batch"]:
            # Expiry before qualification leaves the previous queue
            # intact. Account for any actual discovery work separately.
            budget = evidence(fields, "process_budget_json")
            check_budget(budget)
            require(budget["stopped"])
            r["budget_stops"][budget["stopped"]] += 1
            d = evidence(fields, "discovery_json")
            require(d["schema"] == "kn.process_discovery.v1" and type(d["measured"]) is bool)
            if d["measured"]:
                inventory = evidence(fields, "inventory_queries_json")
                check_discovery(d, inventory)
                require(len(inventory["collectors"]) == 4 and inventory["operation_id"] == budget["operation_id"])
                self.record_collectors(inventory["collectors"])
                r["unvisited"] += d["hint_inputs"]["unvisited"]
            r["not_run"] += 1
            return
        require(b["batch"] > self.last)
        self.last = b["batch"]
        r["batch_rows"] += 1
        if data is None:
            self.broken = True
            self.previous = None
            return
        a, d, reads, budget, collectors = data
        if counts is not None:
            # A missing kernel comparison can be the only failure,
            # but either failed API must also preclude all successes.
            comparison = collectors[len(COLLECTORS):]
            require(all(type(c["complete"]) is bool for c in comparison))
            if not all(c["complete"] for c in comparison):
                require(counts["incomplete_comparison"] == b["completed_boundaries"])
            self.waits.add(b, a, counts)
            self.outcomes["rows"] += 1
            self.outcomes["boundaries"] += b["completed_boundaries"]
            for key, n in counts.items():
                self.outcomes["completed"][key] += n
        else:
            self.outcomes["missing"] += 1
        self.record_collectors(collectors[:4])
        for source in SOURCES:
            r["incomplete_sources"][source] += int(not d["complete"][source])
        r["unvisited"] += d["hint_inputs"]["unvisited"]
        if budget["stopped"]:
            r["budget_stops"][budget["stopped"]] += 1
        r["refused"] += reads["refused"]
        r["epoch_changes"] += int(reads["connection_epoch"] != str(b["source_epoch"]))
        r["inventory_incomplete"] += int(not b["inventory_complete"])
        r["candidate_slots"] += b["candidates"]
        r["attempted"] += b["attempted"]
        r["deferred"] += b["deferred"]
        r["first"] += b["timed_successes"] - b["success_revisits"]
        r["revisit"] += b["success_revisits"]
        if b["batch"] == 1:
            self.start, self.initial = b["started_ms"], b["candidates"]
        p, self.previous = self.previous, b
        if p and p["batch"] + 1 == b["batch"]:
            if p["source_epoch"] != b["source_epoch"]:
                self.broken = True
                return
            require(p["finished_ms"] <= b["started_ms"] and a["entered"] is not None)
            self.area += p["candidates"] * (b["started_ms"] - p["started_ms"])
            require(b["left_unattempted"] <= b["left_waiting"] <= p["waiting_for_first"]
                    and p["candidates"] + a["entered"] == b["candidates"] + b["left_waiting"] + b["left_observed"])
            # A retained success either reappears, stays open, or loses
            # its old lifetime. Only the latter starts a new residence.
            retired = (p["timed_successes"] + p["open_histories"] - b["left_observed"]
                       - b["open_histories"] - b["success_revisits"])
            require(retired >= 0 and a["entered"] - a["succeeded"] <= b["waiting_for_first"])
            r["added"] += a["entered"]
            r["invalidated"] += retired
            for k in DEPARTURES:
                r[k] += b[k]

    def finish(self, report):
        r, g, end, p = self.result, report["gaps"], report["end"], self.previous
        outcomes = self.outcomes
        if self.require_outcomes or outcomes["rows"]:
            r["outcomes"] = outcomes
        require(self.seq < report["sequence"] and self.last <= g["batch"] and r["batch_rows"] <= g["returned"]
                and r["not_run"] <= g["no_inventory"])
        r["missing_batches"] = g["returned"] - r["batch_rows"]
        if r["missing_evidence"] or r["missing_batches"]:
            return r
        if report["cohorts"] is None:
            r["status"] = g["status"]
            return r
        require(not self.broken and self.start == g["started_ms"] and self.initial == g["initial"]["entered"]
                and p is not None and all(p[k] == end[k] for k in ("source_epoch", "finished_ms", "candidates",
                                                                    "inventory_complete"))
                and p["waiting_for_first"] == end["waiting_for_first"]["count"]
                and p["open_histories"] == end["open_histories"]["count"]
                and p["timed_successes"] == end["last_successful"]["count"])
        r["candidate_ms"] = self.area + p["candidates"] * (g["cutoff_ms"] - p["started_ms"])
        require(r["candidate_ms"] == g["candidate_ms"] and r["inventory_incomplete"] == g["incomplete"]
                and r["added"] + r["invalidated"] == g["later"]["entered"]
                and r["left_unattempted"] + end["unattempted"] == g["initial"]["unattempted"] + g["later"]["unattempted"])
        for k in ("first", "revisit", "left_waiting", "left_observed", "invalidated"):
            require(r[k] == g["initial"][k]["count"] + g["later"][k]["count"])
        partial = g["status"] != "measured" or r["refused"] or r["epoch_changes"] or any(r["budget_stops"].values())
        r["status"] = "partial" if partial else "measured" if r["candidate_slots"] else "empty"
        r["passed"] = r["status"] == "measured"
        if outcomes["rows"] == g["batch"]:
            outcomes["initial_waits"] = self.waits.finish(g["initial"]["tail_waiting"]["count"], g["cutoff_ms"])
        outcomes["passed"] = (r["passed"] and outcomes["rows"] == g["batch"] and outcomes["boundaries"] > 0
                              and not outcomes["completed"]["unclassified"])
        return r


def hex_field(value, length):
    return type(value) is str and len(value) == length and all(c in "0123456789abcdef" for c in value)


class Latency:
    """Reconstruct the native power-of-two buckets with bounded storage."""

    def __init__(self):
        self.bins = [0] * 65
        self.maximum = 0
        self.samples = 0

    def add(self, ms):
        require(count(ms))
        self.bins[ms.bit_length()] += 1
        self.maximum = max(self.maximum, ms)
        self.samples += 1

    def report(self):
        rank = (self.samples * 95 + 99) // 100
        for bits, samples in enumerate(self.bins):
            rank -= samples
            if rank <= 0:
                return dict(samples=str(self.samples), max_ms=str(self.maximum), p95_upper_ms=str((1 << bits) - 1))
        raise ValueError("inconsistent discovery histogram")


def check_unstarted_scan(fields, reads, budget, discovery):
    # The initial budget check runs before layout and inventory work.
    # A cancellation can win at the same tick as the deadline.
    require(set(budget) == {"schema", "operation_id", "clock", "scheduled", "clock_valid", "finished", "stopped",
                            "due_ms", "dispatched_ms", "started_ms", "ended_ms", "queue_ms", "preparation_ms",
                            "execution_ms", "age_ms", "parse_ms", "max_age_ms", "max_parse_ms", "max_calls",
                            "max_bytes", "total_calls", "charged_bytes", "cleanup_calls", "groups"}
            and all(set(group) == {"kind", "calls", "bytes"} for group in budget["groups"])
            and budget["stopped"] in ("deadline", "cancelled")
            and all(count(budget[k]) and not budget[k]
                    for k in ("total_calls", "charged_bytes", "cleanup_calls", "parse_ms")))
    require(set(reads) == {"schema", "scope", "operation_id", "source_id", "allow_residency_changes", "consistency",
                           "connection_epoch", "clock", "address_space", "payload_exported", "recorded", "refused",
                           "invoked", "accepted", "lookups", "outcomes", "undescribed", "receipts"}
            and all(count(reads[k]) and not reads[k]
                    for k in ("recorded", "refused", "invoked", "accepted", "lookups", "undescribed"))
            and reads["outcomes"] == [] and "inventory_queries_json" not in fields
            and "supplement_reads_json" not in fields)
    arrivals = evidence(fields, "arrival_reservation_json")
    check_arrival_fields(arrivals)
    require(set(discovery) == {"schema", "measured"} and discovery["schema"] == "kn.process_discovery.v1"
            and discovery["measured"] is False and arrivals["entered"] is None
            and not any(arrivals[k] for k in ("batch", "source_epoch", "reserved", "attempted", "paired", "succeeded")))
    for key in ("candidate_batch_json", "candidate_outcomes_json"):
        row = evidence(fields, key)
        require(row["status"] == "not_run" and count(row["batch"]) and not row["batch"])


def cpu_cursor_matches(scheduler):
    """Compare the local section cursor with final, idle worker accounting."""
    cursor = scheduler["cpu_next_section"]
    require(decimal_count(cursor) and int(cursor) < 12)
    groups = [row for row in scheduler["groups"] if row["group"] == "kernel_pages"]
    phases = [row for row in scheduler["phases"] if row["phase"] == "cpu_integrity"]
    require(len(groups) == len(phases) == 1)
    group, phase = groups[0], phases[0]
    require(type(group["cycle_active"]) is bool and decimal_count(phase["attempts"]))
    outcomes = (("returned", "service"), ("cancelled", "cancelled_service"),
                ("continued", "continued_service"), ("faults", "failed_service"))
    attempts = 0
    for key, histogram in outcomes:
        require(decimal_count(phase[key]))
        if phase[histogram]["samples"] != phase[key]:
            return False
        attempts += int(phase[key])
    if attempts != int(phase["attempts"]):
        return False
    pending = group["cycle_active"] and group["next_phase"] == "cpu_integrity"
    require(all(decimal_count(group[k]) for k in ("started_cycles", "returned_cycles", "faulted_cycles")))
    started = int(group["started_cycles"])
    if (started != int(group["returned_cycles"]) + int(group["faulted_cycles"]) + group["cycle_active"]
            or started != int(phase["returned"]) + int(phase["faults"]) + pending):
        return False
    if not pending:
        return cursor == "0"
    # The CPU callback opens the group. A cancellation may precede
    # section zero or interrupt the first callback after some progress.
    if (group["remaining_phases"] != "2" or not decimal_count(group["pending_since_ms"])
            or not decimal_count(phase["last_attempt_ms"])
            or int(group["pending_since_ms"]) > int(phase["last_attempt_ms"])):
        return False
    return phase["cancelled"] != "0" or (cursor != "0" and phase["continued"] != "0")


def service_histogram_matches(distribution, samples):
    empty = Latency().report()
    if (distribution["samples"] != samples or set(distribution) != set(empty)
            or not all(map(decimal_count, distribution.values()))):
        return False
    if samples == "0":
        return distribution == empty
    maximum = int(distribution["max_ms"])
    upper = int(distribution["p95_upper_ms"])
    return (upper == (1 << upper.bit_length()) - 1 and upper.bit_length() <= maximum.bit_length()
            and (int(samples) >= 20 or upper.bit_length() == maximum.bit_length()))


def callback_cursor_matches(scheduler, windows, cutoff):
    """Reconcile the callback position with the idle mapper cycle and phase outcomes."""
    order = ("mapper_remnants", "pool_images", "unbacked_drivers", "module_inventory",
             "image_integrity", "driver_tamper", "hook_callbacks", "callback_lifecycle",
             "platform_evidence", "hook_input", "graphics_dispatch", "graphics_references")
    groups = [row for row in scheduler["groups"] if row["group"] == "mapper"]
    phases = [row for row in scheduler["phases"] if row["phase"] == "hook_callbacks"]
    cursor = scheduler["callback_next_section"]
    require(decimal_count(cursor) and int(cursor) < 8 and len(groups) == len(phases) == 1)
    group, phase = groups[0], phases[0]
    active, next_phase = group["cycle_active"], group["next_phase"]
    require(type(active) is bool and next_phase in order)
    position = order.index(next_phase)
    hook = order.index("hook_callbacks")
    require(all(decimal_count(group[k]) for k in ("started_cycles", "returned_cycles", "faulted_cycles")))
    closed = int(group["returned_cycles"]) + int(group["faulted_cycles"])
    if (int(group["started_cycles"]) != closed + active or (not active and position != 0)
            or group["remaining_phases"] != str(len(order) - position)):
        return False
    require(decimal_count(phase["attempts"]))
    attempts = int(phase["attempts"])
    outcomes = (("returned", "service"), ("cancelled", "cancelled_service"),
                ("continued", "continued_service"), ("faults", "failed_service"))
    for key, histogram in outcomes:
        require(decimal_count(phase[key]))
        if not service_histogram_matches(phase[histogram], phase[key]):
            return False
    completed = int(phase["returned"]) + int(phase["faults"])
    if (completed != closed + (position > hook)
            or int(phase["continued"]) > completed * 7 + int(cursor)
            or attempts != completed + int(phase["cancelled"]) + int(phase["continued"])):
        return False
    last, returned = phase["last_attempt_ms"], phase["last_return_ms"]
    if not (decimal_count(last) if attempts else last is None):
        return False
    if not (decimal_count(returned) if phase["returned"] != "0" else returned is None):
        return False
    if returned is not None:
        end, start = int(returned), int(last)
        if end > cutoff or (scheduler["last_was_hidden"] and end > windows[-2]):
            return False
        if end > start or attempts == int(phase["returned"]):
            elapsed = end - start
            maximum = int(phase["service"]["max_ms"])
            if (elapsed < 0 or elapsed > maximum or (phase["returned"] == "1" and elapsed != maximum)
                    or any(end > windows[i + 1] and start < windows[i + 2] for i in range(0, len(windows), 3))):
                return False
    if position != hook:
        return cursor == "0"
    # The preceding phase can leave the mapper at the first callback
    # without entering it. Only a nonzero ordinal requires a resumed pass.
    due = group["pending_since_ms"]
    if not decimal_count(due):
        return False
    if cursor == "0":
        return (phase["cancelled"] != "0" or last is None or int(last) < int(due)
                or returned is not None and int(last) <= int(returned) or phase["faults"] != "0")
    # Stop can arrive during analysis between two sections on the
    # very first dispatch, before any continuation was requested.
    return ((phase["continued"] != "0" or phase["cancelled"] != "0") and int(last) >= int(due)
            and (returned is None or int(returned) <= int(last)))


def driver_pass_cost(scheduler, windows, cutoff):
    """Reconcile the last driver callback with its phase and every measured scan."""
    phases = [p for p in scheduler["phases"] if p["phase"] == "unbacked_drivers"]
    require(len(phases) == 1)
    phase = phases[0]
    detail = scheduler["last_driver_pass"]
    empty = Latency().report()
    require(decimal_count(phase["attempts"]) and phase["continued"] == "0" and phase["continued_service"] == empty)
    outcomes = {"returned": ("returned", "service"), "cancelled": ("cancelled", "cancelled_service"),
                "faulted": ("faults", "failed_service")}
    attempts = 0
    for key, timing in outcomes.values():
        distribution = phase[timing]
        require(decimal_count(phase[key]) and service_histogram_matches(distribution, phase[key]))
        attempts += int(phase[key])
    require(str(attempts) == phase["attempts"])
    if not attempts:
        require(detail is None and phase["last_attempt_ms"] is None and phase["last_return_ms"] is None)
        return None
    require(type(detail) is dict and set(detail) ==
            {"attempt", "dispatch_ms", "end_ms", "outcome", "calls", "outside_calls_ms"})
    require(detail["attempt"] == phase["attempts"] and detail["outcome"] in outcomes
            and all(decimal_count(detail[k]) for k in ("dispatch_ms", "end_ms", "outside_calls_ms")))
    key, timing = outcomes[detail["outcome"]]
    first, end = int(detail["dispatch_ms"]), int(detail["end_ms"])
    require(phase["last_attempt_ms"] == str(first) and first <= end <= cutoff
            and (not scheduler["last_was_hidden"] or end <= windows[-2]))
    for peer in scheduler["phases"]:
        if peer["attempts"] != "0":
            require(not first < int(peer["last_attempt_ms"]) < end)
    # Serial callbacks cannot straddle a scan, even a zero-duration one.
    wait_scan, due, dispatch = None, 0, 0
    for index in range(0, len(windows), 3):
        ready, start, returned = windows[index:index + 3]
        require(end <= start or first >= returned)
        if max(first, ready) < min(end, start):
            require(wait_scan is None)
            wait_scan, due, dispatch = 1 + index // 3, ready, start
    if key == "returned":
        require(phase["last_return_ms"] == str(end))
    elif phase["returned"] == "0":
        require(phase["last_return_ms"] is None)
    else:
        require(decimal_count(phase["last_return_ms"]) and int(phase["last_return_ms"]) <= first)
    require(int(phase[key]) > 0 and end - first <= int(phase[timing]["max_ms"]))
    if phase[key] == "1":
        sample = Latency()
        sample.add(end - first)
        require(phase[timing] == sample.report())

    def overlap(begin, finish):
        return max(0, min(finish, dispatch) - max(begin, due))

    names = ("modules", "directory", "backrefs", "type_list")
    calls = detail["calls"]
    require(type(calls) is list and len(calls) <= len(names))
    previous, outside = first, end - first
    costs = {}
    for i, call in enumerate(calls):
        require(type(call) is dict and set(call) - {"metadata_state"} == {"call", "begin_ms", "end_ms", "result"}
                and call["call"] == names[i] and decimal_count(call["begin_ms"]) and decimal_count(call["end_ms"])
                and call["result"] in ("returned_true", "returned_false", "fault"))
        begin, finish = int(call["begin_ms"]), int(call["end_ms"])
        require(previous <= begin <= finish <= end)
        if call["result"] == "fault":
            require(key == "faults" and i + 1 == len(calls))
        if i < 2 and call["result"] == "returned_false":
            require(i + 1 == len(calls))
        previous = finish
        outside -= finish - begin
        costs[names[i]] = dict(elapsed_ms=finish - begin, queue_overlap_ms=overlap(begin, finish), result=call["result"])
        reported = "metadata_state" in call
        if i == 3 and call["result"] != "fault":
            require(reported == ("metadata_state" in calls[2]))
        if reported:
            state = call["metadata_state"]
            require(i >= 2 and state in ("retained", "sequence", "generation", "previous_failure", "window",
                                         "clock", "changed", "unavailable", "invalid") and call["result"] != "fault")
            if i == 3:
                if calls[2]["metadata_state"] == "retained":
                    require(state != "sequence")
                else:
                    require(state in ("sequence", "generation", "unavailable"))
            if state == "retained":
                # The inventory checks are inside these two call intervals.
                # Their exact timestamps cannot be inferred from the edges.
                require(begin - int(calls[1]["end_ms"]) < 10000)
            if state == "unavailable":
                require(call["result"] == "returned_false")
            if state == "window":
                require(finish - int(calls[1]["begin_ms"]) >= 10000)
            costs[names[i]]["metadata_state"] = state
    # A successful refresh must enter the directory. A successful
    # directory must enter the back-reference pass, even if truncated.
    if key == "returned" and 0 < len(calls) < 3:
        require(calls[-1]["result"] == "returned_false")
    require(int(detail["outside_calls_ms"]) == outside)
    return dict(attempt=attempts, outcome=detail["outcome"], elapsed_ms=end - first,
                outside_calls_ms=outside, wait_scan=wait_scan, queue_overlap_ms=overlap(first, end), calls=costs)


class ScanPhases:
    """Relate closed phase intervals to the same serial process schedule."""

    outcomes = (("returned", "service"), ("continued", "continued_service"),
                ("cancelled", "cancelled_service"), ("faults", "failed_service"))

    def __init__(self):
        self.budgets = array("Q")
        self.tick = self.previous = self.first = None
        self.closed_cursor = None
        self.last_dispatch = self.last_end = None
        self.missing = False

    def add(self, budget):
        require(self.tick is None or int(budget["dispatched_ms"]) >= self.tick)
        self.last_dispatch, self.last_end = budget["dispatched_ms"], int(budget["ended_ms"])
        stop = budget["stopped"]
        self.budgets.extend((budget["preparation_ms"], budget["execution_ms"], budget["total_calls"],
                             STOP_REASONS.index(stop) + 1 if stop else 0))

    def snapshot(self, fields, scheduler):
        if scheduler is None or "interval_end_ms" not in fields:
            self.missing = True
            return
        require(decimal_count(fields["interval_end_ms"]) and scheduler["schema"] == "kn.discovery_scheduling.v1"
                and scheduler["clock_domain"] == "GetTickCount64_ms" and scheduler["invalid_clocks"] == "0")
        tick = int(fields["interval_end_ms"])
        require(self.tick is None or tick >= self.tick)
        hidden = [r for r in scheduler["phases"] if r["phase"] == "hidden_processes"]
        if scheduler["active_phase"] == "hidden_processes":
            self.missing = True
            return
        require(len(hidden) == 1 and hidden[0]["attempts"] == str(len(self.budgets) // 4)
                and hidden[0]["last_attempt_ms"] == self.last_dispatch
                and (self.last_end is None or self.last_end <= tick))
        rows = [r for r in scheduler["phases"] if r["phase"] == "hook_callbacks"]
        if not rows:
            self.missing = True
            return
        require(len(rows) == 1)
        phase = rows[0]
        active = scheduler["active_phase"] == "hook_callbacks"
        require(all(decimal_count(phase[k]) for k in ("attempts", "overruns")))
        n, overruns = int(phase["attempts"]), int(phase["overruns"])
        names = []
        completed = 0
        for key, timing in self.outcomes:
            require(decimal_count(phase[key]) and service_histogram_matches(phase[timing], phase[key]))
            completed += int(phase[key])
            if phase[key] != "0":
                names.append((key, timing))
        require(n == completed + active and overruns <= completed
                and service_histogram_matches(phase["attempt_gap"], str(max(0, n - 1))))
        last, returned = phase["last_attempt_ms"], phase["last_return_ms"]
        require((decimal_count(last) and int(last) <= tick) if n else last is None)
        require((decimal_count(returned) and int(returned) <= tick) if phase["returned"] != "0" else returned is None)
        if active:
            require(scheduler["active_service_ms"] == str(tick - int(last)))
        if self.previous:
            old = self.previous
            old_n = int(old["attempts"])
            new_completions = completed - sum(int(old[k]) for k, _ in self.outcomes)
            require(n >= old_n and 0 <= overruns - int(old["overruns"]) <= new_completions)
            if n == old_n:
                require(last == old["last_attempt_ms"] and phase["attempt_gap"] == old["attempt_gap"])
                if self.closed_cursor is not None:
                    require(scheduler.get("callback_next_section") == self.closed_cursor)
            else:
                require(int(last) >= self.tick)
                if old_n:
                    maximum = int(phase["attempt_gap"]["max_ms"])
                    span = int(last) - int(old["last_attempt_ms"])
                    old_max = int(old["attempt_gap"]["max_ms"])
                    require(old_max <= maximum <= max(old_max, span) and span <= (n - old_n) * maximum)
            for key, timing in self.outcomes:
                require(int(phase[key]) >= int(old[key])
                        and int(phase[timing]["max_ms"]) >= int(old[timing]["max_ms"]))
                if phase[key] == old[key]:
                    require(phase[timing] == old[timing])
            if phase["returned"] == old["returned"]:
                require(returned == old["last_return_ms"])
            else:
                require(int(returned) >= self.tick)
        cursor = scheduler.get("callback_next_section")
        if "callback_next_section" in scheduler:
            require(decimal_count(cursor) and int(cursor) < 8 and (n or cursor == "0"))
        self.closed_cursor = None if active else cursor
        if n == 1 and not active:
            key, timing = names[0]
            begin, duration = int(last), int(phase[timing]["max_ms"])
            end = begin + duration
            require(end <= tick and (duration <= 250 or overruns == 1)
                    and (key != "returned" or returned == str(end)))
            if not self.first and self.tick is not None:
                require(end >= self.tick)
            if key == "continued":
                require(cursor is not None and cursor != "0")
            if key == "returned":
                require(cursor in (None, "0"))
            for peer in scheduler["phases"]:
                if peer["attempts"] != "0":
                    require(decimal_count(peer["last_attempt_ms"])
                            and not begin < int(peer["last_attempt_ms"]) < end)
            if self.first:
                require(self.first == (begin, end, key))
            self.first = begin, end, key
        self.tick, self.previous = tick, phase

    def interval(self, windows, begin, end, outcome):
        result = dict(elapsed_ms=end - begin, outcome=outcome, wait_scan=None, queue_overlap_ms=0, scan=None)
        for i in range(0, len(windows), 3):
            due, dispatch, returned = windows[i:i + 3]
            require(end <= dispatch or begin >= returned)
            overlap = min(end, dispatch) - max(begin, due)
            if overlap <= 0:
                continue
            require(result["wait_scan"] is None)
            j = 4 * (i // 3)
            prep, execution, calls, reason = self.budgets[j:j + 4]
            wait = dispatch - due
            before, after = max(0, begin - due), dispatch - end
            require(wait == before + overlap + after)
            result.update(wait_scan=1 + i // 3, queue_overlap_ms=overlap,
                          scan=dict(queue_ms=wait, queue_before_ms=before, queue_after_ms=after,
                                    preparation_ms=prep, execution_ms=execution, age_ms=wait + prep + execution,
                                    calls=calls, stopped=STOP_REASONS[reason - 1] if reason else ""))
        return result

    def finish(self, schedule, result, cutoff):
        proof = dict(matched=False, passed=False, first_callback=None, last_driver_pass=None)
        if not result["matched"]:
            return proof
        windows = schedule.windows
        require(len(self.budgets) == 4 * result["timed_scans"])
        cost = result.get("last_driver_pass")
        if cost:
            detail = schedule.final["last_driver_pass"]
            start, finish = int(detail["dispatch_ms"]), int(detail["end_ms"])
            driver = self.interval(windows, start, finish, detail["outcome"])
            require(all(driver[k] == cost[k] for k in ("elapsed_ms", "wait_scan", "queue_overlap_ms")))
            proof["last_driver_pass"] = driver
        if self.first and not self.missing:
            begin, end, key = self.first
            require(end <= cutoff)
            if cost:
                require(finish <= begin or (cost["attempt"] > 1 and start >= end))
            proof["first_callback"] = self.interval(windows, begin, end, key)
        proof["matched"] = proof["first_callback"] is not None and proof["last_driver_pass"] is not None
        proof["passed"] = proof["matched"] and result["passed"]
        return proof


class ScanSchedule:
    """Compare serial scan budgets with the final one-phase discovery group."""

    def __init__(self, period, require_phases=False):
        require(count(period) and 1000 <= period < 1 << 32)
        self.period = period
        self.phases = ScanPhases() if require_phases else None
        self.wait = Latency()
        self.service = Latency()
        self.cycle = Latency()
        self.gap = Latency()
        # Only three ticks per completed scan. The driver record comes at drain.
        self.windows = array("Q")
        self.last = self.final = None
        self.broken = False
        self.overruns = self.after_end = self.between = 0
        self.deadlines = dict(by_dispatch=0, during_preparation=0, after_start_without_calls=0,
                              after_start_with_calls=0)

    def complete(self, returned):
        due, dispatch, end = self.last
        if returned < end:
            self.broken = True
            return
        self.service.add(returned - dispatch)
        self.cycle.add(returned - due)
        self.windows.extend((due, dispatch, returned))
        self.overruns += int(returned - dispatch > 250)
        self.after_end = max(self.after_end, returned - end)

    def add(self, budget, fields, reads):
        # A directly invoked scan can also carry due and dispatch ticks.
        # The group and phase totals below are independent of that flag.
        if "scheduled" in budget:
            require(type(budget["scheduled"]) is bool)
        if not budget.get("scheduled") or not budget["clock_valid"]:
            self.broken = True
            return
        if self.phases:
            self.phases.add(budget)
        due, dispatch, start, end = (int(budget[k]) for k in ("due_ms", "dispatched_ms", "started_ms", "ended_ms"))
        require(budget["max_age_ms"] == SCAN_MAX_AGE_MS and budget["stopped"] != "clock_conflict")
        require(all(group["calls"] or not group["bytes"] for group in budget["groups"]))
        if budget["stopped"]:
            required = ("candidate_batch_json", "candidate_outcomes_json", "arrival_reservation_json", "discovery_json")
            if not all(key in fields for key in required):
                # Preserve the denominator of timed budgets even without proof of work.
                self.broken = True
            else:
                discovery = evidence(fields, "discovery_json")
                if start - due >= SCAN_MAX_AGE_MS or discovery["measured"] is False:
                    check_unstarted_scan(fields, reads, budget, discovery)
        if budget["stopped"] == "deadline":
            require(end - due >= SCAN_MAX_AGE_MS)
            if dispatch - due >= SCAN_MAX_AGE_MS:
                self.deadlines["by_dispatch"] += 1
            elif start - due >= SCAN_MAX_AGE_MS:
                self.deadlines["during_preparation"] += 1
            elif budget["total_calls"]:
                self.deadlines["after_start_with_calls"] += 1
            else:
                self.deadlines["after_start_without_calls"] += 1
        if self.last is not None:
            self.complete(due - self.period)
            if not self.broken:
                self.gap.add(dispatch - self.last[1])
                self.between = max(self.between, start - self.last[2])
        self.wait.add(dispatch - due)
        self.last = due, dispatch, end

    def finish(self, receipt):
        result = dict(period_ms=self.period, timed_scans=self.wait.samples, attempts=None, matched=False, passed=False,
                      max_queue_ms=None, max_dispatch_gap_ms=None, max_between_scans_ms=None,
                      max_end_to_return_ms=None, last_end_to_cutoff_ms=None, overdue_at_cutoff_ms=None,
                      deadlines=None)
        scheduler = self.final
        if scheduler is None:
            return result
        current = scheduler["policy"] == "persistent_group_and_phase_rotation.v2"
        require(scheduler["schema"] == "kn.discovery_scheduling.v1"
                and (current or scheduler["policy"] == "persistent_group_and_phase_rotation.v1")
                and (type(scheduler.get("last_was_hidden")) is bool if current else "last_was_hidden" not in scheduler)
                and (current or "cpu_next_section" not in scheduler)
                and (current or "callback_next_section" not in scheduler)
                and (current or "last_driver_pass" not in scheduler)
                and scheduler["clock_domain"] == "GetTickCount64_ms"
                and scheduler["debt_scope"] == "scheduled_discovery_cycle_due"
                and scheduler["turn_budget_ms"] == "250" and scheduler["shutdown_drain_included"] is False
                and scheduler["target_success_reported"] is False and scheduler["hard_deadline_enforced"] is False
                and scheduler["individual_scanner_preemption"] is False
                and scheduler["interleaved_analysis_in_turn_service"] is True)
        groups = [item for item in scheduler["groups"] if item["group"] == "hidden"]
        phases = [item for item in scheduler["phases"] if item["phase"] == "hidden_processes"]
        require(len(groups) == len(phases) == 1)
        group, phase = groups[0], phases[0]
        require(decimal_count(scheduler["turns"]) and decimal_count(scheduler["overrunning_turns"])
                and decimal_count(group["budget_deferrals"]) and decimal_count(phase["attempts"])
                and decimal_count(phase["overruns"])
                and int(phase["overruns"]) <= int(phase["attempts"]))
        result["attempts"] = int(phase["attempts"])
        n = self.wait.samples
        recording = receipt["recording"]
        if self.broken or not recording["matched"] or n < 2 or n != recording["operations"]:
            return result
        # A one-phase group cannot both finish and be deferred in one turn.
        turns = int(scheduler["turns"])
        if (n + int(group["budget_deferrals"]) > turns or
                not int(phase["overruns"]) <= int(scheduler["overrunning_turns"]) <= turns):
            return result
        if not (scheduler["invalid_clocks"] == "0" and scheduler["active_phase"] is None
                and scheduler["active_service_ms"] is None and group["binding_enabled"] is True
                and group["initialized"] is True and group["cycle_active"] is False
                and group["next_phase"] == "hidden_processes" and group["remaining_phases"] == "1"
                and group["request_due_ms"] is None
                and all(group[k] == "0" for k in ("requests", "coalesced_requests", "consumed_request_batches",
                                                   "faulted_cycles", "cycles_without_valid_clock"))
                and all(phase[k] == "0" for k in ("faults", "cancelled", "continued"))
                and group["started_cycles"] == group["returned_cycles"] == phase["attempts"] == phase["returned"] == str(n)):
            return result
        require(decimal_count(phase["last_return_ms"]) and decimal_count(group["periodic_due_ms"]))
        returned, next_due = int(phase["last_return_ms"]), int(group["periodic_due_ms"])
        cutoff = receipt["gaps"]["cutoff_ms"]
        if current:
            if "cpu_next_section" in scheduler and not cpu_cursor_matches(scheduler):
                return result
            # A peer can start on either boundary, but never inside the
            # final candidate callback. Equal ticks alone cannot order calls.
            latest_peer = -1
            for peer in scheduler["phases"]:
                if peer is phase:
                    continue
                require(decimal_count(peer["attempts"]))
                if peer["attempts"] == "0":
                    require(peer["last_attempt_ms"] is None)
                else:
                    require(decimal_count(peer["last_attempt_ms"]))
                    at = int(peer["last_attempt_ms"])
                    if at > cutoff or self.last[1] < at < returned:
                        return result
                    latest_peer = max(latest_peer, at)
            if scheduler["last_was_hidden"] and latest_peer > self.last[1]:
                return result
            if not scheduler["last_was_hidden"] and latest_peer < returned:
                return result
        # The drain observes pending work at or after the candidate cutoff.
        # A later observation can include additional shutdown delay.
        pending, age = group["pending_since_ms"], group["pending_age_ms"]
        if pending is None:
            if age is not None or cutoff >= next_due:
                return result
        elif (pending != str(next_due) or not decimal_count(age) or
              not cutoff <= next_due + int(age) < 1 << 64):
            return result
        self.complete(returned)
        empty = Latency().report()
        if (self.broken or returned > cutoff or next_due != returned + self.period
                or phase["last_attempt_ms"] != str(self.last[1]) or int(phase["overruns"]) < self.overruns
                or phase["attempt_gap"] != self.gap.report() or group["due_to_first_dispatch"] != self.wait.report()
                or phase["service"] != self.service.report() or group["cycle_service"] != self.service.report()
                or group["due_to_returned_cycle"] != self.cycle.report()
                or any(group[k] != empty for k in ("failed_cycle_service", "due_to_faulted_cycle"))
                or any(phase[k] != empty for k in ("failed_service", "cancelled_service", "continued_service"))):
            return result
        # The last process return is only available from the drain.
        # Both phase checks need that final window in the time series.
        if "callback_next_section" in scheduler:
            if not callback_cursor_matches(scheduler, self.windows, cutoff):
                return result
        elif any(row.get("continued", "0") != "0" for row in scheduler["phases"]
                 if row["phase"] == "hook_callbacks"):
            return result
        if "last_driver_pass" in scheduler:
            result["last_driver_pass"] = driver_pass_cost(scheduler, self.windows, cutoff)
        result.update(matched=True, passed=recording["passed"], deadlines=self.deadlines.copy(),
                      max_queue_ms=self.wait.maximum,
                      max_dispatch_gap_ms=self.gap.maximum, max_between_scans_ms=self.between,
                      max_end_to_return_ms=self.after_end, last_end_to_cutoff_ms=cutoff - self.last[2],
                      overdue_at_cutoff_ms=max(0, cutoff - next_due))
        return result


class RecordingCheck:
    """Check a single closed native recording across all supplied files."""

    def __init__(self, period=None, require_phases=False, require_cid=False):
        self.schedule = ScanSchedule(period, require_phases) if period is not None else None
        self.cid = None
        if require_cid:
            api = runpy.run_path(str(Path(__file__).with_name("process_cid_coverage.py")))
            self.cid = api["CidCoverage"]()
        self.boot = self.collector = self.epoch = None
        self.contract = None
        self.sequence = self.ordinal = 0
        self.result = dict(missing_sequences=0, missing_context=0, operations=0, supplement_rows=0,
                           missing_supplements=0, supplement_refused=0, connection_changes=0, final_drain=False)

    def add(self, row):
        r = self.result
        require(self.sequence < row["seq"])
        r["missing_sequences"] += row["seq"] - self.sequence - 1
        self.sequence = row["seq"]
        kind = row["kind"]
        if kind not in ("coverage.process_reads", "coverage.process_session_end", "coverage.process_candidates",
                        "coverage.process_hints", "coverage.pipeline"):
            return
        fields = row["evidence"]
        require(type(fields) is dict)
        # session_id describes an observed process. Aggregate rows have no
        # process subject. This field cannot identify the recorder.
        missing = False
        for key, expected in (("observation_schema", "kmon.observation.v1"), ("session_id", "unknown"),
                              ("display_suppressed", "true")):
            if key in fields:
                require(fields[key] == expected)
            else:
                missing = True
        boot = fields.get("boot_id", "")
        if boot == "":
            missing = True
        else:
            require(hex_field(boot, 32) and boot != "0" * 32 and self.boot in (None, boot))
            self.boot = boot
        if kind == "coverage.pipeline":
            require(not r["final_drain"])
            if "final_drain" in fields:
                require(fields["final_drain"] in ("true", "false"))
                r["final_drain"] = fields["final_drain"] == "true"
                if self.schedule and (self.schedule.phases or r["final_drain"]):
                    summary = (evidence(fields, "discovery_scheduling_json")
                               if "discovery_scheduling_json" in fields else None)
                    if self.schedule.phases:
                        self.schedule.phases.snapshot(fields, summary)
                    if r["final_drain"]:
                        self.schedule.final = summary
            else:
                missing = True
        if kind in ("coverage.process_reads", "coverage.process_candidates"):
            require(not r["final_drain"])
        if kind == "coverage.process_reads":
            if "process_reads_json" in fields and "process_budget_json" in fields:
                self.operation(fields)
            else:
                missing = True
        r["missing_context"] += int(missing)

    @staticmethod
    def contract_for(series):
        space = series["address_space"]
        require(series["clock"] == "collector_steady_clock_ms" and series["consistency"] == "single_read"
                and series["payload_exported"] is False and series["receipts"] is None
                and type(series["allow_residency_changes"]) is bool and type(space) is dict
                and space["domain"] == "virtual" and type(space["legacy_assumed"]) is bool
                and all(count(space[k]) for k in ("virtual_bits", "pointer_bytes", "physical_bits"))
                and all(decimal_count(space[k]) for k in ("user_maximum", "kernel_minimum")))
        bits, physical = space["virtual_bits"], space["physical_bits"]
        require(bits in (48, 57) and space["pointer_bytes"] == 8 and (not physical or 32 <= physical <= 52)
                and (not space["legacy_assumed"] or bits == 48))
        sign = 1 << (bits - 1)
        minimum = int(space["kernel_minimum"])
        require(int(space["user_maximum"]) < sign and (not minimum or minimum >= (1 << 64) - sign))
        return series["allow_residency_changes"], space

    def operation(self, fields):
        r = self.result
        reads = evidence(fields, "process_reads_json")
        budget = evidence(fields, "process_budget_json")
        check_budget(budget)
        if self.schedule:
            self.schedule.add(budget, fields, reads)
        source = reads["source_id"]
        require(reads["schema"] == "kn.process_reads.v1" and reads["scope"] == "scalar_fields_and_pid_lookups"
                and type(source) is str)
        domain, pid, created, epoch = source.split(":", 3)
        require(domain == "native_kernel" and all(decimal_count(n) and n != "0" for n in (pid, created, epoch))
                and int(pid) < 1 << 32 and epoch == reads["connection_epoch"])
        require(self.collector in (None, (pid, created)))
        self.collector = pid, created
        contract = self.contract_for(reads)
        if self.epoch == epoch:
            require(self.contract == contract)
        self.contract = contract
        r["connection_changes"] += int(self.epoch not in (None, epoch))
        self.epoch = epoch
        op = reads["operation_id"]
        prefix = "hiddenproc:" + source + ":"
        require(type(op) is str and op.startswith(prefix) and op == budget["operation_id"])
        ordinal = op[len(prefix):]
        require(decimal_count(ordinal) and self.ordinal < int(ordinal))
        self.ordinal = int(ordinal)
        inventory = None
        if "inventory_queries_json" in fields:
            inventory = evidence(fields, "inventory_queries_json")
            require(inventory["operation_id"] == op and inventory["consistency"] == "live_non_atomic"
                    and inventory["clock"] == "collector_steady_clock_ms")
        r["operations"] += 1
        charged = budget["groups"][2]
        if self.cid:
            batch = evidence(fields, "candidate_batch_json")["batch"]
            require(count(batch))
            if inventory is None:
                require(evidence(fields, "discovery_json")["measured"] is False)
        if "supplement_reads_json" not in fields:
            r["missing_supplements"] += int(bool(charged["calls"] or charged["bytes"]))
            if self.cid:
                self.cid.add(inventory, None, budget, batch)
            return
        extra = evidence(fields, "supplement_reads_json")
        require(extra["schema"] == "kn.process_supplement_reads.v1" and extra["scope"] == "handle_owners_and_cid"
                and self.contract_for(extra) == contract and count(extra["charged_bytes"]) and count(extra["refused"])
                and count(extra["charged_calls"]) and count(extra["invoked"]) and extra["invoked"] == extra["charged_calls"]
                and (extra["charged_calls"], extra["charged_bytes"]) == (charged["calls"], charged["bytes"])
                and all(extra[k] == reads[k] for k in ("operation_id", "source_id", "connection_epoch")))
        r["supplement_refused"] += extra["refused"]
        r["supplement_rows"] += 1
        if self.cid:
            self.cid.add(inventory, extra, budget, batch)

    def finish(self, batches):
        r = self.result
        r["matched"] = (r["final_drain"] and not r["missing_context"] and not r["missing_sequences"]
                        and not r["connection_changes"] and not r["missing_supplements"] and r["operations"] > 0
                        and r["operations"] == batches["batch_rows"] + batches["not_run"]
                        and not batches["missing_evidence"] and not batches["missing_batches"] and not batches["epoch_changes"])
        r["passed"] = r["matched"] and not r["supplement_refused"] and batches["outcomes"]["passed"]
        return r


def read_session(stream, size, limit=None, require_initial_revisit=False, require_batches=False, require_outcomes=False,
                 recording_sha256=None):
    return read_parts([(stream, size, recording_sha256)], limit, require_initial_revisit, require_batches,
                      require_outcomes)


def rotation_boundary(previous, trigger, sequence):
    require(count(previous) and 0 < previous <= ROTATION_BYTES and count(trigger)
            and 0 < trigger <= 8 << 20 and count(sequence) and sequence > 0)
    remaining = ROTATION_BYTES - previous
    return dict(previous_bytes=previous, remaining_bytes=remaining, first_row_bytes=trigger,
                first_seq=sequence, matched=0 < remaining <= trigger)


def recording_rows(parts, digest, rotations, boundaries=None):
    # A rotation occurs between records. Never join two partial lines or
    # accept another BOM after the start of a recording.
    line = 0
    for stream, size, expected in parts:
        part = hashlib.sha256() if len(parts) > 1 else digest
        offset = rows = 0
        first = last = None
        while raw := stream.readline((8 << 20) + 1):
            offset += len(raw)
            require(offset <= size and len(raw) <= 8 << 20 and raw.endswith(b"\n"))
            digest.update(raw)
            if part is not digest:
                part.update(raw)
            row = decode(raw.decode("utf-8-sig" if line == 0 else "utf-8"))
            require(type(row) is dict and type(row["kind"]) is str and count(row["seq"]) and row["seq"] > 0)
            last = row["seq"]
            if rows == 0:
                first = last
                if boundaries is not None and rotations:
                    boundaries.append(rotation_boundary(rotations[-1]["bytes"], len(raw), first))
            line += 1
            rows += 1
            yield line, row
        require(offset == size and rows > 0)
        if expected is not None:
            require(part.hexdigest() == expected)
        if len(parts) > 1:
            rotations.append(dict(rotation_sha256=expected, bytes=size, rows=rows, first_seq=first, last_seq=last))


def read_parts(parts, limit, require_initial_revisit, require_batches, require_outcomes, period=None,
               require_default_rotation=False, *, observe_row=None, require_scan_phases=False, require_cid=False,
               require_image_progress=False, require_image_publication=False):
    require(1 <= len(parts) <= ROTATION_COUNT)
    require(not require_default_rotation or len(parts) > 1)
    maximum = ROTATION_BYTES if len(parts) > 1 else 256 << 20
    for _, size, expected in parts:
        require(count(size) and 0 < size <= maximum)
        if len(parts) > 1 or expected is not None:
            require(hex_field(expected, 64))
    receipt = None
    require(period is None or parts[0][2] is not None)
    require(period is not None or not require_scan_phases)
    require(not (require_cid or require_image_progress or require_image_publication) or parts[0][2] is not None)
    checks = {}
    if require_image_progress:
        api = runpy.run_path(str(Path(__file__).with_name("kmon_image_progress.py")))
        checks["image_progress"] = api["ImageProgress"](evidence)
    if require_image_publication:
        api = runpy.run_path(str(Path(__file__).with_name("kmon_image_publication.py")))
        checks["image_publication"] = api["ImagePublication"](evidence)
    recording = RecordingCheck(period, require_scan_phases, require_cid) if parts[0][2] is not None else None
    if recording:
        require_outcomes = True
    batches = BatchCheck(require_outcomes) if require_batches or require_outcomes else None
    digest = hashlib.sha256()
    rotations = []
    boundaries = [] if require_default_rotation else None
    for line, row in recording_rows(parts, digest, rotations, boundaries):
        if recording:
            require(receipt is None)
            recording.add(row)
            for check in checks.values():
                check.add(row)
        if batches and row["kind"] == "coverage.process_reads":
            require(receipt is None)
            batches.add(row)
        if observe_row is not None:
            observe_row(row)
        if row["kind"] != "coverage.process_session_end":
            continue
        fields = row["evidence"]
        require(receipt is None and type(fields) is dict and type(fields["session_end_json"]) is str
                and type(fields["candidate_gaps_json"]) is str)
        receipt = analyze(decode(fields["session_end_json"]), decode(fields["candidate_gaps_json"]), limit)
        if "candidate_revisits_json" in fields:
            require(type(fields["candidate_revisits_json"]) is str)
            visits = decode(fields["candidate_revisits_json"])
            receipt["initial_revisit"] = check_revisits(receipt, visits)
            receipt["revisits"] = visits
        elif require_initial_revisit:
            receipt["initial_revisit"] = dict(status="missing", retained=None, waiting_for_first=None,
                                              observed_once=None, revisited=None, passed=False)
        require(receipt["end"]["batch"] or any(receipt["gaps"][k] for k in ("no_device", "no_inventory", "failed")))
        receipt.update(line=line, sequence=row["seq"])
    require(receipt is not None)
    if batches:
        receipt["batches"] = batches.finish(receipt)
    receipt["receipt_sha256"] = digest.hexdigest()
    if recording:
        receipt["recording"] = recording.finish(receipt["batches"])
        for key, check in checks.items():
            receipt[key] = check.finish(receipt["recording"])
        if recording.cid:
            receipt["cid"] = recording.cid.finish(receipt["batches"], receipt["recording"])
        if rotations:
            receipt["recording"]["rotations"] = rotations
        if boundaries is not None:
            require(len(boundaries) == len(parts) - 1)
            matched = all(row["matched"] for row in boundaries) and parts[-1][1] < ROTATION_BYTES
            receipt["default_rotation"] = dict(limit_bytes=ROTATION_BYTES, boundaries=boundaries,
                                               last_bytes=parts[-1][1], matched=matched,
                                               passed=matched and receipt["recording"]["matched"])
        if recording.schedule:
            receipt["scan_schedule"] = recording.schedule.finish(receipt)
            if recording.schedule.phases:
                receipt["scan_phases"] = recording.schedule.phases.finish(
                    recording.schedule, receipt["scan_schedule"], receipt["end"]["cutoff_ms"])
    return receipt


def live_log(path, limit=None, require_initial_revisit=False, require_batches=False, require_outcomes=False,
             recording_sha256=None, *, next_logs=(), period=None, require_default_rotation=False,
             require_scan_phases=False, require_cid=False, require_image_progress=False,
             require_image_publication=False):
    def version(stat):
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns

    require(len(next_logs) < ROTATION_COUNT)
    with ExitStack() as stack:
        sources = []
        parts = []
        identities = set()
        for file, expected in [(path, recording_sha256), *next_logs]:
            require(file.is_file())
            stream = stack.enter_context(file.open("rb"))
            before = version(os.fstat(stream.fileno()))
            require(before[:2] not in identities and before == version(file.stat()))
            identities.add(before[:2])
            sources.append((file, stream, before))
            parts.append((stream, before[2], expected))
        receipt = read_parts(parts, limit, require_initial_revisit, require_batches, require_outcomes, period,
                             require_default_rotation, require_scan_phases=require_scan_phases, require_cid=require_cid,
                             require_image_progress=require_image_progress,
                             require_image_publication=require_image_publication)
        for file, stream, before in sources:
            require(before == version(os.fstat(stream.fileno())) == version(file.stat()))
        return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-log", type=Path, required=True, help="private KMON JSONL with one candidate session end")
    parser.add_argument("--max-candidate-gap-ms", type=int, metavar="N",
                        help="require complete scheduling coverage and a maximum interval of N milliseconds")
    parser.add_argument("--require-initial-revisit", action="store_true",
                        help="require a measured session with at least one continuing initial candidate "
                             "and a successful revisit for every such candidate")
    parser.add_argument("--require-batches", action="store_true",
                        help="require a continuous, nonempty series of process read events with complete discovery "
                             "and matching candidate, time and visit totals")
    parser.add_argument("--require-outcomes", action="store_true",
                        help="also require batch evidence and a classification for every completed boundary, "
                             "with at least one such boundary")
    parser.add_argument("--require-recording", type=str.lower, metavar="SHA256",
                        help="also require outcomes and one ordered native recording with the saved file SHA-256")
    parser.add_argument("--next-log", action="append", nargs=2, metavar=("PATH", "SHA256"), default=[],
                        help="next closed rotation and its saved SHA-256, in event order after --live-log")
    parser.add_argument("--require-default-rotation", action="store_true",
                        help="check every supplied boundary against the 100 MiB KMON rotation threshold")
    parser.add_argument("--require-scan-period-ms", type=int, metavar="N",
                        help="match at least two recorded scans to discovery statistics with fixed post-return delay N")
    parser.add_argument("--require-scan-phases", action="store_true",
                        help="measure the first callback dispatch and last driver pass against process scan waits")
    parser.add_argument("--require-cid", action="store_true",
                        help="require complete CID publication and reconcile retries and reads for every scan")
    parser.add_argument("--require-image-progress", action="store_true",
                        help="reconcile the final resident image cursors and require gap-free current cycles")
    parser.add_argument("--require-image-publication", action="store_true",
                        help="match reported image files, claims, slice ordinals, manifests and journal results")
    args = parser.parse_args()
    period = args.require_scan_period_ms
    if args.require_cid and not args.require_recording:
        parser.error("--require-cid requires --require-recording")
    if args.require_image_progress and not args.require_recording:
        parser.error("--require-image-progress requires --require-recording")
    if args.require_image_publication and not args.require_recording:
        parser.error("--require-image-publication requires --require-recording")
    if args.require_scan_phases and period is None:
        parser.error("--require-scan-phases requires --require-scan-period-ms")
    if period is not None and (not args.require_recording or not 1000 <= period < 1 << 32):
        parser.error("--require-scan-period-ms needs --require-recording and 1000 to 4294967295 milliseconds")
    if args.require_recording is not None and not hex_field(args.require_recording, 64):
        parser.error("--require-recording requires a 64-digit hexadecimal file SHA-256")
    if args.next_log and (not args.require_recording or len(args.next_log) >= ROTATION_COUNT):
        parser.error("--next-log requires --require-recording and at most five files in total")
    if args.require_default_rotation and not args.next_log:
        parser.error("--require-default-rotation requires --require-recording and --next-log")
    if any(not hex_field(value.lower(), 64) for _, value in args.next_log):
        parser.error("--next-log requires a path and a 64-digit hexadecimal file SHA-256")
    if args.max_candidate_gap_ms is not None and not count(args.max_candidate_gap_ms):
        parser.error("limit must be an unsigned 64-bit integer")
    result = live_log(args.live_log, args.max_candidate_gap_ms, args.require_initial_revisit,
                      args.require_batches, args.require_outcomes, args.require_recording,
                      next_logs=[(Path(name), value.lower()) for name, value in args.next_log], period=period,
                      require_default_rotation=args.require_default_rotation,
                      require_scan_phases=args.require_scan_phases, require_cid=args.require_cid,
                      require_image_progress=args.require_image_progress,
                      require_image_publication=args.require_image_publication)
    print(json.dumps(result, separators=(",", ":")))
    missed = (("budget" in result and not result["budget"]["passed"]) or
              (args.require_default_rotation and not result["default_rotation"]["passed"]) or
              (args.require_scan_phases and not result["scan_phases"]["passed"]) or
              (args.require_cid and not result["cid"]["passed"]) or
              (args.require_image_progress and not result["image_progress"]["passed"]) or
              (args.require_image_publication and not result["image_publication"]["passed"]) or
              (period is not None and not result["scan_schedule"]["passed"]) or
              (args.require_initial_revisit and not result["initial_revisit"]["passed"]) or
              (args.require_batches and not result["batches"]["passed"]) or
              (args.require_recording and not result["recording"]["passed"]) or
              (args.require_outcomes and not result["batches"]["outcomes"]["passed"]))
    return 3 if missed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("candidate gap analysis failed", file=sys.stderr)
        sys.exit(1)
