"""Rebuild cross-view candidate intervals from controlled acquisitions and test the closed-log reader."""

import argparse
from collections import defaultdict
from copy import deepcopy
import hashlib
import io
from itertools import combinations, combinations_with_replacement, product
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


SCRIPT = Path(__file__).with_name("analyze-candidate-gaps.py")
API = runpy.run_path(str(SCRIPT))


def same(actual, expected):
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), (actual, expected)


def reject(fn):
    try:
        fn()
    except (KeyError, ValueError, TypeError):
        return
    raise AssertionError("accepted inconsistent session coverage")


def group(times):
    return dict(count=len(times), total_ms=sum(times), max_ms=max(times, default=None))


def cohort(entered, unattempted, **values):
    return dict(entered=entered, unattempted=unattempted,
                **{k: group(values.get(k, [])) for k in ("first", "revisit", "left_waiting",
                   "left_observed", "invalidated", "tail_waiting", "tail_observed")})


def returning_sample(sample, pid, i, start, before, after, comparison_end):
    record, = sample["records"]
    assert record["pid"] == pid and record["state"] == record["reason"] == "reconciled"
    assert record["suspicious"] is False and record["unverified"] is False
    assert record["spi"] is True and record["toolhelp"] is True
    assert record["resolved_hint"] is False and sample["source_count_scope"] == "record"
    assert sample["spi"] == sample["toolhelp"] == 1 and sample["resolved_hint"] == 0
    when = comparison_end + after.index(pid) + 1
    same(record["qualification_visit"], dict(
        state="first_success", before_started_ms=start + before.index(pid), after_finished_ms=when,
        prior_invalidated=False, retry_eligible=False, new_priority=False, first_wait_ms=when - start,
        previous_success_ms=None, missed_batches=None, revisit_ms=None, between_windows_ms=None, open_age_ms=None))
    # The object value repeats. Odd arrivals have a new creation time at each entry.
    created = hex(100000 + pid + (1000000 * i if pid % 2 else 0))
    obj = hex(0xffff800000000000 + pid * 4096)
    assert record["eprocess_scope"] == "qualification" and record["eprocess"] == obj
    lifetime = dict(pid=pid, eprocess=obj, create_time=created, identity_valid=True,
                    active_threads=3, exit_time="0x0", auxiliary=False, state_transition=False)
    same(record["qualification"], dict(
        attempted=True, after_attempted=True, boundary_complete=True, budget_exceeded=False,
        cancelled=False, source_changed=False, stable_lifetime=True, lookup_only=False, kernel_complete=True,
        spi_complete=True, toolhelp_complete=True, kernel=True, spi=True, toolhelp=True,
        kernel_eprocess=obj, kernel_create_time=created, kernel_has_create_time=True,
        before=lifetime, after=lifetime))


def history(case, *, healthy_tight=False, returning=False):
    size, arrivals, pressure = case["size"], case["arrivals"], case["pressure"]
    fixed = set(range(100, 100 + size - arrivals))
    rounds = case["rounds"]
    assert len(rounds) == (6 if healthy_tight else 3) * ((size + 31) // 32)
    assert not healthy_tight or pressure
    faults = pressure and not healthy_tight
    # Preserve all successful times. Use each PID's complete list and
    # its independent entry/exit bounds, not the scheduler's gap counters.
    enter, leave, attempts, times = {}, {}, set(), defaultdict(list)
    start = 5100
    finish = None
    for i, row in enumerate(rounds):
        base = 10000 + (i % 2 if returning else i) * 100
        fresh = set(range(base, base + arrivals)) if i else set()
        roster = fresh | fixed
        # Each one-batch residence is independent even if this PID and its
        # creation time return together two batches later.
        keys = {pid: (i, pid) if pid in fresh else pid for pid in roster}
        for key in keys.values():
            enter.setdefault(key, start)
        before, after = row["before"], row["after"]
        limited = pressure and i >= (1 if arrivals else 2)
        admitted = 80 if limited else 128
        assert len(before) == len(set(before)) == admitted and set(before) <= roster
        assert len(after) == len(set(after)) == (33 if pressure and not limited else admitted)
        assert set(after) <= set(before)
        attempts.update(keys[pid] for pid in before)
        bad = {100} if faults else set()
        if faults and i % 5 == 1:
            bad.update(range(105, 100 + size - arrivals, 7))
        comparison_end = start + admitted + (4839 if pressure else 10)
        finish = comparison_end + len(after)
        success = revisits = 0
        for n, pid in enumerate(after, 1):
            if pid not in bad and comparison_end + n < start + 5000:
                key = keys[pid]
                revisits += int(key in times)
                times[key].append(comparison_end + n)
                success += 1
        stats = row["sample"]["scheduling"]
        batch = row["batch"]
        completed = 32 if pressure and not limited else admitted
        expected = dict.fromkeys(API["OUTCOMES"], 0)
        expected["reconciled" if returning else "discrepancy"] = success
        expected["identity_unavailable"] = completed - success
        same(row["outcomes"], dict(schema="kn.candidate_outcomes.v1", batch=i + 1, status="measured",
                                   source_epoch=1, completed=expected))
        same(batch, dict(schema="kn.candidate_batch.v1", status="measured", batch=i + 1, source_epoch=1,
                         started_ms=start, finished_ms=finish, candidates=len(roster), batch_limit=admitted,
                         attempted=len(before), deferred=len(roster) - len(before), inventory_complete=True,
                         completed_boundaries=completed,
                         timed_successes=success, success_revisits=revisits,
                         waiting_for_first=sum(k not in times for k in keys.values()),
                         open_histories=sum(k in times for k in keys.values()) - success,
                         left_waiting=0 if i else None, left_unattempted=0 if i else None,
                         left_observed=(arrivals if i > 1 else 0) if i else None))
        same(stats["success_revisits"], revisits)
        same(stats["waiting_for_first"], sum(key not in times for key in keys.values()))
        reserved = len(fresh)
        same(stats["arrival_reservation"], dict(
            scope="candidate_arrivals", batch=i + 1, source_epoch=1, entered=reserved if i else None,
            reserved=reserved, attempted=reserved, paired=reserved, succeeded=reserved,
            single_cost=bool(pressure and arrivals and i == 1)))
        if fresh:
            assert before[-reserved:] == sorted(fresh) and set(before[:-reserved]) <= fixed
            assert fresh <= set(after) and all(keys[pid] in times for pid in fresh)
            if returning:
                returning_sample(row["sample"], base + (i // 2) % 2, i, start, before, after, comparison_end)
        same(stats["pair_budget"], dict(budget_ms=5000, read_estimate_ms=1, base_limit=128,
                                        slow_comparison_ms=4839 if limited else None))
        assert stats["batch_limit"] == admitted and stats["deferred"] == len(roster) - admitted
        assert stats["completed_boundaries"] == (32 if pressure and not limited else admitted)
        assert (stats["started_ms"], stats["finished_ms"], stats["candidates"], stats["timed_successes"]) == (
            start, finish, len(roster), success)
        start = finish + 5000
        if i + 1 < len(rounds):
            leave.update(dict.fromkeys((keys[pid] for pid in fresh), start))
    cutoff = finish + 2500
    actual = case["gaps"]
    assert (actual["started_ms"], actual["batch"], actual["cutoff_ms"]) == (5100, len(rounds), cutoff)
    assert actual["candidate_ms"] == sum(leave.get(pid, cutoff) - at for pid, at in enter.items())
    assert actual["status"] == "measured" and fixed - times.keys() == ({100} if faults else set())
    if healthy_tight or returning:
        assert min(len(times[pid]) for pid in fixed) >= 2
        assert all(len(times[pid]) == 1 for pid in enter.keys() - fixed)
    for name, pids in (("initial", fixed), ("later", enter.keys() - fixed)):
        intervals = defaultdict(list)
        repeated = dict.fromkeys(("left", "invalidated", "tail"), 0)
        revisits = repeated.copy()
        for pid in pids:
            observed = times.get(pid, [])
            if observed:
                intervals["first"].append(observed[0] - enter[pid])
                intervals["revisit"].extend(b - a for a, b in zip(observed, observed[1:]))
            ending = "left_" if pid in leave else "tail_"
            if len(observed) > 1:
                repeated[ending[:-1]] += 1
                revisits[ending[:-1]] += len(observed) - 1
            ending += "observed" if observed else "waiting"
            intervals[ending].append(leave.get(pid, cutoff) - (observed[-1] if observed else enter[pid]))
        expected = cohort(len(pids), len(pids - attempts), **intervals)
        same(actual[name], expected)
        same(case["revisits"][name], {key: dict(revisited=n, repeat_successes=revisits[key])
                                      for key, n in repeated.items()})
    if arrivals:
        assert actual["later"]["first"]["count"] == arrivals * (len(rounds) - 1)
        assert actual["later"]["unattempted"] == 0
    result = API["analyze"](case["end"], actual, (1 << 64) - 1)
    assert result["budget"]["passed"] == (not faults)
    waiting = sum(not times.get(pid) for pid in fixed)
    once = sum(len(times.get(pid, ())) == 1 for pid in fixed)
    same(API["check_revisits"](result, case["revisits"]),
         dict(status="measured", retained=len(fixed), waiting_for_first=waiting, observed_once=once,
              revisited=len(fixed) - waiting - once, passed=not waiting and not once))
    label = "tight-readable" if healthy_tight else "tight-faults" if pressure else "normal"
    if returning:
        label = "returning"
    print(size, arrivals, label, len(rounds), "batches",
          result["max_gap_ms"], "ms", sum(v["unobserved"] for v in result["cohorts"].values()), "unobserved")


def examples(rows):
    expected = dict(changed_and_departed="measured", repeated_stop="not_run", skipped_only="not_run",
                    partial_then_complete="partial", reconnected="source_changed", clock_recovered="clock_conflict",
                    interrupted_then_complete="interrupted", overflow="overflow", empty="measured", maximum="measured")
    assert [r["name"] for r in rows] == list(expected)
    for row in rows:
        gaps = row["gaps"]
        assert expected[row["name"]] == gaps["status"]
        report = API["analyze"](row["end"], gaps, (1 << 64) - 1)
        assert not report["budget"]["passed"]
        status = API["check_revisits"](report, row["revisits"])
        assert not status["passed"] and status["status"] == gaps["status"]
        assert (status["retained"] is None) == (report["cohorts"] is None)
    changed = rows[0]["gaps"]
    # Original 100 conflicts and immediately starts a new wait at 500.
    # 101 left after a success. 102 left after failure. 103 was never tried.
    same(changed["initial"], cohort(3, 0, first=[14, 15], left_waiting=[800],
                                   left_observed=[385], invalidated=[386]))
    same(changed["later"], cohort(3, 1, first=[413, 14], left_waiting=[400], tail_observed=[187, 186]))
    assert changed["candidate_ms"] == 3 * 400 + 3 * 400 + 2 * 200
    assert rows[2]["gaps"]["no_device"] == rows[2]["gaps"]["no_inventory"] == 1
    assert rows[3]["gaps"]["incomplete"] == rows[3]["gaps"]["failed"] == 1
    assert rows[3]["end"]["inventory_complete"] and rows[4]["end"]["status"] == "measured"
    assert rows[6]["gaps"]["returned"] == 1 and rows[6]["gaps"]["batch"] == 2
    assert rows[-1]["gaps"]["candidate_ms"] == (1 << 64) - 1
    assert rows[-1]["gaps"]["initial"]["tail_waiting"]["total_ms"] == (1 << 64) - 1


def corruptions(case):
    root = {key: case[key] for key in ("end", "gaps")}

    def check(path, value):
        bad = deepcopy(root)
        target = bad
        for k in path[:-1]:
            target = target[k]
        target[path[-1]] = value
        reject(lambda: API["analyze"](bad["end"], bad["gaps"], 0))

    def walk(obj, path):
        if type(obj) is dict:
            check(path, dict(obj, extra=0))
            for key, value in obj.items():
                count[0] += 1
                check(path + [key], [])
                walk(value, path + [key])
        elif type(obj) is int:
            for bad in (True, -1, 1 << 64, "1"):
                check(path, bad)
        elif type(obj) is list:
            for i in range(len(obj)):
                check(path + [i], False)
    count = [0]
    for key in root:
        walk(root[key], [key])
    assert count[0] > 85
    gaps = case["gaps"]
    for path in (("batch",), ("candidate_ms",), ("cutoff_ms",), ("source_epoch",), ("incomplete",),
                 ("initial", "entered"), ("later", "first", "count"), ("initial", "revisit", "total_ms"),
                 ("later", "left_waiting", "total_ms"), ("initial", "tail_observed", "max_ms")):
        value = gaps
        for key in path:
            value = value[key]
        check(["gaps", *path], value + 1)
    check(["end", "finished_ms"], gaps["started_ms"] + 1)
    check(["gaps", "initial", "revisit", "max_ms"], 0)
    check(["gaps", "later", "unattempted"], gaps["later"]["entered"])
    check(["gaps", "initial", "first", "max_ms"], gaps["cutoff_ms"] + 1)
    print("typed fields checked", count[0])


def shifted_times(steady, churn, failed):
    # Preserve interval counts and peaks. A corresponding change in the
    # claimed integral must never hide a lost millisecond of residence.
    for case, field in ((steady, "first"), (steady, "revisit"), (churn, "first"),
                        (churn, "revisit"), (failed, "first")):
        bad = deepcopy(case["gaps"])
        source = bad["initial"][field]
        assert source["total_ms"] > source["max_ms"]
        source["total_ms"] -= 1
        bad["candidate_ms"] -= 1
        yield dict(end=case["end"], gaps=bad)

    # Even the claimed integral can remain unchanged if the missing
    # duration is credited to an unrelated, later arrival.
    bad = deepcopy(churn["gaps"])
    bad["initial"]["first"]["total_ms"] -= 1
    target = bad["later"]["first"]
    assert target["total_ms"] < target["count"] * target["max_ms"]
    target["total_ms"] += 1
    yield dict(end=churn["end"], gaps=bad)


def small_session(mask, *, same_tick=False, retire=False):
    # Two initial residents stay. A third leaves or changes lifetime
    # before the final batch. Independently select each successful pair.
    starts = [0, 2400, 4200]
    finish, cutoff = 4400, 5000
    if same_tick:
        starts = [0] * 3
        finish = cutoff = 0
    samples = defaultdict(list)
    for batch, members in enumerate(((0, 1, 2), (0, 1, 2), (0, 1, 3))):
        for slot, member in enumerate(members):
            if mask & (1 << (3 * batch + slot)):
                samples[member].append((batch, starts[batch] + (0 if same_tick else 100)))
    intervals = {name: defaultdict(list) for name in ("initial", "later")}
    counts = {name: {key: dict(revisited=0, repeat_successes=0) for key in ("tail", "left", "invalidated")}
              for name in intervals}
    pending, open_history, final = [], [], []
    for member in range(4):
        name = "later" if member == 3 else "initial"
        start = starts[2] if member == 3 else 0
        stop = starts[2] if member == 2 else cutoff
        successes = samples[member]
        group_name = "left" if member == 2 else "tail"
        if not successes:
            intervals[name][group_name + "_waiting"].append(stop - start)
            if member != 2:
                pending.append(stop - start)
            continue
        durations = intervals[name]
        durations["first"].append(successes[0][1] - start)
        durations["revisit"].extend(b[1] - a[1] for a, b in zip(successes, successes[1:]))
        age = stop - successes[-1][1]
        if member == 2 and retire:
            group_name = "invalidated"
            durations[group_name].append(age)
        else:
            durations[group_name + "_observed"].append(age)
        if member != 2:
            (final if successes[-1][0] == 2 else open_history).append(age)
        if len(successes) > 1:
            counts[name][group_name]["revisited"] += 1
            counts[name][group_name]["repeat_successes"] += len(successes) - 1

    def histogram(values):
        bins = [0] * 6
        for value in values:
            bins[sum(value > limit for limit in (0, 999, 4999, 29999, 59999))] += 1
        return dict(count=len(values), max_ms=max(values, default=None), bins=bins)

    common = dict(status="measured", batch=3, source_epoch=1, cutoff_ms=cutoff)
    end = dict(**common, scope="last_candidate_queue", finished_ms=finish, inventory_complete=True,
               candidates=3, unattempted=0, bin_upper_ms=[0, 999, 4999, 29999, 59999],
               waiting_for_first=histogram(pending), open_histories=histogram(open_history),
               last_successful=histogram(final))
    gaps = dict(**common, scope="candidate_residence", started_ms=0, candidate_ms=3 * cutoff, returned=3,
                incomplete=0, no_device=0, no_inventory=0, failed=0,
                initial=cohort(3, 0, **intervals["initial"]), later=cohort(1, 0, **intervals["later"]))
    visits = dict(**common, schema="kn.candidate_revisits.v1", started_ms=0, **counts)
    return end, gaps, visits


def check_residence_times():
    records = 0
    for mask in range(1 << 9):
        for same_tick in (False, True):
            for retire in (False, True) if mask & 0b100100 else (False,):
                end, gaps, visits = small_session(mask, same_tick=same_tick, retire=retire)
                report = API["analyze"](end, gaps)
                result = API["check_revisits"](report, visits)
                expected = sum(sum(bool(mask & (1 << (i + b * 3))) for b in range(3)) >= 2 for i in (0, 1))
                assert result["retained"] == 2 and result["revisited"] == expected
                records += 1

    # Two initial waits occupy the 5,000 ms bucket. The later one is
    # 800 ms. A single maximum and the combined sum fit the wrong bins.
    end, gaps, _ = small_session(0)
    end["waiting_for_first"]["bins"] = [0, 1, 1, 1, 0, 0]
    reject(lambda: API["analyze"](end, gaps))
    end, gaps, _ = small_session(0)
    gaps["initial"]["tail_waiting"]["total_ms"] -= 1
    gaps["candidate_ms"] -= 1
    reject(lambda: API["analyze"](end, gaps))
    for retired, key in ((False, "left_observed"), (True, "invalidated")):
        end, gaps, _ = small_session(0b100, retire=retired)
        gaps["initial"][key] = group([4301])
        gaps["candidate_ms"] += 201
        reject(lambda: API["analyze"](end, gaps))
    # A 200 ms first wait cannot fit either 100 ms prefix.
    end, gaps, _ = small_session(0b101)
    gaps["initial"]["first"] = group([0, 200])
    reject(lambda: API["analyze"](end, gaps))
    # Within one partition both tails are 4,900 ms, leaving exactly
    # 100 ms per residence. Conversely two 100 ms first waits rule out
    # a tail consuming all 5,000 ms. Both edits preserve all totals.
    end, gaps, _ = small_session(0b011)
    gaps["initial"]["first"] = group([0, 200])
    reject(lambda: API["analyze"](end, gaps))
    end, gaps, _ = small_session(0b011)
    gaps["initial"]["tail_observed"] = group([4800, 5000])
    end["open_histories"].update(max_ms=5000, bins=[0, 0, 1, 1, 0, 0])
    reject(lambda: API["analyze"](end, gaps))
    # A 2,500 ms revisit cannot consume the mandatory 100 ms first wait.
    end, gaps, _ = small_session(0b011011)
    gaps["initial"]["revisit"] = group([2300, 2500])
    reject(lambda: API["analyze"](end, gaps))
    # One revisit is moved between an earlier departure and a retained
    # candidate. The counts fit either slot, the elapsed times do not.
    for mask in (0b001101, 0b100101):
        end, gaps, visits = small_session(mask)
        report = API["analyze"](end, gaps)
        selected = visits["initial"]
        selected["tail"], selected["left"] = selected["left"], selected["tail"]
        reject(lambda: API["check_revisits"](report, visits))
    print("Three-batch residence schedules", records, "including equal ticks and retired lifetimes")


def decision_controls(rows):
    same([row["batch"]["status"] for row in rows], ["not_run"] + ["measured"] * 4 + ["source_changed"])
    completed = ("reconciled", "auxiliary", "discrepancy", "exit_time", "zero_threads", "exit_and_zero_threads",
                 "reconciled_flags_unavailable", "reconciled_transition", "identity_unavailable", "identity_changed",
                 "lifecycle_unavailable", "lifecycle_transition", "auxiliary_unavailable", "lifecycle_unavailable")
    for i, row in enumerate(rows):
        b, value = row["batch"], row["outcomes"]
        actual = API["check_outcomes"](b, value)
        if i in (0, 5):
            same(value, dict(schema="kn.candidate_outcomes.v1", batch=i, status=b["status"]))
            assert actual is None
            continue
        records = row["detail"]["records"]
        same([r["pid"] for r in records], list(range(100, 114)))
        summary = dict.fromkeys(API["OUTCOMES"], 0)
        for record in records:
            q = record["qualification"]
            if not q["boundary_complete"]:
                assert i == 4
                continue
            reason = record["reason"]
            ends = q["before"], q["after"]
            if reason == "terminating":
                exit_seen = any(int(s["exit_time"], 16) for s in ends)
                empty = any(s["active_threads"] == 0 for s in ends)
                assert exit_seen or empty
                reason = "exit_and_zero_threads" if exit_seen and empty else "exit_time" if exit_seen else "zero_threads"
            elif reason == "reconciled":
                states = [s["state_transition"] for s in ends]
                if None in states:
                    reason = "reconciled_flags_unavailable"
                elif any(states):
                    reason = "reconciled_transition"
            elif record["suspicious"]:
                reason = "discrepancy"
            same(reason, "incomplete_comparison" if i == 3 else completed[record["pid"] - 100])
            summary[reason] += 1
        same(actual, summary)
        same(b["timed_successes"], 3 if i < 3 else 0)
        same(b["success_revisits"], 3 if i == 2 else 0)
        for k in actual:
            for change in (True, -1, actual[k] + 1):
                bad = deepcopy(value)
                bad["completed"][k] = change
                reject(lambda: API["check_outcomes"](b, bad))
    print("Boundary outcomes from both samples, active visits, incomplete comparison and source change passed")


def batch_parts(row):
    # The batch and arrivals come from the production writers. Only
    # the surrounding scanner inputs and JSONL envelope are simulated.
    b = row["batch"]
    if b["status"] != "measured":
        return dict(candidate_batch_json=b, candidate_outcomes_json=row["outcomes"])
    a = row["arrival"] if "arrival" in row else row["sample"]["scheduling"]["arrival_reservation"]
    n = b["candidates"]
    bins, reserved = [0] * 64, [0] * 64
    bins[2], bins[63], reserved[6] = n, 1, 1
    complete = dict(kernel=True, spi=True, toolhelp=True, cid_table=b["inventory_complete"], handle_owners=True)
    d = dict(schema="kn.process_discovery.v1", measured=True, unit="unique_pid", complete=complete,
             hint_inputs=dict(offered=2, accepted=2, filtered=0, unresolved=0, unvisited=0),
             observed=n + 2, reserved=1, candidates=n, cid_table=1, resolved_hint=1, cid_and_hint=1,
             eligible_by_mask=bins, reserved_by_mask=reserved,
             bits=["kernel", "spi", "toolhelp", "cid_table", "handle_owner", "resolved_hint"])
    op = "synthetic-" + str(b["batch"])
    collectors = [dict(phase="discovery", source=source, observed=value, published=value, complete=complete[name],
                       collector_succeeded=True, collector_complete=complete[name], stopped="",
                       reason="" if complete[name] else "partial")
                  for name, source, value in (("spi", "system_process_information", n + 2), ("toolhelp", "toolhelp", 2),
                                              ("handle_owners", "handle_owners", 1), ("cid_table", "cid", 1))]
    if b["completed_boundaries"]:
        collectors += [dict(phase="comparison", source=c["source"], published=3, complete=True) for c in collectors[:2]]
    work = [dict(kind=k, calls=1, bytes=8) for k in ("scalar", "lookup", "supplement", "system", "toolhelp", "handles")]
    elapsed = b["finished_ms"] - b["started_ms"]
    return dict(candidate_batch_json=b, candidate_outcomes_json=row["outcomes"], arrival_reservation_json=a, discovery_json=d,
                process_reads_json=dict(schema="kn.process_reads.v1", operation_id=op, refused=0,
                                        connection_epoch=str(b["source_epoch"])),
                inventory_queries_json=dict(schema="kn.process_inventory_reads.v1", operation_id=op, collectors=collectors),
                process_budget_json=dict(schema="kn.process_scan_budget.v1", operation_id=op, clock="windows_tick_count_ms",
                                         due_ms=str(b["started_ms"]), dispatched_ms=str(b["started_ms"]),
                                         started_ms=str(b["started_ms"]), ended_ms=str(b["finished_ms"]),
                                         finished=True, clock_valid=True, stopped="", groups=work,
                                         preparation_ms=0, queue_ms=0, age_ms=elapsed, execution_ms=elapsed,
                                         parse_ms=0, max_parse_ms=1000, max_age_ms=10000,
                                         total_calls=6, charged_bytes=48, max_calls=6, max_bytes=512))


def read_row(seq, parts):
    return dict(seq=seq, kind="coverage.process_reads", evidence={k: json.dumps(v) for k, v in parts.items()})


def check_initial_waits():
    # Enumerate labelled histories, then discard membership and compare
    # the smallest and largest counts still possible for each reason.
    names = ("deferred", "unpaired", "exit_and_zero_threads", "identity_unavailable", "reconciled")
    checked = 0
    for size in range(1, 6):
        for outcomes in combinations_with_replacement(names, size):
            counts = {k: outcomes.count(k) for k in API["OUTCOMES"]}
            completed = sum(counts.values())
            b = dict(started_ms=0, finished_ms=1, waiting_for_first=size - counts["reconciled"], open_histories=0,
                     deferred=outcomes.count("deferred"), attempted=size - outcomes.count("deferred"),
                     completed_boundaries=completed, timed_successes=counts["reconciled"])
            possible = defaultdict(set)
            for labels in product(range(3), repeat=size):
                # 0 other, 1 arrived this batch, 2 an original still waiting.
                group = [v for mark, v in zip(labels, outcomes) if mark == 2]
                if "reconciled" in group:
                    continue
                new = [v for mark, v in zip(labels, outcomes) if mark == 1]
                attempted = len(new) - new.count("deferred")
                key = (len(new), attempted, attempted - new.count("unpaired"), new.count("reconciled"), len(group))
                possible[key].add(tuple(group.count(k) for k in names[:-1]))
            for (entered, attempts, pairs, active, waiting), variants in possible.items():
                check = API["InitialWaits"]()
                check.add(b, dict(entered=entered, attempted=attempts, paired=pairs, succeeded=active), counts)
                result = check.finish(waiting, 3)
                guaranteed = waiting > 0 and all(v[0] + v[1] == 0 for v in variants)
                same(result["guaranteed_pair_batches"], int(guaranteed))
                same(result["pair_gap_upper_ms"], 3 if guaranteed else None)
                for i, k in enumerate(names[:-1]):
                    values = [v[i] for v in variants]
                    same(result["reasons"][k], dict(minimum=min(values), maximum=max(values)))
                checked += 1

    # Make the first group much larger than the admission limit, vary
    # the open histories and let the upper bound shrink over time.
    check = API["InitialWaits"]()
    empty = dict(entered=0, attempted=0, paired=0, succeeded=0)
    populations = []
    for i in range(2048):
        waiting, opened, pairs = 2304 - i, i % 11, i % 129
        b = dict(started_ms=i, finished_ms=i, waiting_for_first=waiting, open_histories=opened, deferred=waiting + opened - 128,
                 attempted=128, completed_boundaries=pairs, timed_successes=0)
        counts = dict.fromkeys(API["OUTCOMES"], 0)
        counts["zero_threads"] = pairs
        check.add(b, empty, counts)
        populations.append((waiting + opened, pairs))
    for n in (0, 1, 127, 128, 129, 256, 257):
        r = check.finish(n, 2048)
        assert not r["guaranteed_pair_batches"] and r["pair_gap_upper_ms"] is None
        assert r["slots"] == len(populations) * n
        for key, count in (("zero_threads", lambda total, p: p), ("unpaired", lambda total, p: 128 - p),
                           ("deferred", lambda total, p: total - 128)):
            lo = sum(max(0, n - total + count(total, p)) for total, p in populations)
            hi = sum(min(n, count(total, p)) for total, p in populations)
            same(r["reasons"][key], dict(minimum=lo, maximum=hi))
    assert all(len(hist) <= 257 for pair in check.bounds.values() for hist in pair)
    reject(lambda: check.finish(258, 2048))
    # Locally ordered arrival totals can still exceed the corresponding
    # deferred, unpaired or failed portion of the entire batch.
    for attempted, paired in ((0, 0), (2, 0), (2, 2)):
        arrival = dict(entered=2, attempted=attempted, paired=paired, succeeded=0)
        batch = dict(started_ms=0, finished_ms=1, waiting_for_first=3, open_histories=0, deferred=1, attempted=3,
                     completed_boundaries=2, timed_successes=1)
        counts = dict.fromkeys(API["OUTCOMES"], 0)
        counts.update(reconciled=1, exit_time=1)
        reject(lambda: API["InitialWaits"]().add(batch, arrival, counts))
    print(f"Initial waiting bounds matched {checked} aggregate cases and 2048 changing populations")


def check_pair_intervals():
    # One continuing waiter. Enumerate every possible completion tick
    # for covered batches, including the clock endpoints and cutoff.
    windows = [(10, 10), (10, 12), (18, 19), (20, 23)]
    for mask in range(1 << len(windows)):
        check = API["InitialWaits"]()
        intervals = []
        for i, (start, end) in enumerate(windows):
            paired = int(bool(mask & (1 << i)))
            if paired:
                intervals.append(range(start, end + 1))
            arrivals = int(i > 0)
            b = dict(started_ms=start, finished_ms=end, waiting_for_first=1 + arrivals, open_histories=0, deferred=arrivals,
                     attempted=1, completed_boundaries=paired, timed_successes=0)
            new = dict(entered=arrivals or None, attempted=0, paired=0, succeeded=0)
            counts = dict.fromkeys(API["OUTCOMES"], 0)
            counts["exit_time"] = paired
            check.add(b, new, counts)
        for cutoff in (23, 50):
            longest = None
            if intervals:
                possibilities = [(10, *ticks, cutoff) for ticks in product(*intervals)]
                longest = max(b - a for ticks in possibilities for a, b in zip(ticks, ticks[1:]))
            r = check.finish(1, cutoff)
            same((r["guaranteed_pair_batches"], r["pair_gap_upper_ms"]), (len(intervals), longest))


def check_batches(cases):
    total = 0
    for case in cases:
        check = API["BatchCheck"]()
        rows, g = case["rounds"], case["gaps"]
        report = API["analyze"](case["end"], g)
        report["sequence"] = len(rows) + 1
        for i, row in enumerate(rows, 1):
            check.add(read_row(i, batch_parts(row)))
            total += 1
        result = check.finish(report)
        expected = "empty" if case.get("name") == "empty" else g["status"]
        same(result["status"], expected)
        same(result["passed"], expected == "measured")
        same(result["batch_rows"], g["returned"])
        same(result["candidate_ms"], g["candidate_ms"])
        if g["status"] in ("measured", "partial"):
            outcomes = result["outcomes"]
            completed = sum(r["batch"]["completed_boundaries"] for r in rows)
            same(outcomes["boundaries"], completed)
            same(outcomes["passed"], expected == "measured" and completed > 0)
            waits = outcomes["initial_waits"]
            same(waits["residences"], g["initial"]["tail_waiting"]["count"])
            same(waits["batches"], len(rows))
            same(waits["slots"], waits["residences"] * len(rows))
            assert sum(v["minimum"] for v in waits["reasons"].values()) <= waits["slots"]
            assert sum(v["maximum"] for v in waits["reasons"].values()) >= waits["slots"]
            same(result["candidate_slots"], sum(r["batch"]["candidates"] for r in rows))
            same(result["inventory_incomplete"], g["incomplete"])
            same(result["incomplete_sources"]["cid_table"], g["incomplete"])
            same(result["invalidated"], sum(g[k]["invalidated"]["count"] for k in ("initial", "later")))
    print("Candidate batches", total, "in", len(cases), "simulated sessions")


def rotation_controls(run, raw):
    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def parts(files):
        return [(io.BytesIO(data), len(data), digest(data)) for data in files]

    def read(sources):
        return API["read_parts"](sources, None, False, False, False)

    lines = raw.splitlines(keepends=True)
    assert len(lines) == 6
    full = run(raw, 0, recording=digest(raw))
    checked = 0
    for extra in range(1, 5):
        for cuts in combinations(range(1, len(lines)), extra):
            spans = list(zip((0, *cuts), (*cuts, len(lines))))
            files = [b"".join(lines[start:end]) for start, end in spans]
            result = read(parts(files))
            expected = [dict(rotation_sha256=digest(data), bytes=len(data), rows=end - start,
                             first_seq=start + 1, last_seq=end) for (start, end), data in zip(spans, files)]
            same(result["recording"].pop("rotations"), expected)
            same(result, full)
            checked += 1
    assert checked == 30

    def replay(files, code=0, **options):
        return run(files[0], code, recording=digest(files[0]),
                   next_logs=[(data, digest(data).upper()) for data in files[1:]], **options)

    files = [*lines[:4], b"".join(lines[4:])]
    same(replay(files), read(parts(files)))
    strict = replay(files, 3, default_rotation=True)
    report = strict.pop("default_rotation")
    same(strict, read(parts(files)))
    limit = 100 * 1024 * 1024
    assert report == dict(limit_bytes=limit, last_bytes=len(files[-1]), matched=False, passed=False, boundaries=[
        dict(previous_bytes=len(files[i]), remaining_bytes=limit - len(files[i]),
             first_row_bytes=len(lines[i + 1]), first_seq=i + 2, matched=False) for i in range(4)])
    run(raw, 2, recording=digest(raw), default_rotation=True)
    reject(lambda: API["read_parts"](parts([raw]), None, False, False, False, require_default_rotation=True))
    # Exercise the byte comparison with the real limit, without allocating
    # hundreds of MiB for each of the exact, short and over-limit cases.
    boundary = API["rotation_boundary"]
    for width in (2, 17, 1024, 8 << 20):
        for delta in (-1, 0, 1):
            used = limit - width + delta
            same(boundary(used, width, 8), dict(previous_bytes=used, remaining_bytes=limit - used,
                 first_row_bytes=width, first_seq=8, matched=delta >= 0))
    assert not boundary(limit, 2, 3)["matched"]
    for values in ((0, 1, 2), (limit + 1, 1, 2), (limit, 0, 2), (limit, (8 << 20) + 1, 2),
                   (limit, 1, 0), (limit, True, 1)):
        reject(lambda: boundary(*values))

    # Build an exact threshold with a bounded in-memory stream. The next
    # row has a multibyte character and a newline. Count both as stored.
    class Rows:
        def __init__(self, rows):
            self.rows = iter(rows)

        def readline(self, maximum):
            row = next(self.rows, b"")
            assert len(row) <= maximum
            return row

    def padded(prefix_bytes, start=1):
        # Include a dozen full-size lines and a final partial one.
        for i in range(13):
            length = (8 << 20) if i < 12 else prefix_bytes - (96 << 20)
            header = json.dumps(dict(seq=start + i, kind="fixture")).encode()
            yield header.ljust(length - 1) + b"\n"

    marker = '{"seq":14,"kind":"fixture","value":"\u00e9"}'.encode() + b"\n"
    changed = [json.dumps(dict(json.loads(row), seq=i + 15)).encode() + b"\n"
               for i, row in enumerate(lines)]
    next_part = marker + b"".join(changed)
    exact = limit - len(marker)

    def stream_part(rows):
        sha = hashlib.sha256()
        size = 0
        for row in rows():
            size += len(row)
            sha.update(row)
        return Rows(rows()), size, sha.hexdigest()

    def strict_read(first, last):
        return API["read_parts"]([first, last], None, False, False, False, require_default_rotation=True)

    positive = strict_read(stream_part(lambda: padded(exact)), parts([next_part])[0])
    assert positive["recording"]["passed"]
    same(positive["default_rotation"], dict(limit_bytes=limit, last_bytes=len(next_part),
         matched=True, passed=True, boundaries=[dict(previous_bytes=exact, remaining_bytes=len(marker),
         first_row_bytes=len(marker), first_seq=14, matched=True)]))
    # A plausible boundary cannot repair a missing event. Keep the byte
    # match separate from continuity even if every digest was recomputed.
    missing = b"".join(changed)
    lost = strict_read(stream_part(lambda: padded(limit - 1)), parts([missing])[0])
    assert lost["recording"]["missing_sequences"] == 1
    assert lost["default_rotation"]["matched"] and not lost["default_rotation"]["passed"]

    def full_last():
        yield marker
        tail = [json.dumps(dict(json.loads(row), seq=i + 28)).encode() + b"\n"
                for i, row in enumerate(lines)]
        yield from padded(limit - len(marker) - sum(map(len, tail)), 15)
        yield from tail

    full_last_report = strict_read(stream_part(lambda: padded(exact)), stream_part(full_last))
    result = full_last_report["default_rotation"]
    assert full_last_report["recording"]["passed"] and result["boundaries"][0]["matched"]
    assert result["last_bytes"] == limit and not result["matched"] and not result["passed"]
    print("Default rotation passed with exact UTF-8 bytes, lost event and final file at the limit")
    assert replay(files, require_revisit=True, limit=1)["initial_revisit"]["passed"]
    assert replay([b"\xef\xbb\xbf" + files[0], *files[1:]])["recording"]["matched"]
    for lost in range(4):
        partial = replay(files[:lost] + files[lost + 1:], 3)
        assert not partial["recording"]["matched"] and partial["recording"]["missing_sequences"] == 1
    replay(files[:-1], 1)
    replay([files[1], files[0], *files[2:]], 1)
    replay([files[0], files[0], *files[2:]], 1)
    replay([files[0], b"", *files[2:]], 1)
    replay([files[0], b"\xef\xbb\xbf" + files[1], *files[2:]], 1)
    replay([raw[:19], raw[19:]], 1)
    replay([lines[0][:-1], b"\n" + b"".join(lines[1:])], 1)
    replay(lines, 2)
    run(files[0], 2, next_logs=[(files[1], digest(files[1]))])
    run(files[0], 2, recording=digest(files[0]), next_logs=[(files[1], "x" * 64)])
    run(files[0], 1, recording=digest(files[0]), next_logs=[(None, digest(files[0]))])
    # The combined bytes still match if one whole row moves across a
    # boundary. Neither file should match its independently saved digest.
    run(b"".join(lines[:3]), 1, recording=digest(b"".join(lines[:2])),
        next_logs=[(b"".join(lines[3:]), digest(b"".join(lines[2:])))])
    for index in range(len(files)):
        changed = [(data, "0" * 64 if i == index else digest(data)) for i, data in enumerate(files)]
        run(files[0], 1, recording=changed[0][1], next_logs=changed[1:])
    for invalid in (0, True, (100 << 20) + 1):
        reject(lambda: read([(None, invalid, digest(files[0])), *parts(files[1:])]))
    for invalid in (len(files[0]) - 1, len(files[0]) + 1):
        first = io.BytesIO(files[0]), invalid, digest(files[0])
        reject(lambda: read([first, *parts(files[1:])]))
    reject(lambda: read(parts(lines)))
    reject(lambda: read([]))
    # A path can change after its file has been consumed, while a later
    # rotation is still being read. Check every open handle at the end.
    with tempfile.TemporaryDirectory(prefix="candidate-rotations-") as directory:
        base = Path(directory)
        split = len(lines[0])
        (base / "first").write_bytes(raw[:split])
        (base / "second").write_bytes(raw[split:])
        (base / "copy").write_bytes(raw[:split])

        class CheckedPath:
            def __init__(self, file, replaced=False):
                self.file = file
                self.replaced = replaced
                self.stats = 0

            def is_file(self):
                return self.file.is_file()

            def open(self, mode):
                self.stream = self.file.open(mode)
                return self.stream

            def stat(self):
                self.stats += 1
                if self.replaced and self.stats == 2:
                    return (base / "copy").stat()
                return self.file.stat()

        for replaced in (False, True):
            first = CheckedPath(base / "first", replaced)
            second = CheckedPath(base / "second")

            def check():
                return API["live_log"](first, recording_sha256=digest(raw[:split]),
                                       next_logs=[(second, digest(raw[split:]))])

            if replaced:
                reject(check)
            else:
                same(check(), read(parts([raw[:split], raw[split:]])))
            assert first.stats == 2 and first.stream.closed and second.stream.closed
        alias = CheckedPath(base / "first")
        reject(lambda: API["live_log"](base / "first", recording_sha256=digest(raw[:split]),
                                       next_logs=[(alias, digest(raw[:split]))]))
        assert alias.stream.closed
    print(f"Simulated rotations passed: {checked} partitions, lost rows, order, bounds and file digests checked")


def native_rows(case, end):
    # Simulate the native envelope around known scheduler returns.
    context = dict(boot_id="ab" * 16, session_id="unknown", observation_schema="kmon.observation.v1",
                   display_suppressed="true")
    rows = []
    for i, sample in enumerate(case["rounds"], 1):
        parts = batch_parts(sample)
        epoch = parts["process_reads_json"]["connection_epoch"]
        source = "native_kernel:501:123456:" + epoch
        op = f"hiddenproc:{source}:{2 * i}"
        clock = "collector_steady_clock_ms"
        common = dict(source_id=source, connection_epoch=epoch, operation_id=op, clock=clock,
                      consistency="single_read", receipts=None, payload_exported=False, allow_residency_changes=False,
                      address_space=dict(domain="virtual", virtual_bits=48, physical_bits=48, pointer_bytes=8,
                                         legacy_assumed=True, user_maximum="140737488355327",
                                         kernel_minimum="18446603336221196288"))
        parts["process_reads_json"].update(common, scope="scalar_fields_and_pid_lookups")
        parts["process_budget_json"].update(operation_id=op)
        parts["inventory_queries_json"].update(operation_id=op, clock=clock, consistency="live_non_atomic")
        parts["supplement_reads_json"] = dict(common, schema="kn.process_supplement_reads.v1",
                                             scope="handle_owners_and_cid", invoked=1, refused=0,
                                             charged_calls=1, charged_bytes=8)
        rows.append(read_row(i, parts))
    rows += [dict(kind="coverage.pipeline", evidence=dict(final_drain="true")),
             dict(kind="coverage.process_hints", evidence={}), json.loads(end)]
    for i, row in enumerate(rows, 1):
        row["seq"] = i
        row["evidence"].update(context)
    return rows


def deadline_controls(run, source, skipped, schedule, histogram):
    # All five dispatches return, but none reaches a candidate batch.
    # The last cancellation has priority over an already expired budget.
    waits = [10000, 9999, 9999, 0, 10002]
    prep = [0, 1, 0, 0, 0]
    work = [0, 0, 1, 10000, 0]
    count = len(waits)
    period = 5000
    rows = deepcopy(source[:count] + source[-3:-1]) + [json.loads(skipped)]
    rows[-1]["evidence"].update({k: source[-1]["evidence"][k] for k in
                                 ("boot_id", "session_id", "observation_schema", "display_suppressed")})
    due = 101
    dispatches = []
    for i, row in enumerate(rows, 1):
        row["seq"] = i
    for i in range(count):
        fields = rows[i]["evidence"]
        budget = json.loads(fields["process_budget_json"])
        dispatch = due + waits[i]
        dispatches.append(dispatch)
        start = dispatch + prep[i]
        end = start + work[i]
        budget.update(due_ms=str(due), dispatched_ms=str(dispatch), started_ms=str(start), ended_ms=str(end),
                      queue_ms=waits[i], preparation_ms=prep[i], execution_ms=work[i], age_ms=end - due,
                      cleanup_calls=0, stopped="cancelled" if i == 4 else "deadline")
        due = end + period
        if i == 3:
            inventory = json.loads(fields["inventory_queries_json"])
            inventory["collectors"] = inventory["collectors"][:4]
            fields["inventory_queries_json"] = json.dumps(inventory)
        else:
            budget.update(total_calls=0, charged_bytes=0)
            for group in budget["groups"]:
                group.update(calls=0, bytes=0)
            for key in ("inventory_queries_json", "supplement_reads_json"):
                del fields[key]
            reads = json.loads(fields["process_reads_json"])
            reads.update(recorded=0, invoked=0, accepted=0, lookups=0, undescribed=0, outcomes=[])
            fields["process_reads_json"] = json.dumps(reads)
            fields["discovery_json"] = json.dumps(dict(schema="kn.process_discovery.v1", measured=False))
        fields["process_budget_json"] = json.dumps(budget)
        fields["arrival_reservation_json"] = json.dumps(dict(scope="candidate_arrivals", batch=0,
            source_epoch=0, entered=None, reserved=0, attempted=0, paired=0, succeeded=0, single_cost=False))
        for key in ("candidate_batch", "candidate_outcomes"):
            fields[key + "_json"] = json.dumps(dict(schema="kn." + key + ".v1", batch=0, status="not_run"))

    for key in ("session_end_json", "candidate_gaps_json", "candidate_revisits_json"):
        item = json.loads(rows[-1]["evidence"][key])
        item["cutoff_ms"] = end
        if key == "candidate_gaps_json":
            item.update(no_device=0, no_inventory=count)
        rows[-1]["evidence"][key] = json.dumps(item)
    gaps = [b - a for a, b in zip(dispatches, dispatches[1:])]
    service = histogram([0, 1, 1, 10000, 0])
    schedule.update(turns=str(count), overrunning_turns="1")
    schedule["groups"][0].update(started_cycles=str(count), returned_cycles=str(count),
        periodic_due_ms=str(due), due_to_first_dispatch=histogram(waits), cycle_service=service,
        due_to_returned_cycle=histogram([10000] * 4 + [10002]))
    schedule["phases"][0].update(attempts=str(count), returned=str(count), last_attempt_ms=str(dispatches[-1]),
        last_return_ms=str(end), service=service, overruns="1", attempt_gap=histogram(gaps))
    rows[-3]["evidence"]["discovery_scheduling_json"] = json.dumps(schedule)

    def encode():
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def check():
        data = encode()
        options = [(io.BytesIO(data), len(data), hashlib.sha256(data).hexdigest())]
        return API["read_parts"](options, None, False, False, False, period)["scan_schedule"]

    raw = encode()
    report = run(raw, 3, recording=hashlib.sha256(raw).hexdigest(), period=period)
    timing = report["scan_schedule"]
    assert timing["matched"] and not timing["passed"] and report["batches"]["not_run"] == count
    same(timing["deadlines"], dict(by_dispatch=1, during_preparation=1, after_start_without_calls=1,
                                   after_start_with_calls=1))
    same(report["batches"]["budget_stops"]["cancelled"], 1)
    same(report["batches"]["budget_stops"]["deadline"], 4)
    edits = 0
    for row in rows[:3]:
        fields = row["evidence"]
        for section, keys in (("process_reads_json", ("recorded", "refused", "invoked", "accepted", "lookups",
                                                      "undescribed", "outcomes", "extra")),
                              ("arrival_reservation_json", ("batch", "source_epoch", "reserved", "attempted",
                                                            "paired", "succeeded", "single_cost", "entered", "extra")),
                              ("process_budget_json", ("cleanup_calls", "parse_ms", "max_age_ms", "stopped", "extra")),
                              ("discovery_json", ("measured", "candidates"))):
            original = fields[section]
            for key in keys:
                changed = json.loads(original)
                changed[key] = {"outcomes": [0], "stopped": "byte_limit", "max_age_ms": 9999,
                                "single_cost": True, "measured": True}.get(key, 1)
                fields[section] = json.dumps(changed)
                reject(check)
                edits += 1
            fields[section] = original
        for key in ("inventory_queries_json", "supplement_reads_json"):
            fields[key] = rows[3]["evidence"][key]
            reject(check)
            edits += 1
            del fields[key]
        original = fields["process_budget_json"]
        for unit, total in (("calls", "total_calls"), ("bytes", "charged_bytes"), ("extra", None)):
            changed = json.loads(original)
            changed["groups"][0][unit] = 1
            if total:
                changed[total] = 1
            fields["process_budget_json"] = json.dumps(changed)
            reject(check)
            edits += 1
        fields["process_budget_json"] = original
        for key in ("arrival_reservation_json", "candidate_outcomes_json", "candidate_batch_json"):
            saved = fields.pop(key)
            missing = check()
            assert not missing["matched"] and missing["deadlines"] is None and missing["timed_scans"] == count
            fields[key] = saved
    same(check(), timing)
    print(f"Simulated deadlines passed: four expiry stages, cancellation priority and {edits} disagreements")


def driver_controls(check, schedule, histogram, expected, due, dispatch, previous_dispatch):
    # A single serial peer spans part of a non-final wait. One call
    # returns false, another completes within the granularity of the clock.
    assert dispatch - due >= 40
    start, finish = due - 15, due + 40
    driver = dict(phase="unbacked_drivers", attempts="1", returned="1", cancelled="0", faults="0", continued="0",
                  last_attempt_ms=str(start), last_return_ms=str(finish), service=histogram([55]),
                  failed_service=histogram([]), cancelled_service=histogram([]), continued_service=histogram([]))
    calls = [dict(call=name, begin_ms=str(due + begin), end_ms=str(due + end),
                  result="returned_false" if name == "backrefs" else "returned_true")
             for name, begin, end in (("modules", -13, -13), ("directory", -12, 10),
                                      ("backrefs", 12, 20), ("type_list", 20, 36))]
    detail = dict(attempt="1", dispatch_ms=str(start), end_ms=str(finish), outcome="returned",
                  calls=calls, outside_calls_ms="9")
    schedule["phases"].append(driver)
    schedule["last_driver_pass"] = detail
    costs = dict(attempt=1, outcome="returned", elapsed_ms=55, outside_calls_ms=9, queue_overlap_ms=40,
                 wait_scan=98, calls=dict(modules=dict(elapsed_ms=0, queue_overlap_ms=0, result="returned_true"),
                                          directory=dict(elapsed_ms=22, queue_overlap_ms=10, result="returned_true"),
                                          backrefs=dict(elapsed_ms=8, queue_overlap_ms=8, result="returned_false"),
                                          type_list=dict(elapsed_ms=16, queue_overlap_ms=16, result="returned_true")))
    same(check(), dict(expected, last_driver_pass=costs))
    tracked = deepcopy(costs)
    for backrefs, type_list in (("retained", "retained"), ("retained", "generation"), ("changed", "sequence"),
                                ("unavailable", "sequence"), ("previous_failure", "sequence")):
        calls[2]["metadata_state"] = tracked["calls"]["backrefs"]["metadata_state"] = backrefs
        calls[3]["metadata_state"] = tracked["calls"]["type_list"]["metadata_state"] = type_list
        same(check(), dict(expected, last_driver_pass=tracked))
    for state in ("unavailable", "window", "missing", "retained", "changed", "clock", "previous_failure"):
        calls[3]["metadata_state"] = state
        reject(check)
    calls[2]["metadata_state"] = "retained"
    calls[3]["metadata_state"] = "sequence"
    reject(check)
    # The inventory comparison occurs inside each scanner call. Only
    # the gap between the two calls sets an observable lower bound.
    stretched = deepcopy(schedule)
    slow = stretched["last_driver_pass"]
    slow_phase = stretched["phases"][-1]
    for delay in (9999, 10000):
        slow["dispatch_ms"] = slow_phase["last_attempt_ms"] = "1"
        slow["end_ms"] = slow_phase["last_return_ms"] = str(delay + 25)
        slow_phase["service"] = histogram([delay + 24])
        slow["outside_calls_ms"] = str(delay + 1)
        for c, (a, b) in zip(slow["calls"], ((1, 1), (1, 11), (11 + delay, 21 + delay), (21 + delay, 24 + delay))):
            c.update(begin_ms=str(a), end_ms=str(b))
        slow["calls"][2]["metadata_state"] = "retained"
        slow["calls"][3]["metadata_state"] = "window"
        stretched["phases"][0]["last_attempt_ms"] = "20000"

        def compare():
            return API["driver_pass_cost"](stretched, [20000, 20000, 20000], 20000)

        if delay == 9999:
            assert compare()["calls"]["backrefs"]["metadata_state"] == "retained"
        else:
            reject(compare)
    del calls[2]["metadata_state"]
    reject(check)
    del calls[3]["metadata_state"]
    for i, value in ((0, "retained"), (1, "generation"), (2, "false"), (2, 1), (2, "retained")):
        calls[i]["metadata_state"] = value
        reject(check)
        del calls[i]["metadata_state"]
    for n, remaining in ((1, "55"), (2, "33")):
        detail.update(calls=calls[:n], outside_calls_ms=remaining)
        reject(check)
        calls[n - 1]["result"] = "returned_false"
        assert check()["matched"]
        calls[n - 1]["result"] = "returned_true"
    detail.update(calls=calls, outside_calls_ms="9")
    for target, key, value in (
        (schedule, "last_driver_pass", None), (detail, "attempt", "01"), (detail, "dispatch_ms", str(start + 1)),
        (detail, "end_ms", str(finish + 1)), (detail, "outcome", "faulted"), (detail, "calls", calls[::-1]),
        (detail, "calls", calls + calls[:1]), (detail, "outside_calls_ms", 9), (detail, "outside_calls_ms", "10"),
        (calls[0], "begin_ms", str(start - 1)), (calls[0], "end_ms", str(start)), (calls[0], "result", "returned_false"),
        (calls[1], "result", "returned_false"), (calls[1], "result", "fault"), (calls[1], "call", "modules"),
        (calls[2], "begin_ms", str(due + 9)), (calls[2], "result", "success"), (calls[3], "end_ms", str(finish + 1)),
        (calls[3], "call", "foreign"), (driver, "attempts", "0"), (driver, "continued", "1"),
        (driver, "returned", "2"), (driver["service"], "samples", "0"), (driver["service"], "max_ms", "56"),
        (driver["service"], "p95_upper_ms", "127"), (driver["failed_service"], "max_ms", "1"),
    ):
        original = target[key]
        target[key] = value
        reject(check)
        target[key] = original
    schedule["phases"].append(driver)
    reject(check)
    schedule["phases"].pop()
    driver.update(returned="0", last_return_ms=None, service=histogram([]), faults="1", failed_service=histogram([55]))
    detail["outcome"] = "faulted"
    calls[-1]["result"] = "fault"
    costs["calls"]["type_list"]["result"] = "fault"
    same(check(), dict(expected, last_driver_pass=dict(costs, outcome="faulted")))
    calls[0]["result"] = "fault"
    reject(check)
    driver.update(faults="0", failed_service=histogram([]), cancelled="1", cancelled_service=histogram([55]))
    detail.update(outcome="cancelled", calls=[], outside_calls_ms="55")
    same(check(), dict(expected, last_driver_pass=dict(costs, calls={}, outside_calls_ms=55, outcome="cancelled")))
    driver["last_attempt_ms"] = detail["dispatch_ms"] = str(due - 55)
    detail["end_ms"] = str(due)
    same(check(), dict(expected, last_driver_pass=dict(costs, calls={}, outside_calls_ms=55, outcome="cancelled",
                                                     wait_scan=None, queue_overlap_ms=0)))
    driver["last_attempt_ms"] = detail["dispatch_ms"] = str(previous_dispatch - 1)
    detail["end_ms"] = str(previous_dispatch + 54)
    reject(check)
    driver.update(attempts="0", last_attempt_ms=None, cancelled="0", cancelled_service=histogram([]))
    reject(check)
    schedule["last_driver_pass"] = None
    same(check(), dict(expected, last_driver_pass=None))
    schedule["policy"] = "persistent_group_and_phase_rotation.v1"
    del schedule["last_was_hidden"]
    reject(check)
    schedule.update(policy="persistent_group_and_phase_rotation.v2", last_was_hidden=True)
    schedule["phases"].pop()
    del schedule["last_driver_pass"]


def callback_controls(check, schedule, histogram, expected, begin):
    schedule["callback_next_section"] = "0"
    reject(check)
    mapper = dict(group="mapper", cycle_active=True, started_cycles="1", returned_cycles="0",
                  faulted_cycles="0", next_phase="hook_callbacks", remaining_phases="6",
                  pending_since_ms=str(begin - 3))
    callback = dict(phase="hook_callbacks", attempts="0", returned="0", continued="0", faults="0",
                    cancelled="0", last_attempt_ms=None, last_return_ms=None, service=histogram([]),
                    continued_service=histogram([]), failed_service=histogram([]), cancelled_service=histogram([]))
    schedule["groups"].append(mapper)
    schedule["phases"].append(callback)
    same(check(), expected)
    callback.update(attempts="1", continued="1", last_attempt_ms=str(begin - 2), continued_service=histogram([1]))
    assert not check()["matched"]
    del schedule["callback_next_section"]
    assert not check()["matched"]
    for position in ("1", "6", "7"):
        schedule["callback_next_section"] = position
        same(check(), expected)
    for position in (0, None, True, "00", "-1", "8"):
        schedule["callback_next_section"] = position
        reject(check)
    schedule["callback_next_section"] = "3"
    for row, key, change in (
        (mapper, "cycle_active", False), (mapper, "remaining_phases", "5"),
        (mapper, "started_cycles", "2"), (mapper, "next_phase", "driver_tamper"),
        (mapper, "pending_since_ms", str(begin)), (callback, "last_return_ms", "1"),
        (callback, "attempts", "2"), (callback["continued_service"], "samples", "0"),
        (callback["continued_service"], "max_ms", "0"), (callback["continued_service"], "p95_upper_ms", "2"),
        (callback["service"], "max_ms", "1"),
    ):
        original = row[key]
        row[key] = change
        assert not check()["matched"]
        row[key] = original
    callback.update(continued="0", continued_service=histogram([]), cancelled="1", cancelled_service=histogram([1]))
    same(check(), expected)
    callback.update(attempts="4", cancelled="0", cancelled_service=histogram([]), continued="4",
                    continued_service=histogram([1] * 4))
    assert not check()["matched"]
    callback.update(attempts="2", continued="1", continued_service=histogram([1]), cancelled="1",
                    cancelled_service=histogram([1]))
    same(check(), expected)
    callback.update(cancelled="0", cancelled_service=histogram([]), faults="1", failed_service=histogram([1]))
    assert not check()["matched"]
    mapper.update(next_phase="callback_lifecycle", remaining_phases="5")
    assert not check()["matched"]
    schedule["callback_next_section"] = "0"
    same(check(), expected)
    callback.update(faults="0", failed_service=histogram([]), returned="1", service=histogram([1]),
                    last_return_ms=str(begin - 1))
    mapper.update(cycle_active=False, next_phase="mapper_remnants", remaining_phases="12",
                  returned_cycles="1", pending_since_ms=None)
    same(check(), expected)
    for end in (begin, begin + 1, (1 << 64) - 1):
        callback["last_return_ms"] = str(end)
        assert not check()["matched"]
    schedule["groups"].pop()
    schedule["phases"].pop()
    del schedule["callback_next_section"]


def phase_controls(run, raw, period, histogram):
    source = [json.loads(line) for line in raw.splitlines()]
    base = source[-3]
    final = json.loads(base["evidence"]["discovery_scheduling_json"])
    budgets = [json.loads(r["evidence"]["process_budget_json"]) for r in source[:-3]]
    cutoff = json.loads(source[-1]["evidence"]["session_end_json"])["cutoff_ms"]
    driver_start = int(budgets[1]["due_ms"]) + 10
    start = int(budgets[2]["due_ms"]) + 9
    driver = dict(phase="unbacked_drivers", attempts="1", returned="1", faults="0", cancelled="0", continued="0",
                  last_attempt_ms=str(driver_start), last_return_ms=str(driver_start + 20), service=histogram([20]),
                  continued_service=histogram([]), failed_service=histogram([]), cancelled_service=histogram([]))
    call = dict(call="modules", begin_ms=str(driver_start), end_ms=str(driver_start + 20), result="returned_false")
    detail = dict(attempt="1", dispatch_ms=str(driver_start), end_ms=str(driver_start + 20),
                  outcome="returned", calls=[call], outside_calls_ms="0")
    callback = dict(phase="hook_callbacks", attempts="1", returned="0", faults="0", cancelled="0", continued="1",
                    last_attempt_ms=str(start), last_return_ms=None, service=histogram([]), overruns="0",
                    continued_service=histogram([35]), cancelled_service=histogram([]), failed_service=histogram([]),
                    attempt_gap=histogram([]))
    mapper = dict(group="mapper", cycle_active=True, started_cycles="1", returned_cycles="0", faulted_cycles="0",
                  next_phase="hook_callbacks", remaining_phases="6", pending_since_ms=str(driver_start - 200))
    final.update(policy="persistent_group_and_phase_rotation.v2", last_was_hidden=True, callback_next_section="1",
                 last_driver_pass=detail)
    final["groups"].append(mapper)
    final["phases"].extend([driver, callback])
    closed = deepcopy(final)
    closed["last_was_hidden"] = False
    closed["phases"][0].update(attempts="2", last_attempt_ms=budgets[1]["dispatched_ms"])
    active = deepcopy(closed)
    active.update(active_phase="hook_callbacks", active_service_ms="5", callback_next_section="0")
    active["phases"][-1].update(continued="0", continued_service=histogram([]))
    callback.update(attempts="2", returned="1", last_attempt_ms=str(start + 60), last_return_ms=str(start + 75),
                    service=histogram([15]), attempt_gap=histogram([60]))
    mapper.update(next_phase="callback_lifecycle", remaining_phases="5")
    final.update(callback_next_section="0")

    def recording(first=closed, running=active, end=final):
        def event(scheduler, tick, drain):
            row = deepcopy(base)
            row["evidence"].update(interval_end_ms=str(tick), discovery_scheduling_json=json.dumps(scheduler),
                                   final_drain="true" if drain else "false")
            return row

        rows = deepcopy(source)
        rows[-3] = event(end, cutoff + 1, True)
        if first:
            rows.insert(2, event(first, start + 35, False))
        if running:
            rows.insert(2, event(running, start + 5, False))
        for seq, row in enumerate(rows, 1):
            row["seq"] = seq
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def read(data):
        return API["read_parts"]([(io.BytesIO(data), len(data), digest(data))], None, False, False, False,
                                 period, require_scan_phases=True)["scan_phases"]

    def expected(index, duration, lead, outcome):
        b = budgets[index - 1]
        return dict(elapsed_ms=duration, outcome=outcome, wait_scan=index, queue_overlap_ms=duration,
                    scan=dict(queue_ms=b["queue_ms"], queue_before_ms=lead,
                              queue_after_ms=b["queue_ms"] - lead - duration, preparation_ms=b["preparation_ms"],
                              execution_ms=b["execution_ms"], age_ms=b["age_ms"], calls=6, stopped=""))

    data = recording()
    proof = dict(matched=True, passed=True, first_callback=expected(3, 35, 9, "continued"),
                 last_driver_pass=expected(2, 20, 10, "returned"))
    assert "scan_phases" not in run(data, 0, recording=digest(data), period=period)
    run(data, 2, recording=digest(data), phases=True)
    same(run(data, 0, recording=digest(data), period=period, phases=True)["scan_phases"], proof)
    split = sum(map(len, data.splitlines(keepends=True)[:3]))
    same(run(data[:split], 0, recording=digest(data[:split]), period=period, phases=True,
             next_logs=[(data[split:], digest(data[split:]))])["scan_phases"], proof)
    absent = recording(first=None)
    incomplete = run(absent, 3, recording=digest(absent), period=period, phases=True)
    assert incomplete["scan_schedule"]["passed"]
    same(incomplete["scan_phases"], dict(proof, first_callback=None, matched=False, passed=False))
    duplicate = [json.loads(line) for line in data.splitlines()]
    duplicate.insert(4, deepcopy(duplicate[3]))
    for i, row in enumerate(duplicate, 1):
        row["seq"] = i

    def repeated():
        return b"".join(json.dumps(row).encode() + b"\n" for row in duplicate)

    same(read(repeated()), proof)
    changed = deepcopy(closed)
    changed["callback_next_section"] = "2"
    duplicate[4]["evidence"]["discovery_scheduling_json"] = json.dumps(changed)
    reject(lambda: read(repeated()))
    duplicate[4] = dict(duplicate[4], evidence=deepcopy(duplicate[3]["evidence"]))
    duplicate[4]["evidence"]["interval_end_ms"] = str(start + 34)
    reject(lambda: read(repeated()))
    del duplicate[4]["evidence"]["interval_end_ms"]
    same(read(repeated()), dict(proof, first_callback=None, matched=False, passed=False))

    changes = [
        ((0, "phases", -1, "overruns"), "1"), ((0, "phases", -1, "last_attempt_ms"), str(start + 1)),
        ((0, "callback_next_section"), "0"), ((0, "phases", -1, "continued_service", "max_ms"), "36"),
        ((0, "phases", -1, "attempt_gap"), histogram([0])), ((0, "phases", 0, "attempts"), "3"),
        ((0, "phases", 0, "last_attempt_ms"), budgets[2]["dispatched_ms"]), ((1, "active_service_ms"), "4"),
        ((1, "active_phase"), None), ((1, "phases", -1, "continued"), "1"),
        ((2, "phases", -1, "continued_service"), histogram([36])),
        ((2, "phases", -1, "attempt_gap"), histogram([61])),
        ((2, "phases", -1, "attempt_gap"), histogram([59])),
    ]
    for path, invalid in changes:
        updated = deepcopy((closed, active, final))
        field = updated
        for k in path[:-1]:
            field = field[k]
        field[path[-1]] = invalid
        reject(lambda: read(recording(*updated)))

    phases = API["ScanPhases"]()
    phases.add(budgets[1])
    for begin, end, expected_ms in ((0, 5, 0), (5, 5, 0), (3, 9, 4), (5, 10, 5), (13, 20, 0)):
        r = phases.interval([5, 10, 13], begin, end, "returned")
        assert r["queue_overlap_ms"] == expected_ms and (r["scan"] is None) == (not expected_ms)
    for begin, end in ((9, 11), (11, 11), (9, 13)):
        reject(lambda: phases.interval([5, 10, 13], begin, end, "returned"))
    print(f"Simulated scan phase overlap passed, {len(changes)} rehashed changes rejected")


def simulated_schedule(case, end, period, *, jitter):
    rows = native_rows(case, end)
    scans = rows[:-3]
    wait, service, cycle, attempts, between, overhead = [], [], [], [], [], []
    last = None
    for i, row in enumerate(scans):
        fields = row["evidence"]
        budget = json.loads(fields["process_budget_json"])
        start = int(budget["started_ms"])
        prep = i % 8 if jitter else 0
        dispatch = start - prep
        delay = (i * 73) % 391 if jitter else 0
        due = dispatch - delay
        if last:
            returned = due - period
            service.append(returned - attempts[-1])
            cycle.append(returned - last[0])
            between.append(start - last[1])
            overhead.append(returned - last[1])
        wait.append(delay)
        attempts.append(dispatch)
        last = due, int(budget["ended_ms"])
        budget.update(scheduled=True, dispatched_ms=str(dispatch), due_ms=str(due),
                      queue_ms=delay, preparation_ms=prep, age_ms=last[1] - due)
        fields["process_budget_json"] = json.dumps(budget)
    service.append(last[1] - attempts[-1])
    cycle.append(last[1] - last[0])
    gaps = [t - prev for prev, t in zip(attempts, attempts[1:])]
    cutoff = case["gaps"]["cutoff_ms"]
    assert min(overhead) >= int(jitter) and last[1] <= cutoff

    def histogram(values):
        values = sorted(values)
        rank = (len(values) * 95 + 99) // 100
        p95 = values[rank - 1] if rank else 0
        return dict(samples=str(len(values)), max_ms=str(max(values, default=0)),
                    p95_upper_ms=str((1 << p95.bit_length()) - 1))

    n = str(len(scans))
    group = dict(group="hidden", binding_enabled=True, initialized=True, cycle_active=False,
                 next_phase="hidden_processes", remaining_phases="1", requests="0", request_due_ms=None,
                 budget_deferrals="0", pending_since_ms=None, pending_age_ms=None,
                 periodic_due_ms=str(last[1] + period), consumed_request_batches="0", coalesced_requests="0",
                 started_cycles=n, returned_cycles=n, faulted_cycles="0", cycles_without_valid_clock="0",
                 due_to_first_dispatch=histogram(wait), cycle_service=histogram(service),
                 due_to_returned_cycle=histogram(cycle), failed_cycle_service=histogram([]),
                 due_to_faulted_cycle=histogram([]))
    phase = dict(phase="hidden_processes", attempts=n, returned=n, faults="0", cancelled="0", continued="0",
                 last_attempt_ms=str(attempts[-1]), last_return_ms=str(last[1]), service=histogram(service),
                 overruns=str(sum(v > 250 for v in service)), failed_service=histogram([]),
                 cancelled_service=histogram([]), continued_service=histogram([]), attempt_gap=histogram(gaps))
    schedule = dict(schema="kn.discovery_scheduling.v1", policy="persistent_group_and_phase_rotation.v1",
                    clock_domain="GetTickCount64_ms", debt_scope="scheduled_discovery_cycle_due",
                    target_success_reported=False, individual_scanner_preemption=False, hard_deadline_enforced=False,
                    shutdown_drain_included=False, interleaved_analysis_in_turn_service=True, turn_budget_ms="250",
                    invalid_clocks="0", active_phase=None, active_service_ms=None, groups=[group], phases=[phase],
                    turns=n, overrunning_turns=phase["overruns"])
    expected = dict(period_ms=period, timed_scans=len(scans), attempts=len(scans), matched=True, passed=True,
                    deadlines=dict(by_dispatch=0, during_preparation=0, after_start_without_calls=0,
                                   after_start_with_calls=0),
                    max_queue_ms=max(wait), max_dispatch_gap_ms=max(gaps), max_between_scans_ms=max(between),
                    max_end_to_return_ms=max(overhead), last_end_to_cutoff_ms=cutoff - last[1],
                    overdue_at_cutoff_ms=max(0, cutoff - last[1] - period))
    return rows, schedule, expected, histogram, attempts, wait, last


def schedule_controls(run, case, end, skipped):
    # Independent model with a nonzero queue delay and a variable interval
    # between the last budget sample and the discovery callback's return.
    period = 4000
    rows, schedule, expected, histogram, attempts, wait, last = simulated_schedule(case, end, period, jitter=True)
    group, phase = schedule["groups"][0], schedule["phases"][0]
    scans, cutoff, n = rows[:-3], case["gaps"]["cutoff_ms"], phase["attempts"]
    assert len(scans) == 99
    fields = rows[-3]["evidence"]

    def encode():
        return b"".join(json.dumps(row).encode() + b"\n" for row in rows)

    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def check():
        fields["discovery_scheduling_json"] = json.dumps(schedule)
        data = encode()
        return API["read_parts"]([(io.BytesIO(data), len(data), digest(data))], None, False, False, False,
                                 period)["scan_schedule"]

    absent = encode()
    assert not run(absent, 3, recording=digest(absent), period=period)["scan_schedule"]["matched"]
    same(check(), expected)
    raw = encode()
    phase_controls(run, raw, period, histogram)
    deadline_controls(run, rows, skipped, deepcopy(schedule), histogram)
    schedule["policy"] = "persistent_group_and_phase_rotation.v2"
    reject(check)
    schedule["last_was_hidden"] = 1
    reject(check)
    schedule["last_was_hidden"] = True
    same(check(), expected)
    peer = dict(phase="runtime_provider", attempts="1", last_attempt_ms=str(attempts[-1]))
    schedule["phases"].append(peer)
    begin, returned = attempts[-1], last[1]
    assert begin + 1 < returned < cutoff
    for last_hidden in (True, False):
        schedule["last_was_hidden"] = last_hidden
        for tick in (begin - 1, begin, begin + 1, returned - 1, returned, cutoff, cutoff + 1):
            peer["last_attempt_ms"] = str(tick)
            allowed = (begin - 1, begin) if last_hidden else (returned, cutoff)
            same(check()["matched"], tick in allowed)
    peer["attempts"] = "0"
    reject(check)
    peer["last_attempt_ms"] = None
    assert not check()["matched"]
    schedule["last_was_hidden"] = True
    same(check(), expected)
    schedule["phases"].pop()
    driver_controls(check, schedule, histogram, expected, attempts[-2] - wait[-2], attempts[-2], attempts[-3])
    schedule["cpu_next_section"] = "1"
    reject(check)
    cpu_group = dict(group="kernel_pages", cycle_active=True, started_cycles="1", returned_cycles="0",
                     faulted_cycles="0", next_phase="cpu_integrity", remaining_phases="2",
                     pending_since_ms=str(begin - 3))
    cpu = dict(phase="cpu_integrity", attempts="1", returned="0", continued="1", faults="0", cancelled="0",
               last_attempt_ms=str(begin - 2), service=histogram([]), continued_service=histogram([1]),
               failed_service=histogram([]), cancelled_service=histogram([]))
    schedule["groups"].append(cpu_group)
    schedule["phases"].append(cpu)
    for cursor in ("1", "11"):
        schedule["cpu_next_section"] = cursor
        same(check(), expected)
    for cursor in (0, None, True, "00", "-1", "12"):
        schedule["cpu_next_section"] = cursor
        reject(check)
    schedule["cpu_next_section"] = "7"
    for row, key, change in (
        (cpu_group, "cycle_active", False), (cpu_group, "remaining_phases", "1"),
        (cpu_group, "next_phase", "orphan_pages"), (cpu_group, "started_cycles", "2"),
        (cpu_group, "pending_since_ms", str(begin)), (cpu, "attempts", "2"),
        (cpu, "continued", "0"), (cpu["continued_service"], "samples", "2"),
        (schedule, "cpu_next_section", "0"),
    ):
        original = row[key]
        row[key] = change
        assert not check()["matched"]
        row[key] = original
    cpu.update(continued="0", continued_service=histogram([]), cancelled="1", cancelled_service=histogram([1]))
    same(check(), expected)
    schedule["cpu_next_section"] = "0"
    same(check(), expected)
    cpu.update(cancelled="0", cancelled_service=histogram([]), returned="1", service=histogram([1]))
    assert not check()["matched"]
    cpu_group.update(next_phase="orphan_pages", remaining_phases="1")
    same(check(), expected)
    schedule["cpu_next_section"] = "1"
    assert not check()["matched"]
    schedule["groups"].pop()
    schedule["phases"].pop()
    del schedule["cpu_next_section"]
    callback_controls(check, schedule, histogram, expected, begin)
    schedule["policy"] = "persistent_group_and_phase_rotation.v1"
    reject(check)
    del schedule["last_was_hidden"]
    schedule["callback_next_section"] = "0"
    reject(check)
    del schedule["callback_next_section"]
    schedule["cpu_next_section"] = "0"
    reject(check)
    del schedule["cpu_next_section"]
    same(check(), expected)
    same(run(raw, 0, recording=digest(raw), period=period)["scan_schedule"], expected)
    assert "scan_schedule" not in run(raw, 0, recording=digest(raw))
    split = raw.index(b"\n") + 1
    same(run(raw[:split], 0, recording=digest(raw[:split]), period=period,
             next_logs=[(raw[split:], digest(raw[split:]))])["scan_schedule"], expected)
    for wrong in (period - 1, period + 1, (1 << 32) - 1):
        assert not run(raw, 3, recording=digest(raw), period=wrong)["scan_schedule"]["matched"]
    for invalid in (-1, 999, 1 << 32):
        run(raw, 2, recording=digest(raw), period=invalid)
    run(raw, 2, period=period)
    # Aggregates cannot authenticate an individual non-peak sample.
    # Moving the first due tick back leaves both published maxima and
    # percentile buckets intact. The original digest must still reject it.
    first = scans[0]["evidence"]
    original = first["process_budget_json"]
    moved = json.loads(original)
    moved.update(due_ms=str(int(moved["due_ms"]) - 1), queue_ms=moved["queue_ms"] + 1, age_ms=moved["age_ms"] + 1)
    first["process_budget_json"] = json.dumps(moved)
    same(check(), expected)
    run(encode(), 1, recording=digest(raw), period=period)
    first["process_budget_json"] = original
    first["process_budget_json"] = json.dumps(dict(json.loads(original), stopped="deadline"))
    reject(check)
    first["process_budget_json"] = original

    changes = [(schedule, "invalid_clocks", "1"), (schedule, "active_phase", "hidden_processes"),
               (schedule, "turns", "98"), (schedule, "overrunning_turns", "0"),
               (group, "budget_deferrals", "1"), (group, "pending_since_ms", "0"), (group, "pending_age_ms", "0"),
               (group, "cycle_active", True), (group, "binding_enabled", False), (group, "requests", "1"),
               (group, "returned_cycles", "98"), (group, "periodic_due_ms", str(last[1] + period + 1)),
               (phase, "last_attempt_ms", str(attempts[-1] + 1)), (phase, "faults", "1"),
               (phase, "cancelled", "1"), (phase, "continued", "1"), (phase, "overruns", "0")]
    for obj in (phase, group):
        for value in obj.values():
            if type(value) is dict:
                for key, count in value.items():
                    changes.append((value, key, str(int(count) + 1)))
    for obj, key, changed in changes:
        old = obj[key]
        obj[key] = changed
        result = check()
        assert not result["matched"] and not result["passed"] and result["max_queue_ms"] is None, key
        obj[key] = old
    for obj, key, invalid in ((schedule, "clock_domain", "other"), (schedule, "groups", [group, group]),
                              (schedule, "phases", []), (phase, "attempts", True), (phase, "overruns", "100"),
                              (group, "periodic_due_ms", "01"), (phase, "last_return_ms", str(1 << 64))):
        old = obj[key]
        obj[key] = invalid
        reject(check)
        obj[key] = old
    item = scans[1]["evidence"]
    budget = json.loads(item["process_budget_json"])
    for flag in (None, False, 1):
        changed = dict(budget, scheduled=flag)
        if flag is None:
            del changed["scheduled"]
        item["process_budget_json"] = json.dumps(changed)
        if flag == 1:
            reject(check)
        else:
            assert not check()["matched"]
    item["process_budget_json"] = json.dumps(budget)
    same(check(), expected)
    group.update(pending_since_ms=group["periodic_due_ms"], pending_age_ms="250")
    same(check(), expected)
    group["pending_age_ms"] = str((1 << 64) - 1)
    assert not check()["matched"]
    print(f"Simulated discovery timing passed: {n} scans, {len(changes)} scheduler disagreements detected")


def cid_recording_controls(run, source):
    rows = deepcopy(source)
    for i, row in enumerate(rows[:-3]):
        fields = row["evidence"]
        inventory = json.loads(fields["inventory_queries_json"])
        collector = inventory["collectors"][3]
        complete = dict(sequence=1, outcome="complete", reads=dict(requests=2, requested_bytes=16, failed=0),
                        classification=dict(nonempty_visited=3, processes=2, threads=1, unclassified=0, system_seen=True))
        attempts = [complete]
        if i == 1:
            complete.update(sequence=2, reads=dict(requests=1, requested_bytes=8, failed=0))
            attempts.insert(0, dict(sequence=1, outcome="snapshot_changed", classification=None,
                                    reads=dict(requests=1, requested_bytes=8, failed=0)))
        obs = dict(schema="kn.process_cid_attempts.v1", scope="collector_reader", maximum_attempts=3,
                   setup="ready", setup_reads=dict(requests=0, requested_bytes=0, failed=0), attempts=attempts,
                   total_reads=dict(requests=2, requested_bytes=16, failed=0))
        collector.update(id=4, scope="collector_only", start_ms="10", end_ms=str(10 + i),
                         call_count=0, last_call=None, close=None, calls=None, cid_attempts=obs)
        fields["inventory_queries_json"] = json.dumps(inventory)
        budget = json.loads(fields["process_budget_json"])
        budget["groups"][2].update(calls=2, bytes=16)
        budget.update(total_calls=7, max_calls=8, charged_bytes=56)
        fields["process_budget_json"] = json.dumps(budget)
        extra = json.loads(fields["supplement_reads_json"])
        ok = dict(id=1, count=2, kind="cid", invoked=True, accepted=True, state="complete", rejection="",
                  source_epoch=extra["connection_epoch"], cancellation_observed=False, operation_deadline_exceeded=False,
                  transport_win32=0, transport_succeeded=True, backend_copy_attempted=True,
                  status=0, validation_reason="", transferred_bytes=8)
        extra.update(call_limit=131071, byte_limit=16 << 20, charged_calls=2, charged_bytes=16, recorded=2,
                     invoked=2, accepted=2, lookups=0, undescribed=0, stopped="", outcomes=[ok])
        fields["supplement_reads_json"] = json.dumps(extra)

    def raw(items):
        return b"".join(json.dumps(row).encode() + b"\n" for row in items)

    def read(items, code):
        data = raw(items)
        return run(data, code, recording=hashlib.sha256(data).hexdigest(), cid=True)

    data = raw(rows)
    run(data, 2, cid=True)
    assert "cid" not in run(data, 0, recording=hashlib.sha256(data).hexdigest())
    summary = read(rows, 0)["cid"]
    assert summary["matched"] and summary["passed"] and summary["max_collector_ms"] == 2
    assert summary["complete"] == summary["published"] == summary["operations"] == 3
    assert summary["attempts"] == 4 and summary["retries"] == summary["recovered"] == 1
    assert summary["known_transports"] == summary["matched_calls"] == summary["requests"] == 6

    def changed(section, path, value):
        copy = deepcopy(rows)
        fields = copy[1]["evidence"]
        obj = field = json.loads(fields[section])
        for k in path[:-1]:
            obj = obj[k]
        if value == "remove":
            del obj[path[-1]]
        else:
            obj[path[-1]] = value
        fields[section] = json.dumps(field)
        return copy

    inv, extra = "inventory_queries_json", "supplement_reads_json"
    history = ("collectors", 3, "cid_attempts")
    group = ("outcomes", 0)
    missing = read(changed(inv, history, "remove"), 3)["cid"]
    assert missing["missing_history"] == 1 and not missing["matched"]
    shared = read(changed(extra, group + ("kind",), "handle_owners"), 3)["cid"]
    assert shared["unmatched_reads"] == 1 and not shared["matched"]
    changes = ((inv, history + ("attempts", 1, "sequence"), 1),
               (inv, history + ("total_reads", "failed"), 1),
               (inv, history + ("attempts", 1, "classification", "system_seen"), False),
               (inv, ("collectors", 3, "id"), 3), (inv, ("collectors", 3, "end_ms"), "9"),
               (inv, ("collectors", 3, "start_ms"), "010"), (extra, ("recorded",), 1),
               (extra, ("accepted",), 1), (extra, ("undescribed",), 1), (extra, ("call_limit",), 131072),
               (extra, group + ("source_epoch",), "100"), (extra, group + ("transport_succeeded",), 1),
               (extra, group + ("accepted",), 1), (extra, group + ("status",), False),
               (extra, group + ("backend_copy_attempted",), False), (extra, group + ("count",), 3),
               (extra, group + ("transferred_bytes",), 7), (extra, group + ("transferred_bytes",), 9),
               (extra, group + ("rejection",), "deadline"))
    for args in changes:
        copy = raw(changed(*args))
        reject(lambda: API["read_parts"]([(io.BytesIO(copy), len(copy), hashlib.sha256(copy).hexdigest())],
                                         None, False, False, False, require_cid=True))
    print(f"Simulated CID recording passed, {len(changes)} rehashed changes rejected")


def recording_controls(run, case, end):
    rows = native_rows(case, end)
    cid_recording_controls(run, rows)
    images = runpy.run_path(str(SCRIPT.with_name("test-kmon-image-progress.py")))
    images["image_controls"](run, rows, API, reject)
    publication = runpy.run_path(str(SCRIPT.with_name("test-kmon-image-publication.py")))
    publication["publication_controls"](run, rows, API, reject)
    epoch = json.loads(rows[1]["evidence"]["process_reads_json"])["connection_epoch"]

    def encode(items):
        return b"".join(json.dumps(row).encode() + b"\n" for row in items)

    def digest(data):
        return hashlib.sha256(data).hexdigest()

    def read(items):
        raw = encode(items)
        return API["read_session"](io.BytesIO(raw), len(raw), recording_sha256=digest(raw))["recording"]

    def edit(section, **updates):
        result = deepcopy(rows)
        fields = result[1]["evidence"]
        value = json.loads(fields[section])
        value.update(updates)
        fields[section] = json.dumps(value)
        return result

    raw = encode(rows)
    expected = dict(missing_sequences=0, missing_context=0, operations=3, supplement_rows=3,
                    missing_supplements=0, supplement_refused=0, connection_changes=0,
                    final_drain=True, matched=True, passed=True)
    same(run(raw, 0, recording=digest(raw).upper())["recording"], expected)
    rotation_controls(run, raw)
    assert "recording" not in run(raw, 0, outcomes=True)
    run(raw, 1, recording="0" * 64)
    run(raw, 2, recording="g" * 64)
    run(raw, 2, recording="1" * 63)
    run(raw[:-1] + b" \n", 1, recording=digest(raw))
    run(end, 3, recording=digest(end))
    # An unrelated process has its own session. Ordinal gaps are legal.
    other = deepcopy(rows)
    other.insert(1, dict(kind="other", evidence=dict(session_id="4")))
    other.insert(3, dict(kind="coverage.pipeline", evidence=dict(rows[-3]["evidence"], final_drain="false")))
    for i, row in enumerate(other, 1):
        row["seq"] = i
    same(read(other), expected)
    for i, row in enumerate(rows):
        for key, wrong in (("boot_id", "cd" * 16), ("boot_id", "0" * 32), ("session_id", "5"),
                           ("display_suppressed", True), ("observation_schema", "unknown")):
            changed = deepcopy(rows)
            changed[i]["evidence"][key] = wrong
            reject(lambda: read(changed))
            del changed[i]["evidence"][key]
            same(read(changed), dict(expected, missing_context=1, matched=False, passed=False))
    for section, key, wrong in (
            ("process_reads_json", "source_id", "synthetic-candidate-recording"),
            ("process_reads_json", "allow_residency_changes", 0), ("process_reads_json", "receipts", []),
            ("process_reads_json", "scope", "other"), ("inventory_queries_json", "consistency", "single_read"),
            ("inventory_queries_json", "clock", "windows_tick_count_ms"),
            ("supplement_reads_json", "operation_id", "different"), ("supplement_reads_json", "source_id", "other"),
            ("supplement_reads_json", "connection_epoch", "01"), ("supplement_reads_json", "charged_calls", True),
            ("supplement_reads_json", "charged_bytes", 9), ("supplement_reads_json", "payload_exported", 0),
            ("supplement_reads_json", "invoked", 0), ("supplement_reads_json", "address_space", {}),
            ("supplement_reads_json", "allow_residency_changes", True), ("supplement_reads_json", "refused", False)):
        reject(lambda: read(edit(section, **{key: wrong})))
    for pid, created, suffix in (("502", "123456", "4"), ("501", "123457", "4"), ("0501", "123456", "4"),
                                 ("0", "123456", "4"), ("501", "123456", "2"), ("501", "123456", "03"),
                                 ("501", "123456", "7"), ("501", "123456", str(1 << 64))):
        changed = deepcopy(rows)
        for section in ("process_reads_json", "process_budget_json", "inventory_queries_json", "supplement_reads_json"):
            fields = changed[1]["evidence"]
            value = json.loads(fields[section])
            source = f"native_kernel:{pid}:{created}:{epoch}"
            value["operation_id"] = f"hiddenproc:{source}:{suffix}"
            if "source_id" in value:
                value["source_id"] = source
            fields[section] = json.dumps(value)
        reject(lambda: read(changed))
    for i, seq in ((2, 2), (4, 1)):
        changed = deepcopy(rows)
        changed[i]["seq"] = seq
        reject(lambda: read(changed))
    reject(lambda: read(rows + [dict(kind="other", seq=7)]))
    changed = deepcopy(rows)
    changed[3]["evidence"]["final_drain"] = "false"
    same(read(changed), dict(expected, final_drain=False, matched=False, passed=False))
    changed = deepcopy(rows)
    changed[1], changed[3] = changed[3], changed[1]
    changed[1]["seq"], changed[3]["seq"] = 2, 4
    reject(lambda: read(changed))
    same(read(rows[:4] + rows[5:]), dict(expected, missing_sequences=1, matched=False, passed=False))
    changed = deepcopy(rows)
    for section in ("process_reads_json", "process_budget_json", "inventory_queries_json", "supplement_reads_json"):
        fields = changed[1]["evidence"]
        value = json.loads(fields[section])
        source = "native_kernel:501:123456:987"
        value["operation_id"] = f"hiddenproc:{source}:4"
        if "source_id" in value:
            value.update(source_id=source, connection_epoch="987")
        fields[section] = json.dumps(value)
    same(read(changed), dict(expected, connection_changes=2, matched=False, passed=False))

    def spaces(**changes):
        result = deepcopy(rows)
        for row in result[:3]:
            for section in ("process_reads_json", "supplement_reads_json"):
                item = json.loads(row["evidence"][section])
                item["address_space"].update(changes)
                row["evidence"][section] = json.dumps(item)
        return result

    same(read(spaces(virtual_bits=57, physical_bits=52, legacy_assumed=False)), expected)
    same(read(spaces(physical_bits=0, kernel_minimum="0", user_maximum="0")), expected)
    for key, bad in (("physical_bits", True), ("physical_bits", 31), ("physical_bits", 53),
                     ("pointer_bytes", 4), ("legacy_assumed", 1), ("virtual_bits", 57), ("virtual_bits", 9999),
                     ("kernel_minimum", str((1 << 64) - (1 << 47) - 1)), ("user_maximum", str(1 << 47))):
        reject(lambda: read(spaces(**{key: bad})))
    changed = deepcopy(rows)
    del changed[1]["evidence"]["supplement_reads_json"]
    missing = encode(changed)
    same(run(missing, 3, recording=digest(missing))["recording"],
         dict(expected, supplement_rows=2, missing_supplements=1, matched=False, passed=False))
    budget = json.loads(changed[1]["evidence"]["process_budget_json"])
    budget["groups"][2].update(calls=0, bytes=0)
    budget.update(total_calls=5, charged_bytes=40)
    changed[1]["evidence"]["process_budget_json"] = json.dumps(budget)
    same(read(changed), dict(expected, supplement_rows=2))
    refused = encode(edit("supplement_reads_json", refused=1))
    same(run(refused, 3, recording=digest(refused))["recording"], dict(expected, supplement_refused=1, passed=False))
    print("Simulated native recording, separately retained digest, collector and shutdown checks passed")


def cli(steady, churn, failed, controls, distribution):
    def line(case, **extra):
        fields = dict(session_end_json=json.dumps(case["end"]), candidate_gaps_json=json.dumps(case["gaps"]))
        if "revisits" in case:
            fields["candidate_revisits_json"] = json.dumps(case["revisits"])
        fields.update(extra)
        return json.dumps(dict(seq=12, kind="coverage.process_session_end", evidence=fields)).encode() + b"\n"

    with tempfile.TemporaryDirectory(prefix="candidate-gaps-") as directory:
        path = Path(directory) / "closed.jsonl"
        prefix = b'\xef\xbb\xbf{"seq":7,"kind":"other"}\n'
        def run(raw, code, limit=None, require_revisit=False, batches=False, outcomes=False, recording=None,
                next_logs=(), period=None, default_rotation=False, phases=False, cid=False, images=False,
                publication=False):
            path.write_bytes(raw)
            args = [sys.executable, "-I", "-B", str(SCRIPT), "--live-log", str(path)]
            if limit is not None:
                args += ["--max-candidate-gap-ms", str(limit)]
            if require_revisit:
                args.append("--require-initial-revisit")
            if batches:
                args.append("--require-batches")
            if outcomes:
                args.append("--require-outcomes")
            if recording is not None:
                args += ["--require-recording", recording]
            if period is not None:
                args += ["--require-scan-period-ms", str(period)]
            if phases:
                args.append("--require-scan-phases")
            if cid:
                args.append("--require-cid")
            if images:
                args.append("--require-image-progress")
            if publication:
                args.append("--require-image-publication")
            if default_rotation:
                args.append("--require-default-rotation")
            whole = hashlib.sha256(raw)
            for i, (data, expected) in enumerate(next_logs):
                other = path
                if data is not None:
                    other = path.parent / f"part-{i}.jsonl"
                    other.write_bytes(data)
                    whole.update(data)
                args += ["--next-log", str(other), expected]
            p = subprocess.run(args, capture_output=True, timeout=60)
            assert p.returncode == code and bool(p.stdout) == (code in (0, 3)), (p.returncode, p.stderr)
            if p.stdout:
                data = json.loads(p.stdout)
                assert data["receipt_sha256"] == whole.hexdigest()
                return data
        concentrated, distributed = distribution
        def encode_row(i, parts):
            return json.dumps(read_row(i, parts)).encode() + b"\n"

        def journal(case):
            return [encode_row(i, batch_parts(r)) for i, r in enumerate(case["rounds"], 1)] + [line(case)]

        recording_controls(run, distributed, line(distributed))
        schedule_controls(run, steady, line(steady), line(controls[2]))
        events = journal(distributed)
        full = b"".join(events)
        assert "batches" not in run(full, 0)
        assert run(full, 0, 1, True, True)["batches"]["passed"]
        same(run(full, 0, outcomes=True)["batches"]["outcomes"]["boundaries"], 6)
        assert run(full, 0, 1, True, True, True)["batches"]["outcomes"]["passed"]
        assert not run(b"".join(journal(controls[-1])), 3, outcomes=True)["batches"]["outcomes"]["passed"]
        assert run(b"".join(journal(concentrated)), 3, 1, True, True)["batches"]["passed"]
        for example in controls:
            if example["name"] == "repeated_stop":
                continue
            expected = example["name"] in ("changed_and_departed", "maximum")
            result = run(b"".join(journal(example)), 0 if expected else 3, batches=True)
            same(result["batches"]["passed"], expected)
        for i in range(3):
            shortened = b"".join(events[:i] + events[i + 1:])
            missing = run(shortened, 3, batches=True)["batches"]
            same((missing["status"], missing["missing_batches"], missing["candidate_ms"]), ("missing", 1, None))
            assert missing["outcomes"]["initial_waits"] is None
        older = encode_row(2, {}) + events[-1]
        same(run(older, 3, batches=True)["batches"]["missing_evidence"], 1)
        for bad in (events[0] + full, events[1] + events[0] + b"".join(events[2:]), full + events[0],
                    events[0] + encode_row(1, batch_parts(distributed["rounds"][1])) + b"".join(events[2:])):
            run(bad, 1, batches=True)
        parts = batch_parts(distributed["rounds"][1])
        skipped = deepcopy(parts)
        skipped["candidate_batch_json"] = dict(schema="kn.candidate_batch.v1", batch=0, status="not_run")
        skipped["candidate_outcomes_json"] = dict(schema="kn.candidate_outcomes.v1", batch=0, status="not_run")
        skipped["process_budget_json"]["stopped"] = "deadline"
        skipped["inventory_queries_json"]["collectors"] = skipped["inventory_queries_json"]["collectors"][:4]
        for started in (True, False):
            if not started:
                skipped["discovery_json"] = dict(schema="kn.process_discovery.v1", measured=False)
                del skipped["inventory_queries_json"]
            info = run(encode_row(1, skipped) + line(controls[2]), 3, batches=True)["batches"]
            same((info["not_run"], info["budget_stops"]["deadline"], info["candidate_slots"]), (1, 1, 0))
            same(info["collectors"]["cid"]["observed"], int(started))
        def replace(parts):
            return events[0] + encode_row(2, parts) + b"".join(events[2:])
        for section, key, value in (
                ("candidate_batch_json", "inventory_complete", 1), ("candidate_batch_json", "left_waiting", 1),
                ("candidate_batch_json", "source_epoch", 2), ("candidate_batch_json", "started_ms", 1),
                ("candidate_batch_json", "batch", True), ("candidate_batch_json", "open_histories", 3),
                ("candidate_batch_json", "success_revisits", 0), ("candidate_batch_json", "left_unattempted", 1),
                ("candidate_batch_json", "batch_limit", 129), ("arrival_reservation_json", "entered", 1),
                ("discovery_json", "candidates", 1), ("discovery_json", "cid_and_hint", 0),
                ("inventory_queries_json", "operation_id", "other"), ("process_budget_json", "finished", 1),
                ("process_budget_json", "stopped", "other"), ("process_reads_json", "refused", False),
                ("process_budget_json", "charged_bytes", 49), ("process_budget_json", "max_calls", 5),
                ("process_budget_json", "age_ms", 9), ("process_budget_json", "parse_ms", 1000),
                ("process_reads_json", "connection_epoch", 1)):
            bad = deepcopy(parts)
            bad[section][key] = value
            run(replace(bad), 1, batches=True)
        for k in parts:
            bad = deepcopy(parts)
            del bad[k]
            if k == "candidate_outcomes_json":
                assert run(replace(bad), 0, batches=True)["batches"]["passed"]
                missing = run(replace(bad), 3, outcomes=True)["batches"]["outcomes"]
                same(missing["missing"], 1)
                assert missing["initial_waits"] is None
                continue
            run(replace(bad), 3 if k == "candidate_batch_json" else 1, batches=True)
        for key, value in (("batch", 1), ("status", "source_changed"), ("source_epoch", True), ("schema", "")):
            bad = deepcopy(parts)
            bad["candidate_outcomes_json"][key] = value
            run(replace(bad), 1, outcomes=True)
        for index in (4, 5):
            bad = deepcopy(parts)
            bad["inventory_queries_json"]["collectors"][index]["complete"] = False
            run(replace(bad), 1, outcomes=True)
        bad = deepcopy(parts)
        counts = bad["candidate_outcomes_json"]["completed"]
        counts.update(discrepancy=0, identity_unavailable=2)
        run(replace(bad), 1, batches=True)
        counts.update(discrepancy=1, identity_unavailable=0, incomplete_comparison=1)
        run(replace(bad), 1, outcomes=True)
        counts.update(incomplete_comparison=0, unclassified=1)
        summary = run(replace(bad), 3, outcomes=True)["batches"]
        assert summary["passed"] and not summary["outcomes"]["passed"]
        for k in ("eligible_by_mask", "reserved_by_mask"):
            for i in range(64):
                bad = deepcopy(parts)
                bad["discovery_json"][k][i] += 1
                reject(lambda: API["BatchCheck"]().add(read_row(2, bad)))
        for i in range(4):
            bad = deepcopy(parts)
            collectors = bad["inventory_queries_json"]["collectors"]
            collectors[i]["published"] += 1
            if i < 2:
                collectors[i + 4]["published"] -= 1
            run(replace(bad), 1, batches=True)
        partial = controls[3]
        stopped = batch_parts(partial["rounds"][0])
        inventory = stopped["inventory_queries_json"]["collectors"]
        inventory[3].update(stopped="call_limit", observed=7, published=0)
        d = stopped["discovery_json"]
        d.update(cid_and_hint=0, cid_table=0)
        d["eligible_by_mask"][63], d["eligible_by_mask"][55] = 0, 1
        def combined():
            return encode_row(1, stopped) + b"".join(journal(partial)[1:])
        info = run(combined(), 3, batches=True)["batches"]
        same(info["collectors"]["cid"], dict(observed=8, published=1, withheld=7, stops=dict(call_limit=1)))
        same(info["budget_stops"]["call_limit"], 0)
        for reason in ("", "unknown", False):
            inventory[3]["stopped"] = reason
            run(combined(), 1, batches=True)
        for section, key, value in (("process_reads_json", "refused", 1), ("process_reads_json", "connection_epoch", "2"),
                                    ("process_budget_json", "stopped", "call_limit")):
            changed = deepcopy(parts)
            changed[section][key] = value
            result = run(replace(changed), 3, 1, True, True)
            assert result["batches"]["status"] == "partial" and result["initial_revisit"]["passed"]
            assert result["budget"]["passed"]
        # The aggregate remains valid on its own. The event order and
        # both end ticks also match. Only the roster-time integral differs.
        first = batch_parts(controls[0]["rounds"][0])
        changed = batch_parts(controls[0]["rounds"][2])
        changed["candidate_batch_json"]["started_ms"] += 1
        wrong = encode_row(1, first) + journal(controls[0])[1] + encode_row(3, changed) + line(controls[0])
        run(wrong, 0)
        run(wrong, 1, batches=True)
        same(concentrated["gaps"], distributed["gaps"])
        same(concentrated["end"], distributed["end"])
        assert concentrated["gaps"]["initial"]["revisit"]["count"] == 2
        for case, repeated in ((concentrated, 1), (distributed, 2)):
            assert run(line(case), 0, 1)["budget"]["passed"]
            ok = repeated == 2
            result = run(line(case), 0 if ok else 3, 1, True)
            same(result["initial_revisit"], dict(status="measured", retained=2, waiting_for_first=0,
                                                 observed_once=2 - repeated, revisited=repeated, passed=ok))
            assert result["budget"]["passed"]
        assert not run(line(distributed), 3, 0, True)["budget"]["passed"]
        # Replaying the same successes one batch after an empty first
        # roster cannot qualify a continuing initial population.
        only_later = deepcopy(distributed)
        for name in ("end", "gaps", "revisits"):
            only_later[name]["batch"] += 1
        only_later["gaps"]["returned"] += 1
        for name in ("gaps", "revisits"):
            item = only_later[name]
            item["initial"], item["later"] = item["later"], item["initial"]
        result = run(line(only_later), 3, 1, True)
        assert result["budget"]["passed"] and result["initial_revisit"]["retained"] == 0
        # A missed scan keeps the counts but disqualifies the session.
        partial = deepcopy(distributed)
        partial["gaps"]["failed"] = 1
        partial["revisits"]["status"] = partial["gaps"]["status"] = "partial"
        result = run(line(partial), 3, require_revisit=True)
        assert result["initial_revisit"]["revisited"] == 2
        assert not result["initial_revisit"]["passed"]
        legacy = dict(distributed)
        del legacy["revisits"]
        assert "initial_revisit" not in run(line(legacy), 0)
        assert run(line(legacy), 3, require_revisit=True)["initial_revisit"]["status"] == "missing"
        for invalid in ("null", "[]", "{}", '{"schema":"x","schema":"x"}', None):
            run(line(legacy, candidate_revisits_json=invalid), 1)
        for key in ("batch", "schema", "started_ms", "cutoff_ms", "status", "source_epoch", "initial", "later"):
            bad = deepcopy(distributed)
            bad["revisits"][key] = False
            run(line(bad), 1)
        for key in ("left", "invalidated", "tail"):
            for name in ("revisited", "repeat_successes"):
                for value in (True, -1, 0 if key == "tail" else 1, 3, 1 << 64):
                    bad = deepcopy(distributed["revisits"])
                    bad["initial"][key][name] = value
                    reject(lambda: API["check_revisits"](API["analyze"](distributed["end"], distributed["gaps"]), bad))
        # Both candidates succeeded initially. Only one succeeded in
        # batch two. A second zero-duration revisit cannot fit either batch.
        pair = dict(end=dict(scope="last_candidate_queue", status="measured", batch=2, source_epoch=1,
                             finished_ms=0, cutoff_ms=1, inventory_complete=True, candidates=2, unattempted=0,
                             bin_upper_ms=[0, 999, 4999, 29999, 59999],
                             waiting_for_first=dict(count=0, max_ms=None, bins=[0] * 6),
                             open_histories=dict(count=1, max_ms=1, bins=[0, 1, 0, 0, 0, 0]),
                             last_successful=dict(count=1, max_ms=1, bins=[0, 1, 0, 0, 0, 0])),
                    gaps=dict(scope="candidate_residence", status="measured", batch=2, source_epoch=1,
                              started_ms=0, cutoff_ms=1, candidate_ms=2, returned=2, incomplete=0,
                              no_device=0, no_inventory=0, failed=0, later=cohort(0, 0),
                              initial=cohort(2, 0, first=[0, 0], revisit=[0], tail_observed=[1, 1])))
        assert run(line(pair), 0, 1)["budget"]["passed"]
        # In two batches only one of these two residences can have
        # repeated, since only one was successful in the final batch.
        pair["revisits"] = deepcopy(concentrated["revisits"])
        pair["revisits"]["batch"] = 2
        pair["revisits"]["initial"]["tail"]["repeat_successes"] = 1
        assert run(line(pair), 3, 1, True)["initial_revisit"]["observed_once"] == 1
        pair["revisits"]["initial"]["tail"]["revisited"] = 2
        run(line(pair), 1)
        del pair["revisits"]
        pair["gaps"]["initial"]["revisit"]["count"] = 2
        run(line(pair), 1, 1)
        body = line(steady)
        for changed in shifted_times(steady, churn, failed):
            run(line(changed), 1)
            run(line(changed), 1, (1 << 64) - 1, True)
        predated = deepcopy(steady)
        predated["end"]["finished_ms"] = steady["gaps"]["started_ms"] + 1
        run(line(predated), 1, (1 << 64) - 1)
        ok = run(prefix + body, 0)
        assert ok["line"] == 2 and ok["sequence"] == 12
        peak = ok["max_gap_ms"]
        assert run(body, 0, peak)["budget"]["passed"]
        assert not run(body, 3, peak - 1)["budget"]["passed"]
        churn_peak = run(line(churn), 0, (1 << 64) - 1)["max_gap_ms"]
        assert run(line(churn), 0, churn_peak)["budget"]["passed"]
        assert run(line(churn), 0, churn_peak, True)["initial_revisit"]["passed"]
        assert not run(line(churn), 3, churn_peak - 1)["budget"]["passed"]
        assert not run(line(failed), 3, (1 << 64) - 1)["budget"]["passed"]
        for row in controls:
            if row["name"] == "repeated_stop":
                run(line(row), 1)
            else:
                assert not run(line(row), 3, (1 << 64) - 1)["budget"]["passed"]
        run(body, 2, -1)
        run(body, 2, 1 << 64)
        legacy = json.loads(body)
        del legacy["evidence"]["candidate_gaps_json"]
        for raw in (body + body, prefix, body[:-1], body + b"{", line(steady, candidate_gaps_json='{"x":1,"x":0}'),
                    line(steady, candidate_gaps_json=None), json.dumps(legacy).encode() + b"\n",
                    line(steady, session_end_json=json.dumps(churn["end"])), b"x" * (8 << 20) + b"\n"):
            run(raw, 1)
        path.write_bytes(body)
        (path.parent / "other").write_bytes(body)

        class Changed:
            def is_file(self):
                return path.is_file()

            def open(self, mode):
                return path.open(mode)

            def stat(self):
                return (path.parent / "other").stat()
        reject(lambda: API["live_log"](Changed()))


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True, help="standalone hidden-process self-test")
    args = parser.parse_args()
    payload = API["decode"](subprocess.check_output([args.exe.resolve(), "--gaps-json"], timeout=180).decode())
    assert payload["driver_loaded"] is False and payload["schema"] == "kn.candidate_gap_test.v1"
    series = payload["series"]
    assert [(r["size"], r["arrivals"], r["pressure"]) for r in series] == [
        (size, arrivals, pressure) for size in (257, 1025) for arrivals in (0, 64) for pressure in (False, True)]
    for case in series:
        history(case)
    healthy = payload["healthy_tight"]
    assert [(r["size"], r["arrivals"]) for r in healthy] == [
        (size, arrivals) for size in (257, 1025) for arrivals in (0, 64)]
    for case in healthy:
        history(case, healthy_tight=True)
    returning = payload["returning"]
    same([(c["size"], c["arrivals"], c["pressure"]) for c in returning],
         [(257, 64, False), (1025, 8, False), (1025, 64, False)])
    for case in returning:
        history(case, returning=True)
    examples(payload["examples"])
    decision_controls(payload["decisions"])
    check_initial_waits()
    check_pair_intervals()
    check_batches(series + healthy + returning + payload["examples"] + payload["distribution"])
    check_residence_times()
    corruptions(series[-1])
    owned = runpy.run_path(str(SCRIPT.with_name("test-owned-revisits.py")))
    owned["controls"](series[:2], simulated_schedule)
    cli(series[4], series[6], series[7], payload["examples"], payload["distribution"])
    print("candidate residence and closed-log controls passed")


if __name__ == "__main__":
    main()
