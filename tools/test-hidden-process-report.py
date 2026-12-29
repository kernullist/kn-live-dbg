"""Check synthetic cross-view reports with an independent JSON oracle."""
import argparse
import json
import math
import subprocess
from pathlib import Path


def check_boundary_rounds(exe):
    run = subprocess.run([str(exe), "--boundary-json"], check=True, capture_output=True, text=True, timeout=45)
    reports = json.loads(run.stdout)
    # Two comparisons leave 11 ticks each. Only five complete pairs
    # fit. Rotate admitted PIDs separately from successful second reads.
    expected = [(100, 101, 102), (102, 103, 104), (104, 100, 101, 102, 103),
                (105, 106, 107, 100, 101), (), (104, 102, 103), (100, 101, 102), (102, 103)]
    rotating = {2: {100, 101, 102, 103, 104}, 3: {105, 106, 107, 100, 101}, 4: {102, 103, 104, 105, 106}}
    assert len(reports) == len(expected)
    since = {}
    for index, (report, calls) in enumerate(zip(reports, expected)):
        s = report["scheduling"]
        assert s["policy"] == "fair-fresh-batch-v3" and s["after_policy"] == "oldest-boundary-v3"
        assert s["success_revisit_measured"] is False
        assert s["revisit_status"] == ("source_changed" if index == 7 else "measured")
        if index == 7:
            check_visit_totals(s, 0, [], [], [])
            assert not s["waiting_for_first"] and s["max_first_pending_ms"] is None
            assert not s["retry_completed"] and not s["new_priority_completed"]
        admitted = rotating.get(index, set(range(100, 108)))
        assert s["candidates"] == len(report["records"]) == 8 and s["deferred"] == 8 - len(admitted)
        assert s["attempted"] == s["before_on_time"] == len(admitted)
        assert s["source_epoch"] == (1 if index < 6 else 2)
        assert s["batch_limit"] == (5 if index in rotating else 128)
        assert s["pair_budget"]["slow_comparison_ms"] == (4989 if index in rotating else None)
        assert s["admission_offset"] == [0, 0, 0, 5, 2, 7, 0, 0][index]
        assert s["after_offset"] == [0, 2, 4, 1, 6, 6, 0, 2][index]
        assert s["completion_spacing"] == [0, 0, 8, 5, 5, 5, 0, 0][index]
        assert s["recover_boundary"] is (index == 5)
        assert report["coverage_complete"] is False
        if index in (0, 6):
            since = dict.fromkeys(range(100, 108), s["started_ms"])
        completed = calls if index in rotating else calls[:2] if index != 7 else ()
        assert s["completed_boundaries"] == len(completed) and s["after_attempted"] == len(calls)
        waits = []
        for offset, pid in enumerate(completed, 1):
            end = report["comparison_finished_ms"] + offset
            waits.append(end - since[pid])
            since[pid] = end
        assert s["max_completed_boundary_wait_ms"] == max(waits, default=0)
        pending = s["finished_ms"] - min(since.values())
        assert s["max_pending_boundary_wait_ms"] == (0 if index == 7 else pending)
        assert [r["pid"] for r in report["records"]] == list(since)
        for r in report["records"]:
            pid, q = r["pid"], r["qualification"]
            assert q["attempted"] == (pid in admitted) and q["after_attempted"] == (pid in calls)
            assert q["boundary_complete"] == (pid in completed)
            assert q["source_changed"] == (index == 7)
            if index == 7:
                assert r["reason"] == "source_changed"
            elif pid not in completed:
                assert r["reason"] == "qualification_budget" and not q["after"]["identity_valid"]
            elif pid == 100:
                assert r["reason"] == "identity_unavailable" and not q["budget_exceeded"]
            else:
                assert q["before"]["create_time"] == q["after"]["create_time"] == hex(100000 * (index + 2) + pid)
            assert r["suspicious"] == (pid in completed and pid != 100)
            assert r["unverified"] != r["suspicious"]
        assert report["unverified"] == 8 - report["suspicious"] == sum(r["unverified"] for r in report["records"])
    print("hidden-process boundary JSON oracle passed: 8 batches, short deadlines, failures and source changes")


def check_visit_totals(s, successes, revisits, gaps, ages):
    assert s["revisit_policy"] == "sampled-active-v1"
    assert s["timed_successes"] == successes
    assert s["success_revisits"] == len(revisits) == len(gaps)
    assert s["success_revisit_measured"] is bool(revisits)
    assert s["open_histories"] == len(ages)
    assert s["max_revisit_ms"] == max(revisits, default=None)
    assert s["max_between_windows_ms"] == max(gaps, default=None)
    assert s["max_open_age_ms"] == max(ages, default=None)


def check_visit_examples(examples):
    assert len(examples) == 10
    previous = {}
    for i, example in enumerate(examples):
        batch, event = example["batch"], example["event"]
        s = batch["scheduling"]
        assert s["scope"] == "reported_batch" and s["candidates"] == 2
        assert event["records"] == batch["records"][:1]
        assert event["scheduling"] == dict(s, scope="parent_batch")
        assert s["source_epoch"] == (1 if i < 6 else 2)
        assert s["revisit_status"] == ("clock_conflict" if i == 8 else "measured")
        start = [5100, 10114, 15128, 20142, 25156, 30170, 35170, 40184, 5000, 10014][i]
        end = start + (0 if i == 5 else 14)
        assert (s["started_ms"], s["finished_ms"]) == (start, end)
        if i in (4, 6, 8):  # New lifetime, new source, regressing clock.
            previous.clear()
        revisits, gaps, ages = [], [], []
        successes = 0
        assert [r["pid"] for r in batch["records"]] == [100, 101]
        for offset, row in enumerate(batch["records"]):
            before = start + offset if i not in (5, 8) else None
            after = before + 13 if before is not None else None
            prior, last = previous.get(offset, (None, None))
            success = after is not None and not (offset == 0 and i in (1, 2))
            elapsed = gap = age = missed = None
            if success:
                state = "first_success"
                successes += 1
                if prior is not None:
                    state = "revisit"
                    elapsed, gap, missed = after - prior, before - prior, i - last - 1
                    revisits.append(elapsed)
                    gaps.append(gap)
                previous[offset] = after, i
            elif prior is not None:
                state = "open_history"
                age, missed = end - prior, i - last
                ages.append(age)
            else:
                state = "not_measured"
            assert row["discovery_create_time"] is None
            assert row["qualification_visit"] == {
                "state": state, "before_started_ms": before, "after_finished_ms": after,
                "retry_eligible": False, "new_priority": i in (0, 6),
                "first_wait_ms": after - start if state == "first_success" else None,
                "prior_invalidated": i == 4, "previous_success_ms": prior, "missed_batches": missed,
                "revisit_ms": elapsed, "between_windows_ms": gap, "open_age_ms": age,
            }, (i, offset, row["qualification_visit"])
        check_visit_totals(s, successes, revisits, gaps, ages)
        assert s["waiting_for_first"] == 0 and s["max_first_pending_ms"] is None
        assert s["max_first_wait_ms"] == (14 if i in (0, 4, 6, 9) else None)
        assert s["new_priority_completed"] == (2 if i in (0, 6) else 0)


def retry_spacing(failures):
    return (1 + 2 ** (failures - 1)) if failures < 7 else (63 + failures % 2)


def check_service_order(calls, candidates, last_service, optional, offset=0, delay=0):
    # Reconstruct FIFO independently from the order of observed calls.
    order = iter(sorted(candidates, key=last_service.__getitem__))
    served = set()
    head = next(order)
    for position, pid in enumerate(calls, 1):
        while head in served:
            head = next(order)
        if pid != head:
            assert position > delay and (offset + position - delay) % 4 == 0, (position, pid, head)
            assert pid in optional, (position, pid, head)
        served.add(pid)


def check_priority_history(s, event, before, done, arrivals, due, reserved, index):
    assert s["policy"] == ("fair-fresh-batch-v4" if reserved else "fair-fresh-batch-v3")
    assert s["after_policy"] == "oldest-boundary-v3"
    count = len(arrivals) if reserved else 0
    attempted = len(arrivals.intersection(before)) if index else 0
    paired = len(arrivals.intersection(done)) if index else 0
    expected = dict(scope="candidate_arrivals", batch=index + 1, source_epoch=1,
                    entered=len(arrivals) if index else None, reserved=count, attempted=attempted,
                    paired=paired, succeeded=paired, single_cost=reserved and index == 1)
    actual = s["arrival_reservation"]
    assert actual == expected and all(type(actual[k]) is type(v) for k, v in expected.items())
    assert s["retry_eligible"] == len(due)
    assert s["retry_attempted"] == len(due.intersection(before))
    assert s["retry_completed"] == len(due.intersection(done))
    assert s["new_priority_completed"] == len(arrivals.intersection(done))
    visit = event["records"][0]["qualification_visit"]
    assert visit["retry_eligible"] is (100 in due) and visit["new_priority"] is False
    assert visit["first_wait_ms"] == s["finished_ms"] - 5100
    assert s["timed_successes"] + s["open_histories"] + s["waiting_for_first"] == s["candidates"]


def check_turnover(s, batch, status, epoch, start, current, complete=True, *,
                   prior=None, retained=0, waiting=0, unattempted=0, opened=0, successful=0,
                   first_age=None, open_age=None):
    previous, finish, prior_complete = prior if prior is not None else (None, None, None)
    left = waiting + opened + successful
    if prior is not None:
        assert previous == retained + left and retained <= current and unattempted <= waiting
        assert (first_age is not None) == bool(waiting) and (open_age is not None) == bool(opened)
    expected = {
        "scope": "adjacent_candidate_pids", "status": status, "source_epoch": epoch,
        "batch": batch, "started_ms": start, "inventory_complete": complete,
        "previous_inventory_complete": prior_complete, "previous_finished_ms": finish,
        "previous": previous, "current": current, "retained": retained, "added": current - retained,
        "left": left, "left_waiting_for_first": waiting, "left_unattempted": unattempted,
        "left_open": opened, "left_successful": successful, "max_first_to_scan_ms": first_age,
        "max_open_to_scan_ms": open_age,
    }
    if prior is None:
        for key in ("retained", "added", "left", "left_waiting_for_first", "left_unattempted",
                    "left_open", "left_successful"):
            expected[key] = None
    assert (s["source_epoch"], s["started_ms"], s["candidates"]) == (epoch, start, current)
    actual = s["turnover"]
    assert actual == expected and all(type(actual[k]) is type(v) for k, v in expected.items()), (
        batch, expected, actual)


def check_churn(s, i, start, current, last):
    # Only arrivals can leave these series. Rebuild the partition from the
    # prior fixture inputs and the two call lists, never from previous JSON totals.
    if last is None:
        check_turnover(s, 1, "no_baseline", 1, start, len(current))
        return
    pids, before, success, began, ended = last
    left = pids - current
    missed = left - success
    check_turnover(s, i + 1, "compared", 1, start, len(current), prior=(len(pids), ended, True),
                   retained=len(pids & current), waiting=len(missed), unattempted=len(missed - set(before)),
                   successful=len(left & success), first_age=start - began if missed else None)


def check_turnover_examples(reports):
    # At tick 100 PID 100 completes at 114. PID 102 is unreadable.
    # At 116 PID 100 fails and the last second read cancels. At 134 all leave.
    assert len(reports) == 16
    def check(i, *args, **kwargs):
        row = reports[i - 1]
        assert row["inventory_complete"] is (i != 6)
        check_turnover(row["scheduling"], i, *args, **kwargs)

    check(1, "no_baseline", 1, 100, 3)
    check(2, "compared", 1, 116, 4, prior=(3, 116, True), retained=3)
    check(3, "compared", 1, 134, 0, prior=(4, 134, True), waiting=2, opened=1,
          successful=1, first_age=34, open_age=20)
    assert reports[2]["coverage_complete"] and reports[2]["records"] == []
    check(4, "compared", 1, 134, 0, prior=(0, 134, True))
    check(5, "compared", 1, 134, 2, prior=(0, 134, True))
    check(6, "incomplete_inventory", 1, 134, 2, False, prior=(2, 134, True), retained=1,
          waiting=1, unattempted=1, first_age=0)
    check(7, "incomplete_inventory", 1, 134, 0, prior=(2, 134, False),
          waiting=2, unattempted=2, first_age=0)
    check(8, "compared", 1, 134, 3, prior=(0, 134, True))
    assert reports[7]["scheduling"]["success_revisits"] == 0
    check(9, "clock_conflict", 1, 0, 0)
    check(10, "prior_clock_conflict", 1, 0, 2)
    check(11, "compared", 1, 14, 0, prior=(2, 14, True), successful=2)
    check(12, "compared", 1, 14, 2, prior=(0, 14, True))
    check(13, "source_changed", 2, 28, 1)
    check(14, "source_changed", 2, 40, 1)
    check(15, "no_baseline", 3, 51, 1)
    check(16, "clock_conflict", 3, 63, 1)
    print("turnover JSON oracle passed for 16 batches including empty sets and discontinuities")


def check_create_hints(rows):
    assert len(rows) == 12
    names = ("resolved", "unresolved", "replaced", "evicted", "expired", "pending")

    def check(i, now, received, *, publish=True, final=False, valid=True, drain=0,
              offered=(), scans=(0, 0, 0, 0, 0), first=None, **groups):
        assert set(groups) <= set(names)
        summary = {
            "scope": "ingested_create_hints", "phase": "shutdown" if final else "scan",
            "at_ms": now, "clock_valid": valid, "received": received, "drain_received": drain,
            "skipped_device": scans[0], "skipped_inventory": scans[1], "scans_failed": scans[2],
            "scans_returned": scans[3], "incomplete_returned": scans[4],
            "max_first_to_lookup_ms": first,
        }
        for name in names:
            count, exits, age = groups.get(name, (0, 0, None))
            assert exits <= count and (age is not None) == (valid and count > 0)
            summary[name] = {"count": count, "with_exit_hint": exits, "max_ms": age}
        assert sum(summary[name]["count"] for name in names) == received
        expected = {"publish": publish, "summary": summary, "offered": list(offered)}
        # Exact types distinguish a measured zero from false or a missing time.
        assert json.dumps(rows[i], sort_keys=True) == json.dumps(expected, sort_keys=True), i

    # The second create at 110 replaces PID 10's first one at 100.
    # Two exits before that replacement belong to just one receipt.
    check(0, 111, 4, scans=(1, 0, 0, 0, 0), replaced=(1, 1, 10), pending=(3, 0, 9))
    check(1, 120, 4, scans=(1, 1, 0, 0, 0), replaced=(1, 1, 10), pending=(3, 1, 18))
    check(2, 150, 4, scans=(1, 1, 1, 0, 0), offered=(10, 12, 14), first=31,
          resolved=(1, 0, 20), unresolved=(1, 1, 31), replaced=(1, 1, 10), pending=(1, 0, 45))
    done = dict(resolved=(2, 0, 65), unresolved=(2, 1, 31))
    check(3, 180, 5, scans=(1, 1, 1, 1, 1), offered=(10, 12, 14), first=65, replaced=(1, 1, 10), **done)
    check(4, 190, 5, scans=(1, 1, 1, 2, 1), publish=False, first=65, replaced=(1, 1, 10), **done)
    check(5, 400, 8, scans=(1, 1, 1, 2, 1), final=True, drain=2, first=65,
          replaced=(2, 2, 100), pending=(2, 1, 100), **done)
    check(6, 401, 0, final=True, publish=False)

    # PID 99 loses an equal-time tie. Evicting already-served 100 must
    # not undo its return. The other displaced pending PID is 101.
    losses = dict(replaced=(1, 0, 100), evicted=(2, 1, 3))
    check(7, 121000, 516, offered=range(102, 614), scans=(0, 0, 1, 0, 0), first=1,
          resolved=(1, 0, 1), pending=(512, 1, 120000), **losses)
    check(8, 121001, 516, offered=(111, 612, 613), scans=(0, 0, 2, 0, 0), first=1,
          resolved=(1, 0, 1), pending=(3, 0, 119999), expired=(509, 1, 120001), **losses)
    # PID 111 was refreshed at 1100. Its earliest pending tick is still 1000.
    check(9, 121006, 516, final=True, scans=(0, 0, 2, 0, 0), first=120005,
          resolved=(2, 0, 120002), unresolved=(2, 0, 120003), expired=(509, 1, 120001), **losses)
    check(10, 503, 1, offered=(100,), final=True, valid=False, resolved=(1, 0, None))
    check(11, 0, 1, final=True, first=0, resolved=(1, 0, 0))
    print("create-hint JSON oracle passed for 12 reports including overflow, expiry and shutdown")


def check_end(row, status, batch, epoch, finish, cutoff, candidates, *,
              complete=True, unattempted=0, waiting=(), opened=(), successful=()):
    timed = status in ("measured", "incomplete_inventory")

    def group(ages):
        if not timed:
            return None
        # Reconstruct disjoint bins from cumulative lower bounds.
        at_least = [sum(value >= bound for value in ages) for bound in (0, 1, 1000, 5000, 30000, 60000)]
        return {"count": len(ages), "max_ms": max(ages, default=None),
                "bins": [a - b for a, b in zip(at_least, at_least[1:] + [0])]}

    if timed:
        assert candidates == len(waiting) + len(opened) + len(successful)
        assert 0 <= unattempted <= len(waiting)
    expected = {
        "scope": "last_candidate_queue", "status": status, "batch": batch,
        "source_epoch": epoch, "finished_ms": finish, "cutoff_ms": cutoff,
        "inventory_complete": complete if finish is not None else None,
        "candidates": candidates, "unattempted": unattempted if timed else None,
        "bin_upper_ms": [0, 999, 4999, 29999, 59999],
        "waiting_for_first": group(waiting), "open_histories": group(opened),
        "last_successful": group(successful),
    }
    # Compare JSON scalar types too. In Python, False and zero compare equal.
    assert json.dumps(row, sort_keys=True) == json.dumps(expected, sort_keys=True), (row, expected)


def check_end_examples(rows):
    assert len(rows) == 11
    check_end(rows[0], "not_run", 0, None, None, 0, None)
    # PID 102 joined at 100. PID 100 last succeeded at 114, PID 101 at 131.
    check_end(rows[1], "measured", 2, 1, 132, 1114, 3, waiting=[1014], opened=[1000], successful=[983])
    check_end(rows[2], "not_run", 0, None, None, 1114, None)
    check_end(rows[3], "incomplete_inventory", 1, 1, 132, 132, 3,
              complete=False, waiting=[0, 0, 0], unattempted=3)
    check_end(rows[4], "measured", 1, 1, 132, 132, 0)
    check_end(rows[5], "clock_conflict", 1, 1, 144, 143, 1)
    check_end(rows[6], "source_changed", 1, None, 155, 155, 1)
    check_end(rows[7], "interrupted", 2, None, None, 178, None)
    maximum = (1 << 64) - 1
    check_end(rows[8], "measured", 1, 2, 0, maximum, 1, unattempted=1, waiting=[maximum])
    check_end(rows[9], "measured", 10, 2, 60000, 60000, 10, unattempted=10,
              waiting=[0, 1, 999, 1000, 4999, 5000, 29999, 30000, 59999, 60000])
    check_end(rows[10], "clock_conflict", 2, 2, 0, 200, 10)
    print("session-end JSON oracle passed for 11 terminal states and all age boundaries")


def check_series_end(series, stable, current, success, last, start, finish, delay):
    # These controls keep the same stable PIDs throughout. Fresh PIDs
    # occur in exactly one batch. Use call lists for attempts, including late returns.
    attempted = {pid for sample in series["rounds"] for pid in sample["before"]}
    waiting = current - last.keys()
    cutoff = finish + delay
    check_end(series["end"], "measured", len(series["rounds"]), 1, finish, cutoff, len(current),
              unattempted=len(waiting - attempted),
              waiting=[cutoff - (5100 if pid in stable else start) for pid in waiting],
              opened=[cutoff - last[pid] for pid in (current & last.keys()) - set(success)],
              successful=[cutoff - last[pid] for pid in success])


def check_visit_series(series, period=5, interrupted=False):
    size, arrivals, rounds = series["size"], series["arrivals"], series["rounds"]
    assert len(rounds) == 3 * ((size + 31) // 32)
    stable = set(range(100, 100 + size - arrivals))
    previous = {}
    last_before = {pid: (0, -1, pid) for pid in stable}
    last_boundary = last_before.copy()
    first_seen = {}
    retry = {}
    last_churn = None
    retry_calls = fresh_calls = 0
    totals = [0, 0, 0]
    maxima = [0, 0, 0]
    start = 5100
    for i, run in enumerate(rounds):
        current = stable.union(range(10000 + i * 100, 10000 + i * 100 + arrivals))
        previous = {pid: at for pid, at in previous.items() if pid in current}
        before, after, event = run["before"], run["after"], run["sample"]
        reserved = bool(arrivals and i and not interrupted)
        limited = reserved or (not interrupted and i >= 2)
        count, pairs = (80, 80) if limited else (128, 32)
        assert len(before) == len(set(before)) == count and set(before) <= current
        assert len(after) == len(set(after)) == (80 if limited else 33) and set(after) <= set(before)
        done = after[:pairs]
        s = event["scheduling"]
        assert s["scope"] == "parent_batch" and s["revisit_status"] == "measured"
        assert (s["candidates"], s["attempted"], s["after_attempted"]) == (size, count, len(after))
        assert s["completed_boundaries"] == pairs and s["batch_limit"] == count
        assert s["pair_budget"]["slow_comparison_ms"] == (4839 if limited else None)
        assert s["before_on_time"] == count and s["admission_offset"] == s["after_offset"] == 0
        assert not s["recover_boundary"] and s["recovery_delay"] == 0
        assert [r["pid"] for r in event["records"]] == [100]
        assert event["records"][0]["qualification_visit"]["state"] == "without_success"

        # The final call at 5,000 ms cannot count. With the reduced
        # admission limit every pair fits and the batch ends at 4,999.
        finish = start + (4999 if limited else 5000)
        assert (s["started_ms"], s["finished_ms"]) == (start, finish)
        failed = {100}
        if i % period == 1:
            failed.update(range(105, 100 + size - arrivals, 7))
        success = {pid: start + count + 4839 + n for n, pid in enumerate(done, 1) if pid not in failed}
        check_churn(s, i, start, current, last_churn)
        last_churn = current, before, set(success), start, finish
        arrivals_now = current - stable
        due = {pid for pid, (_, next_round) in retry.items() if next_round <= i}
        check_priority_history(s, event, before, done, arrivals_now, due, reserved, i)
        for pid in arrivals_now:
            last_before[pid] = last_boundary[pid] = (i, -1, pid)
        if reserved:
            assert before[-arrivals:] == sorted(arrivals_now)
            assert arrivals_now <= set(done)
            assert len(before) - arrivals >= max(16, (count + 4) // 5)
            check_service_order(before[:-arrivals], stable, last_before, due)
        else:
            check_service_order(before, current, last_before, due | arrivals_now)
        check_service_order(after, before, last_boundary, due | arrivals_now)
        for n, pid in enumerate(before):
            last_before[pid] = (i, n, pid)
        for n, pid in enumerate(done):
            last_boundary[pid] = (i, n, pid)

        # Compute due dates using absolute batch numbers. Only a retry
        # already due can back off on an overrun of the last second call.
        for pid in success:
            retry.pop(pid, None)
        for pid in (failed.intersection(done) | due.intersection(after[pairs:])):
            failures = retry.get(pid, (0, 0))[0] + 1
            retry[pid] = (failures, i + retry_spacing(failures))
        retry_calls += len(due.intersection(done))
        fresh_calls += len(arrivals_now.intersection(done))
        starts = {pid: 5100 if pid in stable else start for pid in current - previous.keys()}
        first_waits = [success[pid] - starts[pid] for pid in starts.keys() & success.keys()]
        waiting = [finish - starts[pid] for pid in starts.keys() - success.keys()]
        assert s["waiting_for_first"] == len(waiting)
        assert s["max_first_pending_ms"] == max(waiting, default=None)
        assert s["max_first_wait_ms"] == max(first_waits, default=None)
        for pid in (starts.keys() & success.keys() & stable):
            first_seen[pid] = i + 1
        repeated = previous.keys() & success.keys()
        revisits = [success[pid] - previous[pid] for pid in repeated]
        gaps = [start + before.index(pid) - previous[pid] for pid in repeated]
        ages = [finish - previous[pid] for pid in previous.keys() - success.keys()]
        check_visit_totals(s, len(success), revisits, gaps, ages)
        for j, values in enumerate((revisits, gaps, ages)):
            maxima[j] = max(maxima[j], max(values, default=0))
        for j, count in enumerate((len(success), len(revisits), len(ages))):
            totals[j] += count
        previous.update(success)
        start = finish + 5000
    check_series_end(series, stable, current, success, previous, last_churn[-2], finish, 2500)
    assert first_seen.keys() == stable - {100}
    assert retry_calls > 0
    if not arrivals or interrupted:
        assert fresh_calls == (4 * len(rounds) if arrivals else 0)
    else:
        assert fresh_calls == 4 + arrivals * (len(rounds) - 1)
    print(f"{len(first_seen)}/{len(stable)} continuing candidates succeeded by batch "
          f"{max(first_seen.values())}, retry/new completions {retry_calls}/{fresh_calls}")
    print(f"visit oracle passed for {size}/{arrivals} period {period} in {len(rounds)} batches, "
          f"success/revisit/open counts {totals}, revisit/gap/open maxima in ms {maxima}")


def check_visits(exe):
    data = json.loads(subprocess.check_output([str(exe), "--revisit-json"], timeout=120))
    check_visit_examples(data["examples"])
    assert [(s["size"], s["arrivals"]) for s in data["series"]] == [
        (257, 0), (257, 64), (1025, 0), (1025, 64)]
    for series in data["series"]:
        check_visit_series(series)
    alternating = data["alternating"]
    assert (alternating["size"], alternating["arrivals"]) == (1025, 64)
    check_visit_series(alternating, period=2)
    interrupted = data["interrupted"]
    assert [(s["size"], s["arrivals"]) for s in interrupted] == [
        (257, 0), (257, 64), (1025, 0), (1025, 64), (1025, 64)]
    for i, series in enumerate(interrupted):
        check_visit_series(series, period=2 if i == 4 else 5, interrupted=True)


def check_short_series(series, interrupted):
    width, mode, period = (series[key] for key in ("width", "mode", "period"))
    rounds = series["rounds"]
    churn = period == 1
    assert len(rounds) == (64 if churn else 48 * period)
    stable = set(range(100, 116))
    last_before = {pid: (0, -1, pid) for pid in stable}
    last_pair = last_before.copy()
    serviced, observed = set(), set()
    fresh_pairs = retries = 0
    admissions = boundaries = withheld = delay = 0
    successes_at = []
    due_at = {}
    last_success = {}
    last_churn = None
    start = 5100
    for i, sample in enumerate(rounds):
        before, after = sample["before"], sample["after"]
        s = sample["sample"]["scheduling"]
        fresh = set(range(10000 + 10 * i, 10004 + 10 * i)) if churn else set()
        current = stable | fresh
        for pid in fresh:
            last_before[pid] = last_pair[pid] = (i, -1, pid)
        lost = i % period != 0
        # In mode 1 an uninterrupted comparison leaves len(current) +
        # width + 1 ticks. Two one-tick reads must both end before that.
        # A periodic outage must never turn the next recovery into a
        # one-call probe, even after four or more consecutive timeouts.
        adapted = not interrupted and mode == 1 and churn and i >= 2
        capacity = (len(current) + width) // 2
        usable = capacity if adapted else len(current) if mode == 1 else width
        timely = capacity if adapted else width
        reserve = 5000 - len(current) - width - 1 if adapted else None
        assert s["pair_budget"]["slow_comparison_ms"] == reserve
        if adapted:
            assert s["batch_limit"] == capacity
        assert len(before) == len(set(before)) == usable + (mode == 2)
        assert set(before) <= current
        assert len(after) == len(set(after)) == (0 if lost else timely + (mode == 1 and not adapted))
        assert set(after) <= set(before[:usable])
        done = after[:timely]
        assert (s["candidates"], s["attempted"], s["before_on_time"]) == (len(current), len(before), usable)
        assert (s["after_attempted"], s["completed_boundaries"]) == (len(after), len(done))
        assert s["scope"] == "parent_batch" and s["revisit_status"] == "measured"

        # Derive both offsets from cumulative service, including the extra
        # FIFO admissions since the last observed collision. No report value
        # below is used to predict the following batch.
        offset = (admissions - withheld) % 8
        recovering = i > 0 and (i - 1) % period != 0
        spacing = successes_at[-1] - successes_at[-2] if len(successes_at) >= 2 else 0
        assert (s["admission_offset"], s["after_offset"]) == (offset, boundaries % 8)
        assert s["completion_spacing"] == spacing and s["recovery_delay"] == delay
        assert s["recover_boundary"] is recovering
        due = {pid for pid, (_, when) in due_at.items() if when <= i}
        eligible = fresh | due
        oldest = min(current, key=last_pair.__getitem__)
        check_service_order(before, current, last_before, eligible | ({oldest} if recovering else set()),
                            offset, delay)
        check_service_order(after, before[:usable], last_pair, eligible, boundaries % 8)
        for pos, pid in enumerate(before[:usable]):
            last_before[pid] = (i, pos, pid)
        for pos, pid in enumerate(done):
            last_pair[pid] = (i, pos, pid)

        failed = ({100} if i % 2 else {100, 101, 102, 103}) if churn else set()
        success = set(done) - failed
        cost = int(mode != 0)
        budget = 5000 if mode == 1 else 4 * (width + cost)
        comparison = budget - len(current) - width - 1 if mode == 1 else budget // 2
        finish = start + cost * (len(before) + len(after)) + (budget if lost else comparison)
        assert s["finished_ms"] == finish
        check_churn(s, i, start, current, last_churn)
        last_churn = current, before, success, start, finish
        for distance, pid in enumerate(reversed(after)):
            if pid in success:
                last_success[pid] = finish - distance * cost
        if i == len(rounds) - 1:
            check_series_end(series, stable, current, success, last_success, start, finish, width * 1000)
        start = finish + 5000
        assert s["timed_successes"] == len(success)
        assert s["retry_eligible"] == len(due)
        assert s["retry_attempted"] == len(due.intersection(before))
        assert s["retry_completed"] == len(due.intersection(done))
        assert s["new_priority_completed"] == len(fresh.intersection(done))
        for pid in success:
            due_at.pop(pid, None)
        for pid in failed.intersection(done) | due.intersection(after[timely:]):
            failures = due_at.get(pid, (0, 0))[0] + 1
            due_at[pid] = (failures, i + retry_spacing(failures))
        retries += len(due.intersection(done))
        fresh_pairs += len(fresh.intersection(done))
        serviced.update(stable.intersection(done))
        observed.update(stable.intersection(success))
        assert s["waiting_for_first"] == len(current - observed - success)
        assert s["open_histories"] == len(observed - success)

        admissions += usable
        boundaries += len(done)
        withheld += min(usable, delay)
        crossed = any((offset + k) % 4 == 0 for k in range(1, usable - delay + 1))
        delay = max(0, delay - usable)
        if done:
            successes_at.append(admissions)
        elif usable < 4 and crossed and spacing:
            delay = next(n for n in range(26) if math.gcd(4 + n, spacing) == 1)

    assert serviced == stable and observed == (stable - {100} if churn else stable)
    if churn:
        assert fresh_pairs and retries
    return len(rounds), fresh_pairs, retries


def check_short_windows(exe):
    check_windows(exe, "--service-json", False)
    check_windows(exe, "--interrupted-service-json", True)


def check_windows(exe, option, interrupted):
    groups = json.loads(subprocess.check_output([str(exe), option], timeout=180))
    assert [(g["width"], g["mode"], g["period"]) for g in groups] == [
        (w, m, p) for w in (1, 2, 3) for m in range(3) for p in (1, 2, 5)]
    totals = list(map(sum, zip(*(check_short_series(group, interrupted) for group in groups))))
    print(f"{option} short-window JSON oracle passed for {len(groups)} cases, "
          f"{totals[0]} batches, new/retry pairs {totals[1]}/{totals[2]}")


def validate_lookup(data):
    full, summary, event = (data[name] for name in ("full", "summary", "event"))
    reads = full["process_reads"]
    op = reads["operation_id"]
    assert op and all(r["read_operation_id"] == op for r in (full, summary, event))
    assert "process_reads" not in event and "process_budget" not in event
    assert reads["schema"] == "kn.process_reads.v1" and reads["connection_epoch"] == "9"
    assert reads["lookups"] == reads["recorded"] == 24 and reads["invoked"] == 21
    assert reads["accepted"] == 2 and reads["refused"] == reads["undescribed"] == 0
    assert reads["payload_exported"] is False
    assert summary["process_reads"] == dict(reads, receipts=None)
    budget = full["process_budget"]
    assert budget == summary["process_budget"] and budget["operation_id"] == op
    assert budget["total_calls"] == 24 and budget["charged_bytes"] == 960
    assert [r for r in budget["groups"] if r["calls"] or r["bytes"]] == [
        dict(kind="lookup", calls=24, bytes=960)]
    # Row numbers are independent of the order of the deduplicated groups.
    rows = reads["receipts"]
    groups = {row["id"]: row for row in reads["outcomes"]}
    assert len(groups) == len(reads["outcomes"]) == 14
    assert len(rows) == 24 and all(v["count"] == sum(q["outcome"] == k for q in rows)
                                   for k, v in groups.items())
    errors = ["", "lookup_failed", "lookup_reply_short", "lookup_reply_short", "lookup_reply_length",
              "lookup_reply_size", "lookup_reply_flags", "lookup_reply_flags",
              *(["lookup_identity"] * 4), *(["lookup_root"] * 6), "", "lookup_closed",
              "lookup_unqualified", "source_changed", "deadline", "cancelled"]
    for i, row in enumerate(rows):
        assert row["id"] == i + 1 and row["phase"] == "hint" and row["pid"] == 100 + i
        assert row["address"] is None and row["length"] == 0 and row["spans"] == []
        r = groups[row["outcome"]]
        local = i in (19, 20, 21)
        assert r["kind"] == "pid_lookup" and r["accepted"] is (i in (0, 18))
        assert r["invoked"] is (not local) and r["identity_revalidated"] is False
        assert r["source_epoch"] == {19: "0", 21: "10"}.get(i, "9")
        assert r["driver_abi"] == (None if i in (19, 20) else 17)
        assert r["backend_contract"] == ("" if i in (19, 20) else "abi17_resolve_process")
        assert r["rejection"] == errors[i]
        assert r["validation_reason"] == (errors[i] if 2 <= i <= 21 else "")
        assert r["status_domain"] == ("win32" if i == 1 else "unavailable")
        assert r["status"] == (5 if i == 1 else None)
        assert r["transferred_bytes"] is None and r["backend_copy_attempted"] is None
        assert r["transport_succeeded"] is (None if local else i != 1)
        assert r["transport_win32"] == (None if local else 5 if i == 1 else 0)
        assert r["operation_deadline_exceeded"] is (i == 22) and r["cancellation_observed"] is (i == 23)
        assert r["state"] == ({1: "read_failed", 19: "skipped", 20: "skipped", 21: "identity_changed"}.get(
            i, "conflict" if 2 <= i <= 17 else "complete"))
        if local:
            assert "lookup_returned_bytes" not in r and "lookup_reply_size" not in r
        else:
            assert r["lookup_returned_bytes"] == {1: 12, 2: 39, 3: 3, 4: 41}.get(i, 40)
            assert r["lookup_reply_size"] == {1: None, 3: None, 4: None, 5: 24}.get(i, 40)
    body = json.dumps(data).lower()
    for value in (0xffff800000010000, 0x12345000, 0x12346000):
        assert str(value) not in body and hex(value) not in body


def check_lookup(exe):
    run = subprocess.run([str(exe.resolve()), "--lookup-json"], check=True,
                         capture_output=True, text=True, timeout=45)
    validate_lookup(json.loads(run.stdout))
    print("process lookup report passed for 24 requests including 21 device submissions")


def validate_budget(data):
    mib = 1 << 20

    def costs(row, stop, groups, closed=0, scheduled=False):
        assert row["schema"] == "kn.process_scan_budget.v1"
        assert row["clock"] == "windows_tick_count_ms" and row["clock_valid"] is True
        assert row["scheduled"] is scheduled and row["finished"] is True and row["stopped"] == stop
        ticks = [int(row[key + "_ms"]) for key in ("due", "dispatched", "started", "ended")]
        assert ticks == sorted(ticks)
        assert [row[key + "_ms"] for key in ("queue", "preparation", "execution")] == [
            later - earlier for earlier, later in zip(ticks, ticks[1:])]
        assert row["age_ms"] == ticks[-1] - ticks[0] == (10000 if stop == "deadline" else 0)
        assert row["parse_ms"] == 0 and row["max_age_ms"] == 10000 and row["max_parse_ms"] == 1000
        assert row["max_calls"] == 262144 and row["max_bytes"] == 256 * mib
        assert row["cleanup_calls"] == closed
        assert row["groups"] == [dict(kind=k, calls=n, bytes=b) for k in
                                 ("scalar", "lookup", "supplement", "system", "toolhelp", "handles")
                                 for n, b in [groups.get(k, (0, 0))]]
        assert row["total_calls"] == sum(n for n, _ in groups.values()) <= row["max_calls"]
        assert row["charged_bytes"] == sum(b for _, b in groups.values()) <= row["max_bytes"]

    def handle(row, expected, parsed, reason, stop="", success=False):
        assert row["scope"] == "handle_snapshot" and row["source"] == "handle_owners"
        assert row["stopped"] == stop and row["snapshot_reason"] == reason
        assert row["snapshot_parsed"] is parsed
        assert row["snapshot_entries"] == (1 if parsed else None)
        assert row["complete"] is success and row["published"] == int(success)
        calls = row["calls"]
        assert row["call_count"] == len(calls) and row["last_call"] == calls[-1]
        assert row["close"] is None
        if success:
            assert [c["step"] for c in calls[:2]] == ["module", "procedure"]
            assert all(c["succeeded"] is True and c["status_domain"] == "win32" and
                       c["status"] is None for c in calls[:2])
            calls = calls[2:]
        assert len(calls) == len(expected)
        for i, (call, (status, returned)) in enumerate(zip(calls, expected)):
            assert call["step"] == "query" and call["status_domain"] == "ntstatus"
            assert call["status"] == status and call["succeeded"] is (status == 0)
            assert call["capacity_bytes"] == mib << i and call["reported_bytes"] == returned

    full, summary, event = (data[name] for name in ("full", "summary", "event"))
    op = full["read_operation_id"]
    assert op and op == event["read_operation_id"] and "process_budget" not in event
    assert full["process_budget"] == summary["process_budget"]
    for report in (full, summary):
        assert report["read_operation_id"] == op
        for key in ("process_budget", "process_reads", "supplement_reads", "inventory_queries"):
            assert report[key]["operation_id"] == op
        assert report["process_reads"]["recorded"] == 3
        assert any(r["rejection"] == "deadline" and not r["invoked"] and not r["accepted"]
                   for r in report["process_reads"]["outcomes"])
        row = report["process_budget"]
        assert [row[key] for key in ("due_ms", "dispatched_ms", "started_ms", "ended_ms")] == [
            "100", "150", "175", "10100"]
        costs(row, "deadline", dict(scalar=(1, 8), lookup=(1, 40), supplement=(1, 8),
                                    system=(3, mib // 4), toolhelp=(4, 3 * 568), handles=(4, 3 * mib)), 1, True)
        spi, walk, owners = report["inventory_queries"]["collectors"]
        assert spi["call_count"] == 3 and walk["call_count"] == 5 and walk["close"]["succeeded"] is True
        handle(owners, [(0xc0000004, mib + 1), (0, 56)], True, "", success=True)
    assert full["inventory_queries"]["collectors"][-1] == summary["inventory_queries"]["collectors"][-1]
    assert "private.exe" not in json.dumps(data) and "18446603336221261824" not in json.dumps(summary)
    cases = [
        ([(0xc0000022, 0)], None, "query_failed", ""),
        ([(0x80000005, 64 * mib + 1)], None, "size_limit", ""),
        ([(0xc0000023, mib + 1), (0, 0)], False, "invalid_length", ""),
        ([(0, 16)], False, "invalid_snapshot", ""),
        ([(0, 16)], None, "", "deadline"),
        ([(0, 16)], None, "", "cancelled"),
        ([(0x80000005, 0)] * 7, None, "size_limit", ""),
    ]
    assert len(data["failures"]) == len(cases)
    ids = {op}
    for output, case in zip(data["failures"], cases):
        row = output["budget"]
        assert row["operation_id"] == output["inventory"]["operation_id"] and row["operation_id"] not in ids
        ids.add(row["operation_id"])
        collector, = output["inventory"]["collectors"]
        handle(collector, *case)
        n = len(case[0])
        costs(row, case[-1], dict(handles=(n, ((1 << n) - 1) * mib)))
    costs(data["calls"], "call_limit", dict(lookup=(262143, 0), toolhelp=(1, 0)), 1)
    costs(data["bytes"], "byte_limit", dict(handles=(1, 256 * mib - 8), scalar=(1, 8)))


def check_budget(exe):
    run = subprocess.run([str(exe.resolve()), "--budget-json"], check=True,
                         capture_output=True, text=True, timeout=45)
    validate_budget(json.loads(run.stdout))


def validate_supplement(data):
    full, summary, event = [data[k] for k in ("full", "summary", "event")]
    report = full["supplement_reads"]
    assert report["schema"] == "kn.process_supplement_reads.v1"
    assert report["scope"] == "handle_owners_and_cid" and not report["payload_exported"]
    assert report["source_id"] == "owned-supplement" and report["connection_epoch"] == "9"
    assert report["clock"] == "collector_steady_clock_ms" and report["address_space"]["domain"] == "virtual"
    assert report["operation_id"] == full["read_operation_id"] == event["read_operation_id"]
    assert report["operation_id"] == full["process_reads"]["operation_id"] == full["inventory_queries"]["operation_id"]
    assert full["process_reads"]["recorded"] == 0
    assert summary["supplement_reads"] == dict(report, receipts=None)
    assert "supplement_reads" not in event and "inventory_queries" not in event
    assert "bytes_hex" not in json.dumps(data) and "a0a0a0a0" not in json.dumps(data).lower()
    addr = str(0xffff800000010000)
    assert addr not in json.dumps([summary, event, data["calls"], data["bytes"]])
    rows = report["receipts"]
    assert len(rows) == report["recorded"] == 8 and report["refused"] == 0
    assert report["charged_calls"] == report["invoked"] == 7 and report["accepted"] == 2
    assert report["charged_bytes"] == 14360 and report["stopped"] == "source_changed"
    assert [row["length"] for row in rows] == [8, 2048, 8, 4096, 4096, 4096, 4097, 8]
    assert [row["phase"] for row in rows] == ["handle_owners"] * 3 + ["cid"] * 5
    outcomes = {o["id"]: o for o in report["outcomes"]}
    assert len(outcomes) == len(report["outcomes"]) and not report["undescribed"]
    assert all(o["count"] == sum(r["outcome"] == i for r in rows) for i, o in outcomes.items())
    selected = [outcomes[r["outcome"]] for r in rows]
    assert [r["id"] for r, o in zip(rows, selected) if o["accepted"]] == [1, 4]
    assert sum(r["length"] for r, o in zip(rows, selected) if o["invoked"]) == report["charged_bytes"]
    last = 0
    for i, (row, result) in enumerate(zip(rows, selected), 1):
        assert row["id"] == i and row["phase"] == result["kind"]
        assert row["pid"] is None and row["address"] == addr
        assert last <= int(row["start_ms"]) <= int(row["end_ms"])
        last = int(row["end_ms"])
        if row["spans"]:
            assert sum(s["length"] for s in row["spans"]) == row["length"]
            assert all(set(s) == {"state", "length"} and s["length"] > 0 for s in row["spans"])
    legacy, short, failure, complete, mismatch, malformed, invalid, changed = selected
    assert legacy["status_domain"] == "unavailable" and legacy["status"] is None
    assert short["state"] == "partial" and short["transferred_bytes"] == 17
    assert short["status_domain"] == "ntstatus" and short["status"] == 0x8000000d
    assert rows[1]["spans"] == [{"length": 17, "state": "complete"}, {"length": 2031, "state": "read_failed"}]
    assert failure["status_domain"] == "win32" and failure["transport_win32"] == failure["status"] == 5
    assert not failure["transport_succeeded"] and failure["transferred_bytes"] is None
    assert complete["transferred_bytes"] == 4096 and rows[3]["spans"] == [{"length": 256, "state": "complete"}] * 16
    assert mismatch["transferred_bytes"] == 4095 and mismatch["rejection"] == "inconsistent_completion"
    assert malformed["validation_reason"] == "malformed_source_spans" and not rows[5]["spans"]
    assert invalid["rejection"] == "invalid_request" and not invalid["invoked"]
    assert changed["rejection"] == "source_changed" and changed["source_epoch"] == "10"
    owners, cid = full["inventory_queries"]["collectors"]
    assert owners["published"] == 1 and cid["collector_complete"] and cid["observed"] == 2
    assert not cid["complete"] and cid["stopped"] == "source_changed" and not cid["published"]

    cancelled = data["cancelled"]
    assert cancelled["operation_id"] != report["operation_id"] and cancelled["stopped"] == "cancelled"
    assert cancelled["recorded"] == cancelled["refused"] == 1 and not cancelled["accepted"]
    assert cancelled["outcomes"][0]["cancellation_observed"]
    for mode, limit, length in (("calls", 131071, 1), ("bytes", 4096, 4096)):
        stopped = data[mode]
        reason = "call_limit" if mode == "calls" else "byte_limit"
        assert stopped["call_limit"] == 131071 and stopped["byte_limit"] == 16777216
        assert stopped["stopped"] == reason and stopped["refused"] == 1
        assert stopped["charged_calls"] == stopped["accepted"] == stopped["invoked"] == limit
        assert stopped["charged_bytes"] == length * limit and stopped["recorded"] == limit + 1
        assert not stopped["undescribed"] and stopped["receipts"] is None
        assert len(stopped["outcomes"]) == 3
        assert {(o["kind"], o["state"], o["count"]) for o in stopped["outcomes"]} == {
            ("handle_owners", "complete", limit - 1), ("cid", "complete", 1), ("cid", "budget_deferred", 1)}
        denial, = [o for o in stopped["outcomes"] if not o["accepted"]]
        assert denial["rejection"] == reason and not denial["invoked"] and denial["status"] is None


def check_supplement(exe):
    run = subprocess.run([str(exe.resolve()), "--supplement-json"], check=True,
                         capture_output=True, text=True, timeout=120)
    validate_supplement(json.loads(run.stdout))
    print("supplement reads passed for both collectors, source changes, cancellation and both shared limits")


def validate_inventory(data):
    assert "private.exe" not in json.dumps(data)
    full, summary, event = (data[k] for k in ("full", "summary", "event"))
    inv = full["inventory_queries"]
    assert inv["schema"] == "kn.process_inventory_reads.v1"
    assert inv["clock"] == "collector_steady_clock_ms" and inv["consistency"] == "live_non_atomic"
    assert inv["operation_id"] == full["process_reads"]["operation_id"] == event["read_operation_id"]
    assert "inventory_queries" not in event and "process_reads" not in event
    rows = inv["collectors"]
    assert [r["source"] for r in rows] == [
        "system_process_information", "toolhelp", "handle_owners", "cid", "system_process_information", "toolhelp"]
    assert [r["phase"] for r in rows] == ["discovery"] * 4 + ["comparison"] * 2
    assert [r["published"] for r in rows] == [1, 2, 3, 2, 0, 0]
    assert [r["complete"] for r in rows] == [True, True, True, False, False, False]
    limited = [r if r["source"] == "system_process_information" else dict(r, calls=None) for r in rows]
    assert summary["inventory_queries"] == dict(inv, collectors=limited)
    assert data["cases"]["operation_id"] != inv["operation_id"]
    for batch in (inv, data["cases"]):
        prev = 0
        for ordinal, row in enumerate(batch["collectors"], 1):
            assert row["id"] == ordinal and prev <= int(row["start_ms"]) <= int(row["end_ms"])
            prev = int(row["end_ms"])
            calls = row["calls"]
            assert len(calls) == row["call_count"]
            if row["scope"] == "collector_only":
                assert not calls and row["source"] in ("handle_owners", "cid")
            else:
                assert row["scope"] == "api_calls"
            last = int(row["start_ms"])
            for c in calls:
                assert last <= int(c["start_ms"]) <= int(c["end_ms"]) <= prev
                last = int(c["end_ms"])
                assert set(c) == {"step", "succeeded", "status_domain", "status", "capacity_bytes",
                                  "reported_bytes", "start_ms", "end_ms"}
                if c["step"] == "query":
                    assert c["status_domain"] == "ntstatus" and c["succeeded"] == (c["status"] < 2**31)
                else:
                    assert c["status_domain"] == "win32" and c["succeeded"] == (c["status"] is None)
                    assert c["capacity_bytes"] is None and c["reported_bytes"] is None
            closed = calls and calls[-1]["step"] == "close"
            assert row["close"] == (calls[-1] if closed else None)
            assert row["last_call"] == (calls[-2 if closed else -1] if calls else None)

    spi, tool, owners, cid, invalid, failed = rows
    assert [c["step"] for c in spi["calls"]] == ["module", "procedure"] + ["query"] * 4
    queries = spi["calls"][2:]
    assert [c["status"] for c in queries] == [0xc0000004, 0xc0000023, 0x80000005, 0]
    assert [c["capacity_bytes"] for c in queries] == [262144, 524288, 1048576, 2097152]
    assert [c["reported_bytes"] for c in queries] == [262145, 524289, 1048577, 256]
    assert [c["step"] for c in tool["calls"]] == ["snapshot", "first", "next", "next", "close"]
    assert tool["last_call"]["status"] == 18 and tool["close"]["succeeded"]
    assert owners["collector_complete"] and cid["collector_succeeded"] and not cid["collector_complete"]
    assert cid["reason"] == "partial" and cid["published"] == cid["observed"]
    assert invalid["collector_succeeded"] and invalid["last_call"]["status"] == 0
    assert invalid["reason"] == "invalid_snapshot" and not invalid["collector_complete"]
    assert failed["last_call"]["status"] == 5 and failed["observed"] == 1 and failed["reason"] == "walk_failed"

    cases = data["cases"]["collectors"]
    assert len(cases) == 18 and all(not r["published"] and not r["complete"] for r in cases)
    assert [r["reason"] for r in cases[:14]] == [
        "module_unavailable", "query_unavailable", "query_failed", "size_limit", "invalid_length", "",
        "snapshot_failed", "first_failed", "duplicate_pid", "invalid_name", "close_failed", "",
        "invalid_length", ""]
    assert [r["last_call"]["status"] for r in cases[:8]] == [126, 127, 0xc0000022, 0xc0000004, 0, 0, 5, 18]
    assert cases[2]["call_count"] == 3 and cases[3]["last_call"]["reported_bytes"] == 33554433
    assert cases[4]["last_call"]["reported_bytes"] == 0 and cases[5]["stopped"] == "cancelled"
    assert cases[6]["close"] is None and cases[7]["last_call"]["step"] == "first"
    assert cases[10]["collector_complete"] and cases[10]["close"]["status"] == 6
    assert cases[11]["stopped"] == "deadline" and cases[11]["close"]["succeeded"]
    assert cases[12]["last_call"]["reported_bytes"] == 262145
    assert cases[13]["collector_complete"] and cases[13]["stopped"] == "deadline"
    assert all(r["stopped"] == "deadline" and not r["calls"] for r in cases[14:16])
    assert all(r["stopped"] == "source_changed" for r in cases[16:])
    assert cases[16]["observed"] == 4 and cases[17]["collector_succeeded"] is None
    size, count = data["limits"]["collectors"]
    assert size["reason"] == "size_limit" and size["call_count"] == 10
    assert [c["capacity_bytes"] for c in size["calls"][2:]] == [262144 << i for i in range(8)]
    assert count["reason"] == "row_limit" and count["observed"] == 8192 and count["published"] == 0
    assert count["call_count"] == 8194 and count["calls"] is None and count["close"]["succeeded"]


def check_inventory(exe):
    run = subprocess.run([str(exe.resolve()), "--inventory-json"], check=True,
                         capture_output=True, text=True, timeout=45)
    validate_inventory(json.loads(run.stdout))
    print("inventory JSON checks passed for 6 scan sources and phases, 18 failure cases and 2 limits")


def check_reads(exe):
    run = subprocess.run([str(exe.resolve()), "--reads-json"], check=True,
                         capture_output=True, text=True, timeout=30)
    fixture = json.loads(run.stdout)
    full, summary, event = (fixture[k] for k in ("full", "summary", "event"))
    data = full["process_reads"]
    assert data["schema"] == "kn.process_reads.v1"
    assert data["source_id"] == "owned-fixture" and data["connection_epoch"] == "9"
    assert data["scope"] == "scalar_fields_and_pid_lookups" and data["allow_residency_changes"]
    assert data["clock"] == "collector_steady_clock_ms" and data["consistency"] == "single_read"
    assert data["address_space"]["domain"] == "virtual" and data["address_space"]["pointer_bytes"] == 8
    assert not data["payload_exported"] and "bytes_hex" not in run.stdout and '"bytes":' not in run.stdout
    assert all(report["read_operation_id"] == data["operation_id"] for report in (full, summary, event))
    assert summary["process_reads"] == dict(data, receipts=None) and "process_reads" not in event
    address = str(0xffff800000010018)
    assert address not in json.dumps([summary, event]) and address not in json.dumps(fixture["many"])
    rows = data["receipts"]
    assert len(rows) == data["recorded"] == 29 and not data["refused"] and not data["undescribed"]
    assert [row["id"] for row in rows] == list(range(1, 30))
    groups = {group["id"]: group for group in data["outcomes"]}
    assert len(groups) == len(data["outcomes"])
    assert all(group["count"] == sum(row["outcome"] == key for row in rows) for key, group in groups.items())
    out = {row["id"]: groups[row["outcome"]] for row in rows}
    assert sum(o["invoked"] for o in out.values()) == data["invoked"] == 25
    assert {key for key, o in out.items() if o["accepted"]} == {1, *range(5, 17)}
    assert data["accepted"] == 13 and data["lookups"] == 6
    previous = 0
    for row in rows:
        assert previous <= int(row["start_ms"]) <= int(row["end_ms"])
        previous = int(row["end_ms"])
        if out[row["id"]]["kind"] == "pid_lookup":
            assert row["address"] is None and not row["length"] and not row["spans"]
        if row["spans"]:
            assert sum(span["length"] for span in row["spans"]) == row["length"]
            assert all(set(span) == {"length", "state"} for span in row["spans"])
    assert rows[0]["phase"] == "discovery" and rows[0]["pid"] is None and rows[0]["address"] == address
    assert rows[0]["spans"] == [{"length": 1, "state": "complete"}] * 8
    assert rows[1]["phase"] == "hint" and not out[2]["invoked"] and out[2]["rejection"] == "layout_unavailable"
    assert out[3]["status_domain"] == "win32" and out[3]["status"] == out[3]["transport_win32"] == 5
    assert out[3]["transport_succeeded"] is False and out[3]["lookup_returned_bytes"] == 0
    assert out[3]["lookup_reply_size"] is None and out[3]["transferred_bytes"] is None
    assert out[4]["transport_succeeded"] is True and out[4]["lookup_reply_size"] == 40
    assert out[4]["status"] is None and out[4]["lookup_returned_bytes"] == 40
    assert out[4]["state"] == "conflict" and out[4]["rejection"] == "lookup_identity"
    assert all(r["phase"] == "before" and r["pid"] == 100 for r in rows[4:16])
    assert out[5]["status"] is None and out[5]["status_domain"] == "unavailable"
    assert rows[16]["phase"] == "comparison" and rows[16]["address"] == address
    assert rows[16]["spans"] == [{"length": 1, "state": "complete"}, {"length": 7, "state": "read_failed"}]
    assert out[17]["state"] == "partial" and out[17]["status_domain"] == "ntstatus"
    assert out[17]["status"] == 0x8000000d and out[17]["transferred_bytes"] == 1
    assert out[17]["transport_succeeded"] and out[17]["backend_copy_attempted"] and out[17]["side_effects_possible"]
    assert out[18]["transport_win32"] == 5 and out[18]["transferred_bytes"] is None
    assert out[19]["validation_reason"] == "malformed_source_spans" and not rows[18]["spans"]
    assert all(out[n]["rejection"] == "inconsistent_completion" for n in (20, 21, 22))
    assert out[23]["operation_deadline_exceeded"] and out[24]["cancellation_observed"]
    assert out[25]["source_epoch"] == "10" and out[25]["rejection"] == "source_changed"
    assert rows[25]["phase"] == "after" and not rows[25]["spans"] and out[26]["state"] == "identity_changed"
    assert not out[27]["invoked"] and not out[28]["invoked"] and out[29]["rejection"] == "invalid_scalar"
    denied = fixture["denied"]
    assert not denied["allow_residency_changes"] and denied["operation_id"] != data["operation_id"]
    assert denied["outcomes"][0]["state"] == "policy_denied" and not denied["outcomes"][0]["side_effects_possible"]
    many = fixture["many"]
    assert many["receipts"] is None and len(many["outcomes"]) == 24
    assert many["recorded"] == 27 and many["undescribed"] == 3 and many["accepted"] == 0


def main():
    if not __debug__:
        raise RuntimeError("The JSON checks require Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    check_lookup(args.exe)
    check_budget(args.exe)
    check_supplement(args.exe)
    check_inventory(args.exe)
    check_reads(args.exe)
    run = subprocess.run([str(args.exe.resolve()), "--json"], check=True,
                         capture_output=True, text=True, timeout=30)
    data = json.loads(run.stdout)
    assert data["schema"] == "kn-live-dbg.hidden-process.v1"
    assert data["policy"] == "lifetime-cross-view-v2"
    assert data["membership_scope"] == "discovery"
    assert data["consistency"] == "live_non_atomic"
    assert data["api_dependency"] == "shared_process_list"
    assert data["actor_attributed"] is False
    assert data["inventory_complete"] is True and data["coverage_complete"] is False
    assert data["suspicious"] == 1 and data["unverified"] == 3
    assert data["ignored"] == 3 and data["reconciled"] == 1
    assert data["ignored_auxiliary"] == 1 and data["ignored_terminating"] == 1
    assert data["ignored_race"] == 0
    assert data["warnings"] == ['synthetic "warning"\nwith newline']
    records = data["records"]
    assert len(records) == 7
    assert data["cid_table"] == 7 and data["resolved_hint"] == 0
    assert all(r["cid_table"] is True and r["resolved_hint"] is False for r in records)
    assert all(r["qualification"]["lookup_only"] is (index == 0) for index, r in enumerate(records))
    s = data["scheduling"]
    assert s["candidates"] == s["selected"] == s["attempted"] == s["after_attempted"] == 7
    assert s["before_on_time"] == 7
    assert s["deferred"] == 0 and s["completed_boundaries"] == 6
    assert all(r["qualification"]["after_attempted"] for r in records)
    assert [r["qualification"]["boundary_complete"] for r in records] == [True]*6 + [False]
    assert [r["state"] for r in records] == [
        "cross_view_discrepancy", "unverified", "unverified", "terminating",
        "reconciled", "auxiliary", "unverified"]
    assert [r["reason"] for r in records] == [
        "cid_only", "lifecycle_unavailable", "identity_changed", "terminating",
        "reconciled", "auxiliary", "qualification_budget"]
    assert records[1]["qualification"]["after"]["exit_time"] is None
    assert records[2]["qualification"]["stable_lifetime"] is False
    assert records[2]["has_exit_time"] is False
    assert records[6]["qualification"]["after"]["active_threads"] is None
    assert records[4]["kernel"] is False
    assert records[4]["qualification"]["kernel"] is True
    assert records[0]["eprocess"] == records[0]["qualification"]["after"]["eprocess"]
    assert records[0]["eprocess_scope"] == "qualification"
    assert records[0]["discovery_eprocess"] == "0x0"
    assert records[2]["eprocess_scope"] == "discovery"
    assert records[0]["image_scope"] == "discovery_pid_hint"
    for r in records:
        q = r["qualification"]
        if r["suspicious"]:
            assert q["stable_lifetime"] and q["kernel_complete"] and q["spi_complete"] and q["toolhelp_complete"]
            assert q["before"]["pid"] == q["after"]["pid"] == r["pid"]
            assert q["before"]["eprocess"] == q["after"]["eprocess"]
            assert q["before"]["create_time"] == q["after"]["create_time"]
            assert q["before"]["exit_time"] == q["after"]["exit_time"] == "0x0"
            assert q["before"]["active_threads"] > 0 and q["after"]["active_threads"] > 0
            assert q["before"]["state_transition"] is False and q["after"]["state_transition"] is False
        assert not (r["unverified"] and r["suspicious"])
    print("hidden-process JSON oracle passed: 7 retained dispositions and scoped requirements")
    run = subprocess.run([str(args.exe.resolve()), "--schedule-json"], check=True,
                         capture_output=True, text=True, timeout=30)
    rounds = json.loads(run.stdout)
    assert len(rounds) == 3
    ever_visited = set()
    for index, report in enumerate(rounds):
        scheduling = report["scheduling"]
        assert scheduling["policy"] == "fair-fresh-batch-v3"
        assert scheduling["candidates"] == len(report["records"]) == 257
        assert scheduling["attempted"] == scheduling["completed_boundaries"] == 128
        assert scheduling["deferred"] == report["unverified"] == 129
        assert scheduling["attempted"] + scheduling["deferred"] == scheduling["candidates"]
        assert scheduling["source_epoch"] == 1
        assert scheduling["success_revisit_measured"] is (index == 2)
        assert scheduling["success_revisits"] == (127 if index == 2 else 0)
        assert scheduling["timed_successes"] == 128
        assert scheduling["wait_scope"] == "discovered_pid_scheduling_hint"
        assert scheduling["started_ms"] <= report["comparison_started_ms"]
        assert report["comparison_finished_ms"] <= scheduling["finished_ms"]
        assert scheduling["max_serviced_wait_ms"] >= (5000 if index else 0)
        visited = set()
        for record in report["records"]:
            q = record["qualification"]
            assert not q["cancelled"] and not q["source_changed"]
            if q["attempted"]:
                visited.add(record["pid"])
                assert q["stable_lifetime"] and record["suspicious"]
                assert q["before"]["pid"] == q["after"]["pid"] == record["pid"]
                assert q["before"]["create_time"] == q["after"]["create_time"]
                assert q["before"]["eprocess"] == q["after"]["eprocess"]
            else:
                assert q["before"]["identity_valid"] is False
                assert q["after"]["identity_valid"] is False
                assert record["unverified"] and record["reason"] == "qualification_budget"
        assert len(visited) == 128
        assert len(ever_visited | visited) == min((index + 1) * 128, 257)
        ever_visited |= visited
    assert ever_visited == set(range(100, 357))
    print("hidden-process scheduling JSON oracle passed: all 257 candidates, 3 fresh batches")
    check_boundary_rounds(args.exe.resolve())
    check_create_hints(json.loads(subprocess.check_output(
        [str(args.exe.resolve()), "--hints-json"], timeout=30)))
    check_end_examples(json.loads(subprocess.check_output(
        [str(args.exe.resolve()), "--session-json"], timeout=30)))
    check_turnover_examples(json.loads(subprocess.check_output(
        [str(args.exe.resolve()), "--turnover-json"], timeout=30)))
    check_visits(args.exe.resolve())
    check_short_windows(args.exe.resolve())


if __name__ == "__main__":
    main()
