"""Rebuild cross-view candidate intervals from controlled acquisitions and test the closed-log reader."""

import argparse
from collections import defaultdict
from copy import deepcopy
import hashlib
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
        def run(raw, code, limit=None, require_revisit=False):
            path.write_bytes(raw)
            args = [sys.executable, "-I", "-B", str(SCRIPT), "--live-log", str(path)]
            if limit is not None:
                args += ["--max-candidate-gap-ms", str(limit)]
            if require_revisit:
                args.append("--require-initial-revisit")
            p = subprocess.run(args, capture_output=True, timeout=60)
            assert p.returncode == code and bool(p.stdout) == (code in (0, 3)), (p.returncode, p.stderr)
            if p.stdout:
                data = json.loads(p.stdout)
                assert data["receipt_sha256"] == hashlib.sha256(raw).hexdigest()
                return data
        concentrated, distributed = distribution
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
    check_residence_times()
    corruptions(series[-1])
    cli(series[4], series[6], series[7], payload["examples"], payload["distribution"])
    print("candidate residence and closed-log controls passed")


if __name__ == "__main__":
    main()
