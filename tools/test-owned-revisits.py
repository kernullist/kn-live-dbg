"""Simulated owned-job controls invoked by test-candidate-gaps.py, without a driver."""

from bisect import bisect_right
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


SCRIPT = Path(__file__).with_name("analyze-owned-revisits.py")
API = runpy.run_path(str(SCRIPT))


def encode(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def session(start, denied, *, gap=5010):
    # All 24 children complete both calls at the same tick within a round.
    # Reverse the after order, and include a tick change at scheduler return.
    n = 24
    rounds = 2 if denied else 10
    rows = []
    for i in range(rounds):
        at = start + i * 5010 + (gap - 5010 if i else 0)
        rows.append(dict(kind="owned_job_batch", size=n, n=n, change=0, denied=denied, i=i, departed=0,
                         blocked=0, reused=0, inventory_us=1800, qualification_us=9700, comparison_us=4600,
                         epoch=1, started=at, compare_start=at + 1, compare_end=at + 8, finished=at + 10,
                         limit=128, attempted=n, pairs=n, success=0 if denied else n,
                         revisit=n if i and not denied else 0, waiting=n if denied else 0, deferred=0,
                         rows=120 if denied else 600, issues=72 if denied else 600, policy=48 if denied else 0,
                         invalid=0, unavailable=n if denied else 0, reconciled=0 if denied else n,
                         lookups=72 if denied else 120, reads=0 if denied else 480, apis=4,
                         arrivals=dict(scope="candidate_arrivals", batch=i + 1, source_epoch=1,
                                       entered=0 if i else None, reserved=0, attempted=0, paired=0,
                                       succeeded=0, single_cost=False),
                         before=[[k, 20, at] for k in range(n)],
                         after=[[k, 35, at + (9 if k == n - 1 else 10)] for k in reversed(range(n))],
                         times=[[k, at, at + 10, int(not denied)] for k in range(n)]))

    def span(total=0, maximum=None, members=0):
        return dict(count=members, total_ms=total, max_ms=maximum)

    def tail(age=None):
        return dict(count=0 if age is None else n, max_ms=age,
                    bins=[n if i == {0: 0, 5020: 3}.get(age) else 0 for i in range(6)])

    common = dict(batch=rounds, cutoff_ms=rows[-1]["finished"], source_epoch=1, status="measured")
    duration = common["cutoff_ms"] - start
    initial = dict(entered=0, unattempted=0, first=span(), revisit=span(), left_waiting=span(),
                   left_observed=span(), invalidated=span(), tail_waiting=span(), tail_observed=span())
    gaps = dict(**common, started_ms=start, scope="candidate_residence", candidate_ms=n * duration,
                returned=rounds, incomplete=0, no_device=0, no_inventory=0, failed=0, initial=initial,
                later=deepcopy(initial))
    initial["entered"] = n
    zero = dict(revisited=0, repeat_successes=0)
    visits = dict(**common, schema="kn.candidate_revisits.v1", started_ms=start,
                  initial=dict(left=zero, invalidated=zero, tail=zero),
                  later=dict(left=zero, invalidated=zero, tail=zero))
    if denied:
        initial.update(tail_waiting=span(duration * n, duration, n))
    else:
        initial.update(first=span(n * 10, 10, n), revisit=span(n * (duration - 10), max(gap, 5010), n * 9),
                       tail_observed=span(0, 0, n))
        visits["initial"]["tail"] = dict(revisited=n, repeat_successes=n * 9)
    end = dict(**common, scope="last_candidate_queue", finished_ms=common["cutoff_ms"], inventory_complete=True,
               candidates=n, unattempted=0, bin_upper_ms=[0, 999, 4999, 29999, 59999],
               waiting_for_first=tail(duration if denied else None), open_histories=tail(),
               last_successful=tail(None if denied else 0))
    return rows + [dict(kind="owned_job_stop", end=end, gaps=gaps, revisits=visits)]


def wide(start, denied, size, rounds, *, reduced=False, change=0, missed=None):
    # A new round begins 5,010 ms later. Slot j belongs to ordinal
    # j modulo the roster size. Derive each child's service rounds
    # directly from its slot numbers, independent of the replay reader.
    samples = session(start, denied)
    rows = []
    offsets = [0]
    for i in range(rounds):
        at = start + 5010 * i
        slots = 109 if i == 1 and reduced else 128
        added = change if i else 0
        reserved = 0 if i == missed else added
        if i == missed:
            slots = 64
        keys = [(offsets[-1] + j) % size for j in range(slots - reserved)]
        bank = size if i % 2 else size + change
        keys.extend(range(bank, bank + reserved))
        paired = offsets[-1] + slots - reserved
        first = 0 if denied else min(paired, size) - min(offsets[-1], size)
        offsets.append(paired)
        lookups = size + added + slots * (2 if denied else 4)
        reads, policy = (0, 2 * slots) if denied else (20 * slots, 0)
        row = deepcopy(samples[0])
        row.update(size=size + change, change=change, n=size + added, i=i, limit=slots, started=at, compare_start=at + 1, compare_end=at + 8,
                   finished=at + 10, attempted=slots, pairs=slots, success=0 if denied else slots,
                   revisit=0 if denied else slots - reserved - first,
                   waiting=size if denied else max(0, size - paired) + added - reserved,
                   deferred=size + added - slots, rows=lookups + reads + policy, issues=lookups + reads, policy=policy,
                   unavailable=slots if denied else 0, reconciled=0 if denied else slots,
                   lookups=lookups, reads=reads, before=[[k, 8, at] for k in keys],
                   after=[[k, 10, at + 10] for k in keys],
                   times=[[k, at, at + 10, int(not denied)] for k in sorted(keys)])
        row["arrivals"].update(batch=i + 1, entered=change if i else None, reserved=reserved,
                               attempted=reserved, paired=reserved, succeeded=reserved)
        rows.append(row)

    def ages(values):
        bins = [0] * 6
        for v in values:
            bins[sum(v > limit for limit in (0, 999, 4999, 29999, 59999))] += 1
        return dict(count=len(values), max_ms=max(values, default=None), bins=bins)

    stop = samples[-1]
    end, gaps, visits = stop["end"], stop["gaps"], stop["revisits"]
    duration = 5010 * (rounds - 1) + 10
    for obj in (end, gaps, visits):
        obj.update(batch=rounds, cutoff_ms=start + duration)
    left = max(0, size - offsets[-1])
    counts = [[bisect_right(offsets, j) - 1 for j in range(k, offsets[-1], size)] for k in range(size)]
    hits = [] if denied else [c for c in counts if c]
    pending = [duration] * (size - len(hits))
    first = [5010 * c[0] + 10 for c in hits]
    repeats = [5010 * (b - a) for c in hits for a, b in zip(c, c[1:])]
    tail = [5010 * (rounds - 1 - c[-1]) for c in hits]
    end.update(candidates=size, finished_ms=start + duration, unattempted=left, waiting_for_first=ages(pending),
               open_histories=ages([v for v in tail if v]), last_successful=ages([v for v in tail if not v]))
    gaps.update(returned=rounds, candidate_ms=size * duration)
    gaps["initial"].update(entered=size, unattempted=left)
    for key, values in (("first", first), ("revisit", repeats), ("tail_observed", tail), ("tail_waiting", pending)):
        gaps["initial"][key] = dict(count=len(values), total_ms=sum(values), max_ms=max(values, default=None))
    visits["initial"]["tail"] = dict(revisited=sum(len(c) > 1 for c in hits), repeat_successes=len(repeats))
    if change:
        total = change * (rounds - 1)
        departed = total - change
        skipped = change if missed is not None else 0
        left_unseen = skipped if missed != rounds - 1 else 0
        final_unseen = skipped - left_unseen
        end.update(candidates=size + change, unattempted=left + final_unseen,
                   waiting_for_first=ages(pending + [10] * final_unseen),
                   last_successful=ages([0] * (len(tail) - sum(bool(v) for v in tail) + change - final_unseen)))
        gaps["candidate_ms"] += (duration - 5010) * change
        cohort = gaps["later"]
        cohort.update(entered=total, unattempted=skipped)
        for key, n, ms in (("first", total - skipped, 10), ("left_waiting", left_unseen, 5010),
                           ("left_observed", departed - left_unseen, 5000), ("tail_waiting", final_unseen, 10),
                           ("tail_observed", change - final_unseen, 0)):
            cohort[key] = dict(count=n, total_ms=n * ms, max_ms=ms if n else None)
    return rows + [stop]


def simulated(case, schedule, *, gap=5010, offset=0):
    receipt = dict(session_end_json=json.dumps(case["end"]), candidate_gaps_json=json.dumps(case["gaps"]),
                   candidate_revisits_json=json.dumps(case["revisits"]))
    end = json.dumps(dict(kind="coverage.process_session_end", evidence=receipt))
    rows, final, *_ = schedule(case, end, 5000, jitter=False)
    rows[-3]["evidence"]["discovery_scheduling_json"] = json.dumps(final)
    third = case["rounds"][2]["batch"]["started_ms"] + offset
    selected = session(third - 10020, True) + session(third, False, gap=gap)
    cutoff = case["end"]["cutoff_ms"]
    meta = dict(epoch=1, dir="private-501-36", log="kmon-events.501.0.jsonl", events=len(rows), kept=len(rows),
                dropped=0, rotations=0, scans=len(rows) - 3, interval=5000, logging=0, failed=0, analysis_over_budget=0,
                capture_failed=0, capture_pending=0, evidence_failed=0, evidence_written=0, layout_checked=0,
                collector_gap=0, start=100, active=110, request=cutoff - 100, finish=cutoff + 50)
    return meta, selected, encode(rows)


def isolated_controls(path):
    first = wide(100, False, 257, 7, reduced=True)
    second = wide(first[-1]["end"]["cutoff_ms"] + 10, False, 1025, 22)
    with_epochs = first + second
    rows = deepcopy(with_epochs)
    for row in rows:
        row.pop("epoch", None)

    def run(group, code, *options):
        raw = encode(group)
        path.write_bytes(raw)
        args = [sys.executable, "-I", "-B", str(SCRIPT), "--isolated-pair", str(path), "--sha256", digest(raw)]
        result = subprocess.run(args + list(options), capture_output=True, timeout=30)
        assert result.returncode == code and bool(result.stdout) == (code in (0, 3)), result.stderr
        if result.stdout:
            data = json.loads(result.stdout)
            assert data["schema"] == "kn.isolated_owned_revisits.v1" and data["background"] is None
            assert data["passed"] == (code == 0) and "control_passed" not in data
            return data["trials"]

    small, large = run(rows, 0)
    assert small["attempted"] == 877 and small["revisit"] == 620 and small["deferred"] == 922
    assert large["attempted"] == 2816 and large["revisit"] == 1791 and large["deferred"] == 19734
    run(rows, 2, "--report", str(path))
    run(rows, 2, "--recording", str(path))
    run(with_epochs, 1)
    run(rows[:-1], 1)
    run(rows[8:] + rows[:8], 1)
    changed = deepcopy(rows)
    changed[8]["arrivals"]["source_epoch"] += 1
    run(changed, 1)
    changed = deepcopy(rows)
    changed[-2]["before"].reverse()
    assert not run(changed, 3)[1]["fifo_matched"]


def turnover_controls(path):
    def fixture(size, change, prefix, rounds, missed=None):
        stable = size - change
        group = wide(5000, False, stable, prefix, reduced=True)
        group += wide(60000, False, stable, rounds, reduced=True, change=change, missed=missed)
        for row in group:
            row.pop("epoch", None)
        return group

    def run(group, code, *options):
        raw = encode(group)
        path.write_bytes(raw)
        args = [sys.executable, "-I", "-B", str(SCRIPT), "--isolated-turnover", str(path), "--sha256", digest(raw)]
        result = subprocess.run(args + list(options), capture_output=True, timeout=30)
        assert result.returncode == code and bool(result.stdout) == (code in (0, 3)), result.stderr
        if result.stdout:
            data = json.loads(result.stdout)
            assert data["schema"] == "kn.isolated_owned_turnover.v1" and data["background"] is None
            assert data["passed"] == (code == 0) and "control_passed" not in data
            return data

    for size, change, prefix, rounds in ((257, 64, 2, 7), (1025, 8, 8, 22)):
        group = fixture(size, change, prefix, rounds)
        result = run(group, 0)
        trial = result["changing"]
        assert result["fifo_matched"] and trial["first"] == trial["revisited"] == trial["continuing"] == size - change
        assert trial["later_first"] == trial["later_entered"] == trial["later_reserved"] == (rounds - 1) * change
        assert trial["later_first_max_ms"] == 10 and trial["later_max_gap_ms"] == 5000
        assert trial["continuing_max_gap_ms"] == trial["max_gap_ms"]
        assert not trial["later_missed"] and trial["first"] + trial["revisit"] + trial["later_first"] == trial["attempted"]
        assert not result["control"]["initial_revisit_passed"]
        for missed in (2, rounds - 1):
            partial = run(fixture(size, change, prefix, rounds, missed), 3)["changing"]
            assert partial["later_missed"] == change and not partial["gap_passed"]
        run(group, 2, "--recording", str(path))
        run(group[:-1], 1)
        index = prefix + 2
        for field, value in (("change", 0), ("n", 0), ("reused", 1), ("waiting", 1), ("revisit", 1)):
            bad = deepcopy(group)
            bad[index][field] = value
            run(bad, 1)
        for key in ("entered", "attempted", "succeeded", "paired", "reserved"):
            bad = deepcopy(group)
            bad[index]["arrivals"][key] -= 1
            run(bad, 1)
        for key, value in (("reserved", 0), ("single_cost", True)):
            bad = deepcopy(group)
            bad[index + 1]["arrivals"][key] = value
            run(bad, 1)
        bad = deepcopy(group)
        bad[index]["arrivals"]["single_cost"] = True
        run(bad, 1)
        bad = deepcopy(group)
        bad[index + 1]["reused"] = 1
        run(bad, 1)
        # Two histories can report different plausible reuse totals.
        # Neither gets to count a new arrival as a revisit.
        alternate = deepcopy(group)
        alternate[-2]["reused"] = 1
        revised = run(alternate, 0)["changing"]
        assert revised.pop("reported_pid_reuses") == 1
        assert revised == {k: v for k, v in trial.items() if k != "reported_pid_reuses"}
        for key in ("first", "left_observed", "tail_observed"):
            bad = deepcopy(group)
            bad[-1]["gaps"]["later"][key]["total_ms"] += 1
            run(bad, 1)
        bad = deepcopy(group)
        for key in ("before", "after", "times"):
            bad[index][key][-1][0] += change
        run(bad, 1)
        bad = deepcopy(group)
        bad[index]["before"].reverse()
        run(bad, 1)
        bad = deepcopy(group)
        bad[0]["before"].reverse()
        assert not run(bad, 3)["fifo_matched"]
    print("Simulated turnover controls passed for 257 and 1025, including missed and reused slots")


def boundary_controls():
    # Compare against sets of individual milliseconds. Include tied
    # boundaries, a repeated child and two scans crossing the same pair.
    rows = [dict(times=[[0, 0, 5, 1], [1, 1, 4, 1], [2, 2, 2, 1], [3, 2, 5, 1]]),
            dict(times=[[1, 6, 8, 1], [0, 5, 9, 1], [3, 6, 7, 1]])]
    pairs = [(key, set(range(a, b))) for row in rows for key, a, b, _ in row["times"]]
    covered = set().union(*(span for _, span in pairs))
    checks = 0
    for a in range(11):
        for b in range(a, 11):
            for c in range(b, 11):
                for d in range(c, 11):
                    windows = [(a, b), (c, d)]
                    scans = [set(range(x, y)) for x, y in windows]
                    ticks = set.union(*scans)
                    hits = [key for key, span in pairs if span & ticks]
                    result = API["boundary_overlap"](rows, windows)
                    assert result == dict(scans=sum(bool(s & covered) for s in scans),
                                          elapsed_ms=len(ticks & covered), pairs=7, zero_ms_pairs=1,
                                          overlapping_pairs=len(hits), children=len(set(hits)),
                                          repeated_children=sum(hits.count(k) > 1 for k in set(hits)))
                    checks += 1
    assert checks == 1001
    print(f"Simulated pair overlap passed for {checks} scan window combinations")

    # The first arrival ordinal returns twice, each time as a new child.
    rotating = [dict(times=[[0, t, t + 5, 1], [1 + i % 2, t + 1, t + 4, 1]]) for i, t in enumerate(range(0, 50, 10))]
    for stop in range(51):
        hit = API["boundary_overlap"](rotating, [(0, stop)], continuing=1)
        keep, fresh = hit["continuing"], hit["later"]
        resident = sum(t < stop for t in range(0, 50, 10))
        entrants = sum(t + 1 < stop for t in range(0, 50, 10))
        assert hit["pairs"] == 10 and hit["overlapping_pairs"] == resident + entrants
        assert hit["children"] == keep["children"] + fresh["children"] == int(resident > 0) + entrants
        assert hit["repeated_children"] == keep["repeated_children"] == int(resident > 1)
        assert fresh["children"] == fresh["overlapping_pairs"] == entrants and not fresh["repeated_children"]
        assert hit["elapsed_ms"] == keep["elapsed_ms"] == sum(t % 10 < 5 for t in range(stop))
        assert fresh["elapsed_ms"] == sum(1 <= t % 10 < 4 for t in range(stop))


def controls(cases, schedule):
    boundary_controls()
    with tempfile.TemporaryDirectory(prefix="owned-revisits-") as name:
        paths = {k: Path(name) / f"{k}.jsonl" for k in ("report", "selected", "recording", "snapshot")}
        isolated_controls(paths["report"])
        turnover_controls(paths["report"])

        def save(bundle):
            meta, selected, log = bundle
            data = encode(selected)
            raw = encode([dict(meta, selected_sha256=digest(data), file_sha256=digest(log),
                               snapshot_sha256=digest(log), bytes=len(log))])
            for path, content in zip(paths.values(), (raw, data, log, log)):
                path.write_bytes(content)
            return digest(raw)

        def cli(pin, code, *, replacement=False, **changes):
            args = [sys.executable, "-I", "-B", str(SCRIPT), "--sha256", pin]
            for key, path in dict(paths, **changes).items():
                if key == "report" and replacement:
                    key = "replacement-report"
                args.extend(("--" + key, str(path)))
            result = subprocess.run(args, capture_output=True, timeout=30)
            assert result.returncode == code and bool(result.stdout) == (code in (0, 3)), result.stderr
            if result.stdout:
                assert b"private-501" not in result.stdout and b"native_kernel" not in result.stdout
                return json.loads(result.stdout)

        steady, pressure = cases
        original = simulated(steady, schedule)
        pin = save(original)
        result = cli(pin.upper(), 0)
        assert result["control_passed"] and result["background"]["passed"] and result["passed"]
        assert result["denied"]["waiting"] == 24 and not result["denied"]["gap_passed"]
        assert result["allowed"]["revisit"] == 216 and result["allowed"]["revisited"] == 24
        assert result["fifo_matched"] and result["allowed"]["all_repeat_batch"] == 2
        assert result["allowed_overlap"] == dict(scans=1, elapsed_ms=10)
        assert result["denied_overlap"] == dict(scans=1, elapsed_ms=10)
        for mode, total in (("allowed", 240), ("denied", 48)):
            assert result[mode + "_boundary_overlap"] == dict(scans=1, elapsed_ms=10, pairs=total,
                                                              zero_ms_pairs=0, overlapping_pairs=24,
                                                              children=24, repeated_children=0)
        cli("0" * 64, 1)
        cli(pin, 1, replacement=True)
        cli("a" * 63, 2)
        cli(pin, 1, snapshot=paths["recording"])
        no_epoch = deepcopy(original)
        del no_epoch[1][0]["epoch"]
        cli(save(no_epoch), 1)
        for key in paths:
            pin = save(original)
            with paths[key].open("r+b") as stream:
                stream.write(b" ")
            cli(pin, 1)

        actual = cli(save(simulated(pressure, schedule)), 3)
        assert actual["control_passed"] and not actual["passed"] and not actual["background"]["initial_revisit"]["passed"]
        for gap, code in ((5009, 3), (59999, 0), (60000, 0), (60001, 3)):
            result = cli(save(simulated(steady, schedule, gap=gap)), code)
            assert result["control_passed"] == (code == 0) and result["background"]["passed"]
        # Separate intervals and a shared endpoint both have zero overlap.
        stopped = steady["rounds"][2]["batch"]
        result = cli(save(simulated(steady, schedule, offset=stopped["finished_ms"] - stopped["started_ms"] + 3000)), 3)
        assert not result["control_passed"] and not result["allowed_overlap"]["elapsed_ms"]
        assert not result["allowed_boundary_overlap"]["overlapping_pairs"]
        assert API["overlap"]([dict(started=5, finished=10)], [(1, 5), (10, 11)]) == dict(scans=0, elapsed_ms=0)

        for n, rounds, first, repeated in ((257, 10, 3, 5), (1025, 22, 9, 17)):
            begin = original[1][0]["started"]
            large = wide(begin, True, n, 2) + wide(begin + 10020, False, n, rounds)
            bundle = original[0], large, original[2]
            result = cli(save(bundle), 0)
            assert result["fifo_matched"] and result["denied"]["unattempted"] == n - 256
            allowed = result["allowed"]
            assert allowed["all_first_batch"] == first and allowed["all_repeat_batch"] == repeated
            assert allowed["min_successes"] == (128 * rounds) // n
            assert allowed["max_successes"] == (128 * rounds + n - 1) // n
            assert allowed["deferred"] == (n - 128) * rounds and allowed["revisit"] == 128 * rounds - n
            # Keep every visit, total and time unchanged while violating order.
            for i in (1, 3, -2):
                tampered = deepcopy(bundle)
                before = tampered[1][i]["before"]
                before[0], before[1] = before[1], before[0]
                failure = cli(save(tampered), 3)
                assert not failure["fifo_matched"] and not failure["control_passed"]
                assert failure["background"]["passed"] and failure["allowed"] == allowed

            cli(save(bundle), 1, replacement=True)
            arrivals = 64 if n == 257 else 8
            stable = n - arrivals
            control = wide(begin, True, stable, 2)
            rotating = wide(begin + 10020, False, stable, rounds, change=arrivals)
            trial = original[0], control + rotating, original[2]
            pin = save(trial)
            cli(pin, 1)
            cli(pin, 2, **{"replacement-report": paths["report"]})
            result = cli(pin, 0, replacement=True)
            assert result["schema"] == "kn.owned_turnover.v1" and result["passed"]
            assert result["fifo_matched"] and result["denied"]["children"] == stable
            allowed = result["allowed"]
            assert allowed["continuing"] == allowed["revisited"] == stable
            assert allowed["later_first"] == allowed["later_reserved"] == arrivals * (rounds - 1)
            assert not allowed["later_missed"]
            overlap = result["allowed_boundary_overlap"]
            assert overlap["later"]["pairs"] == allowed["later_first"]
            assert overlap["continuing"]["pairs"] == allowed["first"] + allowed["revisit"]
            # The two scan periods drift apart. A long trial can align
            # again and include later groups in the intersection.
            ticks = set()
            for line in original[2].splitlines():
                event = json.loads(line)
                if event["kind"] == "coverage.process_reads":
                    budget = json.loads(event["evidence"]["process_budget_json"])
                    ticks.update(range(int(budget["started_ms"]), int(budget["ended_ms"])))
            hits = [(i, k) for i, row in enumerate(rotating[:-1]) for k, a, b, _ in row["times"]
                    if not ticks.isdisjoint(range(a, b))]
            new_hits = sum(k >= stable for _, k in hits)
            assert overlap["overlapping_pairs"] == len(hits) >= 128
            assert overlap["continuing"]["overlapping_pairs"] == len(hits) - new_hits
            assert overlap["later"]["children"] == new_hits and not overlap["later"]["repeated_children"]
            for i in (0, 4, -2):
                wrong = deepcopy(trial)
                before = wrong[1][i]["before"]
                before[0], before[1] = before[1], before[0]
                failure = cli(save(wrong), 3, replacement=True)
                assert not failure["fifo_matched"] and not failure["control_passed"]
            cli(save((original[0], large[:3] + rotating, original[2])), 1, replacement=True)
            partial = wide(begin + 10020, False, stable, rounds, change=arrivals, missed=rounds - 1)
            failed = cli(save((original[0], control + partial, original[2])), 3, replacement=True)
            assert not failed["control_passed"] and failed["allowed"]["later_missed"] == arrivals
            assert failed["background"]["passed"]
            busy, visits, log = simulated(pressure, schedule)
            # The first scan lasts longer under pressure. Align the
            # control and positive trial to this recording's third scan.
            delayed = wide(visits[0]["started"], True, stable, 2)
            delayed += wide(visits[3]["started"], False, stable, rounds, change=arrivals)
            busy_result = cli(save((busy, delayed, log)), 3, replacement=True)
            assert busy_result["control_passed"] and not busy_result["background"]["passed"]

        changes = [
            ((0, "dir"), "private-502-36"), ((0, "log"), "../kmon-events.501.0.jsonl"),
            ((0, "interval"), 4999), ((0, "scans"), 26), ((0, "kept"), 29), ((0, "failed"), False),
            ((0, "epoch"), 2), ((0, "request"), steady["end"]["cutoff_ms"] + 1),
            ((0, "active"), original[1][0]["started"] + 1), ((0, "rotations"), 1),
            ((1, 0, "reads"), 1), ((1, 1, "policy"), 0), ((1, 2, "gaps", "status"), "partial"),
            ((1, 3, "denied"), 0), ((1, 3, "arrivals", "source_epoch"), 2), ((1, 3, "limit"), 127),
            ((1, 4, "arrivals", "entered"), False), ((1, 4, "epoch"), 2),
            ((1, 4, "before", 0, 0), 1), ((1, 4, "before", 1, 1), 20000),
            ((1, 4, "after", 1, 2), original[1][4]["compare_end"] - 1),
            ((1, 4, "times", 0, 0), 24), ((1, 4, "times", 1, 3), True),
            ((1, 4, "times", 1, 3), 0), ((1, 4, "times", 0, 2), original[1][4]["finished"] - 1),
            ((1, 5, "revisit"), 23), ((1, 6, "pairs"), 23), ((1, 7, "waiting"), 1),
            ((1, -1, "gaps", "initial", "first", "max_ms"), 11),
            ((1, -1, "revisits", "initial", "tail", "revisited"), 23),
        ]
        for keys, invalid in changes:
            copy = deepcopy(original)
            item = copy
            for k in keys[:-1]:
                item = item[k]
            item[keys[-1]] = invalid
            try:
                API["analyze"](sha256=save(copy), **paths)
            except ValueError:
                continue
            raise AssertionError(keys)
        renamed = deepcopy(original)
        renamed[0].update(dir="private-502-36", log="kmon-events.502.0.jsonl")
        cli(save(renamed), 1)
        sample = deepcopy(original[1][3])
        for elapsed in (4999, 5000):
            sample["finished"] = sample["times"][0][2] = sample["started"] + elapsed
            try:
                API["pairs"](sample, 24, False)
            except ValueError:
                assert elapsed == 5000
            else:
                assert elapsed == 4999
        save(original)
        raw = paths["report"].read_bytes().replace(b'{"epoch":', b'{"epoch":1,"epoch":')
        paths["report"].write_bytes(raw)
        cli(digest(raw), 1)
        print(f"Simulated owned revisits passed for 24, 257 and 1025, including {len(changes)} rehashed mutations")
