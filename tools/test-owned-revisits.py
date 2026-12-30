"""Simulated owned-job controls invoked by test-candidate-gaps.py, without a driver."""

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


def controls(cases, schedule):
    with tempfile.TemporaryDirectory(prefix="owned-revisits-") as name:
        paths = {k: Path(name) / f"{k}.jsonl" for k in ("report", "selected", "recording", "snapshot")}

        def save(bundle):
            meta, selected, log = bundle
            data = encode(selected)
            raw = encode([dict(meta, selected_sha256=digest(data), file_sha256=digest(log),
                               snapshot_sha256=digest(log), bytes=len(log))])
            for path, content in zip(paths.values(), (raw, data, log, log)):
                path.write_bytes(content)
            return digest(raw)

        def cli(pin, code, **changes):
            args = [sys.executable, "-I", "-B", str(SCRIPT), "--sha256", pin]
            for key, path in dict(paths, **changes).items():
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
        assert result["allowed_overlap"] == dict(scans=1, elapsed_ms=10)
        assert result["denied_overlap"] == dict(scans=1, elapsed_ms=10)
        cli("0" * 64, 1)
        cli("a" * 63, 2)
        cli(pin, 1, snapshot=paths["recording"])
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
        assert API["overlap"]([dict(started=5, finished=10)], [(1, 5), (10, 11)]) == dict(scans=0, elapsed_ms=0)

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
        print(f"Simulated owned revisits passed, including {len(changes)} rehashed mutations")
