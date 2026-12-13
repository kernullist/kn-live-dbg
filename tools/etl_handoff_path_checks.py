"""Check elapsed changes using the original clocks and enumeration on small timelines."""
from fractions import Fraction
from itertools import combinations, product
import json
from random import Random

import etl_handoff_path as path


def exact(v):
    return Fraction(int(v["numerator"]), int(v["denominator"]))


def values(v):
    return exact(v["lower"]), exact(v["upper"])


def schedule(start, arrival, returned, stop, limits, times):
    assert len(limits) == len(times) and sorted(times) == list(times)
    assert all(a <= t <= b for t, (a, b) in zip(times, limits))
    edges = [start, arrival, *times, returned, stop]
    # Assign each instant after arrival to the worker stage then in effect.
    spans = [arrival-start]
    for a, b in zip(edges[1:-1], edges[2:]):
        spans.append(max(0, b-max(arrival, a)))
    assert sum(spans) == stop-start
    return tuple(spans)


def projections(result, names, arms):
    """Check extrema and the single simultaneous witness for maximum cancellation."""
    total = exact(result["elapsed_change_ns"])
    direction = 1 if total >= 0 else -1
    assert result["change_direction"] == ("unchanged" if not total else "increase" if total > 0 else "decrease")
    assert sum(factor*sum(next(iter(rows))) for _, factor, rows in arms) == total
    assert list(result["path_change_ns"]) == list(names)
    for i, name in enumerate(names):
        bounds = [sorted(factor*vector[i] for vector in rows) for _, factor, rows in arms]
        assert values(result["path_change_ns"][name]) == tuple(sum(b[k] for b in bounds) for k in (0, -1))

    witness = [Fraction()]*len(names)
    for (slot, factor, rows), ex in zip(arms, result["offset_witness"], strict=True):
        assert ex["path_slot"] == slot
        vector = tuple(map(int, ex["partition_ticks"]))
        assert vector in rows
        witness = [a+factor*t for a, t in zip(witness, vector, strict=True)]
    assert sum(witness) == total
    assert sum(max(0, -direction*v) for v in witness) == exact(result["max_offset_ns"])
    if not total:
        assert result["largest_change"] is None and result["phase_leads"] == []
        return

    rivals = {k: [] for k in names}
    for (i, j), item in zip(combinations(range(len(names)), 2), result["phase_leads"], strict=True):
        assert (item["tested_phase"], item["against_phase"]) == (names[i], names[j])
        differences = [[direction*scale*(v[i]-v[j]) for v in rows] for _, scale, rows in arms]
        lo, hi = (sum(extreme(b) for b in differences) for extreme in (min, max))
        assert (lo, hi) == values(item["lead_ns"])
        rivals[names[i]].append((lo, hi))
        rivals[names[j]].append((-hi, -lo))
    verdicts = result["largest_change"]
    assert [k for k, tests in rivals.items() if min(lo for lo, _ in tests) > 0] == verdicts["supporting"]
    assert [k for k, tests in rivals.items() if min(hi for _, hi in tests) <= 0] == verdicts["contrary"]
    assert sorted(k for group in verdicts.values() for k in group) == sorted(names)


def small_clocks():
    """Visit every integer timestamp, then every combination across the two or four arms."""
    rng = Random(1906)
    for iteration in range(100):
        timed = iteration % 3 != 2
        n = 4 if iteration % 5 == 4 else 2
        original, reduced = [], []
        for i in range(n):
            end = rng.randrange(2, 4 if n == 4 else 7)
            arrival = rng.randrange(end+1)
            size = 3 if timed else 1
            actual = sorted(rng.randrange(end+1) for _ in range(size))
            limits = [(rng.randint(0, t), rng.randint(t, end)) for t in actual]
            hz = rng.choice([7_000_003, 10_000_000, 10**9])
            if iteration < 2:
                # Maxima from three separate phases would count the same tick three times.
                end, arrival, limits, hz = 2+i*(1-iteration), 1, [(1, 2)]*3, 10**9
            factor = Fraction((-1, 1, 1, -1)[i]*10**9, hz)
            raw = product(*(range(a, b+1) for a, b in limits))
            vectors = {schedule(0, arrival, end, end, limits, t):t for t in raw if sorted(t) == list(t)}
            original.append((i, factor, vectors))
            selected = {schedule(0, arrival, end, end, limits, t):t for t in path.corners(arrival, limits)}
            reduced.append((i, factor, selected))
        names = path.TIMER_PHASES if timed else path.contrast.PATH
        net = sum(f*sum(next(iter(rows))) for _, f, rows in original)
        result = path.compare(reduced, names, net)
        projections(result, names, original)
        changes = product(*[[tuple(t*f for t in v) for v in rows] for _, f, rows in original])
        max_offset = max(sum(max(0, sum(xs) if net < 0 else -sum(xs)) for xs in zip(*case)) for case in changes)
        assert max_offset == exact(result["max_offset_ns"])
        if iteration < 2:
            assert max_offset == 1
    assert not list(path.corners(4, [(4, 5), (2, 3), (6, 8)]))


def original(row):
    events = [r["event"] for r in row["marker_page"]["markers"]]
    tick = {e["event_id"]:int(e["raw_timestamp"]) for e in events}
    truth = row["workload"]
    returned = int(truth["join_call"][1])
    lower = [tick[1], int(truth["write_brackets"][5][1])-1]
    upper = [returned]
    for probe in truth.get("join_probes", []):
        a, b = map(int, probe["call"])
        if probe["wait_result"] == 258:
            lower.append(a)
        else:
            upper.append(b)
    limits = [(max(lower), min(upper))]
    if 22 in tick:
        probes = [int(e["raw_timestamp"]) for e in events if e["event_id"] == 24]
        limits = [(max(tick[1], tick[22]-1), tick[23]+1),
                  (probes[-2]-1, min(tick[26], int(truth["timer_call"][1]))+1), *limits]
    return tick[1], tick[9], returned, tick[2], limits


def verify(report, receipt, private):
    section = report["critical_path_changes"]
    assert report["schema"] == "kn.etl_handoff_study.v8" and report["status"] == "complete"
    assert receipt["schema"] == "kn.etl_handoff_study_receipt.v8"
    names = section["path_phase_order"]
    assert receipt["path_pairs"] == len(section["path_pairs"]) == report["planned_pairs"]
    assert receipt.get("path_blocks", 0) == len(section["path_blocks"]) == report.get("caller_contrast", {}).get("planned_blocks", 0)
    for key, width in (("path_pairs", 2), ("path_blocks", 4)):
        for index, change in enumerate(section[key]):
            arms = []
            result = change["path_comparison"]
            for j, ex in enumerate(result["offset_witness"]):
                row = report["observations"][index*width+j]
                slot = row["selection"]
                sign = {"candidate":1, "baseline":-1}[slot["role"]]
                if width == 4 and slot["caller_level"] != "short":
                    sign *= -1
                assert change["path_sources"][j] == dict(path_slot=slot["slot"], coefficient=sign)
                start, arrival, returned, stop, limits = original(row)
                times = tuple(int(ex[k]) for k in ("path_set_qpc", "path_signal_qpc", "path_exit_qpc") if k in ex)
                assert schedule(start, arrival, returned, stop, limits, times) == tuple(map(int, ex["partition_ticks"]))
                points = {arrival}.union(*limits)
                candidates = product(*[[t for t in points if a <= t <= b] for a, b in limits])
                rows = {schedule(start, arrival, returned, stop, limits, t) for t in candidates if sorted(t) == list(t)}
                arms.append((slot["slot"], Fraction(sign*10**9, int(row["workload"]["frequency"])), rows))
            assert len(arms) == width and not change["missing_paths"]
            projections(result, names, arms)
    for part in (receipt, section, section["pair_counts"], section["path_pairs"][0],
                 section["path_pairs"][0]["path_comparison"]):
        private(part)


def replay(flags, dest, invoke, pin, private, reason=None):
    flags = [*flags, "--critical-path"]
    code = int(reason is not None)
    receipt = invoke([*flags, "--output", dest], code)
    assert pin(dest) == receipt["report_sha256"]
    assert invoke([*flags, "--check-report", pin(dest)], code) == dict(receipt, status="matched")
    report = json.loads(dest.read_bytes())
    if not reason:
        verify(report, receipt, private)
        return
    assert report["status"] == "partial"
    section = report["critical_path_changes"]
    for kind, counts in (("path_pairs", "pair_counts"), ("path_blocks", "block_counts")):
        rows = section[kind]
        if rows:
            assert len(rows)-1 == receipt[kind] == section[counts]["compared"]
            assert section[counts]["unavailable"] == 1
            assert rows[0]["path_comparison"] is None
            assert rows[0]["missing_paths"] == [dict(path_slot=1, path_gap=reason)]
            assert all(x["path_comparison"] for x in rows[1:])
