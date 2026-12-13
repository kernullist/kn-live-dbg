"""Independent overlap checks using verified marker times and exhaustive witness groupings."""
from copy import deepcopy
from fractions import Fraction
from itertools import groupby, product
from statistics import median
import json

import etl_handoff_residency as calculation


PHASES = ("pending_in_join", "off_cpu_while_pending", "off_cpu_outside_pending")


def small_clocks():
    # Enumerate actual caller scheduling timelines. The six ticks contain a
    # four-tick join. The timer can start or finish outside the join.
    checked = 0
    for mask in product((False, True), repeat=4):
        caller = {t for t, busy in enumerate(mask, 1) if busy}
        runs = []
        for busy, group in groupby(range(1, 5), key=caller.__contains__):
            points = list(group)
            if busy:
                runs.append((points[0], points[-1]+1))
        for a in range(7):
            for b in range(a, 7):
                pending = set(range(a, b)).intersection(range(1, 5))
                actual = len(pending), len(pending & caller), len(caller - pending)
                for margin, unreported, extra in product(range(2), repeat=3):
                    views = [(max(1, t-margin), min(5, t+margin), 0 if unreported else n)
                             for n, pair in enumerate(runs, 1) for t in pair]
                    arm = a-margin, min(b+margin, a+margin)
                    signal = max(arm[0], b-margin), b+margin
                    limits = calculation.bounds((1, 5), arm, signal, views, len(runs)+extra)
                    assert all(lo <= value <= hi for value, (lo, hi) in zip(actual, limits, strict=True))
                    checked += 1
    # Two unknown counts can fit separate deschedules. Equal positive counts
    # add information even when dispatch profiling allowed another switch.
    for count, expected in ((0, 0), (27, 5)):
        spans = [(1, 2, count), (7, 9, count)]
        assert calculation.bounds((0, 12), (0, 0), (9, 9), spans, 2)[1] == (expected, 9)
    print("Checked", checked, "small caller and timer timelines.")


def reference(m):
    # Existing independent Windows reader checks cover both source views
    # before this function is called. Enumerate all cuts without using the
    # implementation's dynamic program or phase arithmetic.
    j = m["join_path"]
    lo, hi = int(j["join_call_start_qpc"]), int(j["join_return_qpc"])
    t = m["timer_path"]
    arm = [int(t[k]) for k in ("timer_set_earliest_qpc", "timer_set_latest_qpc")]
    signal = [int(t[k]) for k in ("timer_signal_earliest_qpc", "timer_signal_latest_qpc")]
    endpoints = sorted({lo, hi, *arm, *signal})
    intervals = [(x, y) for x, y in zip(endpoints, endpoints[1:]) if lo <= x < y <= hi]
    possible = [(a, b) for a, b in product(endpoints, repeat=2) if arm[0] <= a <= arm[1] and
                signal[0] <= b <= signal[1] and a <= b]

    def lengths(start, stop):
        def width(a, b):
            return sum(max(0, min(right, stop)-max(left, start))
                       for left, right in intervals if a <= left and right <= b)
        sizes = [width(a, b) for a, b in possible]
        return min(sizes), max(sizes)

    sched = m["scheduling"]
    budget = sched["caller_join"]["switch_delta"]
    views = [v for v in sched["observer"]["views"] if v["relation"] == "blocked_on_joined_worker"]
    sets = []
    for cuts in product((0, 1), repeat=max(0, len(views)-1)):
        if sum(cuts)+bool(views) > budget:
            continue
        groups = []
        for i, v in enumerate(views):
            if i == 0 or cuts[i-1]:
                groups.append([])
            groups[-1].append(v)
        numbers = [{v["nodes"][0]["context_switches"] for v in g} - {0} for g in groups]
        if any(len(ns) > 1 for ns in numbers) or sum(map(len, numbers)) != len(set().union(*numbers)):
            continue
        costs = [0, 0]
        for group in groups:
            a, b = int(group[0]["end_qpc"])+1, int(group[-1]["begin_qpc"])-1
            if a < b:
                low, high = lengths(a, b)
                costs[0] += low
                costs[1] += b-a-high
        sets.append(costs)
    certain, possible_time = lengths(lo, hi)
    off, other = [min(s) for s in zip(*sets)]
    cap = hi-lo if budget else 0
    return (certain, possible_time), (off, min(cap-other, possible_time)), (other, min(cap-off, hi-lo-certain))


def check_report(original, result, private):
    expected = "kn.etl_handoff_study.v7" if "long_caller_ms" in original["plan"] else "kn.etl_handoff_study.v6"
    assert result["schema"] == expected and result["status"] == "complete"
    assert result["qualification"]["timer_causality_established"] is False
    assert result["qualification"]["scheduler_timeline"] is None
    summary = result["timer_residency_summary"]
    assert summary["measured_pairs"] == original["planned_pairs"] and not summary["unavailable_pairs"]
    private(summary)
    windows = {}
    for old, new in zip(original["observations"], result["observations"], strict=True):
        projection = deepcopy(new)
        evidence = projection["measurement"].pop("timer_residency")
        assert projection == old
        assert evidence["status"] == "bounded"
        private(evidence)
        m = old["measurement"]
        assert evidence["marker_correspondence"] == ("matched" if "traceprocessor" in old else "not_requested")
        sched, timer = m["scheduling"], m["timer_path"]
        assert evidence["witness_stop_records"] == sched["caller_residency"]["witness_stop_records"]
        marks = {e["event"]["record_ordinal"]: e["event"]["event_id"] for e in old["marker_page"]["markers"]}
        assert [marks[r] for r in evidence["timer_arm_records"]] == [22, 23]
        assert [marks[evidence[k]] for k in ("caller_dispatch_record", "timer_return_record", "last_timeout_record",
                                             "first_signal_record")] == [10, 8, 24, 26]
        assert evidence["last_timeout_record"] == timer["probes"][-2]["start_record"]
        limits = reference(m)
        slot = old["selection"]
        for name, pair in zip(PHASES, limits, strict=True):
            assert tuple(int(evidence[name+"_ticks"][k]) for k in ("lower", "upper")) == pair
            windows[slot["pair"], slot["role"], name] = [Fraction(v*10**9, int(m["frequency"])) for v in pair]

    def exact(v):
        return Fraction(int(v["numerator"]), int(v["denominator"]))

    for phase in PHASES:
        groups = {k: [] for k in ("all", "baseline", "candidate")}
        for pair in result["pairs"]:
            a, b = [windows[pair["pair"], role, phase] for role in ("baseline", "candidate")]
            differences = [second-first for first, second in product(a, b)]
            ends = min(differences), max(differences)
            entry = pair["timer_residency_change_ns"][phase]
            assert tuple(exact(entry[key]) for key in ("lower", "upper")) == ends
            for key in ("all", pair["order"][0]):
                groups[key].append(ends)
        for key, pairs in groups.items():
            stats = (summary["changes"] if key == "all" else summary["by_first_arm"][key])[phase]
            assert [exact(stats[k]) for k in ("median_lower_ns", "median_upper_ns")] == [median(seq) for seq in zip(*pairs)]
            counts = [sum(lo > 0 for lo, hi in pairs), sum(hi < 0 for lo, hi in pairs), pairs.count((0, 0))]
            assert [stats[k] for k in ("longer", "shorter", "equal", "unresolved")] == [*counts, len(pairs)-sum(counts)]


def replay(flags, folder, invoke, pin, private, original):
    filename = "joined-sdk.json" if "traceprocessor" in original else "joined.json"
    path = folder/filename
    args = [*flags, "--timer-residency"]
    receipt = invoke([*args, "--output", path], 0)
    assert receipt["report_sha256"] == pin(path) and receipt["timer_residency_pairs"] == original["planned_pairs"]
    assert invoke([*args, "--check-report", pin(path)], 0) == dict(receipt, status="matched")
    private(receipt)
    result = json.loads(path.read_bytes())
    check_report(original, result, private)
    if "long_caller_ms" in original["plan"]:
        import etl_handoff_contrast_checks
        etl_handoff_contrast_checks.verify(result, receipt, private)


def gaps(flags, path, invoke, pin, expected, reason):
    args = [*flags, "--timer-residency"]
    receipt = invoke([*args, "--output", path], 1)
    assert receipt["timer_residency_pairs"] == expected-1 and receipt["report_sha256"] == pin(path)
    report = json.loads(path.read_bytes())
    assert report["status"] == "partial" and report["timer_residency_summary"]["unavailable_pairs"] == 1
    assert report["pairs"][0]["timer_residency_change_ns"] is None
    if reason:
        missing = report["observations"][0]["measurement"]["timer_residency"]
        assert missing["status"] == "unavailable" and missing["reason"] == reason
    assert invoke([*args, "--check-report", pin(path)], 1) == dict(receipt, status="matched")


def controls(report, measure):
    small_clocks()
    row = deepcopy(report["observations"][0])
    original = row["measurement"]
    tid = original["scheduling"]["observer"]["observer_tid"]
    row["workload"]["timer_observer_tid"] = tid
    page = row["marker_page"]
    for marker in page["markers"]:
        if marker["event"]["task"] == 11:
            marker["event"]["header_thread_id"] = tid
    altered = measure(report["plan"], row["selection"], row["expected_activity_id"], row["workload"],
                      row["process"], page, row["etl_sha256"], page["source_bytes"])
    assert altered["timer_path"]["status"] == "bounded" and altered["scheduling"]["status"] == "measured"
    assert calculation.joint(altered)["reason"] == "observer_identity_conflict"
    assert calculation.joint(original, {"status": "clock_disagreement"})["reason"] == "marker_correspondence_unconfirmed"
    changed = deepcopy(original)
    changed["scheduling"]["observer"]["views"] = [dict(relation="other_wait_state")]
    assert calculation.joint(changed)["reason"] == "other_state_inside_join"
