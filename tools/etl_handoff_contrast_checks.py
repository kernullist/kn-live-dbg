"""Cross-check paired caller pauses directly against the four observations."""
from collections import Counter
from copy import deepcopy
from fractions import Fraction
from itertools import product
from statistics import median

import etl_handoff as study
import etl_handoff_contrast as contrast


def exact(value):
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def samples(row):
    m = row["measurement"]
    unit = Fraction(10**9, int(row["workload"]["frequency"]))
    names = ("activity", "caller_delay_call", "worker_span", "timer_call", "join_call")
    values = {k: [int(m["ticks"][k])] for k in names}
    path = m["join_path"]
    for k in ("start_to_caller", "exposed_worker", "join_return_delay", "return_to_stop"):
        values[k] = [int(path["at_"+rank+"_signal"][k+"_ticks"]) for rank in ("earliest", "latest")]
    for key, names in (("timer_path", ("before_timer_set", "timer_pending", "after_timer_signal")),
                       ("timer_residency", ("pending_in_join", "off_cpu_while_pending", "off_cpu_outside_pending"))):
        if key in m:
            for k in names:
                values[k] = [int(m[key][k+"_ticks"][side]) for side in ("lower", "upper")]
    if "scheduling" in m:
        for k in ("caller_residency", "worker_residency"):
            values[k] = [int(m["scheduling"][k]["off_cpu_"+side+"_ticks"]) for side in ("lower", "upper")]
    return {k: [v*unit for v in ticks] for k, ticks in values.items()}


def check_order(cfg):
    rows = cfg["slots"]
    assert len(rows) == 2*cfg["pairs"] and len({r["ticket"] for r in rows}) == len(rows)
    first = []
    for pos in range(0, len(rows), 4):
        block = rows[pos:pos+4]
        first.append((block[0]["caller_level"], block[0]["role"]))
        assert len({r["seed"] for r in block}) == 1
        assert {r["block"] for r in block} == {1+pos//4}
        assert [r["pair"] for r in block] == [1+pos//2, 1+pos//2, 2+pos//2, 2+pos//2]
        assert [r["role"] for r in block[:2]] == [r["role"] for r in block[2:]]
        assert {r["caller_level"] for r in block[:2]} == {first[-1][0]}
        assert {(r["caller_level"], r["role"]) for r in block} == set(product(("short", "long"), ("baseline", "candidate")))
        for r in block:
            assert r["delay_ms"] == cfg[r["role"]+"_ms"]
            assert r["caller_delay_ms"] == cfg["long_caller_ms" if r["caller_level"] == "long" else "caller_delay_ms"]
    for i in range(0, len(first), 2):
        assert all(a != b for a, b in zip(first[i], first[i+1]))
    for i in range(0, len(first)-3, 4):
        assert len(set(first[i:i+4])) == 4


def verify(report, receipt, private):
    cfg = report["plan"]
    check_order(cfg)
    section = report["caller_contrast"]
    assert report["schema"] == "kn.etl_handoff_study.v7" and not report["qualification"]["causal_effect_established"]
    assert receipt["caller_blocks"] == receipt["compared_blocks"] == cfg["pairs"]//2 == len(section["blocks"])
    private(section)
    verdicts = {key: [] for key in ("supporting", "unresolved", "contrary", "control", "unavailable")}
    groups = {}
    for idx, block in enumerate(section["blocks"]):
        rows = report["observations"][4*idx:4*idx+4]
        assert block["block"] == idx+1 and not block["missing_slots"]
        assert all(block["first_"+k] == rows[0]["selection"][field] for k, field in (("worker", "role"), ("caller", "caller_level")))
        cells = {}
        for row in rows:
            slot = row["selection"]
            assert slot["pair"] == block[slot["caller_level"]+"_worker_pair"]
            assert slot["caller_delay_ms"] == row["workload"]["caller_delay_ms"]
            cells[slot["caller_level"], slot["role"]] = samples(row)
        labels = ("all", block["first_worker"], block["first_caller"])
        alternatives = [cells[x] for x in product(("short", "long"), ("candidate", "baseline"))]
        change = block["short_minus_long_ns"]
        assert set(change) == set(alternatives[0])
        for key, bounds in change.items():
            totals = [a+d-b-c for a, b, c, d in product(*(v[key] for v in alternatives))]
            pair = (min(totals), max(totals))
            assert (exact(bounds["lower"]), exact(bounds["upper"])) == pair
            for group in labels:
                groups.setdefault(group, {}).setdefault(key, []).append(pair)
        assert (block["exposure_evidence"] == "control") == (cfg["candidate_ms"] == cfg["baseline_ms"])
        verdicts[block["exposure_evidence"]].append(idx+1)
        private(block)
        private(change)
    assert section["exposure_blocks"] == verdicts
    for group, values in groups.items():
        dest = section if group == "all" else section.get("by_first_worker", {}).get(group) or section["by_first_caller"][group]
        assert set(dest["interaction_ns"]) == set(values)
        for key, records in values.items():
            summary = dest["interaction_ns"][key]
            assert summary["measured_blocks"] == dest["measured_blocks"] == dest["planned_blocks"] == len(records)
            assert summary["unavailable_blocks"] == dest["unavailable_blocks"] == 0
            assert [exact(summary[k]) for k in ("median_lower_ns", "median_upper_ns")] == [median(col) for col in zip(*records)]
            counts = Counter("positive" if a > 0 else "negative" if b < 0 else "zero" if a == b else "unresolved"
                             for a, b in records)
            assert all(summary[k] == counts[k] for k in ("positive", "negative", "zero", "unresolved"))
            private(summary)


def reject(call, *args):
    try:
        call(*args)
    except ValueError:
        return
    raise AssertionError("accepted inconsistent caller comparison")


def controls(report):
    cfg = report["plan"]
    args = (cfg["steps"], 10, 90, 15000, cfg["recorder_sha256"], cfg["reader_sha256"])
    for last in range(4):
        ident = "5cf9978a-011e-4d26-aa70-e8e94b4f61c"+str(last)
        for size in (4, 8, 12, 16):
            plan = study.plan(ident, size, *args, long_caller_ms=1000)
            assert plan["caller_delay_ms"] == 0
            check_order(study.registered(plan))
        for size, low, high in ((2, 1, 2), (6, 1, 2), (4, 4, 4), (4, 10, 5), (4, 0, 1001), (4, 0, True)):
            reject(study.plan, ident, size, *args, low, False, False, high)
    for key, bad in (("caller_delay_ms", 1001), ("block", False), ("caller_level", "unknown"), ("seed", -1)):
        changed = deepcopy(cfg)
        changed["slots"][0][key] = bad
        reject(study.registered, changed)
    changed = deepcopy(report)
    changed["observations"].reverse()
    reject(contrast.summarize, changed)
    changed = deepcopy(report)
    changed["pairs"][0]["candidate_minus_baseline_ns"]["activity"]["numerator"] += "1"
    reject(contrast.summarize, changed)
    if "traceprocessor" in report:
        for fault in ("source", "pair"):
            changed = deepcopy(report)
            if fault == "source":
                del changed["observations"][0]["traceprocessor"]
            else:
                changed["traceprocessor"]["pairs"][0]["native_changes_match"] = False
            contrast.summarize(changed)
            partial(changed, "marker_correspondence_unconfirmed")
    directions()


def partial(report, reason):
    z = report["caller_contrast"]
    assert report["status"] == "partial" and z["unavailable_blocks"] == 1
    assert z["measured_blocks"] == z["planned_blocks"]-1 and z["exposure_blocks"]["unavailable"] == [1]
    assert z["blocks"][0]["short_minus_long_ns"] is None
    assert z["blocks"][0]["missing_slots"][0] == dict(caller_slot=1, gap=reason)
    for summary in z["interaction_ns"].values():
        assert summary["unavailable_blocks"] == 1 and summary["measured_blocks"] == z["measured_blocks"]
    for field in ("first_caller", "first_worker"):
        side = z["by_"+field][z["blocks"][0][field]]
        assert side["unavailable_blocks"] == 1
        if side["planned_blocks"] == 1:
            assert all(metric["median_lower_ns"] is None and metric["median_upper_ns"] is None
                       for metric in side["interaction_ns"].values())


def directions():
    # Different clocks in all four processes. A positive interaction alone is insufficient.
    for roles in (("baseline", "candidate"), ("candidate", "baseline")):
        cfg = {role+"_ms": wait for role, wait in zip(roles, (30, 80))}
        for short, long, expected in ((50, 0, "supporting"), (-5, -15, "unresolved"), (0, -8, "unresolved"),
                                      (50, -1, "unresolved"), (10, 20, "contrary"), (10, 10, "contrary")):
            cells = {}
            for i, level in enumerate(("short", "long")):
                for j, role in enumerate(roles):
                    scale = 1 + 2*i + j
                    part = dict(start_to_caller_ticks=scale*(20+100*i), exposed_worker_ticks=scale*(100+j*(short, long)[i]))
                    empty = dict(lower=0, upper=0)
                    path = dict(at_earliest_signal=part, at_latest_signal=part,
                                worker_timer_after_arrival_ticks=empty, worker_after_join_call_start_ticks=empty)
                    cells[level, role] = {"measurement": dict(frequency=10**9*scale, join_path=path,
                                           ticks=dict(caller_delay_call=100*i*scale, timer_call=scale*(30+50*j)))}
            delta = Fraction(short-long if roles[0] == "baseline" else long-short)
            evidence = {"exposed_worker": contrast.interval((delta, delta))}
            assert contrast.explain(cfg, cells, evidence)[0] == expected
            uncertain = {"exposed_worker": contrast.interval((Fraction(-1, 3), Fraction(1, 7)))}
            assert contrast.explain(cfg, cells, uncertain)[0] == "unresolved"
            cells["long", roles[1]]["measurement"]["ticks"]["caller_delay_call"] = 0
            assert contrast.explain(cfg, cells, evidence)[1] == "caller_pause_not_longer"
