"""Compare the worker delay effect at two registered caller pauses in a common workload."""
from fractions import Fraction

import etl_handoff as study
import etl_handoff_residency as residency
from owned_module_benchmark import check, encoded


LEVELS = ("short", "long")
ROLES = ("baseline", "candidate")
POINTS = ("activity", "caller_delay_call", "worker_span", "timer_call", "join_call")
PATH = ("start_to_caller", "exposed_worker", "join_return_delay", "return_to_stop")
EXTRA = dict(
    timer_path_change_ns=("before_timer_set", "timer_pending", "after_timer_signal"),
    off_cpu_change_ns=("caller_residency", "worker_residency"),
    timer_residency_change_ns=("pending_in_join", "off_cpu_while_pending", "off_cpu_outside_pending"),
)


def subtract(left, right):
    return left[0]-right[1], left[1]-right[0]


def interval(values):
    lo, hi = values
    check(lo <= hi, "inverted handoff bounds")
    return dict(lower=study.rational(lo), upper=study.rational(hi))


def number(value):
    return Fraction(int(value["numerator"]), int(value["denominator"]))


def read(pair, field, metric):
    source = pair[field]
    if source is None:
        return None
    item = source[metric]
    if field == "candidate_minus_baseline_ns":
        return (number(item),)*2
    bounds = number(item["lower"]), number(item["upper"])
    check(bounds[0] <= bounds[1], "inverted worker change")
    return bounds


def compare(pairs):
    """The four inputs can have different QPC rates. Keep exact signed endpoints through subtraction."""
    fields = {"candidate_minus_baseline_ns": POINTS, "join_path_change_ns": PATH}
    fields.update({k:v for k, v in EXTRA.items() if k in pairs["short"]})
    effects = {}
    for field, names in fields.items():
        for metric in names:
            a, b = (read(pairs[level], field, metric) for level in LEVELS)
            effects[metric] = interval(subtract(a, b)) if a is not None and b is not None else None
    return effects


def explain(cfg, cells, changes):
    """Qualify the observed intervention separately from any reported interaction."""
    if cfg["baseline_ms"] == cfg["candidate_ms"]:
        return "control", "same_worker_setting"
    faster, slower = ROLES if cfg["baseline_ms"] < cfg["candidate_ms"] else ROLES[::-1]
    def ns(level, role, name):
        return study.nanoseconds(cells[level, role], name)
    for role in ROLES:
        if ns("short", role, "caller_delay_call") >= ns("long", role, "caller_delay_call"):
            return "unresolved", "caller_pause_not_longer"
        arrival = [study.path_ranges(cells[level, role])["start_to_caller"][0] for level in LEVELS]
        if arrival[1] <= arrival[0]:
            return "unresolved", "caller_arrival_not_later"
    for level in LEVELS:
        if ns(level, slower, "timer_call") <= ns(level, faster, "timer_call"):
            return "unresolved", "worker_wait_not_longer"
    evidence = changes["exposed_worker"]
    lo, hi = number(evidence["lower"]), number(evidence["upper"])
    if faster == "candidate":
        lo, hi = -hi, -lo
    if lo > 0:
        short = [study.path_ranges(cells["short", role])["exposed_worker"] for role in (slower, faster)]
        if subtract(*short)[0] <= 0:
            return "unresolved", "short_worker_increase_unconfirmed"
        long = [study.path_ranges(cells["long", role])["exposed_worker"] for role in (slower, faster)]
        if subtract(*long)[1] < 0:
            return "unresolved", "long_worker_change_reversed"
        return "supporting", "less_worker_time_exposed_at_later_arrival"
    if hi <= 0:
        return "contrary", "no_reduction_in_exposed_worker_time"
    return "unresolved", "worker_exit_uncertainty"


def arm_gap(report, row):
    """Bind each usable cell back to the original process, work, ETL and optional table query."""
    m = row["measurement"]
    if m is None:
        return row["reason"] or "unmeasured_arm"
    slot = row["selection"]
    activity = study.activity_id(report["acquisition_id"], report["plan_sha256"], slot)
    page, truth = row["marker_page"], row["workload"]
    check(row["status"] == "measured" and activity == row["expected_activity_id"]
          and row["session_id"] == truth["session_id"], "caller comparison activity changed")
    source = study.measure(report["plan"], slot, activity, truth, row["process"], page,
                           row["etl_sha256"], page["source_bytes"], join_path=True)
    sdk = row.get("traceprocessor")
    if "traceprocessor" in report:
        pair = report["traceprocessor"]["pairs"][slot["pair"]-1]
        if (not sdk or sdk["status"] != "matched" or pair["native_changes_match"] is not True
                or pair["pair"] != slot["pair"] or not sdk["correspondence"]):
            return "marker_correspondence_unconfirmed"
    if "timer_residency_summary" in report:
        source["timer_residency"] = residency.joint(source, sdk)
    check(encoded(source) == encoded(m), "caller comparison measurement changed")
    if ("scheduling" in source and "timer_path" in source and source["scheduling"]["status"] == "measured"
            and source["timer_path"]["status"] == "bounded"
            and source["scheduling"]["observer"]["observer_tid"] == source["timer_path"]["timer_observer_tid"]):
        return "observer_identity_conflict"
    return None


def original_bounds(row, field, metric):
    m = row["measurement"]
    scale = Fraction(1_000_000_000, int(m["frequency"]))
    if field == "off_cpu_change_ns":
        if m["scheduling"]["status"] != "measured":
            return None
        source = m["scheduling"][metric]
        return tuple(scale*int(source["off_cpu_"+k+"_ticks"]) for k in ("lower", "upper"))
    source = m["timer_path" if field == "timer_path_change_ns" else "timer_residency"]
    if source["status"] != "bounded":
        return None
    return tuple(scale*int(source[metric+"_ticks"][k]) for k in ("lower", "upper"))


def verify_pair(pair, arms):
    first, second = arms
    roles = [r["selection"]["role"] for r in arms]
    check(pair["order"] == roles and pair["pair"] == first["selection"]["pair"] == second["selection"]["pair"]
          and pair["measured"] is all(r["measurement"] is not None for r in arms), "caller comparison pair changed")
    if not pair["measured"]:
        return
    base, candidate = (arms if roles[0] == "baseline" else arms[::-1])
    for metric in POINTS:
        want = study.nanoseconds(candidate, metric)-study.nanoseconds(base, metric)
        check(read(pair, "candidate_minus_baseline_ns", metric) == (want, want), "worker change differs from arms")
    x, y = study.path_ranges(base), study.path_ranges(candidate)
    for metric in PATH:
        check(read(pair, "join_path_change_ns", metric) == subtract(y[metric], x[metric]),
              "join change differs from arms")
    for field, metrics in EXTRA.items():
        if field in pair:
            for metric in metrics:
                x, y = (original_bounds(row, field, metric) for row in (base, candidate))
                expected = None if x is None or y is None else subtract(y, x)
                check(read(pair, field, metric) == expected, "observer change differs from arms")


def block(report, rows, pairs):
    cells = {}
    by_level = {}
    missing = []
    for i, pair in enumerate(pairs):
        arms = rows[2*i:2*i+2]
        verify_pair(pair, arms)
        level = arms[0]["selection"]["caller_level"]
        by_level[level] = pair
        for row in arms:
            slot = row["selection"]
            role = slot["role"]
            cells[level, role] = row
            gap = arm_gap(report, row)
            if gap:
                missing.append(dict(caller_slot=slot["slot"], gap=gap))
    result = dict(block=rows[0]["selection"]["block"], first_caller=next(iter(by_level)),
                  first_worker=pairs[0]["order"][0], short_worker_pair=by_level["short"]["pair"],
                  long_worker_pair=by_level["long"]["pair"],
                  missing_slots=missing, short_minus_long_ns=None, exposure_evidence="unavailable",
                  exposure_reason="incomplete_block")
    if not missing:
        changes = compare(by_level)
        verdict, reason = explain(report["plan"], cells, changes)
        result.update(short_minus_long_ns=changes, exposure_evidence=verdict, exposure_reason=reason)
    return result


def distribution(blocks, metrics):
    effects = [b["short_minus_long_ns"] for b in blocks if b["short_minus_long_ns"] is not None]
    statistics = {}
    for metric in metrics:
        values = [(number(change[metric]["lower"]), number(change[metric]["upper"]))
                  for change in effects if change[metric] is not None]
        s = study.bounds(values)
        statistics[metric] = dict(measured_blocks=s["pairs"], unavailable_blocks=len(blocks)-s["pairs"],
                                  positive=s["longer"], negative=s["shorter"], zero=s["equal"],
                                  unresolved=s["unresolved"], median_lower_ns=s["median_lower_ns"],
                                  median_upper_ns=s["median_upper_ns"])
    return dict(planned_blocks=len(blocks), measured_blocks=len(effects), unavailable_blocks=len(blocks)-len(effects),
                interaction_ns=statistics)


def summarize(report):
    cfg = study.registered(report["plan"])
    rows, pairs = report["observations"], report["pairs"]
    check("long_caller_ms" in cfg and cfg["pairs"] == len(pairs)
          and encoded([r["selection"] for r in rows]) == encoded(cfg["slots"]), "caller comparison order changed")
    blocks = [block(report, rows[2*i:2*i+4], pairs[i:i+2]) for i in range(0, len(pairs), 2)]
    metrics = [*POINTS, *PATH]
    for key, names in EXTRA.items():
        if key in pairs[0]:
            metrics.extend(names)
    result = distribution(blocks, metrics)
    for key, labels in (("first_caller", LEVELS), ("first_worker", ROLES)):
        result["by_"+key] = {name:distribution([b for b in blocks if b[key] == name], metrics) for name in labels}
    result.update(blocks=blocks, hypothesis="a_later_caller_reduces_the_exposed_worker_delay_change",
                  exposure_blocks={k:[b["block"] for b in blocks if b["exposure_evidence"] == k]
                                   for k in ("supporting", "contrary", "unresolved", "control", "unavailable")},
                  unobserved="worker_exit_instant_and_external_load",
                  next_observation="repeat_with_reversed_order_and_independent_scheduler_observations")
    report.update(schema="kn.etl_handoff_study.v7", caller_contrast=result)
    report["qualification"].update(caller_contrast="short_minus_long_of_candidate_minus_baseline",
                                   causal_effect_established=False)
    if result["unavailable_blocks"] or any(s["unavailable_blocks"] for s in result["interaction_ns"].values()):
        report["status"] = "partial"
