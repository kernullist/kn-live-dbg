"""Compare the lifetimes of allocations at the same age across rounds of equal work."""
import re

from owned_module_benchmark import check, fields
from pool_lifetime_diagnosis import OUTCOMES, check_example, combined, totals


BUCKETS = ("freed_by_age", "freed_after_age", "unfreed_at_age", "age_censored")
SOURCE = "/pool_projection/age_by_birth_round/"


def observed(example, end, age):
    birth, free = example["birth_ns"], example["free_ns"]
    elapsed = (free if free is not None else end) - birth
    if free is not None:
        bucket = "freed_by_age" if elapsed <= age else "freed_after_age"
    else:
        bucket = "age_censored" if elapsed < age else "unfreed_at_age"
    return bucket, min(elapsed, age)


def example_key(item):
    return item["birth_ns"], item["free_ns"] is not None, item["free_ns"], item["bytes"]


def residual_bytes(cell, witnesses):
    count, size = totals(cell["total"])
    for sample in witnesses:
        check(cell["example"] and example_key(cell["example"]) <= example_key(sample),
              "observed interval predates the representative")
        count -= sample["matching_rows"]
        size -= sample["bytes"] * sample["matching_rows"]
    check(0 <= count <= size and (count == 0) == (size == 0), "observed intervals exceed cell totals")
    return size


def exposure(cell, name, witnesses, low, high, end, age):
    value = cell["age_exposure_byte_ns"]
    check(type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,34}", value), "invalid byte-time")
    value = int(value)
    # Use every distinct interval witnessed in either table. Only the
    # unrepresented bytes may vary within the remaining duration bounds.
    remainder = residual_bytes(cell, witnesses)
    known = sum(e["matching_rows"] * e["bytes"] * observed(e, end, age)[1] for e in witnesses)
    minimum = maximum = age
    if name == "freed_by_age":
        minimum = 0
    elif name == "age_censored":
        minimum, maximum = end - high + 1, min(age - 1, end - low - 1)
    check(minimum * remainder <= value - known <= maximum * remainder, "age exposure outside interval bounds")
    return value


def one_round(cells, phases, births, low, high, boundaries, last, cleanup, end, age):
    fields(cells, " ".join(BUCKETS), "pool age round")
    sizes = []
    for name in BUCKETS:
        cell = cells[name]
        fields(cell, "total example age_exposure_byte_ns", "pool age cell")
        sizes.append(check_example(cell, low, high, boundaries))
        if cell["example"]:
            check(observed(cell["example"], end, age)[0] == name, "example in wrong age bucket")
    check(combined(sizes) == totals(births) and
          combined(sizes[2:]) == totals(phases["no_observed_free"]["total"]),
          "age cohorts differ from original allocation and free totals")

    unique = {}
    for cell in (*phases.values(), *cells.values()):
        example = cell["example"]
        if example:
            check(unique.setdefault(example_key(example), example) == example, "witness multiplicity differs")
    by_age = {key: [] for key in BUCKETS}
    by_phase = {key: [] for key in OUTCOMES}
    for e in unique.values():
        free = e["free_ns"]
        phase = 4 if free is None else sum(free > t for t in (last, cleanup, end))
        by_phase[OUTCOMES[phase]].append(e)
        by_age[observed(e, end, age)[0]].append(e)
    for key in OUTCOMES:
        residual_bytes(phases[key], by_phase[key])
    areas = [exposure(cells[k], k, by_age[k], low, high, end, age) for k in BUCKETS]
    live = combined(sizes[1:3])
    upper = combined(sizes[1:])
    return live, upper, sum(areas), sum(areas[:3]) + age * sizes[3][1]


def bounds(live, upper, minimum, maximum):
    return dict(survivors_at_age=dict(lower=dict(count=live[0], bytes=live[1]),
                                      upper=dict(count=upper[0], bytes=upper[1])),
                exposure_lower_byte_ns=str(minimum), exposure_upper_byte_ns=str(maximum))


def compare_age(rows, age_ms):
    """Called after the base diagnosis validates the release matrix and work window."""
    if rows is not None:
        check(type(rows["pool_age_ms"]) is int and rows["pool_age_ms"] == age_ms, "wrong pool age")
    if rows is None or rows["status"] != "measured":
        check(rows is None or rows["age_by_birth_round"] is None, "partial source supplied age cells")
        return dict(reason=rows["reason"] if rows else "reader_unavailable", by_birth_round=[],
                    steady=None, hypothesis=None, attributed_cause=None)

    age = age_ms * 1_000_000
    w = rows["work_window"]
    cuts, cleanup, end = w["round_end_ns"], w["cleanup_complete_ns"], w["observation_end_ns"]
    edges = [w["begin_ns"], *cuts]
    boundaries = {*edges, cleanup, end}
    matrix = rows["age_by_birth_round"]
    check(type(matrix) is list and len(matrix) == len(cuts), "wrong pool age round count")
    births = rows["selected_group"]["born_by_round"]
    results, support, contrary, unknown = [], [], [], []
    for i, cells in enumerate(matrix):
        result = one_round(cells, rows["releases_by_birth_round"][i], births[i], edges[i], cuts[i],
                           boundaries, cuts[-1], cleanup, end, age)
        results.append(result)
        if i:
            if result[0][0]:
                support.append(SOURCE + str(i))
            elif result[1][0] or not births[i]["count"]:
                unknown.append(SOURCE + str(i))
            else:
                contrary.append(SOURCE + str(i))

    lower, upper, minimum, maximum = zip(*results[1:])
    incomplete = any(live != possible for live, possible, _, _ in results)
    state = "contradicted_in_trace" if contrary else "unresolved" if unknown else "supported_in_trace"
    hypothesis = dict(candidate="allocation_live_at_age_in_each_steady_round", state=state,
                      age_support=support, age_counterevidence=contrary, age_unknown=unknown,
                      unobserved=["allocation_ownership", "reachability"],
                      next_observation="extend_followup_and_repeat_equal_work" if incomplete or unknown else
                                       "check_object_references_and_cache_eviction")
    return dict(reason="age_followup_incomplete" if incomplete else None,
                by_birth_round=[dict(source=SOURCE + str(i), **bounds(*values)) for i, values in enumerate(results)],
                steady=bounds(combined(lower), combined(upper), sum(minimum), sum(maximum)),
                hypothesis=hypothesis, attributed_cause=None)
