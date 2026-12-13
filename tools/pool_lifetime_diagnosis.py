"""Compare explanations for one pool tag and type in an original workload trace."""
from owned_module_benchmark import check, fields, uint


OUTCOMES = ("freed_by_last_round", "freed_during_cleanup", "freed_during_followup",
            "freed_later_in_trace", "no_observed_free")
GROUP = "/pool_projection/selected_group"
ROUNDS = "/pool_projection/releases_by_birth_round"
I64_MAX = (1 << 63) - 1


def totals(value):
    fields(value, "count bytes", "pool total")
    count, size = uint(value["count"], 2_000_000), uint(value["bytes"], I64_MAX)
    check((count == 0) == (size == 0) and size >= count, "invalid pool count or byte total")
    return count, size


def combined(pairs):
    counts, sizes = zip(*pairs)
    return sum(counts), sum(sizes)


def timestamp(value):
    check(type(value) is int and -1 - I64_MAX <= value <= I64_MAX, "invalid trace-relative timestamp")
    return value


def check_example(cell, low, high, boundaries):
    count, size = totals(cell["total"])
    example = cell["example"]
    if not count:
        check(example is None, "empty cell has a source example")
        return count, size
    fields(example, "birth_ns free_ns bytes matching_rows", "pool interval example")
    birth, free = timestamp(example["birth_ns"]), example["free_ns"]
    copies, unit = uint(example["matching_rows"], count), uint(example["bytes"], size)
    check(low < birth < high and copies and unit and
          unit * copies + count - copies <= size and (copies < count or unit * copies == size),
          "example does not fit its birth round or byte total")
    if free is not None:
        check(timestamp(free) >= birth and free not in boundaries, "ambiguous example free")
    return count, size


def check_cell(cell, outcome, low, high, boundaries, last, cleanup, end):
    fields(cell, "total example", "pool release cell")
    count, size = check_example(cell, low, high, boundaries)
    if not count:
        return count, size
    free = cell["example"]["free_ns"]
    if free is None:
        actual = "no_observed_free"
    else:
        if free < last:
            actual = "freed_by_last_round"
        elif free < cleanup:
            actual = "freed_during_cleanup"
        elif free < end:
            actual = "freed_during_followup"
        else:
            actual = "freed_later_in_trace"
    check(outcome == actual, "example disagrees with its free outcome")
    return count, size


def check_rounds(rows):
    group, rounds, window = rows["selected_group"], rows["releases_by_birth_round"], rows["work_window"]
    cuts = window["round_end_ns"]
    check(isinstance(cuts, list) and 4 <= len(cuts) <= 33 and isinstance(rounds, list) and len(rounds) == len(cuts),
          "invalid diagnosis round count")
    begin, cleanup, end = (timestamp(window[name]) for name in ("begin_ns", "cleanup_complete_ns", "observation_end_ns"))
    times = [begin, *map(timestamp, cuts), cleanup, end]
    check(all(a < b for a, b in zip(times, times[1:])) and
          cuts[-1] - cuts[0] >= rows["min_steady_ms"] * 1_000_000 and end - cleanup >= rows["min_followup_ms"] * 1_000_000,
          "unqualified observation duration")
    check(uint(rows["lost_events"]) == uint(rows["lost_buffers"]) == 0 and
          uint(rows["group_index"], 255) < uint(rows["group_count"], 256) and
          uint(rows["pool_row_counts"]["unusable_target"]) == 0, "unqualified source or group")
    check(all(isinstance(group[k], list) and len(group[k]) == len(cuts)
              for k in ("born_by_round", "outstanding_at_round_end", "no_observed_free_by_birth_round")),
          "inconsistent original cohort count")
    boundaries = set(times)
    matrix = []
    births = [totals(v) for v in group["born_by_round"]]
    for i, cells in enumerate(rounds):
        fields(cells, " ".join(OUTCOMES), "pool birth round")
        row = [check_cell(cells[k], k, times[i], cuts[i], boundaries, cuts[-1], cleanup, end) for k in OUTCOMES]
        check(combined(row) == births[i] and row[-1] == totals(group["no_observed_free_by_birth_round"][i]),
              "release outcomes do not account for this cohort")
        matrix.append(row)
    for name, column in zip(OUTCOMES, zip(*matrix)):
        check(combined(column) == totals(group[name]), "release outcomes do not match original totals")
    live = [totals(v) for v in group["outstanding_at_round_end"]]
    warm = combined(matrix[0][1:])
    check(warm == totals(group["warmup_still_live_at_last_round"]) and
          live[-1] == combined(totals(group[k]) for k in OUTCOMES[1:]), "inconsistent last cutoff")
    check(0 < sum(count for count, _ in births) <= uint(rows["pool_row_counts"]["selected"], 2_000_000),
          "invalid selected allocation count")
    for i, (count, size) in enumerate(live):
        max_count, max_size = combined(births[:i+1])
        min_count, min_size = combined(item for row in matrix[:i+1] for item in row[1:])
        check(min_count <= count <= max_count and min_size <= size <= max_size, "cutoff outside its cohort bounds")


def diagnose(rows):
    if rows is None or rows["status"] != "measured":
        check(rows is None or (rows["selected_group"] is None and rows["releases_by_birth_round"] is None),
              "partial source supplied a diagnosis group")
        return dict(reason=rows["reason"] if rows else "reader_unavailable", facts=[], hypotheses=[], attributed_cause=None)
    check_rounds(rows)
    group, rounds = rows["selected_group"], rows["releases_by_birth_round"]
    facts = []

    def fact(observation, birth_or_cut_round, *sources):
        facts.append(dict(observation=observation, round=birth_or_cut_round, sources=list(sources)))
        return len(facts) - 1

    def candidate(name, state, support, counter, unobserved, next_observation, unresolved=()):
        return dict(candidate=name, state=state, supporting_facts=support, counterevidence=counter,
                    unresolved_facts=list(unresolved), unobserved=unobserved, next_observation=next_observation)

    growth, contrary, plateau, varying = [], [], [], []
    later, open_steady, settled = [], [], []
    live = group["outstanding_at_round_end"]
    warm = group["warmup_still_live_at_last_round"]
    warm_path = GROUP + "/warmup_still_live_at_last_round"
    if warm["count"]:
        plateau.append(fact("warmup_allocations_survived_to_last_cutoff", 0, warm_path))
    else:
        varying.append(fact("no_warmup_allocations_survived_to_last_cutoff", 0, warm_path))
    for i, total in enumerate(live):
        cutoff = f"{GROUP}/outstanding_at_round_end/{i}"
        if total != warm:
            varying.append(fact("cutoff_contains_other_allocations", i, cutoff, warm_path))
        elif warm["count"]:
            plateau.append(fact("warmup_survivors_account_for_cutoff", i, cutoff, warm_path))
        if i == 0:
            continue
        previous = f"{GROUP}/outstanding_at_round_end/{i-1}"
        if total["bytes"] > live[i-1]["bytes"]:
            growth.append(fact("outstanding_bytes_increased", i, previous, cutoff))
        else:
            contrary.append(fact("outstanding_bytes_did_not_increase", i, previous, cutoff))
        open_path = f"{ROUNDS}/{i}/no_observed_free"
        late_path = f"{ROUNDS}/{i}/freed_later_in_trace"
        if rounds[i]["no_observed_free"]["total"]["count"]:
            idx = fact("steady_birth_with_no_free_before_trace_end", i, open_path)
            growth.append(idx)
            open_steady.append(idx)
        else:
            contrary.append(fact("no_steady_birth_remained_without_an_observed_free", i, open_path))
        if rounds[i]["freed_later_in_trace"]["total"]["count"]:
            later.append(fact("steady_birth_freed_after_followup", i, late_path))
        elif not rounds[i]["no_observed_free"]["total"]["count"]:
            settled.append(fact("no_steady_birth_survived_followup", i, f"{GROUP}/born_by_round/{i}", late_path, open_path))

    steady_births = any(row["count"] for row in group["born_by_round"][1:])
    delayed_state = "no_steady_births"
    if steady_births:
        delayed_state = "supported_in_trace" if later else "unresolved" if open_steady else "contradicted_in_trace"
    hypotheses = [
        candidate("repeated_steady_retention", "contradicted_in_trace" if contrary else "supported_in_trace",
                  growth, contrary, ["lifetime_after_trace_end", "allocation_ownership"],
                  "repeat_equal_work_with_longer_observation_and_identify_the_owner"),
        candidate("warmup_survivors_explained_every_cutoff", "contradicted_in_trace" if varying else "supported_in_trace",
                  plateau, varying, ["cache_policy_and_eviction"], "observe_cache_ownership_and_eviction"),
        candidate("some_steady_births_were_freed_after_followup",
                  delayed_state, later, settled if delayed_state == "contradicted_in_trace" else [],
                  ["eventual_lifetime_of_unfreed_rows"] if open_steady else [],
                  "extend_the_recording_across_the_expected_release" if steady_births else "observe_allocations_from_a_steady_round",
                  open_steady if steady_births else settled),
        candidate("unreachable_allocation", "unresolved", [], [], ["owning_object_and_live_references"],
                  "trace_the_owning_object_and_its_references_through_cleanup"),
        candidate("intentional_resource_exhaustion", "unresolved", [], [], ["request_origin_and_intent"],
                  "corroborate_the_actor_and_requests_with_independent_behavioral_evidence"),
    ]
    return dict(reason=None, facts=facts, hypotheses=hypotheses, attributed_cause=None)
