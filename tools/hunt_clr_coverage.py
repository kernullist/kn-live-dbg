"""Account for each registered arm of a freshly replayed paired CLR study."""
from collections import Counter

import hunt_clr_checkpoints as checkpoints
import hunt_clr_overhead as overhead
import hunt_clr_pairs as pairs
from hunt_workload_process import BURDEN
from owned_module_benchmark import check, decimal, uint


equal = BURDEN["equal"]


def run_coverage(plan, arm, count, timed):
    observed = arm["arm"] == "observe"
    trials, controls = arm["clr_timed_requests"], arm["controls"]
    equal(arm["registered_requests"], count + 2, "CLR arm population")
    equal([t["serial"] for t in trials], list(range(2, count + 2)), "scheduled CLR serials")
    check(type(controls) is list and len(controls) == 2, "missing CLR control")
    states = Counter(controls)
    states.update(t["state"] for t in trials)
    equal(arm["states"], dict(states), "CLR arm states")
    outcomes = Counter(t["clr_slot_outcome"] for t in trials)
    check(outcomes.keys() <= {"completed", "late_dispatch", "late_response"}, "unknown CLR cutoff")
    missed = [t["serial"] for t in trials if t["clr_slot_outcome"] != "completed"]
    equal(arm["missed_clr_slots"], missed, "missed CLR slots")
    for i, t in enumerate(trials):
        equal(t["gap"], 1 + i // plan["per_gap"], "CLR gap")
        check(type(t["between_scans"]) is bool if observed else t["between_scans"] is None, "CLR scan scope")
    outside = [t["serial"] for t in trials if t["between_scans"] is False]
    equal(arm["outside_clr_gaps"], outside if observed else None, "CLR gap exclusions")

    worker = None
    eligible = states["paired"] == count + 2 and not missed and not outside
    check(("clr_worker_timing" in arm) == timed, "mixed CLR worker clocks")
    if timed:
        timing = arm["clr_worker_timing"]
        equal(timing["qpc_frequency"], plan["qpc_frequency"], "CLR worker frequency")
        samples = timing["samples"]
        equal([s["serial"] for s in samples], list(range(1, count + 3)), "CLR worker serials")
        worker = Counter(s["worker_state"] for s in samples)
        check(worker.keys() <= {"confirmed", "unconfirmed", "request_boundary", "event_boundary"},
              "unknown CLR worker state")
        eligible &= worker["confirmed"] == count + 2
    result = dict(pair=arm["pair"], arm=arm["arm"], controls=controls, request_states=dict(states),
                  clr_slot_outcomes=dict(outcomes), missed_clr_slots=missed, outside_clr_gaps=arm["outside_clr_gaps"],
                  clr_worker_states=dict(worker) if timed else None)
    if observed:
        complete = arm["clr_observation_complete"]
        check(type(complete) is bool, "invalid CLR observation")
        eligible &= complete
        totals = dict(rounds=uint(arm["image_rounds"], plan["rounds"]),
                      exposure_100ns=decimal(arm["observed_process_100ns"]),
                      investigations=uint(arm["image_path_investigations"]))
        result.update(clr_observation=totals, clr_observation_complete=complete)
    else:
        check("clr_reader_cost" not in arm and "clr_observation_complete" not in arm, "reader on CLR baseline")
    equal(arm["eligible"], eligible, "CLR arm eligibility")
    return dict(result, eligible=eligible)


def coverage(plan, data, order, *, checkpoint=None):
    arms = data["arms"]
    number = plan["pairs"]
    count = (plan["rounds"] - 1) * plan["per_gap"]
    timed = pairs.schemas(plan) == pairs.TIMED
    equal(data["registered_pairs"], number, "CLR registration")
    equal(data["registered_clr_comparisons"], number * count, "scheduled comparisons")
    equal([[a["pair"], a["arm"]] for a in arms], [list(v) for v in order], "CLR arm order")
    equal([a["run"] for a in arms], plan["clr_pair_runs"], "CLR sessions")
    equal([p["pair"] for p in data["pairs"]], list(range(1, number + 1)), "CLR pair order")
    counts = {}
    sealed = len(order)
    if checkpoint is not None:
        counts = checkpoints.counts(plan, checkpoint)
        for key, value in counts.items():
            equal(data[key], value, key)
        sealed = counts["sealed_clr_arms"]
    runs = [run_coverage(plan, arm, count, timed) for arm in arms[:sealed]]
    if checkpoint is not None:
        for i, arm in enumerate(arms):
            state = checkpoints.state(checkpoint, i)
            equal(arm["clr_arm_state"], state, "CLR checkpoint state")
            if i < sealed:
                runs[i]["clr_arm_state"] = state
            else:
                pair, role = order[i]
                empty = dict(pair=pair, arm=role, clr_arm_state=state, eligible=False)
                equal(arm, dict(empty, run=plan["clr_pair_runs"][i]), "unsealed CLR run")
                runs.append(empty)
    keys = set(pairs.METRICS)
    if timed:
        keys.update(name + "_ns" for name in pairs.WORKER_METRICS)
    unmatched, summaries = [], []
    for i, item in enumerate(data["pairs"]):
        first, second = runs[2 * i:2 * i + 2]
        equal(item["first_arm"], first["arm"], "CLR launch order")
        metrics, deltas = item["clr_pair_metrics"], item["clr_request_deltas"]
        if first["eligible"] and second["eligible"]:
            check(type(metrics) is dict and metrics.keys() == keys, "missing CLR differences")
            left, right = sorted(arms[2 * i:2 * i + 2], key=lambda a: a["arm"])
            check(all(type(t[k]) is int and t[k] >= 0 for arm in (left, right)
                      for t in arm["clr_timed_requests"] for k in keys), "invalid CLR interval")
            expected = [dict(serial=a["serial"], **{k: b[k] - a[k] for k in keys})
                        for a, b in zip(left["clr_timed_requests"], right["clr_timed_requests"])]
            equal(deltas, expected, "signed CLR differences")
        else:
            check(metrics is None and deltas is None, "unqualified CLR differences")
            unmatched.append(item["pair"])
        summaries.append(dict(pair=item["pair"], first_arm=item["first_arm"], clr_pair_metrics=metrics))
    matched = number - len(unmatched)
    equal(data["matched_pairs"], matched, "matched CLR pairs")
    equal(data["matched_clr_comparisons"], matched * count, "matched CLR comparisons")
    equal(data["complete"], checkpoint is None and matched == number, "CLR pair completion")

    if plan["schema"] == overhead.PLAN:
        for run in runs:
            run["clr_progress_enabled"] = pairs.records_progress(plan, run["pair"])
        counts["clr_progress_comparison"] = data["clr_progress_comparison"]

    def totals(key):
        counts = Counter()
        for run in runs[:sealed]:
            counts.update(run[key])
        return dict(counts)

    return dict(counts, observed_role="clr_process", registered_pairs=number, matched_pairs=matched,
                registered_clr_comparisons=number * count, matched_clr_comparisons=matched * count,
                registered_requests=len(runs) * (count + 2), scheduled_clr_requests=len(runs) * count,
                clr_control_requests=len(runs) * 2, request_states=totals("request_states"),
                clr_slot_outcomes=totals("clr_slot_outcomes"), clr_worker_states=totals("clr_worker_states") if timed else None,
                clr_outside_scan_gaps=sum(len(r["outside_clr_gaps"]) for r in runs[:sealed] if r["arm"] == "observe"),
                unmatched_pair_numbers=unmatched, clr_run_coverage=runs, clr_pair_summaries=summaries)
