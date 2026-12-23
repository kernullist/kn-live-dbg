"""Compare builds, queue depths, fill timing or consumer sampling in alternating pressure trials."""
import argparse
import json
from pathlib import Path
import re
import runpy
import sys
import uuid


HERE = Path(__file__).resolve().parent
C = runpy.run_path(str(HERE / "idle_load_campaign.py"))
check, fields, uint, sha = (C[k] for k in ("check", "fields", "uint", "sha"))
SIDES = ("baseline", "candidate")
BUILD_PLAN = "kn.paired_idle_plan.v1"
TIMING_PLAN = "kn.paired_idle_plan.v2"
CYCLE_PLAN = "kn.paired_idle_plan.v3"
STATE_PLAN = "kn.paired_idle_plan.v4"
EARLY_PLAN = "kn.paired_idle_plan.v5"
SAMPLED_EARLY_PLAN = "kn.paired_idle_plan.v6"
OBSERVER_PLAN = "kn.paired_idle_plan.v7"
HOLD_PLAN = "kn.paired_idle_plan.v8"
COST_PLAN = "kn.paired_idle_plan.v9"
DEPTH_PLAN = "kn.paired_idle_plan.v10"
REQUEST_PLAN = "kn.paired_idle_plan.v11"
ARRIVAL_PLAN = C["ARRIVAL_PLAN"]
WRITING_PLAN = C["WRITING_PLAN"]
WRITING_DEPTH_PLAN = C["WRITING_DEPTH_PLAN"]
WRITING_WINDOW_PLAN = C["WRITING_WINDOW_PLAN"]
WRITER_RUNTIME_PLAN = C["WRITER_RUNTIME_PLAN"]
NOTIFY_PLAN = C["NOTIFY_PLAN"]
WORKERS_PLAN = C["WORKERS_PLAN"]
RECHECK_PLAN = "kn.paired_idle_plan.v19"
RECHECK_RECEIPT = "kn.routed_pressure_test.v1"
RECHECK_ORDER = dict(baseline="direct", candidate="routed")
RECHECK_METRICS = ("recheck_poll_lookup_us", "recheck_poll_compare_us", "recheck_poll_elapsed_us")
DELIVERY_PLANS = (NOTIFY_PLAN, WORKERS_PLAN)
BOTH_DURING_WRITE = (WRITING_DEPTH_PLAN, WRITING_WINDOW_PLAN, WRITER_RUNTIME_PLAN, *DELIVERY_PLANS)
WORKER_METRICS = ("initial_metadata_queue_us", "initial_content_queue_us",
                  "later_metadata_queue_us", "later_content_queue_us")
WRITER_METRICS = ("flush_us", "image_reads_us", "evidence_bundle_us", "manifest_us")
WINDOWS_MS = dict(baseline=200, candidate=100)
WINDOW_METRICS = ("ordinary_turns", "extra_turns", "analysis_turns", "turn_overruns",
                  "analysis_turn_us", "pre_shutdown_removals", "producer_wait_us")
SHORT_PLANS = C["SHORT_PLANS"]
DEPTH_PLANS = (DEPTH_PLAN, WRITING_DEPTH_PLAN)
SHORT_AFTER = dict(baseline=0, candidate=384)
ARRIVAL_CLOCKS = ("short_first_read", "short_last_close", "long_next_read")
REQUEST_COUNTS = dict(baseline=1, candidate=4)
PAGE_LIMITS = dict(baseline=384, candidate=192)
SAMPLED_DEPTHS = (SAMPLED_EARLY_PLAN, OBSERVER_PLAN, HOLD_PLAN)
TIMED_PLANS = (OBSERVER_PLAN, HOLD_PLAN)
VARIANTS = {TIMING_PLAN: "pressure-midpoint", CYCLE_PLAN: "pressure-cycles",
            STATE_PLAN: "pressure-state", EARLY_PLAN: "pressure-early",
            SAMPLED_EARLY_PLAN: "pressure-early-state", OBSERVER_PLAN: "pressure-early-state",
            HOLD_PLAN: "pressure-held-state", COST_PLAN: "pressure-early-state", DEPTH_PLAN: "pressure-pages-192",
            REQUEST_PLAN: "pressure-requests-4", ARRIVAL_PLAN: "pressure-short-late",
            WRITING_PLAN: "pressure-short-writing", WRITING_DEPTH_PLAN: "pressure-short-writing-192",
            WRITING_WINDOW_PLAN: "pressure-short-writing-100ms", WRITER_RUNTIME_PLAN: "pressure-short-writing-runtime",
            NOTIFY_PLAN: "pressure-short-writing-notify", WORKERS_PLAN: "pressure-short-writing-workers",
            RECHECK_PLAN: "pressure-recheck-routed"}
METRICS = (*C["METRICS"], "run_wait_us", "read_to_close_us")
REPLAY_FILES = (
    "analyze-analysis-load.py", "analyze-analysis-idle.py", "analyze-consumer-gaps.py",
    "analyze-record-events.py", "analyze-diagnostic-drain.py", "analyze-page-reporting.py",
    "analyze-publication-load.py", "test-analysis-scheduling.py", "test-image-reference-preparation.py",
    "test-publication-scheduling.py",
)


def mode_for(schema, side):
    if side == "baseline":
        if schema == RECHECK_PLAN:
            return "pressure-recheck-direct"
        if schema == WORKERS_PLAN:
            return VARIANTS[NOTIFY_PLAN]
        if schema in BOTH_DURING_WRITE:
            return "pressure-short-writing"
        if schema == WRITING_PLAN:
            return "pressure-short-late"
        if schema == ARRIVAL_PLAN:
            return "pressure-short-ready"
        if schema in (COST_PLAN, DEPTH_PLAN, REQUEST_PLAN):
            return "pressure-early"
        if schema == HOLD_PLAN:
            return "pressure-early-state"
        if schema in SAMPLED_DEPTHS:
            return "pressure-state"
        return "pressure-cycles" if schema == STATE_PLAN else "pressure"
    return VARIANTS.get(schema, "pressure")


def commands(schema):
    if schema == BUILD_PLAN:
        return C["COMMAND"]
    check(isinstance(schema, str) and schema in VARIANTS, "unknown comparison")
    return {side: [*C["COMMAND"][:-1], mode_for(schema, side)] for side in SIDES}


def controller():
    return dict(C["controller"](), paired_sha256=sha(Path(__file__).read_bytes()),
                replay_sha256={name: sha((HERE / name).read_bytes()) for name in REPLAY_FILES})


def builds(paths):
    return {side: C["binary"](paths[side]) for side in SIDES}


def receipt_schema(schema):
    return RECHECK_RECEIPT if schema == RECHECK_PLAN else "kn.idle_load_test.v11"


def validate_plan(plan):
    fields(plan, "schema campaign_id pressure_builds controller command receipt_schema timeout_seconds "
                 "pair_order attempts idle_load_limits", "paired pressure plan")
    attempts = uint(plan["attempts"], C["MAX_ATTEMPTS"])
    check(plan["receipt_schema"] == receipt_schema(plan["schema"])
          and plan["command"] == commands(plan["schema"])
          and uint(plan["timeout_seconds"]) == C["TIMEOUT"]
          and plan["pair_order"] == "ABBA" and attempts >= 4 and attempts % 4 == 0,
          "expected balanced pairs of pressure runs")
    check(re.fullmatch("[0-9a-f]{32}", plan["campaign_id"]), "invalid campaign identity")
    pins = plan["pressure_builds"]
    fields(pins, "baseline candidate", "pressure builds")
    same = C["pin"](pins["baseline"]) == C["pin"](pins["candidate"])
    check(same == (plan["schema"] in VARIANTS), "mode comparisons require one build, build comparison requires two")
    check(plan["controller"] == controller(), "controller or replay files changed")
    limits = plan["idle_load_limits"]
    fields(limits, " ".join(METRICS), "pressure limits")
    for key, limit in limits.items():
        uint(limit, 2069 if key == "shutdown_pops" else C["TIMEOUT"] * 1_000_000)
    return plan


def create(root, paths, pairs, limits, midpoint=False, cycles=False, states=False, early=False, sampled_early=False,
           observer_timing=False, hold_early=False, observer_cost=False, page_depth=False, capture_requests=False,
           short_arrival=False, during_write=False, during_write_depth=False, during_write_window=False,
           during_write_runtime=False, during_write_notify=False, during_write_workers=False, recheck=False):
    check(sum((midpoint, cycles, states, early, sampled_early, hold_early, observer_cost, page_depth,
               capture_requests, short_arrival, during_write, during_write_depth, during_write_window,
               during_write_runtime, during_write_notify, during_write_workers, recheck)) <= 1,
          "select one pressure variant")
    check(not observer_timing or sampled_early, "--observer-timing requires --sampled-early")
    schema = (RECHECK_PLAN if recheck else
              WORKERS_PLAN if during_write_workers else NOTIFY_PLAN if during_write_notify else
              WRITER_RUNTIME_PLAN if during_write_runtime else
              WRITING_WINDOW_PLAN if during_write_window else WRITING_DEPTH_PLAN if during_write_depth else
              WRITING_PLAN if during_write else
              ARRIVAL_PLAN if short_arrival else
              REQUEST_PLAN if capture_requests else DEPTH_PLAN if page_depth else
              COST_PLAN if observer_cost else HOLD_PLAN if hold_early else
              OBSERVER_PLAN if observer_timing else
              SAMPLED_EARLY_PLAN if sampled_early else
              EARLY_PLAN if early else STATE_PLAN if states else
              TIMING_PLAN if midpoint else CYCLE_PLAN if cycles else BUILD_PLAN)
    plan = validate_plan(dict(schema=schema, campaign_id=uuid.uuid4().hex,
                              pressure_builds=builds(paths), controller=controller(),
                              command=commands(schema),
                              receipt_schema=receipt_schema(schema), timeout_seconds=C["TIMEOUT"],
                              pair_order="ABBA", attempts=2 * uint(pairs), idle_load_limits=limits))
    root.mkdir()
    return C["publish"](root / C["PLAN"], plan)


def side_at(slot):
    return "baseline" if slot % 4 in (1, 0) else "candidate"


def acquire(root, plan, digest, paths):
    # The plan digest and one-based slot bind each existing campaign receipt
    # to a unique pair, position and binary. A failed leg cannot shift the order.
    pins = plan["pressure_builds"]
    check(builds(paths) == pins, "wrong builds or order")
    check(not (root / C["SNAPSHOT"]).exists(), "campaign already frozen")
    C["publish"](root / "started.kncampaign", dict(schema="kn.idle_load_start.v1", plan_sha256=digest))
    recorded = 0
    for slot in range(1, plan["attempts"] + 1):
        side = side_at(slot)
        mode = mode_for(plan["schema"], side)
        options = dict(midpoint=mode == "pressure-midpoint", cycles=mode == "pressure-cycles",
                       states=mode == "pressure-state", early=mode == "pressure-early",
                       sampled_early=mode == "pressure-early-state", hold_early=mode == "pressure-held-state")
        if plan["schema"] == RECHECK_PLAN:
            options["recheck"] = RECHECK_ORDER[side]
        if mode in ("pressure-pages-192", "pressure-short-writing-192"):
            options["shallow"] = True
        if mode == "pressure-requests-4":
            options["multiple"] = True
        if plan["schema"] == ARRIVAL_PLAN:
            options["short_after"] = SHORT_AFTER[side]
        elif plan["schema"] == WRITING_PLAN:
            options["short_after"] = 384 if side == "baseline" else "writing"
        elif plan["schema"] in BOTH_DURING_WRITE:
            options["short_after"] = "writing"
            if mode == "pressure-short-writing-100ms":
                options["short_window"] = True
            if mode == "pressure-short-writing-runtime":
                options["writer_runtime"] = True
            if mode in (VARIANTS[NOTIFY_PLAN], VARIANTS[WORKERS_PLAN]):
                options["worker_delivery"] = True
            if mode == VARIANTS[WORKERS_PLAN]:
                options["worker_activity"] = True
        outcome, raw_pin = C["capture"](C["raw_path"](root, slot), paths[side], pins[side], **options)
        C["publish"](C["outcome_path"](root, slot), dict(schema="kn.idle_load_attempt.v1", plan_sha256=digest,
                                                        slot=slot, outcome=outcome, receipt_sha256=raw_pin))
        recorded += outcome == "recorded"
    return recorded


def wait_parts(pages, removals, episodes):
    """Partition each wait at the first removal and first and last crossings."""
    totals = dict(waiting_pages=0, adjacent_waits=0, adjacent_wait_us=0, first_pop_us=0,
                  pre_pop_before_us=0, pre_pop_late_us=0, pre_pop_other_us=0, pop_to_space_us=0,
                  between_reliefs_us=0, last_relief_to_resume_us=0)
    previous = None
    for row in episodes:
        number = row["writer_page"]
        reporting = pages[number - 1]["reporting"]
        index = int(reporting["consumer_wait"]["wait_pops"])
        first = int(removals[index]["removed_us"]) - int(reporting["first_wait_us"])
        check(0 <= first <= row["to_first_relief_us"], "missing first removal during wait")
        before = late = 0
        for span in row["condition_intersections"]:
            a, b = span["overlap_begin_us"], min(first, span["overlap_end_us"])
            if a < b:
                deadline = -span["writer_start_minus_deadline_us"]
                before += max(0, min(b, deadline) - a)
                late += max(0, b - max(a, deadline))
        check(before + late <= first, "invalid condition overlap")
        totals["waiting_pages"] += 1
        if previous == number - 1:
            totals["adjacent_waits"] += 1
            totals["adjacent_wait_us"] += row["wait_to_resume_us"]
        previous = number
        totals["first_pop_us"] += first
        totals["pre_pop_before_us"] += before
        totals["pre_pop_late_us"] += late
        totals["pre_pop_other_us"] += first - before - late
        totals["pop_to_space_us"] += row["to_first_relief_us"] - first
        totals["between_reliefs_us"] += row["between_reliefs_us"]
        totals["last_relief_to_resume_us"] += row["last_relief_to_resume_us"]
    return totals


def recheck_totals(samples):
    # Waves one and three may already have content. Keep the caller-only
    # wave separate even when all three lookups happened to defer.
    check([s["wave"] for s in samples] == [1, 2, 3] and not samples[1]["prequeued"],
          "expected one caller-only middle request")
    middle = samples[1]
    return dict(recheck_deferred=sum(s["deferred"] for s in samples),
                recheck_prequeued=sum(s["prequeued"] for s in samples),
                recheck_lookup_us=sum(s["lookup_us"] for s in samples),
                recheck_compare_us=sum(s["compare_us"] for s in samples),
                recheck_elapsed_us=sum(s["apply_to_compare_end_us"] for s in samples),
                recheck_poll_lookup_us=middle["lookup_us"],
                recheck_poll_compare_us=middle["compare_us"],
                recheck_poll_elapsed_us=middle["apply_to_compare_end_us"])


def replay(load, raw, plan, side):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=load["GAP"]["LOAD"]["unique_object"])
    mode = mode_for(plan["schema"], side)
    check(data["schema"] == plan["receipt_schema"] and data["mode"] == mode, "wrong recording")
    # In the cost comparison the control must carry no sampler output,
    # including dispatch readings that a legacy reader might otherwise ignore.
    cost = plan["schema"] == COST_PLAN
    sampled = cost and side == "candidate"
    if (cost and not sampled) or plan["schema"] in (DEPTH_PLAN, REQUEST_PLAN, *SHORT_PLANS):
        check(all("consumer_dispatch_profile" not in run for run in data["runs"]),
              "dispatch readings in the unsampled arm")
    report = load["analyze"](data, require_dispatch=sampled or plan["schema"] in SAMPLED_DEPTHS)
    trial = data["runs"][1]
    if sampled or plan["schema"] in TIMED_PLANS:
        check(trial["consumer_state_profile"]["schema"] == load["TIMED_STATES"] and
              "observer_timing_us" in report["consumer_cycle_observations"]["state_queries"],
              "missing observer timing")
    values, _ = C["measurements"](load, trial, report)
    pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
    check(len(pages) == 1024 and all(p["outcome"] == "published" and p["close_ok"] is True for p in pages),
          "incomplete pressure page population")
    values["read_to_close_us"] = [uint(int(p["close_end_us"]) - int(p["read_start_us"])) for p in pages]
    waits = values["writer_wait_us"]
    values["run_wait_us"] = [sum(waits)]
    episodes = load["writer_intervals"](trial, report["idle_timing"]["writer_wakeups"])["episodes"]
    removals = [p for batch in trial["drain_batches"] for p in batch["removals"]]
    parts = wait_parts(pages, removals, episodes)
    if plan["schema"] in DEPTH_PLANS:
        parts.update(load["page_depth_costs"](trial, pages, PAGE_LIMITS[side]))
    if plan["schema"] in DELIVERY_PLANS:
        for phase in ("metadata", "content"):
            queues = [int(w[phase]["started_us"]) - int(w[phase]["queued_us"]) for w in trial["preparation_waves"]]
            parts[f"initial_{phase}_queue_us"] = queues[0]
            parts[f"later_{phase}_queue_us"] = sum(queues[1:])
    if plan["schema"] == WRITER_RUNTIME_PLAN:
        totals = dict.fromkeys(WRITER_METRICS, 0)
        for start, end, phase in load["writer_phases"](trial):
            totals[phase + "_us"] += end - start
        parts.update(totals)
    if plan["schema"] == WRITING_WINDOW_PLAN:
        timing = report["idle_timing"]
        check(report.get("idle_window_ms", 200) == WINDOWS_MS[side], "wrong idle window")
        turns = trial["analysis_turns"]
        check(len(turns) == timing["windows"] + timing["extra_turns"], "unaccounted analysis turn")
        # Turn spans are elapsed collector time, including any descheduling.
        parts.update(ordinary_turns=timing["windows"], extra_turns=timing["extra_turns"],
                     analysis_turns=len(turns), turn_overruns=timing["overruns"],
                     analysis_turn_us=sum(int(t["end_us"]) - int(t["begin_us"]) for t in turns),
                     pre_shutdown_removals=len(removals) - report["shutdown_pops"],
                     producer_wait_us=uint(int(trial["status"]["capture_backpressure_us"])))
    check([row["wait_to_resume_us"] for row in episodes] == waits and
          sum(parts[k] for k in ("first_pop_us", "pop_to_space_us", "between_reliefs_us",
                                 "last_relief_to_resume_us")) == sum(waits), "writer time not conserved")
    detail = {key: report[key] for key in ("consumer_cycle_observations", "page_volume_space",
                                            "writer_runtime_observations", "worker_delivery_observations",
                                            "worker_activity_observations")
              if key in report}
    if plan["schema"] == RECHECK_PLAN:
        rechecks = report["reference_recheck"]
        detail["reference_recheck"] = rechecks
        parts.update(recheck_totals(rechecks))
    if plan["schema"] in (REQUEST_PLAN, *SHORT_PLANS):
        fairness = (report["request_fairness"] if plan["schema"] in SHORT_PLANS or side == "candidate" else
                    load["capture_request_fairness"](trial, REQUEST_COUNTS[side]))
        detail["request_fairness"] = fairness
        requests = fairness["requests"]
        parts.update(max_revisit_gap_us=max(r["longest_gap_us"] for r in requests),
                     max_intervening_pages=max(r["max_intervening_pages"] for r in requests))
        for milestone in ("first_read", "last_close"):
            for bound in ("lower", "upper"):
                parts[f"worst_{milestone}_{bound}_us"] = max(
                    r["from_admission_us"][milestone][bound] for r in requests)
        if plan["schema"] in SHORT_PLANS:
            service = fairness["short_arrival"]
            if plan["schema"] == ARRIVAL_PLAN:
                check(service["read_pages"] == SHORT_AFTER[side], "wrong arrival arm")
            elif plan["schema"] in BOTH_DURING_WRITE or side == "candidate":
                check(service["progress_before"]["completed_pages"] >= 128, "missing writing barrier")
            else:
                check(service["read_pages"] == 384, "wrong full queue control")
            short = requests[1]["from_admission_us"]
            for key, times in zip(ARRIVAL_CLOCKS, (short["first_read"], short["last_close"],
                                                    service["long_next_read_us"]), strict=True):
                for bound in ("lower", "upper"):
                    parts[f"{key}_{bound}_us"] = times[bound]
            for key in ("long_pages_before_short", "short_pages_before_long"):
                parts[key] = service[key]
    return C["recording_identity"](data), values, parts, detail


def compare(rows):
    """Use only intact pairs for deltas. Never match across a missing slot."""
    pairs = []
    for a, b in zip(rows[::2], rows[1::2], strict=True):
        if a["outcome"] != "observed" or b["outcome"] != "observed":
            continue
        base, current = (a, b) if a["side"] == "baseline" else (b, a)
        delta = {k: current["pressure_totals"][k] - v for k, v in base["pressure_totals"].items()}
        if "request_fairness" in current:
            # Difference of two intervals uses opposite endpoints.
            clocks = ("worst_first_read", "worst_last_close")
            if "short_arrival" in current["request_fairness"]:
                clocks += ARRIVAL_CLOCKS
            for milestone in clocks:
                low, high = (f"{milestone}_{bound}_us" for bound in ("lower", "upper"))
                delta[low] = current["pressure_totals"][low] - base["pressure_totals"][high]
                delta[high] = current["pressure_totals"][high] - base["pressure_totals"][low]
        pairs.append(dict(pair=a["pair"], first=a["side"], candidate_minus_baseline=delta))

    def group(members):
        metrics = {}
        if members:
            for k in members[0]["candidate_minus_baseline"]:
                values = [pair["candidate_minus_baseline"][k] for pair in members]
                metrics[k] = dict(C["summary"](values), minimum=min(values), lower=sum(v < 0 for v in values),
                                  equal=values.count(0), higher=sum(v > 0 for v in values))
        return dict(pairs=len(members), pressure_deltas=metrics)

    return dict(planned_pairs=len(rows) // 2, pressure_pairs=pairs, overall=group(pairs),
                by_first={side: group([r for r in pairs if r["first"] == side]) for side in SIDES})


def aggregate(rows, limits, *, recheck=False):
    for row in rows:
        if row["outcome"] == "observed":
            row["exceeded"] = [k for k in METRICS if any(v > limits[k] for v in row["idle_measurements"][k])]
    arms = {}
    for side in SIDES:
        members = [r for r in rows if r["side"] == side]
        valid = [r for r in members if r["outcome"] == "observed"]
        metrics = {}
        for key, limit in limits.items():
            samples = [v for r in valid for v in r["idle_measurements"][key]]
            metrics[key] = dict(C["summary"](samples, limit),
                                empty_slots=[r["slot"] for r in valid if not r["idle_measurements"][key]],
                                exceeded_slots=[r["slot"] for r in valid if key in r["exceeded"]])
        complete = len(valid) == len(members) and all(m["samples"] for m in metrics.values())
        exceeded = [r["slot"] for r in valid if r["exceeded"]]
        arms[side] = dict(planned=len(members), observed=len(valid), complete=complete,
                          unobserved_slots=[r["slot"] for r in members if r["outcome"] != "observed"],
                          exceeded_slots=exceeded, idle_load_metrics=metrics,
                          **C["page_volume_ranges"](valid),
                          verdict="exceeded" if exceeded else "within_limits" if complete else "inconclusive")
    comparisons = compare(rows)
    complete = all(a["complete"] for a in arms.values())
    verdict = "exceeded" if any(a["exceeded_slots"] for a in arms.values()) else (
        "within_limits" if complete else "inconclusive")
    # Individual page samples stay in the hash-bound raw files.
    results = [{k: v for k, v in row.items() if k != "idle_measurements"} for row in rows]
    report = dict(schema="kn.paired_idle_evaluation.v1", complete=complete, verdict=verdict,
                  pressure_arms=arms, idle_load_results=results, **comparisons)
    if recheck:
        for side, arm in report["pressure_arms"].items():
            samples = [s for r in rows if r["side"] == side for s in r.get("reference_recheck", [])]
            arm["reference_recheck"] = dict(order=RECHECK_ORDER[side], observed=len(samples),
                                            prequeued=sum(s["prequeued"] for s in samples),
                                            deferred=sum(s["deferred"] for s in samples))
        # Count only the designated wave in intact pairs. A handoff in
        # another wave or a missing peer cannot demonstrate this comparison.
        intact = {p["pair"] for p in report["pressure_pairs"]}
        exposed = [r["pair"] for r in rows if r["side"] == "candidate" and r["pair"] in intact
                   and any(s["wave"] == 2 and s["deferred"] for s in r["reference_recheck"])]
        report["recheck_deferred_pairs"] = exposed
        report["recheck_exercised"] = bool(exposed)
        if not exposed and report["verdict"] == "within_limits":
            report["verdict"] = "inconclusive"
    return report


def evaluate(root, plan, attempts):
    load = runpy.run_path(str(HERE / REPLAY_FILES[0]))
    rows, seen = [], set()
    for slot, attempt in enumerate(attempts, 1):
        outcome = attempt["outcome"] if attempt is not None else "missing"
        row = dict(slot=slot, pair=(slot + 1) // 2, side=side_at(slot), outcome=outcome)
        rows.append(row)
        if outcome != "recorded":
            continue
        try:
            raw = C["read_bytes"](C["raw_path"](root, slot), C["MAX_BYTES"])
        except (OSError, ValueError):
            row["outcome"] = "unreadable"
            continue
        if sha(raw) != attempt["receipt_sha256"]:
            row["outcome"] = "digest_mismatch"
            continue
        try:
            identity, values, totals, detail = replay(load, raw, plan, row["side"])
        except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, ArithmeticError,
                RecursionError, StopIteration):
            row["outcome"] = "invalid"
            continue
        if identity in seen:
            row["outcome"] = "duplicate"
            continue
        seen.add(identity)
        row.update(detail)
        totals.update(run_wait_us=values["run_wait_us"][0], shutdown_pops=values["shutdown_pops"][0],
                      read_to_close_p99_us=C["summary"](values["read_to_close_us"])["p99"],
                      max_poll_gap_us=max(values["poll_gap_us"]), max_page_to_read_us=max(values["page_to_read_us"]))
        row.update(outcome="observed", pressure_totals=totals, idle_measurements=values,
                   max_writer_wait_us=max(values["writer_wait_us"], default=None),
                   max_read_to_close_us=max(values["read_to_close_us"]))
    report = aggregate(rows, plan["idle_load_limits"], recheck=plan["schema"] == RECHECK_PLAN)
    if plan["schema"] in (COST_PLAN, DEPTH_PLAN, REQUEST_PLAN, *SHORT_PLANS):
        report["diagnostic_fill_depth"] = dict(baseline=128, candidate=128)
        report["diagnostic_not_before_ms"] = dict(baseline=0, candidate=0)
    if plan["schema"] in DEPTH_PLANS:
        report["capture_queue_limit"] = PAGE_LIMITS.copy()
    if plan["schema"] == WRITING_WINDOW_PLAN:
        report["idle_window_ms"] = WINDOWS_MS.copy()
    if plan["schema"] == WRITER_RUNTIME_PLAN:
        report["writer_runtime_enabled"] = dict(baseline=False, candidate=True)
    if plan["schema"] in DELIVERY_PLANS:
        activity = plan["schema"] == WORKERS_PLAN
        report["worker_delivery_enabled"] = dict(baseline=activity, candidate=True)
        if activity:
            report["worker_activity_enabled"] = dict(baseline=False, candidate=True)
    if plan["schema"] in (REQUEST_PLAN, *SHORT_PLANS):
        arrival = plan["schema"] in SHORT_PLANS
        if plan["schema"] in BOTH_DURING_WRITE:
            report["short_after_publications"] = dict.fromkeys(SIDES, 128)
        elif plan["schema"] == WRITING_PLAN:
            report["short_after_publications"] = dict(baseline=0, candidate=128)
        elif arrival:
            report["short_after_pages"] = SHORT_AFTER.copy()
        report["capture_request_count"] = dict.fromkeys(SIDES, 2) if arrival else REQUEST_COUNTS.copy()
        for side, arm in report["pressure_arms"].items():
            count = report["capture_request_count"][side]
            arm["request_coverage"] = dict(planned=count * arm["planned"], completed=count * arm["observed"],
                                           unobserved=count * len(arm["unobserved_slots"]))
            if arrival:
                # Only the refused request has a known outcome. Its peer
                # has no complete recording, even when it was submitted.
                rejected = sum(r["side"] == side and r["outcome"] in C["REFUSALS"] for r in rows)
                arm["request_coverage"]["refused"] = rejected
                arm["request_coverage"]["unobserved"] -= rejected
    elif plan["schema"] == COST_PLAN:
        report["consumer_sampling_ms"] = dict(baseline=None, candidate=5)
        report["consumer_state_sampling_ms"] = dict(baseline=None, candidate=5)
        report["observer_timing_required_by_side"] = dict(baseline=False, candidate=True)
    elif plan["schema"] == HOLD_PLAN:
        report["diagnostic_fill_depth"] = dict(baseline=128, candidate=128)
        report["diagnostic_not_before_ms"] = dict(baseline=0, candidate=100)
    elif plan["schema"] in (EARLY_PLAN, *SAMPLED_DEPTHS):
        report["diagnostic_fill_depth"] = dict(baseline=256, candidate=128)
    if plan["schema"] == TIMING_PLAN:
        report["fill_not_before_ms"] = dict(baseline=0, candidate=100)
    if plan["schema"] == CYCLE_PLAN:
        report["consumer_sampling_ms"] = dict(baseline=None, candidate=5)
    if plan["schema"] in (STATE_PLAN, *SAMPLED_DEPTHS):
        report["consumer_sampling_ms"] = dict(baseline=5, candidate=5)
        report["consumer_state_sampling_ms"] = dict(baseline=5 if plan["schema"] in SAMPLED_DEPTHS else None,
                                                    candidate=5)
    if plan["schema"] in TIMED_PLANS:
        report["observer_timing_required"] = True
    return report


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("create", "run", "snapshot", "evaluate"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.add_argument("--directory", type=Path, required=True)
        if name in ("create", "run"):
            for side in SIDES:
                cmd.add_argument("--" + side, type=Path, required=True, help="trusted local KnLiveDbg executable")
        if name == "create":
            variant = cmd.add_mutually_exclusive_group()
            variant.add_argument("--sampled-early", action="store_true",
                                 help="compare queue depths with consumer observations on both sides")
            cmd.add_argument("--observer-timing", action="store_true",
                             help="require state call and sampling wait clocks on both sides of --sampled-early")
            variant.add_argument("--hold-early", action="store_true",
                                 help="compare immediate and midpoint service at depth 128 with observer clocks")
            variant.add_argument("--observer-cost", action="store_true",
                                 help="compare immediate service at depth 128 with consumer sampling off and on")
            variant.add_argument("--page-depth", action="store_true",
                                 help="compare 384 and 192 captured pages with diagnostic service at 128 events")
            variant.add_argument("--capture-requests", action="store_true",
                                 help="compare one and four requests for the same 1024 pages at depth 384")
            variant.add_argument("--short-arrival", action="store_true",
                                 help="submit 64 pages before launch or after 384 of 960 long pages")
            variant.add_argument("--during-write", action="store_true",
                                 help="submit 64 pages at the first full queue or after observing 128 saved pages")
            variant.add_argument("--during-write-depth", action="store_true",
                                 help="compare 384 and 192 pages with short submission after 128 saved pages")
            variant.add_argument("--recheck", action="store_true",
                                 help="compare direct and routed reference checks at the first poll with metadata")
            variant.add_argument("--during-write-workers", action="store_true",
                                 help="compare both workers' CPU and cycle counters against delivery tracing alone")
            variant.add_argument("--during-write-notify", action="store_true",
                                 help="compare preparation with and without per-ticket worker delivery readings")
            variant.add_argument("--during-write-runtime", action="store_true",
                                 help="compare the same writer with and without CPU and cycle readings")
            variant.add_argument("--during-write-window", action="store_true",
                                 help="compare 200 and 100 ms idle windows with short submission after 128 saved pages")
            variant.add_argument("--early", action="store_true", help="compare 256 and 128 event triggers on one build")
            variant.add_argument("--midpoint", action="store_true", help="compare fresh fill timing on one build")
            variant.add_argument("--cycles", action="store_true", help="measure consumer cycle sampling on one build")
            variant.add_argument("--states", action="store_true", help="compare cycle sampling with and without states")
            cmd.add_argument("--pairs", type=int, required=True, help="even count from 2 through 16")
            for key in METRICS:
                cmd.add_argument("--max-" + key.replace("_", "-"), type=int, required=True)
        else:
            cmd.add_argument("--plan-sha256", required=True)
        if name == "evaluate":
            cmd.add_argument("--snapshot-sha256", required=True)
    flags = [arg.partition("=")[0] for arg in args if arg.startswith("--")]
    if len(set(flags)) != len(flags):
        parser.error("specify each option once")
    opt = parser.parse_args(args)
    root = opt.directory
    if opt.action in ("create", "run"):
        paths = {k: getattr(opt, k) for k in SIDES}
    if opt.action == "create":
        digest = create(root, paths, opt.pairs, {k: getattr(opt, "max_" + k) for k in METRICS},
                        opt.midpoint, opt.cycles, opt.states, opt.early, opt.sampled_early, opt.observer_timing,
                        opt.hold_early, opt.observer_cost, opt.page_depth, opt.capture_requests, opt.short_arrival,
                        opt.during_write, opt.during_write_depth, opt.during_write_window, opt.during_write_runtime,
                        opt.during_write_notify, opt.during_write_workers, opt.recheck)
        print(json.dumps(dict(plan_sha256=digest)))
        return 0
    digest = opt.plan_sha256
    plan = validate_plan(C["document"](root / C["PLAN"], digest))
    if opt.action == "run":
        recorded = acquire(root, plan, digest, paths)
        print(json.dumps(dict(planned=plan["attempts"], recorded=recorded)))
        return 0 if recorded == plan["attempts"] else 2
    if opt.action == "snapshot":
        print(json.dumps(dict(snapshot_sha256=C["snapshot"](root, plan, digest))))
        return 0
    attempts = C["read_snapshot"](root, plan, digest, opt.snapshot_sha256)
    report = evaluate(root, plan, attempts)
    report.update(plan_sha256=digest, snapshot_sha256=opt.snapshot_sha256, pressure_builds=plan["pressure_builds"])
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, RecursionError) as error:
        print(f"paired pressure campaign failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
