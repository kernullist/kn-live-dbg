"""Compare repeated frozen ABBA series without pooling pages or pairing across series."""
import argparse
import json
from pathlib import Path
import runpy
from statistics import median
import sys


HERE = Path(__file__).resolve()
BACKLOG = HERE.with_name("analyze-page-backlog.py")
B = runpy.run_path(str(BACKLOG))
P = B["PAIRED"]
C = P["C"]
READER_PIN = C["sha"](HERE.read_bytes())
BACKLOG_PIN = C["sha"](BACKLOG.read_bytes())
check = C["check"]
SIDES = P["SIDES"]
METRICS = ("read_to_close_p99_us", "run_wait_us", "shutdown_pops")
CLOCKS = ("read_start_us", "read_end_us", "queued_us", "dispatched_us", "write_start_us",
          "write_end_us", "flush_start_us", "flush_end_us", "close_end_us")
PHASES = ("read", "admission", "queue", "prepare", "write", "to_flush", "flush", "close")


def ranked_page(trial, expected):
    """Explain the order statistic itself. Phase percentiles would select different pages."""
    pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
    check(len(pages) == 1024, "incomplete page population")
    ordered = []
    for page, job in enumerate(pages, 1):
        ticks = [int(job[k]) for k in CLOCKS]
        parts = [b - a for a, b in zip(ticks, ticks[1:])]
        check(min(parts) >= 0, "reversed page clock")
        ordered.append((ticks[-1] - ticks[0], page, parts))
    # Nearest rank. Break ties by the original one-based page ordinal.
    elapsed, page, parts = sorted(ordered)[(99 * len(pages) - 1) // 100]
    check(elapsed == expected == sum(parts), "page rank differs from paired replay")
    return dict(writer_page=page, tied_pages=sum(d == elapsed for d, _, _ in ordered),
                p99_phase_us=dict(zip(PHASES, parts, strict=True)))


def register_page_times(trial, known):
    """Check the mixed run independently of the control run and capture labels."""
    times = [(int(j["read_start_us"]), int(j["dispatched_us"]), int(j["close_end_us"]))
             for j in trial["jobs"] if j["schema"] == "kn.page_io.v1"]
    check(len(times) == 1024, "incomplete page population")
    key = C["sha"](json.dumps(times, separators=(",", ":")).encode("ascii"))
    check(key not in known, "mixed page times reused across pressure recordings")
    known.add(key)


def observed_recording(root, row, receipt):
    # Reopen exactly the bytes accepted by the paired evaluator.
    raw = C["read_bytes"](C["raw_path"](root, row["slot"]), C["MAX_BYTES"])
    check(C["sha"](raw) == receipt, "receipt changed after replay")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=B["LOAD"]["unique_object"])


def read_trial(root, row, receipt, seen, limit, page_times=None):
    data = observed_recording(root, row, receipt)
    identity = C["recording_identity"](data)
    check(identity not in seen, "recording reused across comparisons")
    seen.add(identity)
    trial = data["runs"][1]
    if page_times is not None:
        register_page_times(trial, page_times)
    p99 = row["pressure_totals"]["read_to_close_p99_us"]
    ranked = ranked_page(trial, p99)
    if "capture_queue_limit" in row["pressure_totals"]:
        raw_pages = [job for job in trial["jobs"] if job["schema"] == "kn.page_io.v1"]
        costs = B["ANALYSIS"]["page_depth_costs"](trial, raw_pages, P["PAGE_LIMITS"][row["side"]])
        check(all(row["pressure_totals"][k] == v for k, v in costs.items()), "producer totals differ from paired replay")
        ranked["page_depth_costs"] = costs
    timeline = B["writer_intervals"](trial)
    jobs, _, _, service = timeline
    pages, _, _, late = B["account"](trial, limit, timeline=timeline)
    if "short_arrival" in row.get("request_fairness", {}):
        result = B["overdue_requests"](jobs, pages, trial["capture_request_profile"]["requests"],
                                       row["request_fairness"]["page_order"], late, service)
        ranked["overdue_request_totals"] = result["overdue_request_totals"]
    selected = pages[ranked["writer_page"] - 1]
    parts = selected["page_queue_parts_us"]
    check(selected["writer_page"] == ranked["writer_page"] and selected["read_to_close_us"] == p99 and
          sum(parts.values()) == selected["page_queue_us"] == ranked["p99_phase_us"]["queue"],
          "backlog differs from selected page")
    return dict(ranked, p99_queue_parts_us=parts)


def compare_slots(slots, *, recheck=False):
    """Keep intact adjacent pairs. Compare same-side repeats only inside a complete quartet."""
    keys = METRICS + (P["RECHECK_METRICS"] if recheck else ())
    pairs, blocks = [], []
    for start in range(0, len(slots), 4):
        group = slots[start:start + 4]
        check([r["side"] for r in group] == ["baseline", "candidate", "candidate", "baseline"]
              and [r["slot"] for r in group] == list(range(start + 1, start + 5)), "wrong ABBA order")
        a, b, c, d = group
        for base, current in ((a, b), (d, c)):
            if base["outcome"] != "observed" or current["outcome"] != "observed":
                continue
            changes = {k: current[k] - base[k] for k in keys}
            portions = {k: current["p99_phase_us"][k] - base["p99_phase_us"][k] for k in PHASES}
            queue = {k: current["p99_queue_parts_us"][k] - base["p99_queue_parts_us"][k] for k in B["QUEUE"]}
            check(sum(portions.values()) == changes["read_to_close_p99_us"], "inconsistent page deltas")
            check(sum(queue.values()) == portions["queue"], "inconsistent queue deltas")
            pairs.append(dict(pair=(base["slot"] + 1) // 2, first="baseline" if base is a else "candidate",
                              candidate_minus_baseline=changes, p99_phase_delta_us=portions, p99_queue_delta_us=queue))
        if any(r["outcome"] != "observed" for r in group):
            continue
        metrics = {}
        for key in keys:
            left, right = (a[key], d[key]), (b[key], c[key])
            position = ("lower" if max(right) < min(left) else
                        "higher" if min(right) > max(left) else "overlap")
            metrics[key] = dict(baseline=abs(left[1] - left[0]), candidate=abs(right[1] - right[0]),
                                candidate_range=position)
        blocks.append(dict(block=start // 4 + 1, within_arm_span=metrics))
    return pairs, blocks


def middle(values):
    return median(values) if values else None


def summarize(series):
    keys = METRICS + (P["RECHECK_METRICS"] if "recheck_exercised" in series[0] else ())
    pairs = [p for s in series for p in s["repeat_pairs"]]
    blocks = [b for s in series for b in s["abba_blocks"]]
    groups = {}
    for order in ("all", *SIDES):
        subset = [p for p in pairs if order == "all" or p["first"] == order]
        metrics = {}
        for key in keys:
            differences = [p["candidate_minus_baseline"][key] for p in subset]
            metrics[key] = dict(lower=sum(d < 0 for d in differences), equal=differences.count(0),
                                higher=sum(d > 0 for d in differences), median_delta=middle(differences))
        def totals(name, keys):
            return {k: sum(p[name][k] for p in subset) for k in keys} if subset else None

        groups[order] = dict(pairs=len(subset), signed_changes=metrics,
                             p99_phase_delta_sum_us=totals("p99_phase_delta_us", PHASES),
                             p99_queue_delta_sum_us=totals("p99_queue_delta_us", B["QUEUE"]))
    spans = {}
    for key in keys:
        rows = [b["within_arm_span"][key] for b in blocks]
        spans[key] = dict(median_span={side: middle([r[side] for r in rows]) for side in SIDES},
                          candidate_ranges={name: sum(r["candidate_range"] == name for r in rows)
                                            for name in ("lower", "overlap", "higher")})
    return dict(planned_pairs=sum(len(s["repeat_slots"]) // 2 for s in series),
                intact_blocks=len(blocks), by_pair_order=groups, within_arm_span=spans)


def read_series(root, plan, attempts, seen, page_times=None):
    evaluated = P["evaluate"](root, plan, attempts)
    slots = []
    recheck = "recheck_exercised" in evaluated
    for row, attempt in zip(evaluated["idle_load_results"], attempts, strict=True):
        check(row["outcome"] != "duplicate", "recording reused inside a comparison")
        slot = {k: row[k] for k in ("slot", "side", "outcome")}
        if row["outcome"] == "observed":
            slot.update({key: row["pressure_totals"][key] for key in METRICS})
            if recheck:
                # Derive the designated request from its own clocks, not the
                # three-wave sums. Pair deltas are checked against the controller.
                middle = row["reference_recheck"][1]
                slot.update(recheck_poll_lookup_us=middle["lookup_us"],
                            recheck_poll_compare_us=middle["compare_us"],
                            recheck_poll_elapsed_us=middle["apply_to_compare_end_us"])
            if "worker_delivery_enabled" in evaluated:
                slot["preparation_queue_us"] = {k: row["pressure_totals"][k] for k in P["WORKER_METRICS"]}
            if "writer_runtime_enabled" in evaluated:
                slot["writer_elapsed_us"] = {k: row["pressure_totals"][k] for k in P["WRITER_METRICS"]}
            if "idle_window_ms" in evaluated:
                slot["window_activity"] = {k: row["pressure_totals"][k] for k in P["WINDOW_METRICS"]}
            slot.update(read_trial(root, row, attempt["receipt_sha256"], seen,
                                   plan["idle_load_limits"]["read_to_close_us"], page_times))
            for key in ("page_volume_space", "request_fairness", "writer_runtime_observations",
                        "worker_delivery_observations", "worker_activity_observations", "reference_recheck"):
                if key in row:
                    slot[key] = row[key]
            slot["exceeded"] = row["exceeded"]
        slots.append(slot)
    pairs, blocks = compare_slots(slots, recheck=recheck)
    reference = evaluated["pressure_pairs"]
    for pair, source in zip(pairs, reference, strict=True):
        check(pair["pair"] == source["pair"] and pair["first"] == source["first"] and
              all(v == source["candidate_minus_baseline"][k] for k, v in pair["candidate_minus_baseline"].items()),
              "pair differs from original replay")
    empty = {side: [key for key, stat in arm["idle_load_metrics"].items() if not stat["samples"]]
             for side, arm in evaluated["pressure_arms"].items()}
    result = dict(complete=evaluated["complete"], verdict=evaluated["verdict"], repeat_slots=slots,
                  unmeasured_metrics=empty, repeat_pairs=pairs, abba_blocks=blocks)
    if recheck:
        result.update(recheck_exercised=evaluated["recheck_exercised"],
                      recheck_deferred_pairs=evaluated["recheck_deferred_pairs"])
    if "capture_request_count" in evaluated:
        result["capture_request_count"] = evaluated["capture_request_count"]
        result["request_coverage"] = {side: arm["request_coverage"] for side, arm in evaluated["pressure_arms"].items()}
    if "short_after_pages" in evaluated:
        result["short_after_pages"] = evaluated["short_after_pages"]
    if "short_after_publications" in evaluated:
        result["short_after_publications"] = evaluated["short_after_publications"]
        if "capture_queue_limit" in evaluated:
            result["capture_queue_limit"] = evaluated["capture_queue_limit"]
        if "worker_delivery_enabled" in evaluated:
            result["worker_delivery_enabled"] = evaluated["worker_delivery_enabled"]
        if "worker_activity_enabled" in evaluated:
            result["worker_activity_enabled"] = evaluated["worker_activity_enabled"]
        if "writer_runtime_enabled" in evaluated:
            result["writer_runtime_enabled"] = evaluated["writer_runtime_enabled"]
        if "idle_window_ms" in evaluated:
            result["idle_window_ms"] = evaluated["idle_window_ms"]
    return result


def pending_plan(root, digest):
    plan = P["validate_plan"](C["document"](root / C["PLAN"], digest))
    # Reject partial starts, including dangling slot names left after
    # interrupted acquisition. Do not infer freshness from the snapshot alone.
    for entry in root.iterdir():
        name = entry.name.casefold()
        check(name not in ("started.kncampaign", C["SNAPSHOT"]) and
              not (name.startswith("slot-") and name.endswith(".kncampaign")),
              "evaluation series already started")
    return plan


def registered(inputs, ids, *, pending=False):
    for item in inputs:
        if pending:
            directory, digest = item
            snapshot = attempts = None
            root = Path(directory)
            plan = pending_plan(root, C["pin"](digest))
        else:
            directory, digest, snapshot = item
            root = Path(directory)
            plan = P["validate_plan"](C["document"](root / C["PLAN"], C["pin"](digest)))
            attempts = C["read_snapshot"](root, plan, digest, C["pin"](snapshot))
        check(plan["campaign_id"] not in ids, "same series supplied twice")
        ids.add(plan["campaign_id"])
        yield root, plan, digest, snapshot, attempts


def screen_development(roster, page_times):
    # A development series has its own settings and never supplies
    # comparison pairs. Every registered recording must be checkable.
    root, plan, digest, snapshot, attempts = roster
    check(all(a is not None for a in attempts), "missing development attempt")
    rows = P["evaluate"](root, plan, attempts)["idle_load_results"]
    failures = []
    count = 0
    for row, attempt in zip(rows, attempts, strict=True):
        if attempt["outcome"] != "recorded":
            failures.append(dict(slot=row["slot"], outcome=attempt["outcome"]))
            continue
        check(row["outcome"] == "observed", "unverified development recording")
        data = observed_recording(root, row, attempt["receipt_sha256"])
        register_page_times(data["runs"][1], page_times)
        count += 1
    check(count, "no development recordings to check")
    return dict(plan_sha256=digest, snapshot_sha256=snapshot, planned=len(attempts),
                excluded_recordings=count, unrecorded_attempts=failures)


def comparison_inputs(inputs, development, *, pending=False):
    check(len(inputs) >= 2, "at least two independently registered series are required")
    ids = set()
    plans = list(registered(inputs, ids, pending=pending))
    contract = {k: v for k, v in plans[0][1].items() if k != "campaign_id"}
    for _, plan, _, _, _ in plans[1:]:
        check({k: v for k, v in plan.items() if k != "campaign_id"} == contract, "campaign settings differ")
    return contract, plans, list(registered(development, ids))


def roster_record(plans, development):
    # Bind roles separately. Evaluation snapshots do not exist yet at
    # registration. Their individual digests are still required at replay.
    roster = dict(schema="kn.pressure_roster.v1", reader_sha256=READER_PIN, backlog_reader_sha256=BACKLOG_PIN,
                  evaluation_plans=sorted(digest for _, _, digest, _, _ in plans),
                  development_snapshots=sorted([digest, snap] for _, _, digest, snap, _ in development),
                  planned=sum(plan["attempts"] for _, plan, _, _, _ in plans))
    return dict(pressure_roster=roster, pressure_roster_sha256=C["sha"](C["encoded"](roster)))


def check_readers(contract):
    check(C["sha"](HERE.read_bytes()) == READER_PIN and C["sha"](BACKLOG.read_bytes()) == BACKLOG_PIN and
          P["controller"]() == contract["controller"], "reader changed during analysis")


def register(inputs, development=()):
    contract, plans, excluded = comparison_inputs(inputs, development, pending=True)
    page_times = set()
    for entry in excluded:
        screen_development(entry, page_times)
    # Development replay may be long. Check the evaluation plans and
    # start markers again before returning a digest for independent custody.
    for root, _, digest, _, _ in plans:
        pending_plan(root, digest)
    check_readers(contract)
    return roster_record(plans, excluded)


def analyze(inputs, development=(), *, roster_sha256=None):
    contract, plans, excluded = comparison_inputs(inputs, development)
    if roster_sha256 is not None:
        check(C["pin"](roster_sha256) == roster_record(plans, excluded)["pressure_roster_sha256"],
              "pressure roster differs from registration")
    page_times = set() if excluded or roster_sha256 is not None else None
    screening = [screen_development(entry, page_times) for entry in excluded]
    series, seen = [], set()
    for root, plan, digest, snapshot, attempts in plans:
        result = read_series(root, plan, attempts, seen, page_times)
        result.update(plan_sha256=digest, snapshot_sha256=snapshot)
        result["repeat_summary"] = summarize([result])
        series.append(result)
    complete = all(s["complete"] for s in series)
    verdict = "exceeded" if any(s["verdict"] == "exceeded" for s in series) else (
        "within_limits" if complete and all(s["verdict"] == "within_limits" for s in series) else "inconclusive")
    check_readers(contract)
    report = dict(schema="kn.pressure_repeats.v1", reader_sha256=READER_PIN, backlog_reader_sha256=BACKLOG_PIN,
                  pressure_builds=contract["pressure_builds"], command=contract["command"],
                  idle_load_limits=contract["idle_load_limits"], repeat_series=series,
                  repeat_summary=summarize(series), complete=complete, verdict=verdict)
    if screening:
        report["development_screen"] = screening
    if roster_sha256 is not None:
        report["pressure_roster_sha256"] = roster_sha256
    return report


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--series", "--register-series", "--development-series")):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--register-series", action="append", nargs=2, metavar=("DIRECTORY", "PLAN_SHA256"),
                      help="repeat for each evaluation plan before starting any evaluation run")
    mode.add_argument("--series", action="append", nargs=3, metavar=("DIRECTORY", "PLAN_SHA256", "SNAPSHOT_SHA256"),
                      help="repeat for each matching frozen comparison")
    parser.add_argument("--roster-sha256", action="append", default=[],
                        help="check submitted roles against one independently retained registration digest")
    parser.add_argument("--development-series", action="append", nargs=3, default=[],
                        metavar=("DIRECTORY", "PLAN_SHA256", "SNAPSHOT_SHA256"),
                        help="check mixed page times against a frozen development comparison, repeat as needed")
    args = parser.parse_args(args)
    if args.register_series:
        if len(args.register_series) < 2 or args.roster_sha256:
            parser.error("registration requires at least two --register-series groups and no roster digest")
        print(json.dumps(register(args.register_series, args.development_series), separators=(",", ":")))
        return 0
    if len(args.series) < 2 or len(args.roster_sha256) > 1:
        parser.error("provide at least two --series groups and at most one roster digest")
    pin = args.roster_sha256[0] if args.roster_sha256 else None
    result = analyze(args.series, args.development_series, roster_sha256=pin)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, RecursionError) as error:
        print(f"pressure repeat analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
