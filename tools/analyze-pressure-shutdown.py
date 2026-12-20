"""Compare cumulative writer waits with the final FIFO suffix in frozen pressure series."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve()
R = runpy.run_path(str(HERE.with_name("analyze-pressure-repeats.py")))
B, C = R["B"], R["C"]
check, u = C["check"], B["u"]
READER_PIN = C["sha"](HERE.read_bytes())


def wait_costs(timeline, elapsed, limit):
    """Only charge the part of each slice strictly beyond the cumulative limit."""
    blocked, excess = Counter(), Counter()
    for row in timeline:
        for part in row["wait_slices"]:
            step = part["wait_step"]
            blocked[step] += part["duration_us"]
            excess[step] += part["run_excess_us"]
    check(sum(blocked.values()) == elapsed and sum(excess.values()) == max(0, elapsed - limit),
          "cumulative wait totals disagree")
    return dict(writer_blocked_us=dict(blocked), cumulative_excess_us=dict(excess))


def last_resume(waits, removed, depth, sample, completion):
    if not waits:
        return None
    page, _, cursor = waits[-1]
    pops, queued, resumed = (u(cursor[k]) for k in ("resume_pops", "resume_depth", "resumed_us"))
    # The LOCKED admission prefix fixes membership even for tied timestamps.
    retained = max(0, pops + queued - removed)
    check(pops <= removed and retained <= depth, "resume outside final FIFO")
    return dict(writer_page=page, normal_pops_after_resume=removed - pops, retained_at_resume=retained,
                retained_after_resume=depth - retained, sample_minus_resume_us=sample - resumed,
                completion_minus_resume_us=completion - resumed)


def page_sources(suffix, closes, sample, limit):
    """Use recorded producer order. A traversal can split a result and its receipt."""
    results = {page for kind, page in suffix if kind == "page_result"}
    receipts = {page for kind, page in suffix if kind == "page_receipt"}
    check(results <= receipts and all(1 <= p <= len(closes) for p in receipts), "incomplete page suffix")
    ticks = [closes[p - 1] for p in receipts]
    first = None
    if len(suffix) > limit:
        kind, page = suffix[limit]
        first = dict(kind=kind, writer_page=page)
    return dict(by_kind=dict(Counter(kind for kind, _ in suffix)), page_pairs=len(results),
                receipt_only=len(receipts - results), closed_before_sample=sum(t < sample for t in ticks),
                closed_on_sample=ticks.count(sample), closed_after_sample=sum(t > sample for t in ticks),
                first_excess_source=first)


def terminal(trial, pages, pops, waits, depth, limit):
    q = trial["shutdown_queue"]
    removed = u(q["writer_joined"]["pops"])
    check(removed + depth == len(pops) and depth == u(q["writer_joined"]["depth"]), "wrong final drain")
    # The event callback may belong to an earlier turn or to an extra drain.
    sample = max(u(q[k]["at_us"]) for k in ("before_idle", "last_event_return"))
    completion = u(q["completion_poll"]["at_us"])
    closes = [u(p["close_end_us"]) for p in pages]
    a = B["ANALYSIS"]
    origin = a["shutdown_origin"](a["SCHED"]["Oracle"](), trial, depth)
    origin["shutdown_excess"] = B["shutdown_excess"](trial, origin, limit)
    counts = origin["shutdown_origin_totals"]
    sources = offset = None
    if origin["refill_timing"] is not None:
        sources = page_sources(B["writer_arrival_sources"](trial, pops)[removed:], closes, sample, limit)
        if depth > limit:
            offset = u(trial["diagnostic_admissions"]["inserted_us"][removed + limit]) - sample
    return dict(shutdown_origin_totals=counts, final_extra_turn=origin["final_extra_turn"],
                retained_at_sample=counts["carried_into_idle"] + counts["through_extra_callback"],
                sample_to_completion_us=completion - sample, pages_not_closed=sum(t > sample for t in closes),
                pages_tied=closes.count(sample), last_close_minus_sample_us=closes[-1] - sample,
                last_writer_resume=last_resume(waits, removed, depth, sample, completion),
                shutdown_sources=sources, first_excess_minus_sample_us=offset,
                shutdown_boundaries=B["shutdown_boundaries"](trial, origin, limit))


def project(trial, row, limits):
    pages = [j for j in trial["jobs"] if j["schema"] == "kn.page_io.v1"]
    reports = (page["reporting"] for page in pages)
    waits = [(i, u(r["first_wait_us"]), r["consumer_wait"]) for i, r in enumerate(reports, 1)
             if r["consumer_wait"] is not None]
    batches = trial["drain_batches"]
    pops = [p for batch in batches for p in batch["removals"]]
    elapsed, depth = row["run_wait_us"], row["shutdown_pops"]
    totals = dict(waiting_pages=len(waits), run_wait_us=elapsed,
                  first_pop_us=sum(u(pops[u(c["wait_pops"])]["removed_us"]) - start for _, start, c in waits),
                  last_relief_to_resume_us=sum(u(c["resumed_us"]) - u(c["relief_us"]) for _, _, c in waits))
    actions = list(B["STREAM"](trial))
    progress = B["writer_progress"](batches, B["consumer_work"](trial, actions), waits, None, totals, limits,
                                    steps=B["writer_schedule"](trial, actions, waits),
                                    consumer_stages=(*B["PREVIOUS_WORK"], "short_request"))
    crossing = progress["run_wait_crossing"]
    limit = limits["shutdown_pops"]
    check((crossing is not None) == ("run_wait_us" in row["exceeded"]) and
          (depth > limit) == ("shutdown_pops" in row["exceeded"]) and
          bool(progress["writer_overruns"]["through_resume"]["pages"]) == ("writer_wait_us" in row["exceeded"]),
          "limits disagree with paired replay")
    return dict(run_wait_us=elapsed, shutdown_pops=depth, exceeded=row["exceeded"], waiting_pages=len(waits),
                **wait_costs(progress["writer_wait_timeline"], elapsed, limits["run_wait_us"]),
                writer_limit_shutdown=B["writer_limit_shutdown"](trial, waits, crossing, limit),
                terminal_backlog=terminal(trial, pages, pops, waits, depth, limit))


def groups(slots):
    result = {}
    for group in ("neither", "wait_only", "shutdown_only", "both"):
        selected = []
        for row in slots:
            if row["outcome"] != "observed":
                continue
            wait = "run_wait_us" in row["exceeded"]
            shutdown = "shutdown_pops" in row["exceeded"]
            if wait == (group in ("wait_only", "both")) and shutdown == (group in ("shutdown_only", "both")):
                selected.append(row)
        costs = Counter()
        for row in selected:
            costs.update(row["cumulative_excess_us"])
        result[group] = dict(slots=[r["slot"] for r in selected], cumulative_excess_us=dict(costs))
    return result


def analyze(inputs, development=(), *, roster_sha256=None):
    replay = R["analyze"](inputs, development, roster_sha256=roster_sha256)
    studies = []
    for frozen, series in zip(R["registered"](inputs, set()), replay["repeat_series"], strict=True):
        root, plan, digest, snapshot, attempts = frozen
        check((digest, snapshot) == (series["plan_sha256"], series["snapshot_sha256"]), "changed series")
        slots = []
        for row, attempt in zip(series["repeat_slots"], attempts, strict=True):
            slot = {k: row[k] for k in ("slot", "side", "outcome")}
            if row["outcome"] == "observed":
                data = R["observed_recording"](root, row, attempt["receipt_sha256"])
                slot.update(project(data["runs"][1], row, plan["idle_load_limits"]))
            slots.append(slot)
        studies.append(dict(plan_sha256=digest, snapshot_sha256=snapshot, complete=series["complete"],
                            verdict=series["verdict"], shutdown_slots=slots, shutdown_groups=groups(slots)))
    R["check_readers"](plan)
    check(C["sha"](HERE.read_bytes()) == READER_PIN, "shutdown reader changed")
    fields = ("complete", "verdict", "idle_load_limits", "development_screen", "pressure_roster_sha256")
    return dict(schema="kn.pressure_shutdown.v1", reader_sha256=READER_PIN,
                repeat_reader_sha256=replay["reader_sha256"], backlog_reader_sha256=replay["backlog_reader_sha256"],
                shutdown_studies=studies, **{key: replay[key] for key in fields if key in replay})


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--series", "--development-series")):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for flag in ("--series", "--development-series"):
        parser.add_argument(flag, action="append", nargs=3, default=[], required=flag == "--series",
                            metavar=("DIRECTORY", "PLAN_SHA256", "SNAPSHOT_SHA256"))
    parser.add_argument("--roster-sha256", action="append", default=[])
    args = parser.parse_args(args)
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
        print(f"pressure shutdown analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
