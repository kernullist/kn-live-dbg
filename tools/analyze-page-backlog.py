"""Account for the time each page spent behind earlier work in a frozen pressure series."""
import argparse
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve().parent
PAIRED = runpy.run_path(str(HERE / "paired_idle_load.py"))
C = PAIRED["C"]
LOAD = runpy.run_path(str(HERE / "analyze-publication-load.py"))
check, u = C["check"], LOAD["unsigned"]
PAGE = LOAD["PAGE"]
IMAGE = LOAD["IMAGE"]
BUNDLE = LOAD["BUNDLE"]
# These intervals are disjoint within one writer. A page waiting in
# the queue may overlap any number of them, including part of the first.
PHASES = ("prepare", "write", "to_flush", "flush", "close", "report", "pressure")
QUEUE = (*PHASES, IMAGE, BUNDLE, "manifest", "before_first_dispatch", "between_jobs")
CLOCKS = ("dispatched_us", "write_start_us", "write_end_us", "flush_start_us", "flush_end_us",
          "close_end_us", "writer_return_us")


CONDITIONS = ("notice", "due", "end")
OVERLAP = tuple(f"{name}_{part}" for name in CONDITIONS for part in ("before", "late"))


def pressure_spans(waits, windows):
    """Clip occupied condition calls at the writer wait and the consumer deadline."""
    spans = {k: [] for k in OVERLAP}
    previous = 0
    for window in windows:
        for call in window["wait_requests"]:
            if call["wake"] == "expired":
                continue
            entry, due, end = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
            reason = call["reason"]
            check(reason in CONDITIONS and previous <= entry <= end, "overlapping consumer calls")
            previous = end
            for start, stop in waits:
                a, b = max(entry, start), min(end, stop)
                if a < min(b, due):
                    spans[reason + "_before"].append((a, min(b, due)))
                if max(a, due) < b:
                    spans[reason + "_late"].append((max(a, due), b))
    return spans


def pressure_parts(duration, observed):
    return dict(observed, outside=C["uint"](duration - sum(observed.values())))


def page_spans(page):
    ticks = [u(page[k]) for k in CLOCKS]
    check(ticks == sorted(ticks), "reversed page service")
    for name, start, end in zip(PHASES[:5], ticks[:5], ticks[1:6], strict=True):
        yield name, start, end
    reporting = page["reporting"]
    cursor = reporting["consumer_wait"]
    tail = ticks[-2]
    if cursor is not None:
        a, b = u(reporting["first_wait_us"]), u(cursor["resumed_us"])
        check(tail <= a <= b <= ticks[-1], "pressure outside reporting")
        yield "report", tail, a
        yield "pressure", a, b
        tail = b
    yield "report", tail, ticks[-1]


def account(trial):
    pages, images, bundles = [], [], []
    service = {k: [] for k in QUEUE}
    for job in trial["jobs"]:
        family = job.get("family", PAGE)
        if family == PAGE:
            pages.append(job)
            for name, a, b in page_spans(job):
                service[name].append((a, b))
        else:
            check(family in (IMAGE, BUNDLE), "unexpected job family")
            (images if family == IMAGE else bundles).append(job)
            service[family].append((u(job["dispatched_us"]), u(job["writer_return_us"])))
    check(pages, "missing pages")
    sweeps = trial["sweeps"]
    service["manifest"] = LOAD["intervals"](sweeps, "manifest_start_us", "manifest_end_us")
    # Use the source reader's independent whole-job overlap calculation
    # to check both serial execution and the sum of the split phases.
    whole = LOAD["measure"](pages, images, bundles, sweeps)
    waits = LOAD["intervals"](pages, "queued_us", "dispatched_us")
    first = u(trial["jobs"][0]["dispatched_us"])
    service["before_first_dispatch"] = [(0, first)]
    exposure = {k: LOAD["covered"](waits, spans) for k, spans in service.items() if k != "between_jobs"}
    # Condition time is a subset of earlier pressure, never an additional charge.
    spans = pressure_spans(service["pressure"], trial["idle_windows"])
    clipped = {k: LOAD["covered"](waits, v) for k, v in spans.items()}
    rows = []
    for i, (job, (queued, dispatch)) in enumerate(zip(pages, waits, strict=True)):
        start, end = u(job["read_start_us"]), u(job["close_end_us"])
        check(start <= queued <= dispatch <= end, "invalid page endpoints")
        parts = {k: totals[i] for k, totals in exposure.items()}
        parts["between_jobs"] = C["uint"](dispatch - queued - sum(parts.values()))
        rows.append(dict(writer_page=i + 1, read_to_close_us=end - start, read_to_queue_us=queued - start,
                         page_queue_us=dispatch - queued, page_queue_parts_us=parts,
                         queue_pressure_parts_us=pressure_parts(parts["pressure"], {k: v[i] for k, v in clipped.items()}),
                         own_dispatch_to_close_us=end - dispatch))
    sums = {key: sum(row["page_queue_parts_us"][key] for row in rows) for key in QUEUE}
    jobs = whole["wait_during_service_us"]
    check(sum(sums[k] for k in PHASES) == jobs[PAGE] and
          all(sums[k] == jobs[k] for k in (IMAGE, BUNDLE, "manifest")) and
          sums["before_first_dispatch"] + sums["between_jobs"] == whole["wait_outside_service_us"],
          "queue intervals do not agree with publication replay")
    # Count each writer interval once here. Exposure above counts it
    # once per waiting page and can exceed the run's elapsed time.
    work = {k: sum(b - a for a, b in service[k]) for k in (*PHASES, IMAGE, BUNDLE, "manifest")}
    observed = {k: sum(b - a for a, b in intervals) for k, intervals in spans.items()}
    return rows, work, pressure_parts(work["pressure"], observed)


def end_wait_drains(trial, waits, pressure):
    """Match actual stop-only waits to their extra turn by ordinal, not by clock proximity."""
    result = []
    for window in trial["idle_windows"]:
        for request, call in enumerate(window["wait_requests"], 1):
            if call["reason"] != "end" or call["wake"] == "expired":
                continue
            entry, due, wake, end = (u(call[k]) for k in ("entry_us", "deadline_us", "end_wake_us", "return_us"))
            for page, start, cursor in waits:
                a, b = max(entry, start), min(end, u(cursor["resumed_us"]))
                if a >= b:
                    continue
                index = u(window["after_turn"])
                check(window["deadline_ms"] is not None and entry < due <= wake <= end, "missing extra turn or wake")
                turn = trial["analysis_turns"][index]
                point = window["idle_entry_queue"]
                first = u(point["after_drains"])
                drains = []
                for decision in turn["decisions"]:
                    if decision["selected"] != "pipeline_events":
                        continue
                    batch = trial["drain_batches"][first + len(drains)]
                    begin, finish = u(batch["drain_start_us"]), u(batch["drain_end_us"])
                    check(u(turn["begin_us"]) <= begin <= finish <= u(turn["end_us"]) <= entry and
                          u(decision["allowance_ms"]) == u(batch["budget_ms"]), "wrong drain for extra turn")
                    drains.append(dict(budget_ms=u(batch["budget_ms"]), elapsed_us=finish - begin,
                                       exit_reason=batch["exit_reason"], pops=len(batch["removals"])))
                # A writer can already be blocked at idle entry. Same-tick
                # samples on different threads have no known relative order.
                depth = u(point["depth"])
                change = None
                if start > u(point["at_us"]):
                    removed = C["uint"](u(cursor["wait_pops"]) - u(point["pops"]))
                    admitted = C["uint"](u(cursor["wait_depth"]) - depth + removed)
                    check(removed <= sum(d["pops"] for d in drains), "too many removals before writer wait")
                    change = dict(pops=removed, admitted=admitted)
                last = turn["decisions"][-1] if turn["decisions"] else None
                result.append(dict(writer_page=page, after_turn=index, wait_request=request, idle_depth=depth,
                                   writer_wait_depth=u(cursor["wait_depth"]), idle_to_writer_wait=change,
                                   extra_drains=drains, last_decision_depth=u(last["events"]) if last else None,
                                   last_selection=last["selected"] if last else None,
                                   before_us=max(0, min(b, due) - a),
                                   late_wake_us=max(0, min(b, wake) - max(a, due)),
                                   relock_us=max(0, b - max(a, wake))))
    check(sum(r["before_us"] for r in result) == pressure["end_before"] and
          sum(r["late_wake_us"] + r["relock_us"] for r in result) == pressure["end_late"],
          "stop-only waits disagree with writer pressure")
    return result


def crossing_samples(trial, waits):
    # The receipt identifies the last crossing seen at resume. It does
    # not say when a condition was signalled or which thread ran next.
    relief = {u(cursor["relief_pop"]) for _, _, cursor in waits}
    check(len(relief) == len(waits), "writer waits share a crossing")
    groups = {"at_resume": [], "other": []}
    for batch in trial["drain_batches"]:
        if batch["shutdown"]:
            continue
        for pop in batch["removals"]:
            if u(pop["depth_before_pop"]) != 384:
                continue
            ordinal = u(pop["pop_number"])
            delay = C["uint"](u(pop["record_cost"]["record_thread_cpu"]["start_us"]) - u(pop["removed_us"]))
            groups["at_resume" if ordinal in relief else "other"].append(delay)
            relief.discard(ordinal)
    check(not relief, "writer resume without an active drain crossing")
    return groups


def crossing_summary(samples):
    return {key: dict(C["summary"](values), over_1ms=sum(v > 1000 for v in values))
            for key, values in samples.items()}


def summarize(rows, limit):
    sums = {key: sum(row["page_queue_parts_us"][key] for row in rows) for key in QUEUE}
    pressure = {key: sum(row["queue_pressure_parts_us"][key] for row in rows) for key in (*OVERLAP, "outside")}
    return dict(pages=len(rows), queue_pressure_parts_us=pressure,
                queue_over_limit=sum(row["page_queue_us"] > limit for row in rows),
                page_queue_parts_us=sums, page_queue_us=C["summary"]([row["page_queue_us"] for row in rows]),
                read_to_close_us=C["summary"]([row["read_to_close_us"] for row in rows], limit),
                own_dispatch_to_close_us=C["summary"]([row["own_dispatch_to_close_us"] for row in rows]),
                read_to_queue_us=C["summary"]([row["read_to_queue_us"] for row in rows]))


def groups(rows, limit):
    return dict(all_pages=summarize(rows, limit),
                late_pages=summarize([row for row in rows if row["read_to_close_us"] > limit], limit))


def analyze(root, plan_sha, snapshot_sha, page=None):
    plan = PAIRED["validate_plan"](C["document"](root / C["PLAN"], plan_sha))
    roster = C["read_snapshot"](root, plan, plan_sha, snapshot_sha)
    # The paired reader owns validation, canonical duplicate detection
    # and verdict precedence. Only reopen accepted, byte-identical inputs.
    report = PAIRED["evaluate"](root, plan, roster)
    limit = plan["idle_load_limits"]["read_to_close_us"]
    slots, arms = [], {}
    for side in PAIRED["SIDES"]:
        all_rows = []
        service, overlaps = [], []
        samples = {"at_resume": [], "other": []}
        arm = report["pressure_arms"][side]
        for result in report["idle_load_results"]:
            if result["side"] != side:
                continue
            slot = result["slot"]
            item = dict(slot=slot, pair=result["pair"], side=side, outcome=result["outcome"])
            slots.append(item)
            if result["outcome"] != "observed":
                continue
            raw = C["read_bytes"](C["raw_path"](root, slot), C["MAX_BYTES"])
            check(C["sha"](raw) == roster[slot - 1]["receipt_sha256"], "recording changed during replay")
            data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"])
            trial = data["runs"][1]
            rows, work, pressure = account(trial)
            reports = (j["reporting"] for j in trial["jobs"] if j.get("family", PAGE) == PAGE)
            waits = [(i, u(r["first_wait_us"]), r["consumer_wait"]) for i, r in enumerate(reports, 1)
                     if r["consumer_wait"] is not None]
            crossings = crossing_samples(trial, waits)
            for key, values in crossings.items():
                samples[key].extend(values)
            longest = max(rows, key=lambda r: r["read_to_close_us"])
            check(len(rows) == 1024 and longest["read_to_close_us"] == result["max_read_to_close_us"] and
                  work["pressure"] == result["pressure_totals"]["run_wait_us"], "wrong page or wait population")
            item.update(**groups(rows, limit), writer_work_us=work, longest_read_to_close=longest,
                        end_wait_drains=end_wait_drains(trial, waits, pressure),
                        crossing_to_sample_us=crossing_summary(crossings),
                        exceeded=result["exceeded"], writer_pressure_parts_us=pressure)
            if page is not None:
                item["selected_page"] = rows[page - 1]
            all_rows.extend(rows)
            service.append(work)
            overlaps.append(pressure)
        summary = groups(all_rows, limit)
        expected = arm["idle_load_metrics"]["read_to_close_us"]
        check(all(expected[k] == v for k, v in summary["all_pages"]["read_to_close_us"].items()),
              "read-to-close population differs from the registered series")
        total_work = {k: sum(work[k] for work in service) for k in (*PHASES, IMAGE, BUNDLE, "manifest")}
        total_pressure = {k: sum(parts[k] for parts in overlaps) for k in (*OVERLAP, "outside")}
        summary.update(writer_pressure_parts_us=total_pressure if overlaps else None,
                       crossing_to_sample_us=crossing_summary(samples) if service else None,
                       planned=arm["planned"], observed=arm["observed"], unobserved_slots=arm["unobserved_slots"],
                       verdict=arm["verdict"], writer_work_us=total_work if service else None)
        arms[side] = summary
    return dict(schema="kn.page_backlog.v1", plan_sha256=plan_sha, snapshot_sha256=snapshot_sha,
                reader_sha256=C["sha"](Path(__file__).read_bytes()), pressure_builds=plan["pressure_builds"],
                idle_load_limits=plan["idle_load_limits"], complete=report["complete"], verdict=report["verdict"],
                page_backlog_arms=arms,
                page_backlog_slots=sorted(slots, key=lambda s: s["slot"]))


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--snapshot-sha256", required=True)
    parser.add_argument("--page", type=int, help="also show this one-based page in every observed slot")
    flags = [arg.partition("=")[0] for arg in args if arg.startswith("--")]
    if len(set(flags)) != len(flags):
        parser.error("specify each option once")
    opt = parser.parse_args(args)
    if opt.page is not None and not 1 <= opt.page <= 1024:
        parser.error("page must be between 1 and 1024")
    report = analyze(opt.directory, opt.plan_sha256, opt.snapshot_sha256, opt.page)
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, IndexError, RecursionError) as error:
        print(f"page backlog replay failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
