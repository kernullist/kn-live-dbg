"""Check page delays, wait overruns and subsequent analysis polls in private owned recordings."""
import argparse
import json
from pathlib import Path
import runpy
import sys

P = runpy.run_path(str(Path(__file__).with_name("analyze-page-pacing.py")))
A, C, R, B = (P[k] for k in ("A", "C", "R", "B"))
check, u = C["check"], P["u"]
MODE = "pressure-short-writing-delays"
PROGRESS = "pressure-short-writing-progress"
WORK_MODE = "pressure-short-writing-work"
PHASE_MODE = "pressure-short-writing-phases"
PEAKS = P["PEAKS"]
RESUME, WORK = PEAKS["RESUME"], PEAKS["WORK"]
resume_summary, progress_for = PEAKS["resume_summary"], PEAKS["progress_for"]
PAGE, WAIT = PEAKS["PAGE"], PEAKS["WAIT"]
page_peaks, wait_peak = PEAKS["page_peaks"], PEAKS["wait_peak"]


def permit_at_peak(trial, mode, row):
    """Find the first later update too tight for this already granted ordinal."""
    initial = P["initial_pages"](mode)
    n = u(row["page_attempt"])
    if n <= initial:
        return None
    profile = trial["page_pacing"]
    grant = profile["read_permits"][n - initial - 1]
    closed = u(grant["closed_after"])
    updates = profile["flush_updates"]
    ceiling = P["ORDINARY"].get(mode, P["HOLDS"].get(mode, 112))
    restore = u(profile["restore_after_close"]) if mode == P["RESTORE"] else 0

    def active(k, update):
        return min(P["ceiling_at"](ceiling, k, restore), u(update["ahead_limit"]))

    cap = active(closed, updates[closed - 1]) if closed else ceiling
    check(n <= closed + cap, "invalid adaptive grant")
    later = next((dict(published_closes=k, ahead_limit=active(k, update),
                       flush_post_us=u(update["flush_post_us"]))
                  for k, update in enumerate(updates[closed:n - 1], closed + 1)
                  if k + active(k, update) < n), None)
    return dict(permit_finish_us=u(grant["finish_us"]), published_closes=closed,
                ahead_limit=cap, pages_ahead_at_grant=n - closed, first_tighter_update=later)


def verify(raw, known, *, progress=False, work=False, phases=False, page_closure=False):
    occurrences = {PAGE: 0, WAIT: 0, RESUME: 0, WORK: 0}
    derived = {"mixed_work", "work_verified", "poll_work"} | PEAKS["PHASE_OUTPUT"] | PEAKS["CLOSURE_OUTPUT"]
    reserved = PEAKS["PHASE_KEYS"] | P["W"]["PROBE_KEYS"]
    probes, hold_keys, ordinary_keys = {}, set(), set()

    def unique(items):
        obj = B["LOAD"]["unique_object"](items)
        check(not derived.intersection(obj), "derived delay fields in a recording")
        hold_keys.update(P["HOLD_KEYS"].intersection(obj))
        ordinary_keys.update(P["ORDINARY_KEYS"].intersection(obj))
        for key in reserved.intersection(obj):
            probes[key] = probes.get(key, 0) + 1
        for key in occurrences.keys() & obj.keys():
            occurrences[key] += 1
        return obj

    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    mode = data["mode"]
    check(not hold_keys or mode in P["HOLDS"], "writer hold fields outside delayed trial")
    ordinary = mode in P["ORDINARY"]
    check(not ordinary_keys or ordinary, "ordinary ceiling fields outside comparison")
    sampled = mode == PHASE_MODE
    recorded = mode == WORK_MODE or sampled
    current = mode == PROGRESS or recorded
    phases = phases or sampled or page_closure
    work = work or recorded or phases
    progress = progress or work
    windows = mode in P["WINDOWS"]
    depth = ordinary or mode in P["DEPTHS"] or mode in P["LAUNCH"] or mode in P["HOLDS"]
    measured = current or mode == MODE
    check((mode == MODE and data["schema"] == "kn.pipeline_delay_test.v1") or
          (mode == PROGRESS and data["schema"] == "kn.pipeline_delay_test.v2") or
          (mode == WORK_MODE and data["schema"] == "kn.pipeline_delay_test.v3") or
          (sampled and data["schema"] == "kn.pipeline_delay_test.v4") or
          (progress and windows and data["schema"] == "kn.page_pacing_test.v4") or
          (progress and mode in P["DEPTHS"] and data["schema"] == "kn.page_pacing_test.v5") or
          (progress and mode in P["LAUNCH"] and data["schema"] == "kn.page_pacing_test.v6") or
          (progress and mode in P["HOLDS"] and data["schema"] == "kn.page_pacing_test.v7") or
          (progress and ordinary and mode != P["RESTORE"] and data["schema"] == "kn.page_pacing_test.v8") or
          (progress and mode == P["RESTORE"] and data["schema"] == "kn.page_pacing_test.v9") or
          (mode in P["STARTS"] and data["schema"] == "kn.page_pacing_test.v3"), "wrong delay workload")
    expected = 4 if measured or windows or depth else 0
    check(len(data["runs"]) == 4 and occurrences == dict.fromkeys((PAGE, WAIT), expected) |
          {RESUME: 4 if current or depth else 0, WORK: 4 if recorded else 0}, "wrong status population")
    if recorded:
        saved_work = [r["status"].pop(WORK) for r in data["runs"]]
    trial = data["runs"][1]
    samples = PEAKS["take_probes"](trial, sampled, probes)
    if current or depth:
        snapshots = [r["status"].pop(RESUME) for r in data["runs"]]
    if measured:
        # Strip just the additional status fields before ordinary workload checks.
        saved = [(r["status"].pop(PAGE), r["status"].pop(WAIT)) for r in data["runs"]]
        base = A["analyze"](dict(data, schema="kn.idle_load_test.v11", mode="pressure-short-writing"))
        if work:
            values, _ = C["measurements"](A, trial, base)
            values.update(read_to_close_us=[u(j["close_end_us"]) - u(j["read_start_us"]) for j in trial["jobs"]
                                            if j["schema"] == "kn.page_io.v1"],
                          run_wait_us=[sum(values["writer_wait_us"])])
            maxima = {k: max(v, default=None) for k, v in values.items()}
        R["register_page_times"](trial, known)
        activities = list(A["stream"](trial))
        span = (activities[0][1], activities[-1][2])
    else:
        paced, span = P["analyze"](raw, known)
        maxima = paced["pressure_maxima"]
    page, wait = PEAKS["reconcile"](data, saved if measured else None)
    peak = page["normal"]["slowest_read"]
    check(peak is not None, "missing mixed live page")
    grant = None if measured else permit_at_peak(trial, mode, peak)
    row = dict(receipt_sha256=C["sha"](raw), mode=mode, status_verified=measured or windows or depth,
               mixed_page_peak=page, mixed_wait_peak=wait, peak_permit=grant)
    if progress or current:
        links = [{} for _ in data["runs"]]
        observed = [progress_for(r, linked=link) for r, link in zip(data["runs"], links, strict=True)]
        if current or depth:
            check(observed == snapshots, "poll status differs from the recorded timeline")
        row.update(mixed_resume=observed[1], resume_verified=current or depth)
    if work:
        work_rows = [PEAKS["work_for"](r, link) for r, link in zip(data["runs"], links, strict=True)]
        if recorded:
            check([w for w, _ in work_rows] == saved_work, "poll work differs from the recorded timeline")
        check(maxima.keys() == P["LIMITS"].keys(), "wrong pressure population")
        row.update(mixed_work=work_rows[1][0], poll_work=work_rows[1][1], work_verified=recorded,
                   pressure_maxima=maxima, exceeded=[k for k, v in maxima.items() if v is not None and v > P["LIMITS"][k]])
    if phases:
        row["consumer_phases"] = PEAKS["consumer_phases"](trial, row["poll_work"], sampled, samples,
                                                        maxima["run_wait_us"])
    if page_closure:
        control = data["runs"][0]
        check(control["name"] == "pages" and trial["name"] == "mixed", "wrong page comparison trials")
        # Ordinary ceiling replay already registered both page timelines
        # and checked the full span through the final stop trial.
        if not ordinary:
            R["register_page_times"](control, known)
            actions = control["consumer_activities"]
            check(u(actions[-1]["end_us"]) < span[0], "page control overlaps mixed trial")
            span = (u(actions[0]["begin_us"]), span[1])
        limit = P["LIMITS"]["read_to_close_us"]
        row["page_closure"] = {r["name"]: PEAKS["page_closure"](r, limit) for r in (control, trial)}
        longest = row["page_closure"]["mixed"]["slowest_close"]
        check(longest["read_to_close_us"] == maxima["read_to_close_us"] and
              all(longest[k] == u(peak[k]) for k in ("page_attempt", "own_flush_us", "read_to_close_us")),
              "closure differs from the mixed peak")
    return row, span


def family(mode):
    if mode in P["STARTS"]:
        return "initial"
    if mode in P["WINDOWS"]:
        return "windows"
    if mode in P["DEPTHS"]:
        return "depth"
    if mode in P["ORDINARY"]:
        return "ordinary"
    if mode in P["HOLDS"]:
        return "hold"
    if mode in P["LAUNCH"]:
        return "launch", P["initial_pages"](mode)
    return mode


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"),
                        help="one to 32 chronological records of the same workload family")
    parser.add_argument("--progress", action="store_true",
                        help="also reconstruct progress in delay, initial-fill, flush-window, queue-depth, launch, "
                             "writer hold, ordinary read ceiling or restoration recordings")
    parser.add_argument("--work", action="store_true",
                        help="include progress, work after poll entry and the six pressure limits")
    parser.add_argument("--phases", action="store_true",
                        help="include work and intersect writer waits with consumer waits and admissions")
    parser.add_argument("--page-closure", action="store_true",
                        help="include phases and compare page closure and overdue time with the pages-only trial")
    options = parser.parse_args(args)
    inputs = options.input
    check(len(inputs) <= 32, "too many delay recordings")
    rows, known, last = [], set(), None
    for path, digest in inputs:
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        check(C["sha"](raw) == C["pin"](digest), "wrong delay digest")
        row, span = verify(raw, known, progress=options.progress, work=options.work, phases=options.phases,
                           page_closure=options.page_closure)
        check(last is None or (last < span[0] and family(rows[0]["mode"]) == family(row["mode"])),
              "out of order or mixed sources")
        rows.append(row)
        last = span[1]
    schema = "kn.pipeline_delay_report.v2" if "mixed_resume" in rows[0] else "kn.pipeline_delay_report.v1"
    report = dict(schema=schema, delay_recordings=rows)
    if "mixed_work" in rows[0]:
        report.update(schema="kn.pipeline_delay_report.v3", reference_limits=P["LIMITS"])
    if "consumer_phases" in rows[0]:
        report.update(schema="kn.pipeline_delay_report.v4")
    if options.page_closure:
        report.update(schema="kn.pipeline_delay_report.v5")
    print(json.dumps(report,
                     separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"pipeline delay analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
