"""Account for the time each page spent behind earlier work in a frozen pressure series."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
from fractions import Fraction
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve().parent
PAIRED = runpy.run_path(str(HERE / "paired_idle_load.py"))
C = PAIRED["C"]
LOAD = runpy.run_path(str(HERE / "analyze-publication-load.py"))
ANALYSIS = runpy.run_path(str(HERE / "analyze-analysis-load.py"))
STREAM = ANALYSIS["stream"]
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


def file_intervals(job, start):
    """Clip the five phases of this page at start, stopping at file close."""
    ticks = [max(start, u(job[key])) for key in CLOCKS[:-1]]
    return {name: b - a for name, a, b in zip(PHASES[:5], ticks[:-1], ticks[1:], strict=True)}


def queue_intervals(windows, service):
    # Each interval can contribute once per page waiting behind it.
    exposure = {k: LOAD["covered"](windows, spans) for k, spans in service.items() if k != "between_jobs"}
    for i, (start, end) in enumerate(windows):
        parts = {k: totals[i] for k, totals in exposure.items()}
        parts["between_jobs"] = C["uint"](end - start - sum(parts.values()))
        yield parts


def page_costs(rows):
    """Count file work once. Only the overrun breakdown charges time per affected page."""
    if not rows:
        return None
    first = [r["page_file_us"]["prepare"] for r in rows if r["writer_page"] == 1]
    later = [r["page_file_us"]["prepare"] for r in rows if r["writer_page"] != 1]
    flush = [r["page_file_us"]["flush"] for r in rows]
    late = [r["page_overrun"] for r in rows if r["page_overrun"]]
    waiting = {k: sum(row["waiting_us"][k] for row in late) for k in QUEUE}
    own = {k: sum(row["file_us"][k] for row in late) for k in PHASES[:5]}
    before = sum(row["before_queue_us"] for row in late)
    excess = sum(row["excess_us"] for row in late)
    check(before + sum(waiting.values()) + sum(own.values()) == excess, "unaccounted time beyond page deadline")
    totals = dict(first_setup_us=sum(first), later_setup_us=sum(later), flush_us=sum(flush),
                  late_page_count=len(late), excess_us=excess, before_queue_us=before,
                  waiting_us=sum(waiting.values()), own_file_us=sum(own.values()))
    return dict(page_cost_totals=totals, first_setup_us=C["summary"](first), later_setup_us=C["summary"](later),
                page_flush_us=C["summary"](flush), overrun_waiting_us=waiting, overrun_file_us=own)


def late_queue(windows, service, rows):
    """Count a writer interval once even when several overdue pages were waiting."""
    changes = {}
    for start, end in windows:
        check(start <= end, "reversed late queue interval")
        if start < end:
            changes[start] = changes.get(start, 0) + 1
            changes[end] = changes.get(end, 0) - 1

    # Equal endpoints change depth together. There is no interval between
    # an ending wait and a new one that starts on the same clock tick.
    spans, depths = [], []
    depth = previous = 0
    for tick, change in sorted(changes.items()):
        if depth:
            spans.append((previous, tick))
            depths.append(depth)
        depth += change
        previous = tick
    distinct, charged = dict.fromkeys(QUEUE, 0), dict.fromkeys(QUEUE, 0)
    for parts, count in zip(queue_intervals(spans, service), depths, strict=True):
        for k, value in parts.items():
            distinct[k] += value
            charged[k] += value * count
    # Cross-check the sweep against the per-page clipping, including gaps.
    late = [r["page_overrun"]["waiting_us"] for r in rows if r["page_overrun"]]
    check(all(charged[k] == sum(row[k] for row in late) for k in QUEUE),
          "late queue work differs from the per-page waits")
    union, exposure = sum(distinct.values()), sum(charged.values())
    shared = sum(b - a for (a, b), d in zip(spans, depths, strict=True) if d > 1)
    totals = dict(waiting_pages=sum(a < b for a, b in windows), page_wait_us=exposure, union_us=union,
                  repeated_us=exposure - union, shared_us=shared, **{k + "_us": v for k, v in distinct.items()})
    return dict(late_queue_totals=totals, peak_waiting_pages=max(depths, default=0))


def late_queue_summary(runs):
    if not runs:
        return None
    # Different recordings have independent clocks. Sum their unions,
    # never merge their timestamps or add their peak queue depths.
    values = [r["late_queue_totals"] for r in runs]
    return dict(late_queue_totals={k: sum(row[k] for row in values) for k in values[0]},
                peak_waiting_pages=max(r["peak_waiting_pages"] for r in runs))


def writer_intervals(trial):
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
    first = u(trial["jobs"][0]["dispatched_us"])
    service["before_first_dispatch"] = [(0, first)]
    return pages, images, bundles, service


def account(trial, limit, *, timeline=None):
    pages, images, bundles, service = writer_intervals(trial) if timeline is None else timeline
    # Use the source reader's independent whole-job overlap calculation
    # to check both serial execution and the sum of the split phases.
    whole = LOAD["measure"](pages, images, bundles, trial["sweeps"])
    waits = LOAD["intervals"](pages, "queued_us", "dispatched_us")
    # Only a strict overrun counts. Do not confuse the registered clock
    # (read start) with the per-file receipt's read end.
    deadlines = [u(job["read_start_us"]) + limit for job in pages]
    late_waits = [(min(b, max(a, deadline)), b) for (a, b), deadline in zip(waits, deadlines, strict=True)]
    # Condition time is a subset of earlier pressure, never an additional charge.
    spans = pressure_spans(service["pressure"], trial["idle_windows"])
    clipped = {k: LOAD["covered"](waits, v) for k, v in spans.items()}
    rows = []
    observations = zip(pages, waits, deadlines, queue_intervals(waits, service),
                       queue_intervals(late_waits, service), strict=True)
    for i, (job, (queued, dispatch), deadline, parts, past) in enumerate(observations):
        start, end = u(job["read_start_us"]), u(job["close_end_us"])
        check(start <= queued <= dispatch <= end, "invalid page endpoints")
        overrun = None
        if end > deadline:
            before = max(0, queued - deadline)
            own = file_intervals(job, deadline)
            check(before + sum(past.values()) + sum(own.values()) == end - deadline and
                  all(past[k] <= parts[k] for k in QUEUE), "page overrun must partition the recorded suffix")
            overrun = dict(excess_us=end - deadline, before_queue_us=before, waiting_us=past, file_us=own)
        rows.append(dict(writer_page=i + 1, read_to_close_us=end - start, read_to_queue_us=queued - start,
                         page_queue_us=dispatch - queued, page_queue_parts_us=parts,
                         queue_pressure_parts_us=pressure_parts(parts["pressure"], {k: v[i] for k, v in clipped.items()}),
                         own_dispatch_to_close_us=end - dispatch, page_file_us=file_intervals(job, dispatch),
                         page_overrun=overrun))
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
    return rows, work, pressure_parts(work["pressure"], observed), late_queue(late_waits, service, rows)


def flush_charges(pages, windows):
    """Intersect serial flushes with queue intervals ending at page dispatch."""
    check(bool(pages) and all(a <= b for a, b in windows), "invalid queue spans")
    # Exclude empty intervals from the depth and handle simultaneous ticks.
    starts = sorted(a for a, b in windows if a < b)
    stops = sorted(b for a, b in windows if a < b)
    inserted = [0]
    for tick in starts:
        inserted.append(inserted[-1] + tick)
    prior = 0
    for page, job in enumerate(pages, 1):
        a, b = u(job["flush_start_us"]), u(job["flush_end_us"])
        check(prior <= u(job["dispatched_us"]) <= a <= b, "nonserial flush")
        prior = b
        full = partial = exposure = elapsed = 0
        if a < b:
            # No other page can begin dispatch inside a writer flush.
            left, right = bisect_right(starts, a), bisect_left(starts, b)
            full = left - bisect_right(stops, a)
            partial = right - left
            exposure = full * (b - a) + partial * b - (inserted[right] - inserted[left])
            # Once a page joins, the union extends to the end of this flush.
            if full or partial:
                elapsed = b - (a if full else starts[left])
        yield page, b - a, full, partial, exposure, elapsed


def flush_exposure(pages, costs, selected=None):
    """Charge one flush once, then count how long each queued page overlapped it."""
    windows = [(u(p["queued_us"]), u(p["dispatched_us"])) for p in pages]
    records = [dict(writer_page=page, duration_us=duration, waiting_through_flush=full,
                    joined_during_flush=partial, queued_page_us=exposure)
               for page, duration, full, partial, exposure, _ in flush_charges(pages, windows)]
    work = sum(r["duration_us"] for r in records)
    exposure = sum(r["queued_page_us"] for r in records)
    check(len(costs) == len(pages) and work == sum(r["page_file_us"]["flush"] for r in costs) and
          exposure == sum(r["page_queue_parts_us"]["flush"] for r in costs), "flush exposure mismatch")
    return dict(flush_work_us=work, queued_page_us=exposure, flushes=len(records),
                longest_flush=max(records, key=lambda r: r["duration_us"]),
                largest_flush_exposure=max(records, key=lambda r: r["queued_page_us"]),
                selected_flush=records[selected - 1] if selected is not None else None)


def prior_flush_summary(records):
    def top(key):
        return sorted(records, key=lambda r: (-r[key], r["slot"], r["writer_page"]))[:2]

    return dict(prior_flush_count=len(records), flush_union_us=sum(r["flush_union_us"] for r in records),
                longest_prior_flushes=top("duration_us"), largest_prior_waits=top("queued_page_us"))


def late_page_work(pages, rows, late, slot, selected=None):
    """Keep the same late pages for both their full and their past-deadline queues."""
    cohort = [(p, r) for p, r in zip(pages, rows, strict=True) if r["page_overrun"] is not None]
    result = {}
    for name, past in (("full_late_wait", False), ("overdue_wait", True)):
        phases, windows = [], []
        focus = None
        for job, row in cohort:
            start, end = u(job["queued_us"]), u(job["dispatched_us"])
            over = row["page_overrun"]
            if past:
                start = min(end, max(start, u(job["close_end_us"]) - over["excess_us"]))
            windows.append((start, end))
            phases.append(over["waiting_us"] if past else row["page_queue_parts_us"])
            if selected == row["writer_page"]:
                focus = (start, end, phases[-1]["flush"])
        counts = {k: sum(p[k] > 0 for p in phases) for k in QUEUE}
        charged = {k: sum(p[k] for p in phases) for k in QUEUE}
        records = [dict(slot=slot, writer_page=i, duration_us=d, waiting_pages=full + joined,
                        flush_union_us=elapsed, queued_page_us=cost)
                   for i, d, full, joined, cost, elapsed in flush_charges(pages, windows) if cost]
        view = dict(phase_page_counts=counts, phase_page_wait_us=charged,
                    prior_flushes=records, **prior_flush_summary(records))
        check(sum(r["queued_page_us"] for r in records) == charged["flush"] and
              sum(charged.values()) == sum(b - a for a, b in windows), "late page exposure mismatch")
        if past:
            check(view["flush_union_us"] == late["late_queue_totals"]["flush_us"],
                  "prior flushes do not cover the overdue queue")
        if selected is not None:
            view["selected_prior_flushes"] = None
            if focus is not None:
                start, end, expected = focus
                overlaps = []
                for i, job in enumerate(pages[:selected - 1], 1):
                    amount = min(end, u(job["flush_end_us"])) - max(start, u(job["flush_start_us"]))
                    if amount > 0:
                        overlaps.append(dict(writer_page=i, flush_overlap_us=amount))
                check(sum(r["flush_overlap_us"] for r in overlaps) == expected,
                      "selected prior flushes differ from page wait")
                view["selected_prior_flushes"] = overlaps
        result[name] = view
    return result


def late_work_summary(observed):
    if not observed:
        return None
    result = {}
    for name in ("full_late_wait", "overdue_wait"):
        views = [run["late_page_work"][name] for run in observed]
        totals = {field: {k: sum(v[field][k] for v in views) for k in QUEUE}
                  for field in ("phase_page_counts", "phase_page_wait_us")}
        # Add intersections within each recording. Timestamps are local to a run.
        records = [r for v in views for r in v["prior_flushes"]]
        result[name] = dict(**totals, **prior_flush_summary(records))
    return result


JOURNAL_BEFORE = ("commit_entry_us", "members_verified_us", "segment_save_start_us", "segment_flush_start_us",
                  "segment_flush_end_us", "segment_save_end_us")
JOURNAL_AFTER = ("chunk_start_us", "chunk_save_start_us", "chunk_flush_start_us", "chunk_flush_end_us",
                 "chunk_save_end_us", "chunk_verified_us")
JOURNAL_PARTS = ("to_commit", "through_member_checks", "prepare_segment", "segment_before_flush", "segment_flush",
                 "segment_after_flush", "to_acceptance", "to_chunk", "prepare_chunk", "chunk_before_flush",
                 "chunk_flush", "chunk_after_flush", "verify_chunk", "to_return")
VERIFICATION_FIELDS = ("transaction_check_start_us", "transaction_check_end_us", "member_checks")
MEMBER_READ = ("open_start_us", "open_end_us", "stream_start_us", "stream_end_us", "digest_end_us", "document_end_us")
READ_PARTS = ("before_open", "file_open", "prepare_stream", "stream_and_hash", "finish_digest", "check_document")
VERIFICATION_PARTS = ("transaction_setup", "check_transaction", "between_checks", *READ_PARTS,
                      "finish_member", "pinned_reference")


def verification_steps(detail, job, image, ordinal, queue, result):
    """Partition one fresh commit in the owned mixed workload, including gaps between files."""
    parts = dict.fromkeys(VERIFICATION_PARTS, 0)
    clipped = parts.copy()
    previous = u(detail["commit_entry_us"])

    def advance(name, tick):
        nonlocal previous
        end = u(tick)
        check(previous <= end, "reversed verification clocks")
        parts[name] += end - previous
        clipped[name] += max(0, min(end, queue[1]) - max(previous, queue[0]))
        previous = end

    advance("transaction_setup", detail["transaction_check_start_us"])
    advance("check_transaction", detail["transaction_check_end_us"])
    roles = ("reads", "slice", "reference") if image else ("sweep",)
    members = detail["member_checks"]
    check(type(members) is list and len(members) == len(roles), "unexpected verification members")
    if image:
        # The owned run starts with an empty journal and uses the same reference throughout.
        check(job.get("primary_in_transaction") is True and job.get("reference_reused") is (ordinal > 1),
              "unexpected image reference history")
    counts = dict.fromkeys(("reads", "slice", "reference", "pinned_reference", "sweep"), 0)
    for member, role in zip(members, roles, strict=True):
        check(type(member) is dict and set(member) == {"role", "check_start_us", "check_end_us", "read"} and
              member["role"] == role, "unexpected verification member")
        advance("between_checks", member["check_start_us"])
        read = member["read"]
        if role == "reference" and ordinal > 1:
            check(read is None, "unexpected read of pinned reference")
            counts["pinned_reference"] += 1
            advance("pinned_reference", member["check_end_us"])
            continue
        check(type(read) is dict and set(read) == set(MEMBER_READ) and
              (read["document_end_us"] is None) == (role == "reference"), "invalid verification read")
        counts[role] += 1
        for key, part in zip(MEMBER_READ, READ_PARTS, strict=True):
            if read[key] is None and key == "document_end_us":
                continue
            advance(part, read[key])
        advance("finish_member", member["check_end_us"])
    advance("between_checks", detail["members_verified_us"])
    check(sum(parts.values()) == result["journal_parts_us"]["through_member_checks"] and
          sum(clipped.values()) == result["p99_journal_overlap_us"]["through_member_checks"],
          "verification partition mismatch")
    result.update(verified_members=counts, verification_parts_us=parts, p99_verification_overlap_us=clipped)


def journal_service(job, family, ordinal, queue):
    """Return both writer service and its intersection with the ranked page's queue."""
    image = family == IMAGE
    a, accept, b = (u(job[k]) for k in ("journal_start_us", "segment_accepted_us", "journal_return_us"))
    if image:
        outer = ("dispatched_us", "reference_ready_us", "primary_save_start_us", "primary_save_end_us",
                 "slice_ready_us", "journal_start_us", "segment_accepted_us", "journal_return_us", "writer_return_us")
        phases = ("reference", "before_save", "primary_save", "through_slice", "before_journal",
                  "journal_to_acceptance", "acceptance_to_return", "after_journal")
    else:
        outer = ("manifest_start_us", "claim_start_us", "claim_end_us", "save_start_us", "save_end_us",
                 "journal_start_us", "segment_accepted_us", "journal_return_us", "manifest_end_us")
        phases = ("before_claim", "claim", "before_save", "manifest_save", "before_journal",
                  "journal_to_acceptance", "acceptance_to_return", "after_journal")
    check(job["journal_committed"] is True and job["journal_indexed"] is True and job["journal_reused"] is False,
          "pressure trial requires fresh journal work")

    def split(names, ticks):
        check(ticks == sorted(ticks), "reversed journal clocks")
        spans = list(zip(names, ticks[:-1], ticks[1:], strict=True))
        return ({name: y - x for name, x, y in spans},
                {name: max(0, min(y, queue[1]) - max(x, queue[0])) for name, x, y in spans})

    work, overlap = split(phases, [u(job[k]) for k in outer])
    result = dict(family=family, ordinal=ordinal, segment_sequence=u(job["segment_sequence"]),
                  service_parts_us=work, p99_service_overlap_us=overlap)
    if "journal_steps" in job:
        detail = job["journal_steps"]
        check(type(detail) is dict and detail.get("schema") in ("kn.journal_steps.v1", "kn.journal_steps.v2"),
              "invalid journal step schema")
        extended = detail["schema"] == "kn.journal_steps.v2"
        fields = {"schema", *JOURNAL_BEFORE, *JOURNAL_AFTER}
        check(set(detail) == (fields.union(VERIFICATION_FIELDS) if extended else fields), "invalid journal step schema")
        ticks = [a, *(u(detail[k]) for k in JOURNAL_BEFORE), accept, *(u(detail[k]) for k in JOURNAL_AFTER), b]
        parts, clipped = split(JOURNAL_PARTS, ticks)
        for source, totals in ((parts, work), (clipped, overlap)):
            check(sum(source[k] for k in JOURNAL_PARTS[:7]) == totals["journal_to_acceptance"] and
                  sum(source[k] for k in JOURNAL_PARTS[7:]) == totals["acceptance_to_return"],
                  "journal step partition mismatch")
        result.update(journal_parts_us=parts, p99_journal_overlap_us=clipped)
        if extended:
            verification_steps(detail, job, image, ordinal, queue, result)
    return result


def ranked_startup(trial, window):
    """Clip the owned fixture's synchronous first wave and thread launch at first dispatch."""
    calls = [a for a in trial["consumer_activities"] if a["task"] in ("image", "bundle", "writer_start")][:3]
    check([a["task"] for a in calls] == ["image", "bundle", "writer_start"], "missing initial publication calls")
    image, bundle, launch = [(u(a["begin_us"]), u(a["end_us"])) for a in calls]
    first = u(trial["jobs"][0]["dispatched_us"])
    check(launch[0] <= launch[1] and launch[0] <= first, "dispatch before writer launch")
    # The writer can dispatch while its parent is still returning from std::thread.
    wave = trial["preparation_waves"][0]
    ends = [("before_initial_image", image[0])]
    for kind in PREPARATION_KINDS:
        ends.append(("before_" + kind, u(wave[kind]["queued_us"])))
        ends.extend((kind + "_" + part, u(wave[kind][key])) for part, key in zip(
            PREPARATION_PARTS, ("started_us", "finished_us", "ready_us", "taken_us"), strict=True))
    ends.extend((("after_content_pickup", image[1]), ("before_initial_bundle", bundle[0]),
                 ("initial_bundle", bundle[1]), ("before_writer_launch", launch[0]),
                 ("writer_launch", min(first, launch[1])), ("after_writer_launch", first)))
    parts = {}
    previous = 0
    for key, tick in ends:
        check(previous <= tick, "reversed initial publication clocks")
        parts[key] = max(0, min(window[1], tick) - max(window[0], previous))
        previous = tick
    return parts


def ranked_job_gaps(trial, window, expected):
    """Find the adjacent writer jobs bounding the longest uncovered part of a late queue."""
    intervals, ordinals = [], dict.fromkeys((PAGE, IMAGE, BUNDLE), 0)
    for job in trial["jobs"]:
        family = job.get("family", PAGE)
        ordinals[family] += 1
        intervals.append((u(job["dispatched_us"]), u(job["writer_return_us"]), family, ordinals[family]))
    for i, job in enumerate(trial["sweeps"], 1):
        intervals.append((u(job["manifest_start_us"]), u(job["manifest_end_us"]), "manifest", i))
    intervals.sort()
    total = count = 0
    longest = None
    for (_, end, left, i), (start, _, right, j) in zip(intervals, intervals[1:]):
        check(end <= start, "overlapping jobs in ranked wait")
        duration = min(start, window[1]) - max(end, window[0])
        if duration <= 0:
            continue
        count += 1
        total += duration
        if longest is None or duration > longest["overlap_us"]:
            longest = dict(previous_family=left, previous_ordinal=i, next_family=right, next_ordinal=j,
                           gap_us=start - end, overlap_us=duration)
    check(total == expected, "ranked gaps differ from queued time outside service")
    return dict(count=count, longest=longest)


def queue_runtime(spans, window):
    """Never prorate thread counters across a page admission, deadline or dispatch."""
    start, end = window
    result = {}
    for phase in ANALYSIS["WRITER_PHASES"]:
        overlap, whole = 0, []
        for a, b, kind, row in spans:
            if kind != phase or b <= start or a >= end or a == b:
                continue
            overlap += min(b, end) - max(a, start)
            if start <= a and b <= end:
                whole.append(row)
        timed = [r for r in whole if r["cpu_100ns"] is not None]
        cycles = [r["cycles"] for r in whole if r["cycles"] is not None]
        result[phase] = dict(overlap_us=overlap, whole_operations=len(whole),
                             boundary_us=overlap - sum(r["elapsed_us"] for r in whole),
                             reading_us=sum(r["reading_us"] for r in whole),
                             timed_operations=len(timed), timed_elapsed_us=sum(r["elapsed_us"] for r in timed),
                             cpu_100ns=sum(r["cpu_100ns"] for r in timed) if timed else None,
                             cycle_operations=len(cycles), cycles=sum(cycles) if cycles else None)
    outside = end - start - sum(p["overlap_us"] for p in result.values())
    check(outside >= 0, "writer coverage exceeds queue time")
    return dict(queue_us=end - start, other_us=outside, phases=result)


def startup_delivery(trial, window):
    """Clip only wave zero's two serial worker queues to the page's pre-dispatch wait."""
    begin, end = window
    first = u(trial["jobs"][0]["dispatched_us"])
    duration = max(0, min(first, end) - begin)
    result = {}
    for phase in ("metadata", "content"):
        row = trial["worker_delivery_profile"][phase][0]
        stamps = [u(row[key]) for key in ANALYSIS["DELIVERY_STAMPS"]]
        check(stamps[-1] <= first, "initial preparation must finish before first dispatch")
        result[phase] = {k: max(0, min(end, b) - max(begin, a))
                         for k, a, b in zip(ANALYSIS["DELIVERY_PARTS"], stamps[:-1], stamps[1:], strict=True)}
    other = duration - sum(sum(parts.values()) for parts in result.values())
    check(other >= 0, "initial queues exceed startup wait")
    return dict(before_first_dispatch_us=duration, other_us=other, parts_us=result)


def writer_files(trial, pages, costs, expected, selected, limit):
    rank = (99 * len(costs) - 1) // 100
    at = sorted(costs, key=lambda r: (r["read_to_close_us"], r["writer_page"]))[rank]
    check(at["read_to_close_us"] == expected, "unexpected P99 page")
    job = pages[at["writer_page"] - 1]
    queue = (u(job["queued_us"]), u(job["dispatched_us"]))
    due = u(job["read_start_us"]) + limit
    late = (min(queue[1], max(queue[0], due)), queue[1])
    overrun = at["page_overrun"]
    check((overrun is not None) == (expected > limit), "ranked deadline mismatch")
    startup = ranked_startup(trial, late)
    if overrun is not None:
        waiting = overrun["waiting_us"]
        check(sum(waiting.values()) == late[1] - late[0] and sum(startup.values()) == waiting["before_first_dispatch"],
              "ranked startup or queue mismatch")
        overrun = dict(overrun, ranked_startup_us=startup,
                       ranked_job_gaps=ranked_job_gaps(trial, late, waiting["between_jobs"]))
    check(all("journal_steps" not in j for j in trial["jobs"] if j.get("family") != IMAGE),
          "journal steps outside an image or sweep")
    images = [j for j in trial["jobs"] if j.get("family") == IMAGE]
    services = []
    for family, jobs in ((IMAGE, images), ("manifest", trial["sweeps"])):
        group = [journal_service(j, family, i, queue) for i, j in enumerate(jobs, 1)]
        check(sum(sum(s["p99_service_overlap_us"].values()) for s in group) == at["page_queue_parts_us"][family],
              "ranked page overlap differs from backlog")
        if overrun is not None:
            for row, peer in zip(group, jobs, strict=True):
                clipped = journal_service(peer, family, row["ordinal"], late)
                for kind in ("service", "journal", "verification"):
                    key = f"p99_{kind}_overlap_us"
                    if key in clipped:
                        check(all(v <= row[key][k] for k, v in clipped[key].items()), "ranked overlap grew after clipping")
                        row[f"p99_late_{kind}_us"] = clipped[key]
            check(sum(sum(s["p99_late_service_us"].values()) for s in group) == waiting[family],
                  "ranked late peer service differs from queue")
        services.extend(group)
    count = sum("journal_parts_us" in s for s in services)
    check(count in (0, len(services)), "partial journal step coverage")
    measured = sum("verification_parts_us" in s for s in services)
    check(measured in (0, len(services)), "partial verification coverage")
    services.sort(key=lambda s: s["segment_sequence"])
    extra = {}
    if "worker_delivery_profile" in trial:
        full = startup_delivery(trial, queue)
        check(full["before_first_dispatch_us"] == at["page_queue_parts_us"]["before_first_dispatch"],
              "initial queue coverage differs from ranked page")
        tail = startup_delivery(trial, late) if overrun is not None else None
        if tail is not None:
            check(tail["before_first_dispatch_us"] == overrun["waiting_us"]["before_first_dispatch"],
                  "late queue coverage differs from ranked page")
        delivery = dict(p99=full, after_deadline=tail)
        if selected is not None:
            chosen = pages[selected - 1]
            delivery["selected"] = startup_delivery(trial, (u(chosen["queued_us"]), u(chosen["dispatched_us"])))
        extra["queue_worker_delivery"] = delivery
    if "writer_runtime_profile" in trial:
        spans = list(ANALYSIS["writer_runtime_rows"](ANALYSIS["SCHED"]["Oracle"](), trial))
        full = queue_runtime(spans, queue)
        tail = queue_runtime(spans, late) if overrun is not None else None
        for phase, part in full["phases"].items():
            check(part["overlap_us"] == at["page_queue_parts_us"][phase], "writer queue coverage disagrees")
            if tail is not None:
                check(tail["phases"][phase]["overlap_us"] == overrun["waiting_us"][phase],
                      "late writer coverage disagrees")
        runtime = dict(p99=full, after_deadline=tail)
        if selected is not None:
            chosen = pages[selected - 1]
            runtime["selected"] = queue_runtime(spans, (u(chosen["queued_us"]), u(chosen["dispatched_us"])))
        extra["queue_writer_runtime"] = runtime
    return dict(p99_writer_page=at["writer_page"], p99_read_to_close_us=expected, p99_overrun=overrun,
                journal_service=services, measured_journals=count, measured_verifications=measured,
                flush_exposure=flush_exposure(pages, costs, selected), **extra)


def ranked_deadlines(observed):
    """Sum one ranked page per observed slot, never a pooled percentile."""
    late = {s["slot"]: s["writer_files"]["p99_overrun"] for s in observed if s["writer_files"]["p99_overrun"] is not None}
    waiting = {k: sum(r["waiting_us"][k] for r in late.values()) for k in QUEUE}
    own = {k: sum(r["file_us"][k] for r in late.values()) for k in PHASES[:5]}
    before = sum(r["before_queue_us"] for r in late.values())
    total = sum(r["excess_us"] for r in late.values())
    check(total == before + sum(waiting.values()) + sum(own.values()), "ranked excess mismatch")
    return dict(observed_runs=len(observed), late_p99_slots=list(late), excess_us=total,
                before_queue_us=before, waiting_us=waiting, file_us=own)


def writer_file_totals(observed):
    if not observed:
        return None
    rows = [s["writer_files"] for s in observed]
    detail = [j for row in rows for j in row["journal_service"] if "journal_parts_us" in j]
    verified = [j for j in detail if "verification_parts_us" in j]

    def totals(key):
        return {k: sum(j[key][k] for j in verified) for k in verified[0][key]} if verified else None

    return dict(p99_deadlines=ranked_deadlines(observed),
                flush_work_us=sum(r["flush_exposure"]["flush_work_us"] for r in rows),
                queued_page_us=sum(r["flush_exposure"]["queued_page_us"] for r in rows),
                measured_journals=len(detail), journal_attempts=sum(len(r["journal_service"]) for r in rows),
                measured_verifications=len(verified), verified_members=totals("verified_members"),
                verification_parts_us=totals("verification_parts_us"),
                p99_verification_overlap_us=totals("p99_verification_overlap_us"),
                unmeasured_verification_slots=[s["slot"] for s in observed if not s["writer_files"]["measured_verifications"]],
                unmeasured_journal_slots=[s["slot"] for s in observed if not s["writer_files"]["measured_journals"]],
                journal_parts_us={k: sum(r["journal_parts_us"][k] for r in detail) for k in JOURNAL_PARTS} if detail else None)


def terminal_record(removal, finish, profile, version):
    cost = removal["record_cost"]
    cpu = cost["record_thread_cpu"]
    start, end = u(removal["record_begin_us"]), u(removal["record_end_us"])
    parts = ANALYSIS["GAP"]["RECORD"]["stages"](ANALYSIS["SCHED"]["Oracle"](), removal, version)
    pop = u(removal["pop_number"])
    # CPU ticks and switch counts both enclose the record. Neither
    # measures the time spent off CPU, or the cost of a single stage.
    first, last = cpu["before_100ns"], cpu["after_100ns"]
    ticks = None if first is None or last is None else C["uint"](u(last) - u(first))
    switches = None
    status = "not_recorded"
    if profile is not None:
        status = "profile_unavailable"
        if not profile["enable_win32"]:
            switches = profile["by_pop"][pop]
            status = "read_failed" if switches["switch_delta"] is None else "measured"
    detail = {}
    if "pop_handoff" in removal:
        spans = ANALYSIS["DRAIN"]["entry_spans"](removal)
        detail["before_record_parts_us"] = {k: b - a for k, (a, b) in spans.items()}
    if "classification_ends_us" in cost:
        spans = ANALYSIS["DRAIN"]["classification_spans"](cost)
        detail["classification_parts_us"] = {k: b - a for k, (a, b) in spans.items()}
    return dict(**detail, pop_number=pop, before_record_us=C["uint"](start - u(removal["removed_us"])),
                record_us=sum(parts.values()), record_parts_us=parts, after_record_us=C["uint"](finish - end),
                cpu_bracket_us=C["uint"](u(cpu["finish_us"]) - u(cpu["start_us"])), thread_100ns=ticks,
                dispatch_status=status, switch_delta=switches["switch_delta"] if switches else None,
                dispatch_bracket_us=switches["dispatch_bracket_us"] if switches else None)


def idle_diagnostic_drains(trial, spans):
    """One row per event dispatch in an extra turn, even without a writer wait."""
    version = ANALYSIS["GAP"]["RECORD"]["record_version"](trial)
    profile = None
    if "last_record_dispatch" in trial:
        profile = ANALYSIS["last_record_dispatch"](ANALYSIS["SCHED"]["Oracle"](), trial)
        profile["by_pop"] = {r["pop_number"]: r for r in profile["samples"]}
    result = []
    for window in trial["idle_windows"]:
        if window["deadline_ms"] is None:
            continue
        index = u(window["after_turn"])
        turn = trial["analysis_turns"][index]
        decisions = turn["decisions"]
        ticks = list(map(u, turn["selection_ms"]))
        due = min(u(window["deadline_ms"]), ticks[0] + 250)
        first = u(window["idle_entry_queue"]["after_drains"])
        # The validated rotation visits events at most once. Other stages
        # may publish events between that call and the terminal sample.
        for i, step in enumerate(decisions):
            if step["selected"] != "pipeline_events":
                continue
            begin, end = ticks[2 * i + 1:2 * i + 3]
            batch = trial["drain_batches"][first]
            budget = u(step["allowance_ms"])
            check(begin < due and begin <= end and 0 < budget == u(batch["budget_ms"]) <= due - begin and
                  not batch["shutdown"] and decisions[-1]["selected"] is None and
                  u(step["at_us"]) <= u(batch["drain_start_us"]) <= u(batch["drain_end_us"]) <=
                  u(decisions[-1]["at_us"]), "event drain outside extra turn")
            finish = u(batch["drain_end_us"])
            last_pop = u(batch["removals"][-1]["removed_us"]) if batch["removals"] else None
            check(last_pop is None or u(batch["drain_start_us"]) <= last_pop <= finish,
                  "last event removal outside drain")
            initial, last = u(step["events"]), u(decisions[-1]["events"])
            depths = [u(r["depth_before_pop"]) for r in batch["removals"]]
            admitted = C["uint"](last + len(depths) - initial)
            tail = C["uint"](last + 1 - depths[-1]) if depths else None
            check(tail is None or tail <= admitted, "inconsistent arrivals after final removal")
            record = terminal_record(batch["removals"][-1], finish, profile, version) if depths else None
            # An image selection is a depth sample, not an insertion timestamp.
            image = next((d for d in decisions[i + 1:] if d["selected"] == "image_sweeps"), None)
            later = C["uint"](last - u(image["events"])) if image else None
            parts = earlier_work(spans, finish, u(decisions[-1]["at_us"]),
                                 ("events", "live", "ti", "image", "bundle", "unassigned"))
            result.append(dict(after_turn=index, selection_depth=initial, remaining_ms=due - begin,
                               terminal_record=record, exit_to_decision_parts_us=parts,
                               admitted_after_image_selection=later,
                               budget_ms=budget, service_ms=end - begin, exit_reason=batch["exit_reason"],
                               pops=len(depths), space_crossings=depths.count(384),
                               last_decision_depth=last, admitted_to_last_decision=admitted,
                               admitted_after_last_pop=tail,
                               last_pop_to_exit_us=finish - last_pop if last_pop is not None else None,
                               exit_to_last_decision_us=u(decisions[-1]["at_us"]) - finish))
    return result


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


POST_TURN_PARTS = ("until_first_deadline_us", "deadline_to_wake_us", "wake_to_exit_us")
TURN_STATES = ("empty", "below_throttle", "throttled", "ambiguous")


def last_pop_refill(ticks, pops, removal):
    """Locate the admission that restored writer pressure before the turn ended."""
    depth = u(removal["depth_before_pop"]) - 1
    check(pops == u(removal["pop_number"]), "wrong last pop before end wait")
    if depth >= 384:
        return dict(depth_after_pop=depth, throttle_phase="still_throttled", pop_to_throttle_us=None)
    # The next 384 queued entries have one-based ordinals pops+1 ... pops+384.
    # The admission can tie a clock boundary on the other thread.
    raised = ticks[pops + 383]
    start, begin, end = (u(removal[k]) for k in ("removed_us", "record_begin_us", "record_end_us"))
    check(start <= raised, "throttle crossing precedes last pop")
    boundaries = [start, begin, end]
    stages = ["before_record", "in_record"]
    split = removal["record_cost"].get("prepare_ends_us")
    if split:
        boundaries[2:2] = [u(split["identity"]), u(split["observation"])]
        stages[1:] = ["identity", "observation", "rest_of_record"]
    phase = ("boundary" if raised in boundaries else "after_record" if raised > end else
             stages[bisect_left(boundaries, raised) - 1])
    return dict(depth_after_pop=depth, throttle_phase=phase, pop_to_throttle_us=raised - start)


def turn_occupancy(ticks, sample, pops, floor, due, wake):
    """Bound the depth at turn return. Cross-thread timestamps can tie."""
    # No consumer pop separates turn return and the first end deadline.
    # The last locked sample can include some insertions on the same tick.
    high = sample["queued_before_deadline"] - sample["admitted_before_deadline"]
    low = max(floor, high - sample["at_turn_end"])
    before = bisect_left(ticks, due)
    check(0 <= low <= high <= before - pops == sample["queued_before_deadline"] <= 512,
          "inconsistent depth at turn return")
    state = ("empty" if high == 0 else "throttled" if low >= 384 else
             "below_throttle" if low and high < 384 else "ambiguous")
    # Ticks at the deadline already have a separate bucket, even if
    # the first wake and the deadline have the same timestamp.
    late = max(0, bisect_left(ticks, wake) - before - sample["at_deadline"])
    return dict(turn_state=state, turn_depth_min=low, turn_depth_max=high,
                queued_before_deadline=before - pops, at_deadline=sample["at_deadline"],
                after_deadline_before_wake=late)


def post_turn_windows(trial, timing, ticks):
    """Use the first attempted end deadline once, through the entire window exit."""
    refills = {r["after_turn"]: r for r in timing["extra_turn_refills"]} if timing is not None else {}
    previous = 0
    for window in trial["idle_windows"]:
        if window["deadline_ms"] is None:
            continue
        ends = [(n, c) for n, c in enumerate(window["wait_requests"], 1)
                if c["reason"] == "end" and c["wake"] != "expired"]
        if not ends:
            continue
        request, call = ends[0]
        index = u(window["after_turn"])
        turn = trial["analysis_turns"][index]
        finish, leave = u(turn["end_us"]), u(window["return_us"])
        due, wake = u(call["deadline_us"]), u(call["end_wake_us"])
        check(previous <= finish <= u(call["entry_us"]) < due <= wake <= u(call["return_us"]) <= leave,
              "invalid post-turn interval")
        previous = leave
        point = window["idle_entry_queue"]
        steps = turn["decisions"]
        count = sum(d["selected"] == "pipeline_events" for d in steps)
        first = u(point["after_drains"])
        removed = [r for batch in trial["drain_batches"][first:first + count] for r in batch["removals"]]
        pops = u(point["pops"]) + len(removed)
        occupancy = None
        if ticks is not None:
            row = refills[index]
            sample = row["first_end"]
            check(row["end_attempts"] == len(ends) and sample and sample["wait_request"] == request and
                  sample["remaining_us"] == due - finish, "different end deadline")
            floor = u(removed[-1]["depth_before_pop"]) - 1 if removed else u(point["depth"])
            if steps and steps[-1]["selected"] is None:
                floor = max(floor, u(steps[-1]["events"]))
            occupancy = turn_occupancy(ticks, sample, pops, floor, due, wake)
            occupancy["last_pop_refill"] = (last_pop_refill(ticks, pops, removed[-1])
                                           if removed and occupancy["turn_state"] == "throttled" else None)
        yield (finish, due, wake, leave), pops, dict(after_turn=index, wait_request=request, end_attempts=len(ends),
                                                    final_idle_window=window is trial["idle_windows"][-1],
                                                    turn_occupancy=occupancy, writer_page=None)


def occupancy_totals(windows):
    groups = {}
    for state in TURN_STATES:
        rows = [r for r in windows if r["turn_occupancy"]["turn_state"] == state]
        groups[state] = dict(end_windows=len(rows), waiting_windows=sum(r["writer_page"] is not None for r in rows),
                             throttled_before_deadline=sum(r["turn_occupancy"]["queued_before_deadline"] >= 384
                                                           for r in rows),
                             **{key: sum(r[key] for r in rows) for key in POST_TURN_PARTS})
    return groups


def post_turn_delays(windows, waits, removals, totals):
    """Partition the wait to the next FIFO pop. A wait may span several windows."""
    matched = []
    unmatched = 0
    for _, _, row in windows:
        row.update(dict.fromkeys(POST_TURN_PARTS, 0))
    for page, start, cursor in waits:
        before, resumed = u(cursor["wait_pops"]), u(cursor["resumed_us"])
        first = u(removals[before]["removed_us"])
        check(start <= first <= resumed, "first pop outside writer wait")
        hits = []
        for bounds, pops, row in windows:
            if max(start, bounds[0]) >= min(first, bounds[-1]):
                continue
            check(before == pops and bounds[-1] <= first and row["writer_page"] is None,
                  "unexpected pop or second wait during end window")
            row["writer_page"] = page
            for key, a, b in zip(POST_TURN_PARTS, bounds[:-1], bounds[1:], strict=True):
                row[key] = max(0, b - max(a, start))
            hits.append((bounds, row))
        if not hits:
            unmatched += first - start
            continue
        parts = {key: sum(row[key] for _, row in hits) for key in POST_TURN_PARTS}
        intervals = [span for span, _ in hits]
        parts["before_windows_us"] = max(0, intervals[0][0] - start)
        parts["between_windows_us"] = sum(b[0] - a[-1] for a, b in zip(intervals, intervals[1:]))
        parts["exit_to_first_pop_us"] = first - intervals[-1][-1]
        check(sum(parts.values()) == first - start, "post-turn wait counted twice")
        matched.append(dict(writer_page=page, after_turns=[row["after_turn"] for _, row in hits],
                            first_pop_us=first - start, first_to_resume_us=resumed - first, **parts))
    check(unmatched + sum(r["first_pop_us"] for r in matched) == totals["first_pop_us"],
          "wrong post-turn writer population")
    return matched, unmatched


CROSSING_PHASES = ("over_at_return", "turn_tick", "before_deadline", "deadline_tick",
                   "after_deadline", "wake_tick", "not_seen")


def shutdown_crossing(ticks, removals, pops, occupancy, bounds, limit):
    """Compare live depth with the registered shutdown limit, through the first wake."""
    finish, due, wake, leave = bounds
    low, high = occupancy["turn_depth_min"], occupancy["turn_depth_max"]
    # The consumer cannot pop in this span. A later pop and a refill can
    # share the wake tick. Only admissions preceding that pop are eligible.
    maximum = len(ticks) - pops
    if pops < len(removals):
        next_pop = removals[pops]
        check(leave <= u(next_pop["removed_us"]), "consumer popped during end wait")
        maximum = u(next_pop["depth_before_pop"])
    before = bisect_left(ticks, wake) - pops
    through = min(maximum, bisect_right(ticks, wake) - pops)
    check(0 <= low <= high <= occupancy["queued_before_deadline"] <= before <= through <= 512,
          "wake depth conflicts with the next locked pop")
    # For N pops, admission N + limit + 1 is the first strict excess.
    # When already over, do not infer an earlier crossing from this suffix.
    offset = None
    if low > limit:
        phase, start = "over_at_return", finish
    elif through <= limit:
        phase, start = "not_seen", wake
    else:
        start = ticks[pops + limit]
        check(finish <= start <= wake, "shutdown reference outside end wait")
        offset = start - finish
        phase = ("turn_tick" if start == finish else "before_deadline" if start < due else
                 "deadline_tick" if start == due else "after_deadline" if start < wake else "wake_tick")
    return dict(crossing_phase=phase, turn_to_crossing_us=offset, remaining_us=due - finish,
                wake_depth_min=before, wake_depth_max=through,
                above_before_deadline_us=max(0, due - start), above_after_deadline_us=wake - max(start, due))


def shutdown_excess(trial, origin, limit):
    """Locate the first over-limit member of the final retained FIFO suffix."""
    timing = origin["refill_timing"]
    if timing is None:
        return None
    joined = trial["shutdown_queue"]["writer_joined"]
    count = u(joined["depth"])
    ticks = trial["diagnostic_admissions"]["inserted_us"]
    check(u(joined["pops"]) + count == len(ticks) and count == sum(origin["shutdown_origin_totals"].values()),
          "shutdown suffix differs from the joined queue")
    if count <= limit:
        return None
    position = len(ticks) - count + limit
    interval = timing["final_interval"]
    delta = None
    if interval is not None:
        call = trial["idle_windows"][-1]["wait_requests"][interval["wait_request"] - 1]
        delta = u(ticks[position]) - u(call["deadline_us"])
    return dict(surviving_admission=position + 1, admitted_minus_deadline_us=delta)


def gate_wake(call):
    # A notice that arrived during relock may win the final predicate.
    # Only the actual gate reading identifies the end of the wait.
    raw = (call.get("end_wake_us") if call["reason"] == "end" else
           call.get("notice_handoff", {}).get("wake_us"))
    return u(raw) if raw is not None else None


LAG_PARTS = ("skipped_lag_us", "no_post_lag_us", "before_notify_lag_us", "after_notify_lag_us", "relock_lag_us")


def lag_spans(call):
    """Partition time after the request deadline. Only count posts seen under the wait lock."""
    enter, due, back = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
    if call["wake"] == "expired":
        check(due <= enter == back, "unexpected wait after expired entry")
        yield "skipped_lag_us", due, back
        return
    gate = gate_wake(call)
    check(gate is not None and enter < due and enter <= gate <= back, "invalid wait gate")
    hand = call.get("notice_handoff")
    if hand and hand["observed_at_wake"]:
        post = hand["first_post"]
        check(post is not None and u(post["notify_us"]) <= gate, "observed post after gate")
        split = max(due, u(post["notify_us"]))
        yield "before_notify_lag_us", due, split
        yield "after_notify_lag_us", split, max(due, gate)
    else:
        yield "no_post_lag_us", due, max(due, gate)
    yield "relock_lag_us", max(due, gate), max(due, back)


# The paired plan measures ordinary poll starts. An extra poll and
# the turn it starts belong inside that same interval.
POLL_PHASES = ("ordinary_turn", "to_window", "idle_control", "extra_turn", "to_next_poll",
               "before_deadline", "early_relock", "unmeasured_wait", *(name.removesuffix("_us") for name in LAG_PARTS[1:]))


def poll_wait_parts(call):
    """Split only actual blocking attempts. Preserve older waits without a wake clock."""
    start, due, end = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
    if call["wake"] == "expired":
        check(due <= start == end, "expired request blocked")
        return
    check(start < due and start <= end, "invalid attempted poll wait")
    gate = gate_wake(call)
    if gate is None:
        yield "unmeasured_wait", start, end
        return
    yield "before_deadline", start, min(gate, due)
    if gate < due:
        yield "early_relock", gate, min(end, due)
    for name, a, b in lag_spans(call):
        if a < b:
            yield name.removesuffix("_us"), a, b


def poll_gaps(trial, actions, limit, measure):
    """Charge each ordinary gap once, including the poll that discovers completion."""
    origin, = (i for i, (task, _, _) in enumerate(actions) if task == "writer_start")
    polls = [a for task, a, _ in actions[origin + 1:] if task == "poll"]
    turns = trial["analysis_turns"]
    check(len(polls) == len(turns) + 1 and turns, "ordinary poll population")
    records = []
    index = 0
    for number, window in enumerate(trial["idle_windows"], 1):
        check(u(window["after_turn"]) == index + 1 and index < len(turns), "wrong ordinary turn")
        start = polls[index]
        ordinary_end = u(turns[index]["end_us"])
        begin, end = u(window["start_us"]), u(window["return_us"])
        index += 1
        segments = []
        if window["deadline_ms"] is not None:
            check(index < len(turns), "missing extra turn")
            segments.append((polls[index], u(turns[index]["end_us"]), "extra_turn", None))
            index += 1
        stop = polls[index]
        check(start <= ordinary_end <= begin <= end <= stop, "ordinary poll clock order")
        for request, call in enumerate(window["wait_requests"], 1):
            for name, a, b in poll_wait_parts(call):
                if b > a:
                    segments.append((a, b, name, request))

        gap = stop - start
        parts = dict.fromkeys(POLL_PHASES, 0)
        excess = []
        clock = start

        def add(next_tick, phase, request=None):
            nonlocal clock
            check(clock <= next_tick <= stop, "overlapping poll phases")
            parts[phase] += next_tick - clock
            low = max(clock, start + limit)
            if low < next_tick:
                row = dict(phase=phase, from_poll_us=low - start, duration_us=next_tick - low,
                           request=request, reason=window["wait_requests"][request - 1]["reason"] if request else None)
                row["poll_progress"] = measure(low, next_tick, include_states=True) if measure else None
                excess.append(row)
            clock = next_tick

        add(ordinary_end, "ordinary_turn")
        add(begin, "to_window")
        for a, b, phase, request in sorted(segments):
            check(begin <= a <= b <= end, "wait or extra turn outside the idle window")
            add(a, "idle_control")
            add(b, phase, request)
        add(end, "idle_control")
        add(stop, "to_next_poll")
        over = max(0, gap - limit)
        check(sum(parts.values()) == gap and sum(r["duration_us"] for r in excess) == over,
              "incomplete ordinary poll accounting")
        records.append(dict(window=number, after_turn=u(window["after_turn"]), gap_us=gap, poll_phases_us=parts,
                            poll_excess_us=over, past_poll_limit=excess))
    check(index == len(turns), "incomplete ordinary poll sequence")
    return records


def poll_summary(observed, metric):
    rows = [r for slot in observed for r in slot["poll_gaps"]]
    measured = C["summary"]([r["gap_us"] for r in rows], metric["limit"])
    exceeded = [s["slot"] for s in observed if any(r["poll_excess_us"] for r in s["poll_gaps"])]
    check(all(metric[k] == v for k, v in measured.items()) and exceeded == metric["exceeded_slots"],
          "poll gaps differ from paired replay")
    parts = dict.fromkeys(POLL_PHASES, 0)
    for row in rows:
        for piece in row["past_poll_limit"]:
            parts[piece["phase"]] += piece["duration_us"]
    check(sum(parts.values()) == sum(r["poll_excess_us"] for r in rows), "wrong poll excess population")
    return dict(**measured, exceeded_slots=exceeded, poll_excess_by_phase_us=parts if rows else None)


def wait_lag(trial, waits, pressure, measure):
    """Replay the pipeline counters and measure only intersections with actual writer waits."""
    if "wait_handoff_schema" not in trial:
        return None
    by_reason = {k: dict(requests=0, late_returns=0, total_lag_us=0, max_lag_us=0,
                         **dict.fromkeys(LAG_PARTS, 0)) for k in CONDITIONS}
    overlap = dict.fromkeys(CONDITIONS, 0)
    intervals = []
    for wi, window in enumerate(trial["idle_windows"], 1):
        for ri, call in enumerate(window["wait_requests"], 1):
            reason = call["reason"]
            due = u(call["deadline_us"])
            lag = max(0, u(call["return_us"]) - due)
            stats = by_reason[reason]
            stats["requests"] += 1
            stats["late_returns"] += int(lag > 0)
            stats["total_lag_us"] += lag
            stats["max_lag_us"] = max(stats["max_lag_us"], lag)
            for name, a, b in lag_spans(call):
                stats[name] += b - a
                if a == b or name == "skipped_lag_us":
                    continue
                for page, start, cursor in waits:
                    low, high = max(start, a), min(u(cursor["resumed_us"]), b)
                    if low >= high:
                        continue
                    row = dict(window=wi, request=ri, reason=reason, lag_part=name, writer_page=page,
                               after_deadline_us=low - due, wait_offset_us=low - start, duration_us=high - low)
                    if "consumer_state_profile" in trial:
                        row["state_observations"] = measure(low, high, include_states=True)["state_observations"]
                    intervals.append(row)
                    overlap[reason] += high - low
    for reason, row in by_reason.items():
        check(sum(row[k] for k in LAG_PARTS) == row["total_lag_us"], "incomplete wait lag partition")
        check(overlap[reason] == pressure[reason + "_late"], "late writer overlap differs from pressure")
    hist = trial["idle_report"]["blocking_waits"]["return_lag_us"]
    check(sum(row["requests"] for row in by_reason.values()) == u(hist["samples"]) and
          max(row["max_lag_us"] for row in by_reason.values()) == u(hist["max_us"]),
          "return lag differs from the pipeline histogram")
    return dict(by_reason=by_reason, late_writer_intervals=intervals)


def late_wake_queues(trial, measure):
    """Follow the diagnostic queue during real waits whose gate opened late."""
    if measure is None or "wait_handoff_schema" not in trial:
        return None
    ticks = list(map(u, trial["diagnostic_admissions"]["inserted_us"]))
    batches = trial["drain_batches"]
    removed = [r for b in batches for r in b["removals"]]
    check(len(ticks) == len(removed) and ticks == sorted(ticks), "invalid admission clock for waits")
    output = []
    for wi, window in enumerate(trial["idle_windows"], 1):
        for ri, call in enumerate(window["wait_requests"], 1):
            if call["wake"] == "expired":
                continue
            start, due, back = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
            wake = gate_wake(call)
            check(wake is not None and start < due and start <= wake <= back, "missing or reversed gate wake")
            if wake <= due:
                continue
            # Notice and due waits precede the optional turn. End waits
            # follow it and must include its removals, even on a clock tie.
            point = window["idle_entry_queue"]
            pops, floor = u(point["pops"]), u(point["depth"])
            if call["reason"] == "end" and window["deadline_ms"] is not None:
                steps = trial["analysis_turns"][u(window["after_turn"])]["decisions"]
                if any(d["selected"] == "pipeline_events" for d in steps):
                    drained = batches[u(point["after_drains"])]["removals"]
                    pops += len(drained)
                    if drained:
                        floor = u(drained[-1]["depth_before_pop"]) - 1
                if steps and steps[-1]["selected"] is None:
                    floor = max(floor, u(steps[-1]["events"]))
            check(0 <= pops <= len(removed) and
                  (not pops or u(removed[pops - 1]["removed_us"]) <= start) and
                  (pops == len(removed) or u(removed[pops]["removed_us"]) >= wake),
                  "consumer removal inside a gate wait")
            # The first following pop bounds the depth even when several
            # insertions and removals share the wake timestamp.
            ceiling = u(removed[pops]["depth_before_pop"]) if pops < len(removed) else 0
            row = late_wake_depth(ticks, pops, floor, ceiling, start, due, wake, call, measure)
            output.append(dict(window=wi, request=ri, reason=call["reason"],
                               after_turn=u(window["after_turn"]), **row))
    return output


def late_wake_depth(ticks, pops, floor, ceiling, start, due, wake, call, measure):
    """No pop separates the entry, deadline and wake. Ties do not establish order."""
    def depth(t):
        lo = max(floor, bisect_left(ticks, t) - pops)
        hi = min(ceiling, bisect_right(ticks, t) - pops)
        check(0 <= floor <= lo <= hi <= ceiling <= 512, "inconsistent queue depth at wake boundary")
        return dict(minimum=lo, maximum=hi)

    check(start < due < wake, "late wake requires an attempted wait")
    entry, deadline, exit_depth = map(depth, (start, due, wake))
    # A crossing at a boundary may be on either side of the reading.
    throttle = 384
    if deadline["minimum"] >= throttle:
        status = "already_throttled"
    elif deadline["maximum"] >= throttle:
        status = "deadline_tie"
    elif exit_depth["minimum"] >= throttle:
        status = "reached_after_deadline"
    elif exit_depth["maximum"] >= throttle:
        status = "wake_tie"
    else:
        status = "below_throttle"
    crossing = (ticks[pops + throttle - 1] if entry["minimum"] < throttle <= exit_depth["maximum"]
                else None)
    hand = call.get("notice_handoff")
    post = hand["first_post"] if hand and hand["observed_at_wake"] else None
    notify = u(post["notify_us"]) if post else None
    check(notify is None or start <= notify <= wake, "notification outside observed wait")
    marks = sorted({start, due, wake, *(t for t in (crossing, notify) if t is not None and start < t < wake)})
    phases = []
    for left, right in zip(marks, marks[1:]):
        work = measure(left, right, include_states=True)
        # Interior observations belong to exactly one phase. Never form
        # a switch delta across a deadline, notification or throttle crossing.
        phases.append(dict(from_deadline_us=left - due, duration_us=right - left,
                           throttled=entry["minimum"] >= throttle or (crossing is not None and crossing <= left),
                           notified=notify is not None and notify <= left,
                           writer_overlaps=work["writer_overlaps"],
                           state_observations=work.get("state_observations")))
    return dict(entry_depth=entry, deadline_depth=deadline, wake_depth=exit_depth,
                throttle_timing=status, throttle_from_deadline_us=None if crossing is None else crossing - due,
                observed_post=post and post["kind"], notify_from_deadline_us=None if notify is None else notify - due,
                gate_lag_us=wake - due, phases=phases)


def wake_queue_summary(observed):
    measured = [s for s in observed if s["late_wake_queues"] is not None]
    if not measured:
        return None
    def overlap(parts):
        return sum(w["overlap_us"] for p in parts for w in p["writer_overlaps"])

    totals = {}
    for reason in CONDITIONS:
        rows = [r for s in measured for r in s["late_wake_queues"] if r["reason"] == reason]
        phases = [p for r in rows for p in r["phases"] if p["from_deadline_us"] >= 0]
        high = [p for p in phases if p["throttled"]]
        durations = sum(p["duration_us"] for p in phases)
        expected = [s["analysis_wait_lag"]["by_reason"][reason] for s in measured]
        check(durations == sum(r["gate_lag_us"] for r in rows) ==
              sum(r["total_lag_us"] - r["skipped_lag_us"] - r["relock_lag_us"] for r in expected),
              "queue intervals differ from late gate time")
        check(overlap(phases) == sum(w["duration_us"] for s in measured
                                     for w in s["analysis_wait_lag"]["late_writer_intervals"]
                                     if w["reason"] == reason and w["lag_part"] != "relock_lag_us"),
              "queue intervals differ from late writer waits")
        totals[reason] = dict(
            late_wakes=len(rows), gate_lag_us=durations, writer_overlap_us=overlap(phases),
            throttled_us=sum(p["duration_us"] for p in high), throttled_writer_us=overlap(high),
            throttle_timing={k: sum(r["throttle_timing"] == k for r in rows) for k in
                             ("already_throttled", "deadline_tie", "reached_after_deadline", "wake_tie", "below_throttle")})
    return dict(measured_runs=len(measured), by_reason=totals,
                unmeasured_slots=[s["slot"] for s in observed if s["late_wake_queues"] is None])


def wait_lag_summary(observed):
    runs = [slot["analysis_wait_lag"] for slot in observed if slot["analysis_wait_lag"] is not None]
    if not runs:
        return None
    totals = {}
    for reason in CONDITIONS:
        rows = [run["by_reason"][reason] for run in runs]
        totals[reason] = {key: (max if key == "max_lag_us" else sum)(r[key] for r in rows) for key in rows[0]}
    intervals = [r for run in runs for r in run["late_writer_intervals"]]
    parts = {}
    for name in LAG_PARTS[1:]:
        rows = [r for r in intervals if r["lag_part"] == name]
        sampled = [r["state_observations"] for r in rows if "state_observations" in r]
        covered = sum(any(x["scheduler_state"] is not None for x in r["interior_state_samples"]) for r in sampled)
        parts[name] = dict(intervals=len(rows), overlap_us=sum(r["duration_us"] for r in rows),
                           intervals_with_profile=len(sampled), intervals_with_state=covered)
    return dict(measured_runs=len(runs), by_reason=totals, late_writer_overlap=parts,
                unmeasured_slots=[s["slot"] for s in observed if s["analysis_wait_lag"] is None])


DRAIN_KINDS = ("ordinary", "extra", "shutdown")


def diagnostic_wait_spans(windows):
    spans = []
    previous = 0
    for window in windows:
        for request, call in enumerate(window["wait_requests"], 1):
            if call["wake"] == "expired":
                continue
            start, due, end = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
            check(previous <= start <= end and start < due, "overlapping or expired diagnostic wait")
            previous = end
            wake = gate_wake(call)
            hand = call.get("notice_handoff", {})
            post = hand.get("first_post")
            detail = dict(after_turn=u(window["after_turn"]), wait_request=request, reason=call["reason"],
                          wake=call["wake"], observed_at_wake=hand.get("observed_at_wake"),
                          first_post_kind=post["kind"] if post else None,
                          post_minus_deadline_us=u(post["posted_us"]) - due if post else None,
                          notify_minus_deadline_us=u(post["notify_us"]) - due if post else None,
                          wake_minus_deadline_us=wake - due if wake is not None else None,
                          return_minus_deadline_us=end - due)
            if wake is None:
                spans.append((start, end, "unknown_wake", detail))
                continue
            check(start <= wake <= end, "wake outside the diagnostic wait")
            cut = min(wake, due)
            spans.extend(((start, cut, "until_deadline", detail), (cut, wake, "late_wake", detail),
                          (wake, end, "relock", detail)))
    return spans


RESIDENCE_PARTS = ("until_deadline", "late_wake", "relock", "unknown_wake", "outside")


def diagnostic_dispatches(trial):
    # Each turn can select events at most once. Some turns never do.
    extras = {u(w["after_turn"]) + 1 for w in trial["idle_windows"] if w["deadline_ms"] is not None}
    return [(n, "extra" if n in extras else "ordinary")
            for n, turn in enumerate(trial["analysis_turns"], 1)
            for d in turn["decisions"] if d["selected"] == "pipeline_events"]


def diagnostic_rows(trial, slot):
    """Match locked insertions to FIFO removals, including work left for shutdown."""
    if "diagnostic_admissions" not in trial:
        return []
    ticks = list(map(u, trial["diagnostic_admissions"]["inserted_us"]))
    check(ticks and ticks == sorted(ticks), "unordered diagnostic admissions")
    spans = diagnostic_wait_spans(trial["idle_windows"])
    ends = [span[1] for span in spans]

    def overlaps(start, stop):
        index = bisect_right(ends, start)
        while index < len(spans) and spans[index][0] < stop:
            left, right, field, detail = spans[index]
            duration = min(stop, right) - max(start, left)
            if duration > 0:
                yield detail, field, duration
            index += 1

    kinds = [kind for _, kind in diagnostic_dispatches(trial)]
    rows = []
    last = 0
    for batch, kind in zip(trial["drain_batches"], [*kinds, "shutdown"], strict=True):
        check(batch["shutdown"] is (kind == "shutdown"), "diagnostic drain outside its turn")
        for event in batch["removals"]:
            i = len(rows)
            stop = u(event["removed_us"])
            check(i < len(ticks) and u(event["pop_number"]) == i + 1 and
                  max(last, ticks[i]) <= stop, "missing, early or reordered diagnostic removal")
            start, last = ticks[i], stop
            # Wait requests are disjoint. Several events can overlap the
            # same request. Each event gets only its own intersection.
            parts = dict.fromkeys(RESIDENCE_PARTS, 0)
            for _, field, duration in overlaps(start, stop):
                parts[field] += duration
            parts["outside"] = stop - start - sum(parts.values())
            check(parts["outside"] >= 0, "diagnostic residence counted twice")
            rows.append(dict(slot=slot, admission_number=i + 1, drain_kind=kind,
                             diagnostic_age_us=stop - start, diagnostic_wait_parts_us=parts))
    check(len(rows) == len(ticks), "unmatched diagnostic admission")
    # A pooled maximum must be a maximum in its own slot and drain
    # class. Retain the actual intersecting requests only for those rows.
    for kind in DRAIN_KINDS:
        peak = max((r for r in rows if r["drain_kind"] == kind), key=lambda r: r["diagnostic_age_us"], default=None)
        if peak is None:
            continue
        start = ticks[peak["admission_number"] - 1]
        requests = {}
        for detail, field, duration in overlaps(start, start + peak["diagnostic_age_us"]):
            key = detail["after_turn"], detail["wait_request"]
            if key not in requests:
                requests[key] = dict(detail, diagnostic_wait_parts_us=dict.fromkeys(RESIDENCE_PARTS[:-1], 0))
            requests[key]["diagnostic_wait_parts_us"][field] += duration
        peak["diagnostic_waits"] = list(requests.values())
    return rows


def residence_summary(rows):
    """Pool raw observations, never per-run percentiles."""
    if not rows:
        return None

    def group(members):
        ages = C["summary"]([r["diagnostic_age_us"] for r in members])
        parts = {k: sum(r["diagnostic_wait_parts_us"][k] for r in members) for k in RESIDENCE_PARTS}
        check(sum(parts.values()) == ages["total"], "incomplete diagnostic wait breakdown")
        return dict(diagnostic_age_us=ages, diagnostic_wait_parts_us=parts,
                    oldest_diagnostic=max(members, key=lambda r: r["diagnostic_age_us"], default=None))

    return dict(all_events=group(rows), **{kind: group([r for r in rows if r["drain_kind"] == kind])
                                          for kind in DRAIN_KINDS})


def survivor_counts(suffix, tick, limit):
    lo, hi = bisect_left(suffix, tick), bisect_right(suffix, tick)
    return dict(survivors_before=lo, survivors_on=hi - lo, survivors_after=len(suffix) - hi,
                first_excess_offset_us=suffix[limit] - tick if limit < len(suffix) else None)


def pop_lock_intervals(row):
    return ANALYSIS["DRAIN"]["pop_lock_spans"](row["pop_lock"], u(row["pop_check_us"]), u(row["removed_us"]))


def pop_lock_window(start, stop, measure):
    result = dict(duration_us=stop - start)
    if measure is not None:
        result.update(measure(start, stop, include_states=True))
    return result


def pop_lock_peaks(trial, measure):
    """First longest observed interval per phase, including shutdown removals."""
    peaks = {}
    for i, batch in enumerate(trial["drain_batches"], 1):
        for row in batch["removals"]:
            for key, (a, b) in pop_lock_intervals(row).items():
                if key not in peaks or b - a > peaks[key][1] - peaks[key][0]:
                    peaks[key] = a, b, i, batch["shutdown"], u(row["pop_number"])
    return {key: dict(drain_number=i, shutdown=shutdown, pop_number=pop, **pop_lock_window(a, b, measure))
            for key, (a, b, i, shutdown, pop) in peaks.items()}


def budget_expiry(batch, due, unlocks, measure=None):
    """Partition elapsed time from expiry through the first denied check."""
    end = u(batch["exit_check_us"])
    last = batch["removals"][-1] if batch["removals"] else None
    lock_spans = None
    if last is None:
        start = u(batch["drain_start_us"])
        marks = [("preparation", u(batch["prepared_us"])), ("to_first_check", end)]
        check(end == u(batch["first_check_us"]), "first decision must deny an empty budget exit")
    else:
        # All earlier records finished before this successful admission.
        start = u(last["pop_check_us"])
        check(start < due, "last pop admitted at or beyond budget")
        if "pop_lock" in last:
            lock_spans = pop_lock_intervals(last)
            marks = [(key, b) for key, (_, b) in lock_spans.items()]
        else:
            marks = [("to_removal", u(last["removed_us"]))]
        if "pop_handoff" in last:
            spans = ANALYSIS["DRAIN"]["entry_spans"](last)
            marks.extend((name, stop) for name, (_, stop) in spans.items())
        else:
            marks.append(("before_record", u(last["record_begin_us"])))
        marks.extend([("record", u(last["record_end_us"])), ("to_exit_check", end)])

    check(start <= due <= end <= u(batch["drain_end_us"]), "budget expiry outside check interval")
    phase = "boundary"
    parts = {}
    for key, stop in marks:
        check(start <= stop, "reversed budget interval")
        if start < due < stop:
            phase = key
        parts[key] = max(0, stop - max(due, start))
        start = stop
    check(sum(parts.values()) == end - due, "elapsed time past the allowance does not partition")
    pop = u(last["pop_number"]) if last else None
    # A subsequent locked insertion proves release before the observer's
    # unlocked timestamp. Only the intersection after expiry is relevant.
    lower = None
    if unlocks is not None and "through_unlock" in parts:
        lower = min(parts["through_unlock"], unlocks.get(pop, 0))
    result = dict(last_pop_number=pop, expiry_phase=phase, budget_overrun_us=end - due,
                  overrun_parts_us=parts, unlocked_overrun_min_us=lower)
    if lock_spans is not None:
        # Include the whole attempt, even when only its tail ran past expiry.
        result["last_pop_lock"] = {key: dict(end_from_expiry_us=b - due, **pop_lock_window(a, b, measure))
                                   for key, (a, b) in lock_spans.items()}
    return result


def diagnostic_budgets(trial, limit, measure, bounds):
    """Keep non-budget exits in the denominator. Shutdown has no finite allowance."""
    if trial["drain_summary"]["schema"] != "kn.diagnostic_drain.v3":
        return None
    calls = diagnostic_dispatches(trial)
    batches = trial["drain_batches"]
    check(len(batches) == len(calls) + 1 and batches[-1]["shutdown"], "missing final drain")
    ticks = None
    if "diagnostic_admissions" in trial:
        ticks = list(map(u, trial["diagnostic_admissions"]["inserted_us"]))
        pops = [u(r["removed_us"]) for b in batches for r in b["removals"]]
        normal = len(pops) - len(batches[-1]["removals"])
        check(len(ticks) == len(pops) and ticks == sorted(ticks) and pops == sorted(pops)
              and normal == u(trial["shutdown_queue"]["writer_joined"]["pops"]), "invalid budget population")
        suffix = ticks[normal:]
    unlocks = None if bounds is None else {
        r["pop_number"]: r["post_unlock_min_us"] for r in bounds["post_unlock_intervals"]}
    rows = []
    for i, (turn, kind) in enumerate(calls, 1):
        batch = batches[i - 1]
        reason, budget = batch["exit_reason"], u(batch["budget_ms"])
        check(not batch["shutdown"] and reason in ("budget", "limit", "empty"), "expected a normal drain")
        expiry = None
        if reason == "budget":
            due = u(batch["drain_start_us"]) + budget * 1000
            expiry = budget_expiry(batch, due, unlocks, measure)
            expiry["queue_at_expiry"] = None
            if ticks is not None:
                # A pop allowed before the deadline can occur on or after
                # it. Count actual removals and keep equal ticks separate.
                a, b = bisect_left(ticks, due), bisect_left(pops, due)
                depth = a - b
                check(0 <= depth <= 512, "impossible depth before budget expiry")
                expiry["queue_at_expiry"] = dict(
                    depth_before_tick=depth, insertions_on_tick=bisect_right(ticks, due) - a,
                    removals_on_tick=bisect_right(pops, due) - b, **survivor_counts(suffix, due, limit))
            if measure is not None:
                expiry["overrun_progress"] = measure(due, u(batch["exit_check_us"]), include_states=True)
        rows.append(dict(drain_number=i, turn_number=turn, drain_kind=kind, budget_ms=budget,
                         pops=len(batch["removals"]), exit_reason=reason, budget_expiry=expiry))
    return rows


def budget_summary(observed):
    def group(kind):
        calls = [r for s in observed for r in s["diagnostic_budgets"] or [] if r["drain_kind"] == kind]
        exits = [r["budget_expiry"] for r in calls if r["budget_expiry"] is not None]
        phases, parts = {}, {}
        for row in exits:
            phase = row["expiry_phase"]
            phases[phase] = phases.get(phase, 0) + 1
            for key, delay in row["overrun_parts_us"].items():
                parts[key] = parts.get(key, 0) + delay
        return dict(drains=len(calls), budget_exits=len(exits), expiry_phases=phases,
                    budget_overrun_us=C["summary"]([r["budget_overrun_us"] for r in exits]),
                    overrun_parts_us=parts, unlocked_overrun_min_us=C["summary"]([
                        r["unlocked_overrun_min_us"] for r in exits if r["unlocked_overrun_min_us"] is not None]),
                    depth_before_tick=C["summary"]([r["queue_at_expiry"]["depth_before_tick"]
                                                    for r in exits if r["queue_at_expiry"] is not None]))

    return dict(ordinary=group("ordinary"), extra=group("extra"),
                unmeasured_budget_slots=[s["slot"] for s in observed if s["diagnostic_budgets"] is None])


def shutdown_boundaries(trial, origin, limit):
    """Count final survivors at each reading, even when wake precedes the deadline."""
    timing = origin["refill_timing"]
    interval = timing and timing["final_interval"]
    if interval is None:
        return None
    call = trial["idle_windows"][-1]["wait_requests"][interval["wait_request"] - 1]
    joined = trial["shutdown_queue"]["writer_joined"]
    suffix = list(map(u, trial["diagnostic_admissions"]["inserted_us"][u(joined["pops"]):]))
    check(len(suffix) == u(joined["depth"]), "incomplete shutdown suffix")

    def at(tick):
        return None if tick is None else survivor_counts(suffix, tick, limit)

    deadline = at(u(call["deadline_us"]))
    excess = origin["shutdown_excess"]
    check(deadline["first_excess_offset_us"] == (excess and excess["admitted_minus_deadline_us"]),
          "surviving admission differs from the final deadline comparison")
    return dict(wait_request=interval["wait_request"], reason=call["reason"], deadline=deadline,
                wake=at(gate_wake(call)), returned=at(u(call["return_us"])))


def writer_limit_shutdown(trial, waits, crossing, limit):
    """Intersect admissions at the cumulative wait limit with the final FIFO suffix."""
    if crossing is None:
        return None
    (page, start, cursor), = (w for w in waits if w[0] == crossing["writer_page"])
    tick = start + crossing["wait_offset_us"]
    end = u(cursor["resumed_us"])
    before, after = (u(cursor[k]) for k in ("wait_pops", "resume_pops"))
    entry = before + u(cursor["wait_depth"])
    resumed = after + u(cursor["resume_depth"])
    joined = trial["shutdown_queue"]["writer_joined"]
    removed, depth = u(joined["pops"]), u(joined["depth"])
    total = removed + depth
    batches = trial["drain_batches"]
    pops = [p for b in batches[:-1] for p in b["removals"]]
    check(start <= tick < end <= u(joined["at_us"]) and before < after <= removed == len(pops)
          and entry <= resumed <= total and batches[-1]["shutdown"] and len(batches[-1]["removals"]) == depth,
          "writer limit outside the joined queue history")

    # A locked count of removals plus the current depth fixes the
    # admission prefix. At offset zero the wait entry is that observation.
    low, high = entry, entry if tick == start else resumed
    for i in range(before, after):
        p = pops[i]
        count = i + u(p["depth_before_pop"])
        stop = u(p["removed_us"])
        acquired = u(p["pop_lock"]["lock_acquired_us"]) if "pop_lock" in p else stop
        check(start <= acquired <= stop <= end and entry <= count <= resumed, "pop outside writer wait")
        # The prefix cannot change while the consumer holds the queue lock.
        if acquired < tick:
            low = max(low, count)
        if stop > tick:
            high = min(high, count)

    times = trial.get("diagnostic_admissions")
    first = excess = None
    if times is not None:
        ticks = list(map(u, times["inserted_us"]))
        check(len(ticks) == total and ticks == sorted(ticks), "invalid shutdown admission sequence")
        low = max(low, bisect_left(ticks, tick))
        high = min(high, bisect_right(ticks, tick))
        if depth:
            first = ticks[removed] - end
        if depth > limit:
            excess = ticks[removed + limit] - tick
    check(low <= high, "locked counts contradict the admission clocks")

    # Only ordinals greater than 'removed' survived until shutdown.
    # Events admitted after resume are a subset of those after the limit.
    queued = max(0, low - removed)
    later = total - max(removed, high)
    return dict(writer_page=page, wait_offset_us=tick - start, limit_to_resume_us=end - tick,
                admissions_at_limit=dict(minimum=low, maximum=high), timed=times is not None,
                survivors_at_limit=queued, survivors_unordered=depth - queued - later,
                survivors_after_limit=later, survivors_after_resume=total - max(removed, resumed),
                normal_pops_after_resume=removed - after, first_survivor_minus_resume_us=first,
                first_excess_minus_limit_us=excess)


def writer_limit_summary(observed):
    groups = dict(neither=[], wait_only=[], shutdown_only=[], both=[])
    rows, unclocked = [], []
    for slot in observed:
        row = slot["writer_limit_shutdown"]
        shutdown = "shutdown_pops" in slot["exceeded"]
        check((row is not None) == ("run_wait_us" in slot["exceeded"]), "writer limit population mismatch")
        if row is None:
            key = "shutdown_only" if shutdown else "neither"
        else:
            key = "both" if shutdown else "wait_only"
            rows.append(row)
            if not row["timed"]:
                unclocked.append(slot["slot"])
        groups[key].append(slot["slot"])
    fields = ("survivors_at_limit", "survivors_unordered", "survivors_after_limit", "survivors_after_resume")
    return dict(writer_limit_groups=groups, unclocked_crossing_slots=unclocked,
                survivor_totals={k: sum(r[k] for r in rows) for k in fields} if rows else None)


def shutdown_boundary_summary(observed):
    """Keep every observed breach, including those with no comparable request or wake."""
    result = {}
    for used, name in ((False, "without_extra"), (True, "after_extra")):
        origins = [s["shutdown_origin"] for s in observed if s["shutdown_origin"]["final_extra_turn"] == used
                   and "shutdown_pops" in s["exceeded"]]
        group = dict(breaches=len(origins))
        for point in ("deadline", "wake", "returned"):
            counts = dict(before=0, on=0, after=0, unknown=0)
            for origin in origins:
                boundary = origin["shutdown_boundaries"]
                row = boundary and boundary[point]
                offset = row and row["first_excess_offset_us"]
                key = "unknown" if offset is None else "before" if offset < 0 else "after" if offset > 0 else "on"
                counts[key] += 1
            group[point] = counts
        result[name] = group
    return result


def crossing_totals(windows):
    crossings = [r["turn_occupancy"]["shutdown_crossing"] for r in windows]
    return dict(phases={k: sum(c["crossing_phase"] == k for c in crossings) for k in CROSSING_PHASES},
                **{k: sum(c[k] for c in crossings) for k in
                   ("remaining_us", "above_before_deadline_us", "above_after_deadline_us")})


def post_turn(trial, waits, timing, totals, shutdown_limit):
    ticks = list(map(u, trial["diagnostic_admissions"]["inserted_us"])) if timing is not None else None
    windows = list(post_turn_windows(trial, timing, ticks))
    removals = [r for batch in trial["drain_batches"] for r in batch["removals"]]
    if ticks is not None:
        for bounds, pops, row in windows:
            occupancy = row["turn_occupancy"]
            occupancy["shutdown_crossing"] = shutdown_crossing(ticks, removals, pops, occupancy, bounds, shutdown_limit)
    matched, unmatched = post_turn_delays(windows, waits, removals, totals)
    rows = [row for _, _, row in windows]
    parts = (*POST_TURN_PARTS, "before_windows_us", "between_windows_us", "exit_to_first_pop_us")
    sums = dict(end_windows=len(rows), waiting_windows=sum(r["writer_page"] is not None for r in rows),
                matched_pages=len(matched), unmatched_first_pop_us=unmatched,
                **{key: sum(r[key] for r in matched) for key in parts})
    check(timing is None or len(rows) == timing["measured_turns"], "missing measured end wait")
    return dict(post_turn_totals=sums, post_turn_windows=rows, post_turn_waits=matched,
                shutdown_crossings=crossing_totals(rows) if timing is not None else None,
                occupancy_totals=occupancy_totals(rows) if timing is not None else None)


def post_turn_summary(runs):
    if not runs:
        return None
    values = [r["post_turn_totals"] for r in runs]
    timed = [r for r in runs if r["occupancy_totals"] is not None]
    windows = [row for r in timed for row in r["post_turn_windows"]]
    return dict(post_turn_totals={k: sum(row[k] for row in values) for k in values[0]}, timed_runs=len(timed),
                shutdown_crossings=crossing_totals(windows) if timed else None,
                occupancy_totals=occupancy_totals(windows) if timed else None)


def dispatch_readings(trial, cycles, states):
    return ANALYSIS["dispatch_readings"](trial, cycles, states, check)


def join_dispatch(observations, readings, low, high):
    """Pair only consecutive successes. Keep boundary and failure reasons visible."""
    previous = None
    pairs = []
    for sample in observations["interior_state_samples"]:
        number = sample["sample"]
        if not readings:
            sample["counter_status"] = "disabled"
            continue
        a, b, value, error = readings[number - 1]
        check(low < a and a <= b, "dispatch read precedes state query")
        if b >= high:
            sample["counter_status"] = "boundary"
            previous = None
            continue
        sample.update(counter_status="failed" if error else "observed",
                      dispatch_start_offset_us=a - low, dispatch_end_offset_us=b - low,
                      dispatch_win32=error, context_switches=value)
        if error or sample["scheduler_state"] is None:
            previous = None
            continue
        if previous is not None and previous["sample"] + 1 == number:
            pairs.append(dict(first_sample=number - 1, switch_delta=value - previous["context_switches"],
                              dispatch_bracket_us=b - low - previous["dispatch_start_offset_us"]))
        previous = sample
    observations["adjacent_dispatch_pairs"] = pairs


def shutdown_dispatch(trial, origin, measure):
    """Use the same request as the shutdown comparison, even if it woke early."""
    boundary = origin["shutdown_boundaries"]
    if boundary is None:
        return None
    index = boundary["wait_request"]
    call = trial["idle_windows"][-1]["wait_requests"][index - 1]
    wake = gate_wake(call)
    if wake is None:
        return None
    hand = call.get("notice_handoff")
    post = hand["first_post"] if hand and hand["observed_at_wake"] else None
    low = u(post["notify_us"] if post else call["entry_us"])
    deadline = u(call["deadline_us"])
    check(u(call["entry_us"]) <= low <= wake <= u(call["return_us"]), "misordered shutdown wait")
    excess = origin["shutdown_excess"]
    delta = excess and excess["admitted_minus_deadline_us"]
    if delta is not None:
        check(delta == boundary["deadline"]["first_excess_offset_us"], "inconsistent shutdown crossing")
    return dict(wait_request=index, reason=call["reason"], observed_post=post and post["kind"],
                from_deadline_us=low - deadline, wake_minus_deadline_us=wake - deadline,
                first_excess_from_start_us=None if delta is None else deadline + delta - low,
                **measure(low, wake, include_states=True))


def dispatch_totals(trial):
    if "consumer_dispatch_profile" not in trial:
        return None
    rows = trial["consumer_dispatch_profile"]["dispatch_readings"]
    return dict(enable_win32=u(trial["last_record_dispatch"]["enable_win32"]), dispatch_attempts=len(rows),
                failed_dispatch_reads=sum(row["context_switches"] is None for row in rows))


def dispatch_coverage(observed):
    """Missing profiles, single observations and zero deltas mean different things."""
    def totals(intervals):
        samples = [r.get("state_observations", {}) for r in intervals]
        pairs = [r.get("adjacent_dispatch_pairs", []) for r in samples]
        return dict(intervals=len(intervals),
                    with_dispatch_profile=sum("adjacent_dispatch_pairs" in r for r in samples),
                    with_dispatch_pair=sum(bool(p) for p in pairs),
                    with_switch_increase=sum(any(x["switch_delta"] for x in p) for p in pairs),
                    unchanged_dispatch_pairs=sum(x["switch_delta"] == 0 for p in pairs for x in p),
                    increasing_dispatch_pairs=sum(x["switch_delta"] > 0 for p in pairs for x in p))

    shutdown = [s for s in observed if "shutdown_pops" in s["exceeded"]]
    late = [r for s in observed if s["analysis_wait_lag"] for r in s["analysis_wait_lag"]["late_writer_intervals"]]
    fills = [notice["fill_to_wake"] for s in observed for f in s.get("fill_observations", [])
             if (notice := f["fill_notification"]) and notice["fill_to_wake"] is not None]
    profiles = [s["dispatch_totals"] for s in observed if s["dispatch_totals"] is not None]
    missing = [s["slot"] for s in shutdown if s["shutdown_dispatch"] is None]
    return dict(profiled_dispatch_runs=len(profiles), disabled_dispatch_runs=sum(bool(p["enable_win32"]) for p in profiles),
                dispatch_attempts=sum(p["dispatch_attempts"] for p in profiles),
                failed_dispatch_reads=sum(p["failed_dispatch_reads"] for p in profiles),
                shutdown_over_limit=len(shutdown), missing_shutdown_waits=missing,
                shutdown_waits=totals([s["shutdown_dispatch"] for s in shutdown if s["shutdown_dispatch"] is not None]),
                fill_wake_intervals=totals(fills), late_writer_intersections=totals(late))


def observer_phases(cycles, starts, states, dispatch, low, high):
    """Intersect a consumer interval with its observer's ordered query brackets."""
    check(low <= high, "reversed observer interval")
    if not cycles:
        return dict(no_attempts=high - low)
    parts = dict.fromkeys(("before_first", "cycle_query", "cycle_to_state", "state_query",
                           "between_attempts", "after_last"), 0)
    if dispatch:
        parts.update(state_to_dispatch=0, dispatch_query=0)
    # Each next cycle starts after the previous observation. The only
    # earlier attempt that can intersect low is the one just before it.
    first = max(0, bisect_right(starts, low) - 1)
    stop = bisect_left(starts, high, lo=first)

    def overlap(a, b):
        return max(0, min(high, b) - max(low, a))

    parts["before_first"] = overlap(low, starts[0])
    for i in range(first, stop):
        a, b, _ = cycles[i]
        c, d, _ = states[i]
        parts["cycle_query"] += overlap(a, b)
        parts["cycle_to_state"] += overlap(b, c)
        parts["state_query"] += overlap(c, d)
        if dispatch:
            e, f, _, _ = dispatch[i]
            parts["state_to_dispatch"] += overlap(d, e)
            parts["dispatch_query"] += overlap(e, f)
            d = f
        if i + 1 < len(starts):
            parts["between_attempts"] += overlap(d, starts[i + 1])
        else:
            parts["after_last"] = overlap(d, high)
    check(sum(parts.values()) == high - low, "incomplete observer phase partition")
    return parts


def observer_detail(timings, starts, phases, low, high):
    """Refine three existing phase totals without adding them twice."""
    detail = dict.fromkeys(ANALYSIS["OBSERVER_PARTS"], 0)
    first = max(0, bisect_right(starts, low) - 1)
    for i in range(first, bisect_left(starts, high, lo=first)):
        for name, a, b in timings[i]:
            detail[name] += max(0, min(high, b) - max(low, a))
    check(sum(detail.values()) == sum(phases.get(k, 0) for k in ("state_query", "between_attempts", "after_last")),
          "observer timing differs from the query and gap totals")
    return detail


def interval_progress(trial, waits, writer_start):
    """Join producer and optional sampler work strictly inside consumer gaps."""
    stamps = list(map(u, trial["diagnostic_admissions"]["inserted_us"]))
    # FIFO identifies every worker traversal even on a shared tick.
    sequences = [u(r["record_cost"]["event_sequence"]) for b in trial["drain_batches"] for r in b["removals"]]
    check(len(sequences) == len(stamps), "one removal per admission")
    workers = ANALYSIS["traversal_positions"](trial, sequences)
    samples = None
    states = None
    if "consumer_cycle_profile" in trial:
        finish = u(trial["shutdown_queue"]["after_drain"]["at_us"])
        samples = ANALYSIS["cycle_readings"](ANALYSIS["SCHED"]["Oracle"](), trial["consumer_cycle_profile"],
                                             writer_start, finish)
        starts = [a for a, _, _ in samples]
        if "consumer_state_profile" in trial:
            states = ANALYSIS["state_readings"](ANALYSIS["SCHED"]["Oracle"](), trial["consumer_state_profile"],
                                                samples, u(trial["consumer_cycle_profile"]["end_us"]))
            state_starts = [a for a, _, _ in states]
    dispatch = dispatch_readings(trial, samples, states)
    timing = ANALYSIS["observer_timing"](trial, samples, states, dispatch, check)

    def insertions(low, high):
        first = bisect_right(stamps, low)
        end = bisect_left(stamps, high, lo=first)
        count = sum(first <= worker < end for worker in workers)
        result = dict(writer_insertions=end - first - count, traversal_inserted=bool(count))
        if len(workers) > 1:
            result["traversal_insertions"] = count
        return result

    def cycle_evidence(low, high):
        if samples is None:
            return None
        result = ANALYSIS["cycle_interval"](samples, starts, low, high)
        first = bisect_right(starts, low)
        pairs = []
        for i in range(first + 1, first + result["interior_samples"]):
            _, end, previous = samples[i - 1]
            start, _, current = samples[i]
            if previous is None or current is None:
                continue
            # Even with equal readings, do not count an insertion that
            # could have happened inside either query or on its boundary.
            pairs.append(dict(first_sample=i, added_cycles=current - previous,
                              between_reads_us=start - end, **insertions(end, start)))
        check(len(pairs) == result["unchanged_pairs"] + len(result["cycle_increases"]),
              "different adjacent cycle populations")
        return dict(**result, between_cycle_reads=pairs)

    def measure(low, high, *, include_states=False):
        check(low <= high, "consumer interval reversed")
        overlaps = []
        for page, wait, cursor in waits:
            left, right = max(low, wait), min(high, u(cursor["resumed_us"]))
            if left < right:
                overlaps.append(dict(writer_page=page, overlap_us=right - left))
        check(sum(r["overlap_us"] for r in overlaps) <= high - low, "overlapping writer waits")
        result = dict(duration_us=high - low, **insertions(low, high), writer_overlaps=overlaps,
                      cycle_interval=cycle_evidence(low, high))
        if include_states and states is not None:
            observations = ANALYSIS["state_interval"](states, state_starts, low, high, None)
            for row in observations["interior_state_samples"]:
                del row["relative_to_notify"]  # The caller supplies the phase being measured.
            if dispatch is not None:
                join_dispatch(observations, dispatch, low, high)
            observations["observer_phases_us"] = observer_phases(samples, starts, states, dispatch, low, high)
            if timing is not None:
                observations["observer_detail_us"] = observer_detail(
                    timing, starts, observations["observer_phases_us"], low, high)
            result["state_observations"] = observations
        return result
    return measure


FILL_STEPS = ("insertion", "post", "notify", "wake", "return", "seen")
FILL_PHASES = ("other", "relock_only", "deadline_tick", *FILL_STEPS, "before_deadline")


def fill_observations(trial, measure):
    """Match the first armed publication, independently of the predicate at return."""
    rows = []
    for wi, window in enumerate(trial["idle_windows"], 1):
        fill = window["queue_fill"]
        if fill is None:
            continue
        service = ("fill" if window["backlog_turn_ms"] is not None else
                   "notice" if window["deadline_ms"] is not None else "none")
        pops = u(fill["pops"])
        inserted, posted, seen = (u(fill[k]) for k in ("inserted_us", "posted_us", "seen_us"))
        profile = trial["diagnostic_admissions"]
        threshold = ANALYSIS["fill_depth"](trial)
        index = pops + threshold - 1
        check(u(profile["inserted_us"][index]) == inserted and u(profile["depth_before"][index]) == threshold - 1,
              "fill at the locked crossing after the last pop")
        notice, phase = None, "other"
        for ri, call in enumerate(window["wait_requests"], 1):
            hand = call.get("notice_handoff")
            post = hand and hand["first_post"]
            if not post or post["kind"] != "fill":
                continue
            # A fill is latched once per pop generation. It can be the
            # first post even if a writer wins the final predicate.
            check(notice is None and call["reason"] == "notice" and u(post["posted_us"]) == posted,
                  "one first fill publication per window")
            deadline, back = u(call["deadline_us"]), u(call["return_us"])
            notify, wake = u(post["notify_us"]), u(hand["wake_us"])
            observed = hand["observed_at_wake"]
            check(u(call["entry_us"]) <= posted <= notify <= back <= seen and
                  (notify <= wake <= back if observed else deadline <= wake <= notify),
                  "fill publication during wait or state relock")
            # Only an observed post gives an ordered notify -> wake
            # interval. Use this request's steady deadline, never the
            # scheduler ticks used to accept or reject the extra turn.
            timeline = (inserted, posted, notify, wake, back, seen)
            if not observed:
                phase = "relock_only"
            elif deadline in timeline:
                phase = "deadline_tick"
            else:
                phase = next((key for key, tick in zip(FILL_STEPS, timeline, strict=True)
                              if tick > deadline), "before_deadline")
            notice = dict(request=ri, wake=call["wake"], observed_at_wake=observed,
                          insertion_minus_deadline_us=inserted - deadline, post_minus_deadline_us=posted - deadline,
                          notify_minus_deadline_us=notify - deadline, wake_minus_deadline_us=wake - deadline,
                          return_minus_deadline_us=back - deadline, seen_minus_deadline_us=seen - deadline,
                          fill_to_wake=measure(notify, wake) if observed else None)
        rows.append(dict(window=wi, after_turn=u(window["after_turn"]), admission_number=pops + threshold,
                         service=service, fill_deadline_phase=phase, fill_notification=notice))
    return rows


def progress_summary(slots):
    """Keep unsupported receipts and intervals without adjacent cycle reads visible."""
    fills = [r for s in slots for r in s.get("fill_observations", [])]
    notices = [r["fill_notification"] for r in fills if r["fill_notification"] is not None]
    unlocked = [r["post_unlock_progress"] for s in slots
                for r in s.get("unlock_bounds", {}).get("post_unlock_intervals", [])]

    def summarize_intervals(intervals):
        measured = [i["cycle_interval"] for i in intervals if i["cycle_interval"] is not None]
        equal = [p for c in measured for p in c["between_cycle_reads"] if p["added_cycles"] == 0]
        return dict(intervals=len(intervals), duration_us=sum(i["duration_us"] for i in intervals),
                    writer_insertions=sum(i["writer_insertions"] for i in intervals),
                    traversal_insertions=sum(i.get("traversal_insertions", i["traversal_inserted"]) for i in intervals),
                    writer_overlap_us=sum(w["overlap_us"] for i in intervals for w in i["writer_overlaps"]),
                    equal_cycle_pairs=len(equal),
                    writer_insertions_between_equal_reads=sum(p["writer_insertions"] for p in equal),
                    no_sampler=len(intervals) - len(measured),
                    **{key: sum(c["observation"] == key for c in measured)
                       for key in ("increase", "unchanged", "unmeasured")})

    def counts(rows):
        return {key: sum(row["fill_deadline_phase"] == key for row in rows) for key in FILL_PHASES}

    unused = [r for r in fills if r["service"] == "none"]
    return dict(fill_runs=sum("fill_observations" in s for s in slots),
                unlock_runs=sum("unlock_bounds" in s for s in slots),
                observed_fills=len(fills), fills_without_turn=len(unused),
                fill_deadline_counts=counts(fills), unused_fill_deadlines=counts(unused),
                first_fill_posts=len(notices), fills_during_relock=sum(not n["observed_at_wake"] for n in notices),
                fill_to_wake=summarize_intervals([n["fill_to_wake"] for n in notices if n["observed_at_wake"]]),
                post_unlock_progress=summarize_intervals(unlocked))


def unlock_bounds(trial, measure=None):
    """A subsequent insertion under the same mutex proves the pop lock was released."""
    profile = trial["diagnostic_admissions"]
    rows = [r for batch in trial["drain_batches"] for r in batch["removals"]]
    ticks = list(map(u, profile["inserted_us"]))
    depths = list(map(u, profile["depth_before"]))
    check(len(rows) == len(ticks) == len(depths), "unlock bound requires all admissions")
    # Exactly i removals preceded pop i+1. Adding the observed depth
    # gives the count already admitted, even if producer clocks tie.
    admitted = [i + u(row["depth_before_pop"]) for i, row in enumerate(rows)]
    total = intervening = positive = lower = 0
    largest = None
    intervals = []
    for i, row in enumerate(rows):
        start, end = u(row["removed_us"]), u(row["pop_handoff"]["unlocked_us"])
        total += C["uint"](end - start)
        first = admitted[i]
        following = admitted[i + 1] if i + 1 < len(rows) else len(ticks)
        check(i < first <= following <= len(ticks), "inconsistent locked admission counts")
        if first == following:
            continue
        intervening += 1
        stamp = ticks[first]
        check(depths[first] == first - i - 1 and stamp >= start, "first admission after removal")
        if stamp >= end:
            continue
        bound = end - stamp
        lower += bound
        positive += 1
        witness = dict(pop_number=i + 1, admission_number=first + 1, through_unlock_us=end - start,
                       to_insertion_us=stamp - start, post_unlock_min_us=bound)
        if largest is None or bound > largest["post_unlock_min_us"]:
            largest = witness
        if measure is not None:
            intervals.append(dict(**witness, post_unlock_progress=measure(stamp, end)))
    result = dict(removals=len(rows), through_unlock_us=total, pops_with_insertion=intervening,
                  positive_bounds=positive, post_unlock_min_us=lower, largest_bound=largest)
    if measure is not None:
        result["post_unlock_intervals"] = intervals
    return result


def writer_arrival_sources(trial, rows):
    """Label the no-loss FIFO already validated by diagnostic_arrivals."""
    jobs = trial["jobs"]
    manifests = set()
    sweeps = iter(trial["sweeps"])
    labels = {PAGE: "page", IMAGE: "image", BUNDLE: "bundle"}
    page = 0
    sources = []
    for index, job in enumerate(jobs):
        family = job.get("family", PAGE)
        if family == IMAGE:
            sweep = next(sweeps, None)
            check(sweep is not None and sweep["trigger_read_set_id"] == job["id"], "manifest without image")
            other = sweep["interleaved_family"]
            after = index + int(other is not None)
            check(after < len(jobs) and after not in manifests and
                  (other is None or jobs[after].get("family", PAGE) == other), "invalid manifest position")
            manifests.add(after)
        page += family == PAGE
        for kind in ("result", "receipt"):
            sources.append((labels[family] + "_" + kind, page if family == PAGE else None))
        if index in manifests:
            sources.append(("manifest", None))
    # Traversals can occur between a writer result and its receipt.
    positions = ANALYSIS["traversal_positions"](trial, [u(row["record_cost"]["event_sequence"]) for row in rows])
    check(len(rows) == len(sources) + len(positions) and next(sweeps, None) is None,
          "incomplete diagnostic producer order")
    for position in sorted(positions):
        sources.insert(position, ("traversal", None))
    return sources


def pop_arrivals(row, ticks, sources, low, high):
    """Classify insertions since the previous pop, including time before the writer waited."""
    spans = pop_lock_intervals(row)
    decision, request = spans["check_to_lock"]
    acquired = spans["lock_acquisition"][1]
    groups = {k: Counter() for k in ("before_check", "between_check_request", "between_request_acquired",
                                    "on_boundary_tick")}
    for i in range(low, high):
        tick = ticks[i]
        check(tick <= acquired, "insertion after the lock was acquired")
        if tick in (decision, request, acquired):
            field = "on_boundary_tick"
        elif tick < decision:
            field = "before_check"
        elif tick < request:
            field = "between_check_request"
        else:
            field = "between_request_acquired"
        groups[field][sources[i][0]] += 1
    return dict(check_to_request_us=request - decision, request_to_acquired_us=acquired - request,
                **{k: dict(v) for k, v in groups.items()})


def writer_queue_arrivals(trial, waits):
    """Recover each standing upward crossing and the first pop after the writer blocked."""
    if "diagnostic_admissions" not in trial:
        return None
    if not waits:
        return []
    profile = trial["diagnostic_admissions"]
    ticks = list(map(u, profile["inserted_us"]))
    depths = list(map(u, profile["depth_before"]))
    threshold = ANALYSIS["DRAIN"]["THRESHOLD"]
    batches = trial["drain_batches"]
    drains = [i for i, batch in enumerate(batches, 1) for _ in batch["removals"]]
    rows = [p for batch in batches for p in batch["removals"]]
    check(len(rows) == len(depths) == len(ticks), "one admission per removal")
    sources = writer_arrival_sources(trial, rows)
    page_results = {page: i for i, (kind, page) in enumerate(sources) if kind == "page_result"}
    upward = [i for i, depth in enumerate(depths) if depth == threshold - 1]
    locked = trial.get("pop_handoff_schema") == ANALYSIS["DRAIN"]["LOCK_SCHEMA"]

    def arrival(i, start):
        kind, page = sources[i]
        return dict(admission_number=i + 1, source=kind, writer_page=page, depth_before=depths[i],
                    before_wait_us=C["uint"](start - ticks[i]))

    result = []
    for page, start, cursor in waits:
        before, after, relief = (u(cursor[k]) for k in ("wait_pops", "resume_pops", "relief_pop"))
        check(before < relief <= after <= len(rows), "missing first pop or relief")
        first = rows[before]
        batch = batches[drains[before] - 1]
        depth = u(cursor["wait_depth"])
        # Locked snapshots fix the admitted prefix even across ties.
        previous = before - 1 + u(rows[before - 1]["depth_before_pop"]) if before else 0
        entry = before + depth
        at_pop = before + u(first["depth_before_pop"])
        resumed = after + u(cursor["resume_depth"])
        check(depth >= threshold and previous <= entry <= at_pop <= resumed <= page_results[page] and
              all(kind == "traversal" for kind, _ in sources[entry:page_results[page]]),
              "only the traversal can insert ahead of a blocked writer")
        rank = bisect_left(upward, entry)
        check(rank > 0, "missing writer threshold admission")
        crossing = upward[rank - 1]
        check(crossing - depths[crossing] <= before, "threshold admission follows the writer observation")
        first_tick = u(first["removed_us"])
        due = u(batch["drain_start_us"]) + 1000 * u(batch["budget_ms"])
        # The paired drain reader checks the exit reason separately. At the
        # count limit there is no further budget check, even after a late pop.
        check(not batch["shutdown"] and u(first["pop_check_us"]) < due, "invalid first removal budget")
        result.append(dict(writer_page=page, wait_depth=depth, threshold_admission=arrival(crossing, start),
                           last_admission=arrival(entry - 1, start),
                           wait_admissions=dict(Counter(kind for kind, _ in sources[entry:resumed])),
                           first_pop_number=before + 1, first_pop_depth=at_pop - before,
                           first_drain_number=drains[before], first_drain_exit=batch["exit_reason"],
                           first_pop_at_or_after_budget=first_tick >= due,
                           pop_arrivals=pop_arrivals(first, ticks, sources, previous, at_pop) if locked else None,
                           relief_pop=relief, relief_drain_number=drains[relief - 1],
                           first_to_last_relief_us=C["uint"](u(cursor["relief_us"]) - first_tick)))
    return result


def arrival_summary(observed):
    measured = [s for s in observed if s["writer_queue_arrivals"] is not None]
    if not measured:
        return None
    rows = [r for s in measured for r in s["writer_queue_arrivals"]]
    later = [r for r in rows if r["first_drain_number"] != r["relief_drain_number"]]
    return dict(measured_runs=len(measured), waits=len(rows),
                unmeasured_slots=[s["slot"] for s in observed if s["writer_queue_arrivals"] is None],
                threshold_sources=dict(Counter(r["threshold_admission"]["source"] for r in rows)),
                waits_with_insertions=sum(bool(r["wait_admissions"]) for r in rows),
                lock_timed_waits=sum(r["pop_arrivals"] is not None for r in rows),
                first_pops_at_or_after_budget=sum(r["first_pop_at_or_after_budget"] for r in rows),
                later_drain_waits=len(later),
                later_drain_gap_us=sum(r["first_to_last_relief_us"] for r in later))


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


IMAGE_INTERVALS = ("prior_bundle_us", "wait_for_admission_us", "admit_to_metadata_us", "metadata_to_pickup_us",
                   "pickup_to_request_us", "request_to_ready_us", "ready_to_first_read_us")
PREVIOUS_WORK = ("poll", "admit", "live", "ti", "events", "image", "bundle", "notice_before", "notice_late",
                 "due_before", "due_late", "end_before", "end_late_wake", "end_relock", "unassigned")


def consumer_work(trial, actions):
    """Merge disjoint consumer spans. Never attribute the writer's asynchronous jobs to this thread."""
    spans = [(a, b, task) for task, a, b in actions]
    for window in trial["idle_windows"]:
        for call in window["wait_requests"]:
            if call["wake"] == "expired":
                continue
            reason = call["reason"]
            entry, due, end = (u(call[k]) for k in ("entry_us", "deadline_us", "return_us"))
            check(reason in CONDITIONS and entry < due and entry <= end, "invalid condition interval")
            spans.append((entry, min(end, due), reason + "_before"))
            if reason == "end":
                wake = u(call["end_wake_us"])
                check(due <= wake <= end, "stop-only wake outside the wait")
                spans.extend(((due, wake, "end_late_wake"), (wake, end, "end_relock")))
            elif due < end:
                spans.append((due, end, reason + "_late"))
    occupied = sorted((a, b, k) for a, b, k in spans if a != b)
    previous = 0
    for a, b, _ in occupied:
        check(previous <= a < b, "overlapping consumer work")
        previous = b
    return occupied


def earlier_work(spans, begin, end, stages=PREVIOUS_WORK):
    parts = dict.fromkeys(stages, 0)
    for a, b, key in spans:
        overlap = min(end, b) - max(begin, a)
        if overlap > 0:
            check(key in stages and key != "unassigned", "unexpected consumer work")
            parts[key] += overlap
    parts["unassigned"] = C["uint"](end - begin - sum(parts.values()))
    return parts


# The pop that drops depth below 384 counts as the first. Use ordinals,
# not just timestamps, to tell whether the writer had resumed by pop 32.
WRITER_POP_LIMIT = 32


def record_steps(row):
    """Use the reached stages in execution order, independent of JSON member order."""
    record = ANALYSIS["GAP"]["RECORD"]
    cost = row["record_cost"]
    ends = cost["record_stage_ends_us"]
    for key in record["PUBLISHED" if "ring_prepare" in ends else "STAGES"]:
        if key not in ends:
            continue
        if key == "prepare" and "prepare_ends_us" in cost:
            for part in record["PARTS"]:
                if part == "classification" and "classification_ends_us" in cost:
                    for name, (_, finish) in ANALYSIS["DRAIN"]["classification_spans"](cost).items():
                        yield finish, "record_" + name
                else:
                    yield u(cost["prepare_ends_us"][part]), "record_" + part
        yield u(ends[key]), "record_" + key


def writer_drain_steps(batch, adjacent):
    """End readings for the consumer stages that can precede a writer's first pop."""
    yield u(batch["drain_start_us"]), "drain_entry", None
    yield u(batch["prepared_us"]), "drain_setup", None
    for row in batch["removals"]:
        pop = u(row["pop_number"])
        # Between registration and the first pop only the preceding
        # record and the new attempt can contribute. Keep other boundaries
        # compact, then reject any positive overlap with the skipped work.
        if pop not in adjacent:
            yield u(row["record_end_us"]), None, pop
            continue
        if "pop_check_us" in row:
            yield u(row["pop_check_us"]), "to_pop_check", pop
        if "pop_lock" in row:
            for key, (_, finish) in pop_lock_intervals(row).items():
                yield finish, key, pop
        else:
            yield u(row["removed_us"]), "to_removal", pop
        if "pop_handoff" in row:
            for key, (_, finish) in ANALYSIS["DRAIN"]["entry_spans"](row).items():
                yield finish, key, pop
        else:
            yield u(row["record_begin_us"]), "before_record", pop
        for tick, key in record_steps(row):
            yield tick, key, pop
        if "pop_handoff" in row:
            yield u(row["record_cost"]["record_thread_cpu"]["finish_us"]), "record_cpu_return", pop
            yield u(row["pop_handoff"]["completion_check_us"]), "completion_check", pop
            yield u(row["pop_handoff"]["completion_return_us"]), "completion_policy", pop
    if batch.get("exit_check_us") is not None:
        yield u(batch["exit_check_us"]), "to_exit_check", None
    if batch.get("empty_pop_lock") is not None:
        yield u(batch["empty_pop_lock"]["lock_request_us"]), "empty_request", None
        yield u(batch["empty_pop_lock"]["lock_acquired_us"]), "empty_acquisition", None
    yield u(batch["drain_end_us"]), "drain_exit", None
    tail = batch["drain_tail"]["post_drain_ends_us"]
    for key in ANALYSIS["GAP"]["POST"]:
        if key in tail:
            yield u(tail[key]), key, None


def writer_condition(request):
    """Keep pre-deadline time and late time separate, including any relock."""
    entry, due, end = (u(request[k]) for k in ("entry_us", "deadline_us", "return_us"))
    reason = request["reason"]
    if reason == "end":
        yield due, "end_before", "end_before"
        yield u(request["end_wake_us"]), "end_late_wake", "end_late_wake"
        yield end, "end_relock", "end_relock"
        return
    for a, b, suffix in ((entry, min(end, due), "_before"), (due, end, "_late")):
        if a >= b:
            continue
        if "notice_handoff" not in request:
            yield b, reason + suffix, reason + suffix
            continue
        # Only a post observed at wake can split the wait before relock.
        tick = a
        for part, elapsed in ANALYSIS["notice_parts"](request, a, b).items():
            tick += elapsed
            if elapsed:
                yield tick, part.removesuffix("_us"), reason + suffix
        check(tick == b, "incomplete notice wait")


def writer_schedule(trial, actions, waits):
    """Retain zero-duration polls as boundaries between distinct caller intervals."""
    if not waits:
        return []
    adjacent = {u(c["wait_pops"]) + k for _, _, c in waits for k in (0, 1)}
    batches = iter(trial["drain_batches"])
    entry, = (i for i, op in enumerate(actions) if op[0] == "writer_start")
    _, clock, started = actions[entry]
    ops = iter(actions[entry + 1:])
    steps = []
    context = {}

    def next_task():
        task = next(ops, None)
        check(task is not None, "missing final poll on writer timeline")
        return task

    current = next_task()

    def add(stop, part, source="unassigned", **detail):
        nonlocal clock
        check(clock <= stop, "reversed writer schedule interval")
        if clock < stop:
            steps.append((clock, stop, source, part, dict(**context, **detail)))
        clock = stop

    def idle(window, stop, portion):
        nonlocal context
        context = dict(idle_after_turn=u(window["after_turn"]), idle_part=portion)
        for i, request in enumerate(window["wait_requests"], 1):
            a, b = u(request["entry_us"]), u(request["return_us"])
            if request["wake"] == "expired" or b <= clock or a >= stop:
                continue
            check(clock <= a < b <= stop, "condition crosses an active turn")
            add(a, "idle_control")
            hand = request.get("notice_handoff")
            detail = dict(request_number=i)
            if hand:
                detail.update(first_source=(hand["first_post"] or {}).get("kind"),
                              observed_at_wake=hand["observed_at_wake"])
            for tick, part, source in writer_condition(request):
                add(tick, part, source, **detail)
        add(stop, "idle_control")

    def call(task, before):
        nonlocal current
        actual, start, end = current
        check(actual == task, "unexpected task on the writer timeline")
        add(start, before)
        if task == "events":
            batch = next(batches, None)
            check(batch is not None and not batch["shutdown"], "missing normal diagnostic drain")
            for tick, key, pop in writer_drain_steps(batch, adjacent):
                add(tick, key, task, pop_number=pop)
            check(clock == end, "drain did not reach the caller return")
        else:
            add(end, task, task)
        current = next_task()

    windows = {u(w["after_turn"]): w for w in trial["idle_windows"]}
    work = {"live_events": ("live",), "ti_events": ("ti",), "pipeline_events": ("events",),
            "image_sweeps": ("image", "bundle")}
    add(started, "writer_start", "writer_start")
    for i, row in enumerate(trial["analysis_turns"], 1):
        prior = windows.get(i - 1)
        extra = prior is not None and prior["deadline_ms"] is not None
        if extra:
            idle(prior, current[1], "before_extra")
        context = dict(turn_number=i, turn_kind="extra" if extra else "ordinary")
        call("poll", "before_poll")
        if current[0] == "short_request":
            check(not extra, "short submission cannot use an extra turn")
            call("short_request", "before_short_request")
            check(current[0] == "admit", "short submission must precede wave admission")
        admitted = current[0] == "admit"
        if admitted:
            call("admit", "before_admit")
        add(u(row["begin_us"]), "admit_to_turn" if admitted else "poll_to_turn")
        previous = "turn_entry"
        for decision in row["decisions"]:
            add(u(decision["at_us"]), previous + "_to_decision")
            if decision["selected"] is not None:
                for task in work[decision["selected"]]:
                    call(task, "before_" + task)
                    previous = task
        add(u(row["end_us"]), "turn_return")
        if extra:
            idle(prior, u(prior["return_us"]), "after_extra")
        else:
            window = windows[i]
            if "idle_entry_queue" in window:
                add(u(window["idle_entry_queue"]["at_us"]), "idle_queue_sample")
            add(u(window["start_us"]), "to_idle_window")
            if window["deadline_ms"] is None:
                idle(window, u(window["return_us"]), "no_extra")
    check(current[0] == "poll", "missing final poll")
    return steps


def writer_limit_timeline(waits, rows, steps, limits):
    """Charge each microsecond once to its page and once to the cumulative clock."""
    page_cap, run_cap = limits["writer_wait_us"], limits["run_wait_us"]
    ends = [end for _, end, *_ in steps]
    total = prior_page = prior_end = 0
    result = []
    crossing = None
    for (page, start, cursor), row in zip(waits, rows, strict=True):
        check(prior_page < page == row["writer_page"] and prior_end <= start, "writer waits must be serial")
        first = start + row["first_pop_us"]
        finish = u(cursor["resumed_us"])
        check(start <= first <= finish == start + row["wait_to_resume_us"], "writer wait endpoint drift")
        parts = []
        accounted = dict.fromkeys(row["before_first_pop_us"], 0)
        tick = start
        page_crossing = None

        def charge(stop, activity, key, **detail):
            nonlocal tick, crossing, page_crossing
            if tick == stop:
                return
            check(tick < stop and key is not None, "unexpected work between registration and first pop")
            a, b = tick - start, stop - start
            if a <= page_cap < b:
                page_crossing = len(parts) + 1
            if total + a <= run_cap < total + b:
                crossing = dict(writer_page=page, wait_offset_us=run_cap - total, slice_number=len(parts) + 1)
            parts.append(dict(activity=activity, wait_step=key, wait_offset_us=a, duration_us=b - a,
                              page_excess_us=max(0, b - max(a, page_cap)),
                              run_excess_us=max(0, b - max(a, run_cap - total)), **detail))
            tick = stop

        for i in range(bisect_right(ends, start), len(steps)):
            a, b, activity, key, detail = steps[i]
            if a >= first:
                break
            check(max(a, start) == tick, "gap in writer schedule")
            end = min(b, first)
            accounted[activity] += end - tick
            charge(end, activity, key, **detail)
        check(tick == first and accounted == row["before_first_pop_us"], "writer schedule does not match consumer work")
        for phase in ("first_to_last_relief", "relief_to_checkpoint_or_resume", "after_checkpoint"):
            charge(tick + row[phase + "_us"], "after_first_pop", phase)
        check(tick == finish and sum(p["page_excess_us"] for p in parts) == max(0, finish - start - page_cap),
              "page excess does not reconcile")
        result.append(dict(writer_page=page, wait_to_resume_us=finish - start, first_pop_us=first - start,
                           run_wait_before_us=total, page_crossing_slice=page_crossing,
                           first_pop_number=u(cursor["wait_pops"]) + 1, wait_slices=parts))
        total += finish - start
        prior_page, prior_end = page, finish
    check(sum(p["run_excess_us"] for r in result for p in r["wait_slices"]) == max(0, total - run_cap),
          "cumulative writer excess does not reconcile")
    return dict(run_wait_crossing=crossing, writer_wait_timeline=result)


def first_pop_context(windows, part, start, generation, low, high):
    """Retain the original clocks around a clipped interval, relative to this writer."""
    step = part["wait_step"]
    if step == "to_idle_window":
        window = windows[part["turn_number"]]
        entry = window.get("idle_entry_queue")
        opened = u(window["start_us"])
        stamp = u(entry["at_us"]) if entry else None
        check((stamp is None or stamp <= low) and high <= opened, "outside idle entry")
        return dict(idle_entry_timing=dict(sample_from_wait_us=None if stamp is None else stamp - start,
                                           start_from_wait_us=opened - start,
                                           depth=u(entry["depth"]) if entry else None))
    if step not in ("notify_to_wake", "end_late_wake"):
        return {}
    window = windows[part["idle_after_turn"]]
    call = window["wait_requests"][part["request_number"] - 1]
    due = u(call["deadline_us"])
    timing = dict(deadline_from_wait_us=due - start)
    if step == "end_late_wake":
        wake = u(call["end_wake_us"])
        check(due <= low and high <= wake, "outside stop-only wake")
    else:
        hand = call["notice_handoff"]
        post = hand["first_post"]
        wake = u(hand["wake_us"])
        check(hand["observed_at_wake"] and post is not None and post["kind"] == part["first_source"],
              "a post first observed during relock cannot explain the wake")
        notified = u(post["notify_us"])
        check(notified <= low and high <= wake, "outside the observed notice")
        if post["kind"] == "writer":
            check(u(post["wait_crossings"]) == generation, "writer post belongs to another wait")
        timing.update(first_source=post["kind"], post_from_wait_us=u(post["posted_us"]) - start,
                      notify_from_wait_us=notified - start)
    return dict(request_timing=dict(timing, wake_from_wait_us=wake - start))


def first_pop_limits(trial, waits, progress, limits, measure):
    """Partition actual excess using full prior waits on the cumulative clock."""
    windows = {u(w["after_turn"]): w for w in trial["idle_windows"]}
    claims = {}
    for turn, window in windows.items():
        for claim in window["checks"]:
            if "writer_check" in claim:
                record = claim["writer_check"]
                generation = u(record["wait_crossings"])
                check(generation not in claims, "duplicate writer check")
                claims[generation] = turn, record

    result = dict(page=[], run=[])
    prior = 0
    for (page, start, cursor), row in zip(waits, progress["writer_wait_timeline"], strict=True):
        first, relief, end = row["first_pop_us"], u(cursor["relief_us"]) - start, u(cursor["resumed_us"]) - start
        check(row["writer_page"] == page and prior == row["run_wait_before_us"] and
              0 <= first <= relief <= end == row["wait_to_resume_us"], "incorrect writer wait landmarks")
        generation = u(cursor["wait_crossings"])
        timing = None
        if generation in claims:
            turn, record = claims[generation]
            # A ready file can keep the combined claim current after writer relief.
            current = generation == u(record["crossings"])
            timing = dict(after_turn=turn, current=current, raised_from_wait_us=u(record["raised_us"]) - start,
                          checked_from_wait_us=u(record["checked_us"]) - start)
        for clock, cutoff in (("page", limits["writer_wait_us"]), ("run", max(0, limits["run_wait_us"] - prior))):
            if cutoff >= end:
                continue
            parts = []
            # Clip before asking for observer evidence. A query straddling
            # a limit may be interior for one clock and outside the other.
            for number, part in enumerate(row["wait_slices"], 1):
                left = part["wait_offset_us"]
                right = left + part["duration_us"]
                check(part[clock + "_excess_us"] == max(0, right - max(left, cutoff)), "writer excess drift")
                low, high = max(left, cutoff), min(right, first)
                if low >= high:
                    continue
                detail = first_pop_context(windows, part, start, generation, start + low, start + high)
                evidence = measure(start + low, start + high, include_states=True) if measure else None
                parts.append(dict(slice_number=number, wait_step=part["wait_step"], wait_offset_us=low,
                                  duration_us=high - low, first_pop_progress=evidence, **detail))
            before = sum(p["duration_us"] for p in parts)
            between, tail = max(0, relief - max(first, cutoff)), end - max(relief, cutoff)
            check(before + between + tail == end - cutoff, "incomplete first pop excess partition")
            result[clock].append(dict(writer_page=page, first_pop_us=first, relief_from_wait_us=relief,
                                      wait_to_resume_us=end, excess_from_wait_us=cutoff, writer_check_timing=timing,
                                      before_pop_excess_us=before, pop_to_relief_excess_us=between,
                                      relief_to_resume_excess_us=tail, first_pop_slices=parts))
        prior += end
    return result


def first_pop_summary(observed):
    if not observed:
        return None
    summary = {}
    for clock in ("page", "run"):
        rows = [w for s in observed for w in s["writer_first_pop"][clock]]
        steps, sources = Counter(), Counter()
        for w in rows:
            for part in w["first_pop_slices"]:
                steps[part["wait_step"]] += part["duration_us"]
                if part["wait_step"] == "notify_to_wake":
                    sources[part["request_timing"]["first_source"]] += part["duration_us"]
        totals = {key: sum(w[key] for w in rows) for key in
                  ("before_pop_excess_us", "pop_to_relief_excess_us", "relief_to_resume_excess_us")}
        check(sum(steps.values()) == totals["before_pop_excess_us"] and
              sum(sources.values()) == steps["notify_to_wake"], "wrong first pop population")
        summary[clock] = dict(over_limit_waits=len(rows), waits_over_before_pop=sum(
            w["before_pop_excess_us"] > 0 for w in rows), first_pop_steps_us=dict(steps),
            first_notify_sources_us=dict(sources), **totals)
    return summary


def writer_overruns(rows, limits):
    # A prefix can explain an existing breach, never turn an unobserved
    # wait into a pass. Keep page identity even if the durations tie.
    def breaches(key):
        times = [r[key] for r in rows]
        return dict(pages=[r["writer_page"] for r in rows if r[key] > limits["writer_wait_us"]],
                    run_over_limit=sum(times) > limits["run_wait_us"])

    return dict(waiting_pages=len(rows), through_resume=breaches("wait_to_resume_us"),
                through_first_pop=breaches("first_pop_us"))


def writer_progress(batches, spans, waits, selected, totals, limits, *, steps=None, consumer_stages=PREVIOUS_WORK):
    pops = [(batch, i, p) for batch in batches for i, p in enumerate(batch["removals"])]
    rows = []
    stages = (*consumer_stages, "writer_start", "sleep", "worker_join", "writer_join")
    for page, start, cursor in waits:
        before, relief, after = (u(cursor[k]) for k in ("wait_pops", "relief_pop", "resume_pops"))
        resumed = u(cursor["resumed_us"])
        check(before < relief <= after <= len(pops), "writer cursor outside drain")
        first = u(pops[before][2]["removed_us"])
        batch, index, pop = pops[relief - 1]
        released = u(pop["removed_us"])
        check(not batch["shutdown"] and u(pop["pop_number"]) == relief and u(pop["depth_before_pop"]) == 384
              and released == u(cursor["relief_us"]) and start <= first <= released <= resumed,
              "writer relief does not match drain")
        # Observe the remainder of this drain from the LAST crossing.
        # An earlier signal or a spurious wake can precede this point.
        count = min(after - relief + 1, len(batch["removals"]) - index)
        checkpoint = None
        if count >= WRITER_POP_LIMIT:
            mark = batch["removals"][index + WRITER_POP_LIMIT - 1]
            checkpoint = u(mark["removed_us"])
            check(u(mark["pop_number"]) == relief + WRITER_POP_LIMIT - 1 and released <= checkpoint <= resumed,
                  "invalid removal checkpoint")
        cut = resumed if checkpoint is None else checkpoint
        rows.append(dict(writer_page=page, wait_to_resume_us=resumed - start, first_pop_us=first - start,
                         before_first_pop_us=earlier_work(spans, start, first, stages),
                         first_to_last_relief_us=released - first, same_drain_pops=count,
                         checkpoint_pop=None if checkpoint is None else relief + WRITER_POP_LIMIT - 1,
                         relief_to_checkpoint_or_resume_us=cut - released, after_checkpoint_us=resumed - cut))
    phases = ("first_pop_us", "first_to_last_relief_us", "relief_to_checkpoint_or_resume_us", "after_checkpoint_us")
    sums = {k: sum(row[k] for row in rows) for k in phases}
    check(len(rows) == totals["waiting_pages"] and sums["first_pop_us"] == totals["first_pop_us"] and
          sums["relief_to_checkpoint_or_resume_us"] + sums["after_checkpoint_us"] == totals["last_relief_to_resume_us"] and
          sum(sums.values()) == totals["run_wait_us"], "writer progress disagrees with registered totals")
    sums["waits_reaching_checkpoint"] = sum(r["checkpoint_pop"] is not None for r in rows)
    overruns = writer_overruns(rows, limits)
    detail = {}
    if steps is not None:
        detail = writer_limit_timeline(waits, rows, steps, limits)
        over = [r["writer_page"] for r in detail["writer_wait_timeline"] if r["page_crossing_slice"] is not None]
        check(overruns["through_resume"] == dict(pages=over, run_over_limit=detail["run_wait_crossing"] is not None),
              "writer crossings disagree with registered limits")
    return dict(**detail, writer_pop_limit=WRITER_POP_LIMIT, writer_progress_totals=sums,
                writer_overruns=overruns,
                before_first_pop_us={k: sum(row["before_first_pop_us"][k] for row in rows) for k in stages},
                longest_writer_wait=max(rows, key=lambda r: r["wait_to_resume_us"], default=None),
                selected_writer_wait=next((r for r in rows if r["writer_page"] == selected), None))


def image_occupancy(windows):
    # Endpoints at the same tick leave no intervening time. A page can
    # trigger a later image before the preceding image's first read.
    changes = {}
    for begin, end in windows:
        check(0 <= begin <= end, "reversed image wait")
        changes[begin] = changes.get(begin, 0) + 1
        changes[end] = changes.get(end, 0) - 1
    active = previous = 0
    elapsed = [0, 0, 0, 0]
    for at, delta in sorted(changes.items()):
        elapsed[active] += at - previous
        active += delta
        check(0 <= active <= 3, "invalid pending image count")
        previous = at
    total = sum(end - begin for begin, end in windows)
    _, one, two, three = elapsed
    check(active == 0 and one + 2 * two + 3 * three == total, "image time not conserved")
    return dict(single_us=one, double_us=two, triple_us=three, union_us=one + two + three,
                repeated_us=two + 2 * three)


DISPATCH_PARTS = ("queue_to_release_us", "release_to_pick_us", "pick_to_start_us")
PREPARATION_KINDS = ("metadata", "content")
PREPARATION_PARTS = ("queue_us", "worker_us", "publish_us", "ready_to_take_us")


def read_dispatch(pool):
    """Check the cumulative start ledger independently of transfers."""
    record = pool["worker_dispatch"]
    check(isinstance(record, dict) and set(record) == {
        "schema", "clock_domain", "samples", "invalid", "sole_requests", "signalled",
        "with_waiters", *DISPATCH_PARTS, "longest"
    } and record["schema"] == "kn.preparation_dispatch.v1" and
        record["clock_domain"] == "collector_steady_us", "unknown dispatch record")
    starts = u(pool["running"]) + sum(u(pool[k]["attempts"]) for k in ("normal", "shutdown"))
    count = u(record["samples"])
    single, signals, waiting = (u(record[k]) for k in ("sole_requests", "signalled", "with_waiters"))
    triggered = u(pool["worker_signals"]["after_submit"])
    check(count == starts == u(pool["admitted"]) - u(pool["queued"]) - u(pool["cancelled_queued"]) and
          u(record["invalid"]) == 0 and single <= signals <= count and waiting <= count and
          signals <= triggered <= signals + u(pool["queued"]) + u(pool["cancelled_queued"]),
          "dispatch population mismatch")
    totals = [u(record[k]) for k in DISPATCH_PARTS]
    row = record["longest"]
    if not count:
        check(row is None and not any(totals), "dispatch without a start")
        return record
    check(isinstance(row, dict) and set(row) == {
        "ticket", "episode", *DISPATCH_PARTS, "waiters", "sole_request", "signalled"
    } and u(row["ticket"]) > 0 and u(row["episode"]) > 0 and
        u(row["waiters"]) <= u(pool["workers"]) == 2, "invalid longest dispatch")
    check(type(row["sole_request"]) is type(row["signalled"]) is bool and
          (not row["sole_request"] or row["signalled"]), "invalid dispatch state")
    for flag, total in ((row["sole_request"], single), (row["signalled"], signals),
                        (bool(u(row["waiters"])), waiting)):
        check(0 <= total - flag < count, "longest dispatch contradicts totals")
    parts = [u(row[k]) for k in DISPATCH_PARTS]
    check(sum(parts) < 2**64 and all(x <= y for x, y in zip(parts, totals)) and
          sum(parts) <= sum(totals) <= count * sum(parts),
          "longest dispatch inconsistent with ledger")
    return record


def preparation_stages(trial):
    # Only for the pressure fixture. Both pools transfer one result per
    # wave with no competing tickets. Wave zero also contributes to the
    # worker ledgers but predates the three scheduled page-to-read windows.
    waves = trial["preparation_waves"]
    check(len(waves) == 4, "incomplete preparation ledger")
    stages = [{} for _ in waves]
    dispatch = {}
    for kind in PREPARATION_KINDS:
        pool = trial[kind + "_preparation"]
        for i, wave in enumerate(waves):
            item = wave[kind]
            ticks = [u(item[k]) for k in ("queued_us", "started_us", "finished_us", "ready_us", "taken_us")]
            check(u(wave["wave"]) == i and ticks == sorted(ticks), "preparation clock order")
            stages[i].update({kind + "_" + part: b - a
                              for part, a, b in zip(PREPARATION_PARTS, ticks[:-1], ticks[1:], strict=True)})
        if "worker_dispatch" not in pool:
            continue
        record = read_dispatch(pool)
        costs = [s[kind + "_queue_us"] for s in stages]
        peak = costs.index(max(costs))
        row = record["longest"]
        check(u(record["samples"]) == u(record["sole_requests"]) == u(record["signalled"]) == len(waves)
              and sum(u(record[k]) for k in DISPATCH_PARTS) == sum(costs)
              and sum(u(row[k]) for k in DISPATCH_PARTS) == costs[peak]
              and all(row[k] == waves[peak][kind][k] for k in ("ticket", "episode")),
              "worker ledger does not match preparation waves")
        dispatch[kind] = dict(longest_wave=peak, worker_dispatch=record)
    check(not dispatch or len(dispatch) == 2, "missing peer dispatch ledger")
    return stages, dispatch or None


def image_timings(trial, consumer_stages=PREVIOUS_WORK):
    """The mixed trial pairs each 128th page through page 384 with one scheduled image."""
    actions = list(STREAM(trial))
    origins = [a for task, a, _ in actions if task == "writer_start"]
    admissions = [a for task, a, _ in actions if task == "admit"]
    bundles = [(a, b) for task, a, b in actions if task == "bundle"]
    pages = [j for j in trial["jobs"] if j.get("family", PAGE) == PAGE]
    images = [j for j in trial["jobs"] if j.get("family") == IMAGE]
    check(len(origins) == 1 and len(admissions) == 3 and len(pages) == 1024 and
          len(bundles) == len(images) == len(trial["preparation_waves"]) == 4, "incomplete image timeline")
    origin = origins[0]
    stages, dispatch = preparation_stages(trial)
    work = consumer_work(trial, actions)
    rows, windows = [], []
    for wave, admitted in enumerate(admissions, 1):
        page = wave * 128
        start = u(pages[page - 1]["writer_return_us"])
        first = u(images[wave]["first_read_start_us"])
        previous, returned = bundles[wave - 1]
        prep = trial["preparation_waves"][wave]
        meta, content = prep["metadata"], prep["content"]
        # The initial bundle returns before writer startup. Its signed
        # offsets are valid even though it cannot delay the first image.
        points = [start, max(start, returned), admitted, u(meta["queued_us"]), u(meta["taken_us"]),
                  u(content["queued_us"]), u(content["ready_us"]), first]
        check(u(prep["wave"]) == wave and origin <= start and previous <= returned and
              points == sorted(points) and first <= bundles[wave][0], "invalid image milestone order")
        parts = dict(zip(IMAGE_INTERVALS, (b - a for a, b in zip(points, points[1:])), strict=True))
        before = max(0, previous - start)
        inside = max(0, returned - max(previous, start))
        check(before + inside == parts["prior_bundle_us"] and sum(parts.values()) == first - start,
              "invalid predecessor partition")
        rows.append(dict(wave=wave, writer_page=page, page_to_read_us=first - start,
                         preparation_stages_us=stages[wave],
                         writer_offsets_us=dict(page=start - origin, prior_begin=previous - origin,
                                                prior_return=returned - origin, admit=admitted - origin,
                                                first_read=first - origin),
                         prior_call_us=returned - previous, before_prior_call_us=before, in_prior_call_us=inside,
                         prior_consumer_us=earlier_work(work, start, points[1], consumer_stages),
                         admission_intervals_us=parts))
        windows.append((start, first))
    return dict(scheduled_reads=rows, image_occupancy_us=image_occupancy(windows),
                preparation_dispatch=dispatch)


def image_totals(timings):
    if not timings:
        return None
    rows = [r for item in timings for r in item["scheduled_reads"]]
    sums = {key: sum(r[key] for r in rows) for key in
            ("page_to_read_us", "before_prior_call_us", "in_prior_call_us", "prior_call_us")}
    for group in ("writer_offsets_us", "admission_intervals_us", "prior_consumer_us", "preparation_stages_us"):
        sums[group] = {k: sum(r[group][k] for r in rows) for k in rows[0][group]}
    sums["image_occupancy_us"] = {k: sum(item["image_occupancy_us"][k] for item in timings)
                                  for k in timings[0]["image_occupancy_us"]}
    return sums


def compare_images(slots, registered):
    # Use the paired reader's original slot order, directions and signed
    # difference rules. Missing slots must never move another run into a pair.
    members = []
    for slot in slots:
        row = {k: slot[k] for k in ("pair", "side", "outcome")}
        if slot["outcome"] == "observed":
            totals = image_totals([slot["image_timing"]])
            offsets = totals["writer_offsets_us"]
            row["pressure_totals"] = dict(page_after_start_us=offsets["page"],
                                          read_after_start_us=offsets["first_read"],
                                          admit_after_start_us=offsets["admit"],
                                          page_to_read_us=totals["page_to_read_us"],
                                          before_prior_call_us=totals["before_prior_call_us"],
                                          in_prior_call_us=totals["in_prior_call_us"],
                                          prior_call_us=totals["prior_call_us"],
                                          **totals["admission_intervals_us"], **totals["image_occupancy_us"],
                                          **totals["preparation_stages_us"])
        members.append(row)
    return compare_series(members, registered, "image")


def capture_timing(pages, status, origin, selected, *, depth=384):
    """Match each post-fill read to the writer removal needed for admission."""
    check(selected is None or 1 <= selected <= 1024, "invalid capture page")
    check(depth in (192, 384) and len(pages) == 1024 and u(status["persistence_queue_peak"]) == depth and
          all(p["read_source"] == "ReadProcessMemory" for p in pages), "wrong capture population")
    waits, elapsed = (u(status[k]) for k in ("capture_backpressure_waits", "capture_backpressure_us"))
    check(waits and elapsed, "missing initial capture wait")
    outcomes = None
    names = ("capture_backpressure_relieved", "capture_backpressure_timeouts")
    if any(k in status for k in names):
        check(all(k in status for k in names), "partial capture wait accounting")
        relieved, timeouts = (u(status[k]) for k in names)
        # A slot release can end at most one wait in this single-producer
        # test. The last page may also be followed by a throttle check.
        check(timeouts and relieved + timeouts == waits and relieved <= len(pages) - depth + 1,
              "capture wait population mismatch")
        outcomes = dict(below_limit=relieved, timed_out=timeouts)

    initial = u(pages[depth - 1]["queued_us"])
    check(initial <= origin, "writer started before initial backlog")
    previous = origin
    active = 0
    gaps = []
    for number, page in enumerate(pages[depth:], depth + 1):
        read, queued = u(page["read_start_us"]), u(page["queued_us"])
        check(previous <= read <= queued, "reversed capture interval")
        # Before reading page N, the single producer needs the writer
        # to remove page N minus the queue limit. Dispatch is stamped *after* removal.
        # The next read can precede that timestamp even with correct FIFO.
        needed = number - depth
        dispatch = u(pages[needed - 1]["dispatched_us"])
        check(origin <= dispatch <= u(page["dispatched_us"]), "invalid predecessor dispatch")
        pivot = max(previous, min(dispatch, read))
        gaps.append(dict(capture_page=number, prior_writer_page=needed, capture_gap_us=read - previous,
                         before_dispatch_us=pivot - previous, after_dispatch_us=read - pivot,
                         read_minus_dispatch_us=read - dispatch))
        active += queued - read
        previous = queued
    before, after = (sum(g[k] for g in gaps) for k in ("before_dispatch_us", "after_dispatch_us"))
    close = u(pages[-1]["close_end_us"])
    check(active + before + after == previous - origin and previous <= close, "capture span mismatch")
    # Dispatch is after removal. Strict precedence proves room existed
    # before the previous enqueue, even for the next admission. Ties
    # and later stamps give no such proof. This trial has one producer.
    room = [g for g in gaps if g["read_minus_dispatch_us"] > g["capture_gap_us"]]
    totals = dict(capture_backpressure_waits=waits, capture_backpressure_us=elapsed,
                  room_at_start_gaps=len(room), room_at_start_us=sum(g["capture_gap_us"] for g in room),
                  initial_queue_to_writer_us=origin - initial, writer_to_last_queued_us=previous - origin,
                  writer_to_last_close_us=close - origin, capture_read_to_queue_us=active,
                  capture_gap_us=before + after, before_dispatch_us=before, after_dispatch_us=after)
    return dict(capture_totals=totals, capture_wait_outcomes=outcomes,
                longest_with_room=max(room, key=lambda g: g["capture_gap_us"], default=None),
                after_dispatch_distribution=C["summary"]([g["after_dispatch_us"] for g in gaps]),
                longest_after_dispatch=max(gaps, key=lambda g: g["after_dispatch_us"]),
                selected_capture=gaps[selected - depth - 1] if selected is not None and selected > depth else None)


QUEUE_JOBS = ("pages", "flush", IMAGE, BUNDLE, "manifest")


def ratio(value):
    return dict(numerator=value.numerator, denominator=value.denominator)


def job_overlap(spans, begin, end):
    """A writer can finish one job already in progress, then run whole jobs until dispatch."""
    check(begin <= end, "reversed final page queue")
    count = total = partial = zero = prior = 0
    for a, b in spans:
        check(prior <= a <= b, "nonserial job overlap")
        prior = b
        if a >= end:
            break
        if a == b:
            zero += begin <= a
        elif b > begin and begin < end:
            check(b <= end, "job overlap past final page dispatch")
            if a < begin:
                partial = b - begin
            else:
                count += 1
                total += b - a
    return dict(complete_jobs=count, complete_job_us=total, partial_jobs=int(partial > 0),
                partial_job_us=partial, zero_tick_jobs=zero, job_overlap_us=total + partial,
                mean_job_us=ratio(Fraction(total, count)) if count else None)


def final_queue_work(spans, begin, end, parts):
    result = {k: job_overlap(spans[k], begin, end) for k in QUEUE_JOBS}
    # A flush is part of page service, including when the queue starts mid-flush.
    for k, work in result.items():
        expected = sum(parts[phase] for phase in PHASES) if k == "pages" else parts[k]
        check(work["job_overlap_us"] == expected, "job overlap disagrees with final page queue")
    return result


def job_delta(base, current):
    """Split changes in complete work symmetrically, keeping the partial interval separate."""
    result = {k: current[k] - base[k] for k in ("complete_jobs", "complete_job_us", "partial_jobs",
                                                "partial_job_us", "zero_tick_jobs", "job_overlap_us")}
    a, b = base["complete_jobs"], current["complete_jobs"]
    change = result["complete_job_us"]
    check(change + result["partial_job_us"] == result["job_overlap_us"], "queue work change mismatch")
    if a and b:
        x, y = Fraction(base["complete_job_us"], a), Fraction(current["complete_job_us"], b)
        count = (b - a) * (x + y) / 2
        mean = (y - x) * (a + b) / 2
        check(count + mean == change, "inconsistent count and mean changes")
        result.update(mean_job_us=ratio(y - x), count_term_us=ratio(count), mean_term_us=ratio(mean), one_sided_us=0)
    else:
        result.update(mean_job_us=None, count_term_us=None, mean_term_us=None, one_sided_us=change)
    return result


def job_changes(changes):
    def counts(rows):
        comparable = [r for r in rows if r["mean_job_us"] is not None]
        higher = [r for r in comparable if r["mean_job_us"]["numerator"] > 0]
        return dict(pairs=len(rows), more_complete_jobs=sum(r["complete_jobs"] > 0 for r in rows),
                    comparable_means=len(comparable), higher_mean=len(higher),
                    both_increased=sum(r["complete_jobs"] > 0 for r in higher))

    return dict(**counts(changes), longer_job_overlap=counts([r for r in changes if r["job_overlap_us"] > 0]))


def overdue_requests(pages, rows, requests, order, late, service):
    """Partition past-deadline queue time by waiting requests, writer phase and flush owner."""
    labels = ("long", "short")
    groups = ("long_only", "short_only", "both")
    check(len(requests) == 2 and requests[0]["id"] != requests[1]["id"] and
          len(pages) == len(rows) == len(order), "two complete request ranges required")
    totals = {f"{role}_{k}": 0 for role in labels for k in ("late_pages", "waiting_pages", "page_wait_us")}
    changes, seen = {}, [0, 0]
    for n, (job, row, key) in enumerate(zip(pages, rows, order, strict=True), 1):
        check(type(key) is int and key in (1, 2), "invalid request ordinal")
        index = key - 1
        role = labels[index]
        check(row["writer_page"] == n and job["id"] == requests[index]["id"] + ":" + str(seen[index] * 4096),
              "page does not belong to its request")
        seen[index] += 1
        over = row["page_overrun"]
        if over is None:
            continue
        totals[role + "_late_pages"] += 1
        end = u(job["dispatched_us"])
        begin = min(end, max(u(job["queued_us"]), u(job["close_end_us"]) - over["excess_us"]))
        check(end - begin == sum(over["waiting_us"].values()), "overdue request wait differs from page")
        if begin < end:
            totals[role + "_waiting_pages"] += 1
            totals[role + "_page_wait_us"] += end - begin
            changes.setdefault(begin, [0, 0])[index] += 1
            changes.setdefault(end, [0, 0])[index] -= 1
    check(seen == [u(r["pages"]) for r in requests] and min(seen) > 0, "incomplete request page order")

    # A tick can retire and admit many pages. Classify the preceding
    # interval once using the two depths before applying either change.
    windows = {name: [] for name in groups}
    first = second = previous = 0
    for tick, (a, b) in sorted(changes.items()):
        if first or second:
            name = "both" if first and second else "long_only" if first else "short_only"
            windows[name].append((previous, tick))
        first, second, previous = first + a, second + b, tick
    source = late["late_queue_totals"]
    for k in ("waiting_pages", "page_wait_us"):
        check(sum(totals[f"{role}_{k}"] for role in labels) == source[k], "request population differs from backlog")
    check(sum(b - a for spans in windows.values() for a, b in spans) == source["union_us"],
          "overdue request intervals do not cover the union")

    flushes = LOAD["intervals"](pages, "flush_start_us", "flush_end_us")
    shares = {}
    for name, spans in windows.items():
        totals[name + "_us"] = sum(b - a for a, b in spans)
        shares[name] = LOAD["covered"](flushes, spans)
        for k, role in enumerate(labels, 1):
            totals[f"{role}_flush_{name}_us"] = sum(value for value, owner in zip(shares[name], order, strict=True)
                                                   if owner == k)
        # Classify each elapsed interval once, regardless of queue depth.
        # Flush ownership supplies a separate check on the phase accounting.
        work = dict.fromkeys(QUEUE, 0)
        if spans:
            for part in queue_intervals(spans, service):
                for k, elapsed in part.items():
                    work[k] += elapsed
        check(sum(work.values()) == totals[name + "_us"] and work["flush"] == sum(shares[name]),
              "overdue work differs from request or flush intervals")
        totals.update({f"{name}_{k}_us": value for k, value in work.items()})
    for k in QUEUE:
        check(sum(totals[f"{name}_{k}_us"] for name in groups) == source[k + "_us"],
              "overdue work differs from backlog phase totals")
    records = []
    for n, ((a, b), owner) in enumerate(zip(flushes, order, strict=True), 1):
        parts = {k + "_us": shares[k][n - 1] for k in groups}
        if any(parts.values()):
            check(sum(parts.values()) <= b - a, "overdue intervals overlap within a flush")
            records.append(dict(writer_page=n, request=labels[owner - 1], **parts))
    check(sum(map(sum, shares.values())) == source["flush_us"], "overdue flushes differ from backlog")
    return dict(overdue_request_totals=totals, overdue_flushes=records)


def overdue_summary(observed):
    if not observed:
        return None
    totals = [s["overdue_requests"]["overdue_request_totals"] for s in observed]
    return dict(observed_runs=len(observed), overdue_request_totals={k: sum(t[k] for t in totals) for k in totals[0]})


def request_close(trial, rows, requests, fairness, waits):
    """Partition each range's final file delay after the paired reader verified both ranges."""
    pages = [job for job in trial["jobs"] if job.get("family", PAGE) == PAGE]
    intervals = LOAD["intervals"]
    spans = {"pages": intervals(pages, "dispatched_us", "writer_return_us"),
             "flush": intervals(pages, "flush_start_us", "flush_end_us"),
             "manifest": intervals(trial["sweeps"], "manifest_start_us", "manifest_end_us")}
    for family in (IMAGE, BUNDLE):
        jobs = [job for job in trial["jobs"] if job.get("family") == family]
        spans[family] = intervals(jobs, "dispatched_us", "writer_return_us")
    order = fairness["page_order"]
    check(len(pages) == len(rows) == len(order) and len(requests) == len(fairness["requests"]) == 2,
          "expected two complete request ranges")
    result = {}
    for key, label in enumerate(("long", "short"), 1):
        source = requests[key - 1]
        request = fairness["requests"][key - 1]
        number = request["last_page"]
        check(request["request"] == key and 1 <= number <= len(pages) and order[number - 1] == key and
              key not in order[number:] and request["pages"] == u(source["pages"]), "wrong final page ordinal")
        page, row = pages[number - 1], rows[number - 1]
        terminal = source["id"] + ":" + str((request["pages"] - 1) * 4096)
        check(page["id"] == terminal and row["writer_page"] == number, "final capture ID or offset mismatch")
        begin, end = u(source["begin_us"]), u(source["end_us"])
        read, stopped, queued, dispatch, close = (u(page[k + "_us"]) for k in
                                                 ("read_start", "read_end", "queued", "dispatched", "close_end"))
        check(begin <= end and begin <= read <= stopped <= queued <= dispatch <= close, "reversed file milestones")
        # Submission can return after a read has started. Preserve the
        # paired reader's clipped bounds separately at each milestone.
        def delay(tick):
            return dict(lower=max(0, tick - end), upper=tick - begin)

        stages = dict(read=stopped - read, to_queue=queued - stopped, queue=dispatch - queued, file=close - dispatch)
        check(delay(close) == request["from_admission_us"]["last_close"] and
              sum(stages.values()) == row["read_to_close_us"] == close - read and
              stages["read"] + stages["to_queue"] == row["read_to_queue_us"] and
              stages["queue"] == row["page_queue_us"] == sum(row["page_queue_parts_us"].values()) and
              stages["file"] == row["own_dispatch_to_close_us"] == sum(row["page_file_us"].values()),
              "request close disagrees with page timing")

        # Writer waits belong to earlier pages. Clip the intersection
        # with each stage. Never add this exposure to elapsed time.
        before = dict(lower=0, upper=0)
        exposure = dict(read=0, to_queue=0, queued_same=0, queued_other=0)
        for writer, start, cursor in waits:
            if writer >= number:
                break
            resume = u(cursor["resumed_us"])
            check(start <= resume <= dispatch, "prior wait outside writer order")
            before["lower"] += max(0, min(resume, read) - max(start, end))
            before["upper"] += max(0, min(resume, read) - max(start, begin))
            exposure["read"] += max(0, min(resume, stopped) - max(start, read))
            exposure["to_queue"] += max(0, min(resume, queued) - max(start, stopped))
            owner = "queued_same" if order[writer - 1] == key else "queued_other"
            exposure[owner] += max(0, resume - max(start, queued))
        pressure = exposure["queued_same"] + exposure["queued_other"]
        check(pressure == row["page_queue_parts_us"]["pressure"] and pressure <= stages["queue"] and
              exposure["read"] <= stages["read"] and exposure["to_queue"] <= stages["to_queue"] and
              all(before[k] <= v for k, v in delay(read).items()), "invalid prior writer wait exposure")
        result[label] = dict(writer_page=number, until_last_read_us=delay(read), until_last_close_us=delay(close),
                             last_page_stages_us=stages, read_to_close_us=close - read,
                             page_queue_parts_us=row["page_queue_parts_us"], page_file_us=row["page_file_us"],
                             waits_before_last_read_us=before, prior_wait_overlap_us=exposure,
                             final_queue_work=final_queue_work(spans, queued, dispatch, row["page_queue_parts_us"]),
                             queue_without_pressure_us=stages["queue"] - pressure)
    return result


def close_delta(base, current):
    result = {}
    result["final_queue_work"] = {k: job_delta(base["final_queue_work"][k], current["final_queue_work"][k])
                                  for k in QUEUE_JOBS}
    for name in ("until_last_read_us", "until_last_close_us", "waits_before_last_read_us"):
        a, b = base[name], current[name]
        result[name] = dict(lower=b["lower"] - a["upper"], upper=b["upper"] - a["lower"])
    for name in ("last_page_stages_us", "page_queue_parts_us", "page_file_us", "prior_wait_overlap_us"):
        result[name] = {k: current[name][k] - v for k, v in base[name].items()}
    for name in ("read_to_close_us", "queue_without_pressure_us"):
        result[name] = current[name] - base[name]
    return result


def close_direction(interval):
    if interval["lower"] > 0:
        return "later"
    if interval["upper"] < 0:
        return "earlier"
    return "equal" if interval["lower"] == interval["upper"] == 0 else "uncertain"


def close_group(pairs):
    limits = ("neither", "run_wait_only", "shutdown_only", "both")
    def counts(side):
        return {k: sum(p["limit_overlap"][side] == k for p in pairs) for k in limits}

    result = dict(pairs=len(pairs), baseline_first=sum(p["first"] == "baseline" for p in pairs),
                  limit_overlap={s: counts(s) for s in PAIRED["SIDES"]})
    for role in ("long", "short"):
        changes = [p["candidate_minus_baseline"][role] for p in pairs]
        result[role] = dict(
            final_queue_work={k: job_changes([d["final_queue_work"][k] for d in changes]) for k in QUEUE_JOBS},
            later_read_starts=sum(d["until_last_read_us"]["lower"] > 0 for d in changes),
            longer_last_page_stages={k: sum(d["last_page_stages_us"][k] > 0 for d in changes)
                                     for k in ("read", "to_queue", "queue", "file")},
            longer_queue_parts={k: sum(d["page_queue_parts_us"][k] > 0 for d in changes) for k in QUEUE},
            longer_queue_without_pressure=sum(d["queue_without_pressure_us"] > 0 for d in changes))
    return result


def compare_request_close(slots, registered):
    def overlap(slot):
        run = "run_wait_us" in slot["exceeded"]
        shutdown = "shutdown_pops" in slot["exceeded"]
        if run and shutdown:
            return "both"
        if run or shutdown:
            return "run_wait_only" if run else "shutdown_only"
        return "neither"

    pairs = []
    for a, b in zip(slots[::2], slots[1::2], strict=True):
        check(a["pair"] == b["pair"] and {a["side"], b["side"]} == set(PAIRED["SIDES"]), "wrong request pair")
        if a["outcome"] != "observed" or b["outcome"] != "observed":
            continue
        base, current = (a, b) if a["side"] == "baseline" else (b, a)
        change = {k: close_delta(base["request_close"][k], current["request_close"][k]) for k in ("long", "short")}
        pairs.append(dict(pair=a["pair"], first=a["side"], baseline_slot=base["slot"], candidate_slot=current["slot"],
                          short_close_change=close_direction(change["short"]["until_last_close_us"]),
                          limit_overlap={s["side"]: overlap(s) for s in (a, b)}, candidate_minus_baseline=change))
    check(len(pairs) == len(registered), "changed request comparison population")
    for pair, source in zip(pairs, registered):
        bounds = pair["candidate_minus_baseline"]["short"]["until_last_close_us"]
        check(pair["pair"] == source["pair"] and pair["first"] == source["first"] and
              all(v == source["candidate_minus_baseline"][f"short_last_close_{k}_us"] for k, v in bounds.items()),
              "close interval disagrees with registered pair")
    return dict(planned_pairs=len(slots) // 2, request_close_pairs=pairs,
                by_short_close={k: close_group([p for p in pairs if p["short_close_change"] == k])
                                for k in ("earlier", "later", "equal", "uncertain")})


def compare_progress(slots, registered, name, field):
    members = []
    for slot in slots:
        row = {k: slot[k] for k in ("pair", "side", "outcome")}
        if slot["outcome"] == "observed":
            row["pressure_totals"] = slot[field][name + "_totals"]
        members.append(row)
    return compare_series(members, registered, name)


def compare_series(members, registered, name):
    result = PAIRED["compare"](members)
    pairs = result["pressure_pairs"]
    check([(p["pair"], p["first"]) for p in pairs] == [(p["pair"], p["first"]) for p in registered],
          f"{name} comparison changed the paired population")

    def group(g):
        return {"pairs": g["pairs"], name + "_deltas": g["pressure_deltas"]}

    return {"planned_pairs": result["planned_pairs"], name + "_pairs": pairs, "overall": group(result["overall"]),
            "by_first": {key: group(g) for key, g in result["by_first"].items()}}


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
    # Keep both arms comparable, even if no wait overlaps submission.
    consumer_stages = PREVIOUS_WORK
    if plan["schema"] in (PAIRED["WRITING_PLAN"], *PAIRED["BOTH_DURING_WRITE"]):
        consumer_stages += ("short_request",)
    limit = plan["idle_load_limits"]["read_to_close_us"]
    slots, arms = [], {}
    for side in PAIRED["SIDES"]:
        all_rows = []
        diagnostics = []
        service, overlaps, timings = [], [], []
        samples = {"at_resume": [], "other": []}
        arm = report["pressure_arms"][side]
        for result in report["idle_load_results"]:
            if result["side"] != side:
                continue
            slot = result["slot"]
            item = dict(slot=slot, pair=result["pair"], side=side, outcome=result["outcome"])
            for key in ("consumer_cycle_observations", "page_volume_space", "request_fairness",
                        "writer_runtime_observations", "worker_delivery_observations",
                        "worker_activity_observations", "reference_recheck"):
                if key in result:
                    item[key] = result[key]
            slots.append(item)
            if result["outcome"] != "observed":
                continue
            if "worker_delivery_enabled" in report:
                item["preparation_queue_us"] = {k: result["pressure_totals"][k] for k in PAIRED["WORKER_METRICS"]}
            if "writer_runtime_enabled" in report:
                item["writer_elapsed_us"] = {k: result["pressure_totals"][k] for k in PAIRED["WRITER_METRICS"]}
            if "idle_window_ms" in report:
                item["window_activity"] = {k: result["pressure_totals"][k] for k in PAIRED["WINDOW_METRICS"]}
            raw = C["read_bytes"](C["raw_path"](root, slot), C["MAX_BYTES"])
            check(C["sha"](raw) == roster[slot - 1]["receipt_sha256"], "recording changed during replay")
            data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"])
            trial = data["runs"][1]
            check(all("consumer_dispatch_profile" not in run for run in data["runs"] if run is not trial)
                  and ("consumer_dispatch_profile" not in trial or
                       (data["mode"] in ("pressure-state", "pressure-early-state", "pressure-held-state") and
                        "diagnostic_admissions" in trial)),
                  "dispatch sampling outside the owned state trial")
            timeline = writer_intervals(trial)
            pages, _, _, service_by_phase = timeline
            rows, work, pressure, late = account(trial, limit, timeline=timeline)
            reports = (j["reporting"] for j in trial["jobs"] if j.get("family", PAGE) == PAGE)
            waits = [(i, u(r["first_wait_us"]), r["consumer_wait"]) for i, r in enumerate(reports, 1)
                     if r["consumer_wait"] is not None]
            crossings = crossing_samples(trial, waits)
            for key, values in crossings.items():
                samples[key].extend(values)
            timing = image_timings(trial, consumer_stages)
            timings.append(timing)
            actions = list(STREAM(trial))
            origin, = (a for task, a, _ in actions if task == "writer_start")
            spans = consumer_work(trial, actions)
            progress = writer_progress(trial["drain_batches"], spans, waits, page,
                                       result["pressure_totals"], plan["idle_load_limits"],
                                       steps=writer_schedule(trial, actions, waits), consumer_stages=consumer_stages)
            full = progress["writer_overruns"]["through_resume"]
            check(bool(full["pages"]) == ("writer_wait_us" in result["exceeded"]) and
                  full["run_over_limit"] == ("run_wait_us" in result["exceeded"]), "writer limits disagree")
            item["writer_progress"] = progress
            item["writer_queue_arrivals"] = writer_queue_arrivals(trial, waits)
            item["shutdown_origin"] = ANALYSIS["shutdown_origin"](
                ANALYSIS["SCHED"]["Oracle"](), trial, result["pressure_totals"]["shutdown_pops"])
            shutdown_limit = plan["idle_load_limits"]["shutdown_pops"]
            shutdown = item["shutdown_origin"]
            shutdown["shutdown_excess"] = shutdown_excess(trial, shutdown, shutdown_limit)
            shutdown["shutdown_boundaries"] = shutdown_boundaries(trial, shutdown, shutdown_limit)
            events = diagnostic_rows(trial, slot)
            item["diagnostic_residence"] = residence_summary(events)
            item["writer_limit_shutdown"] = writer_limit_shutdown(
                trial, waits, progress["run_wait_crossing"], shutdown_limit)
            diagnostics.extend(events)
            if shutdown["refill_timing"] is not None:
                check(item["diagnostic_residence"]["shutdown"]["diagnostic_age_us"]["samples"] ==
                      result["pressure_totals"]["shutdown_pops"], "wrong shutdown residence population")
                check((shutdown["shutdown_excess"] is not None) == ("shutdown_pops" in result["exceeded"]),
                      "registered shutdown verdict differs from surviving admissions")
            item["post_turn"] = post_turn(trial, waits, shutdown["refill_timing"],
                                          result["pressure_totals"], shutdown_limit)
            if plan["schema"] in PAIRED["SHORT_PLANS"]:
                item["request_close"] = request_close(trial, rows, trial["capture_request_profile"]["requests"],
                                                      result["request_fairness"], waits)
                item["overdue_requests"] = overdue_requests(
                    pages, rows, trial["capture_request_profile"]["requests"],
                    result["request_fairness"]["page_order"], late, service_by_phase)
            item.update(ANALYSIS["DRAIN"]["pop_handoffs"](ANALYSIS["SCHED"]["Oracle"](), trial, pages))
            measure = interval_progress(trial, waits, origin) if "diagnostic_admissions" in trial else None
            item["writer_first_pop"] = first_pop_limits(trial, waits, progress, plan["idle_load_limits"], measure)
            item["dispatch_totals"] = dispatch_totals(trial)
            item["shutdown_dispatch"] = shutdown_dispatch(trial, shutdown, measure) if measure else None
            item["analysis_wait_lag"] = wait_lag(trial, waits, pressure, measure)
            item["late_wake_queues"] = late_wake_queues(trial, measure)
            poll_limit = plan["idle_load_limits"]["poll_gap_us"]
            gaps = poll_gaps(trial, actions, poll_limit, measure)
            check(max(r["gap_us"] for r in gaps) == result["pressure_totals"]["max_poll_gap_us"] and
                  any(r["poll_excess_us"] for r in gaps) == ("poll_gap_us" in result["exceeded"]),
                  "poll timing differs from registered gap")
            item["poll_gaps"] = gaps
            item["writer_files"] = writer_files(trial, pages, rows, result["pressure_totals"]["read_to_close_p99_us"], page, limit)
            if trial.get("pop_handoff_schema") == ANALYSIS["DRAIN"]["LOCK_SCHEMA"]:
                item["pop_lock_peaks"] = pop_lock_peaks(trial, measure)
            if measure and "wait_handoff_schema" in trial:
                item["fill_observations"] = fill_observations(
                    trial, lambda low, high: measure(low, high, include_states=True))
            if measure and "pop_handoff_schema" in trial:
                # An intervening admission proves release. Restrict state and
                # counter evidence to the interval after that admission.
                bounds = unlock_bounds(trial, lambda low, high: measure(low, high, include_states=True))
                check(bounds["through_unlock_us"] ==
                      item["pop_handoff_metrics"]["entry_parts"]["through_unlock"]["sum_us"],
                      "unlock bounds must cover the same population")
                item["unlock_bounds"] = bounds
            item["diagnostic_budgets"] = diagnostic_budgets(trial, shutdown_limit, measure, item.get("unlock_bounds"))
            depth = report["capture_queue_limit"][side] if "capture_queue_limit" in report else 384
            item["capture_timing"] = capture_timing(pages, trial["status"], origin, page, depth=depth)
            if "capture_queue_limit" in report:
                costs = ANALYSIS["page_depth_costs"](trial, pages, depth)
                check(all(result["pressure_totals"][k] == value for k, value in costs.items()) and
                      costs["capture_queue_sum_us"] == sum(row["page_queue_us"] for row in rows) and
                      costs["writer_to_last_close_us"] == item["capture_timing"]["capture_totals"]["writer_to_last_close_us"],
                      "producer accounting differs from the paired series")
                item["capture_timing"]["page_depth_costs"] = costs
            check(max(r["page_to_read_us"] for r in timing["scheduled_reads"]) ==
                  result["pressure_totals"]["max_page_to_read_us"], "wrong image population")
            longest = max(rows, key=lambda r: r["read_to_close_us"])
            check(len(rows) == 1024 and longest["read_to_close_us"] == result["max_read_to_close_us"] and
                  work["pressure"] == result["pressure_totals"]["run_wait_us"], "wrong page or wait population")
            cost = page_costs(rows)
            totals = cost["page_cost_totals"]
            check(totals["first_setup_us"] + totals["later_setup_us"] == work["prepare"] and
                  totals["flush_us"] == work["flush"] and
                  bool(totals["late_page_count"]) == ("read_to_close_us" in result["exceeded"]),
                  "file phases or overrun population differ from registered results")
            item.update(**groups(rows, limit), page_cost=cost, late_queue=late,
                        late_page_work=late_page_work(pages, rows, late, slot, page),
                        writer_work_us=work, longest_read_to_close=longest,
                        idle_diagnostic_drains=idle_diagnostic_drains(trial, spans),
                        end_wait_drains=end_wait_drains(trial, waits, pressure),
                        crossing_to_sample_us=crossing_summary(crossings), image_timing=timing,
                        exceeded=result["exceeded"], writer_pressure_parts_us=pressure)
            if page is not None:
                item["selected_page"] = rows[page - 1]
            all_rows.extend(rows)
            service.append(work)
            overlaps.append(pressure)
        summary = groups(all_rows, limit)
        for key in ("page_volume_ranges", "request_coverage"):
            if key in arm:
                summary[key] = arm[key]
        expected = arm["idle_load_metrics"]["read_to_close_us"]
        check(all(expected[k] == v for k, v in summary["all_pages"]["read_to_close_us"].items()),
              "read-to-close population differs from the registered series")
        reads = [r["page_to_read_us"] for timing in timings for r in timing["scheduled_reads"]]
        measured = C["summary"](reads, plan["idle_load_limits"]["page_to_read_us"])
        check(all(arm["idle_load_metrics"]["page_to_read_us"][k] == v for k, v in measured.items()),
              "image timings differ from registered reads")
        summary.update(image_timing_totals=image_totals(timings), page_to_read_us=measured, page_cost=page_costs(all_rows))
        total_work = {k: sum(work[k] for work in service) for k in (*PHASES, IMAGE, BUNDLE, "manifest")}
        total_pressure = {k: sum(parts[k] for parts in overlaps) for k in (*OVERLAP, "outside")}
        summary.update(writer_pressure_parts_us=total_pressure if overlaps else None,
                       crossing_to_sample_us=crossing_summary(samples) if service else None,
                       planned=arm["planned"], observed=arm["observed"], unobserved_slots=arm["unobserved_slots"],
                       verdict=arm["verdict"], writer_work_us=total_work if service else None)
        observed = [s for s in slots if s["side"] == side and s["outcome"] == "observed"]
        origins = [s["shutdown_origin"] for s in observed]
        if origins:
            totals = [o["shutdown_origin_totals"] for o in origins]
            sources = {k: sum(row[k] for row in totals) for k in totals[0]}
            check(sum(sources.values()) == arm["idle_load_metrics"]["shutdown_pops"]["total"],
                  "wrong arm shutdown population")
            clocks = [o["refill_timing"] for o in origins if o["refill_timing"] is not None]
            summary["shutdown_origin"] = dict(
                shutdown_origin_totals=sources, timed_runs=len(clocks),
                refill_totals={k: sum(row[k] for row in clocks) for k in
                               ("insertions", "extra_turns", "measured_turns", "admitted_before_deadline")}
                if clocks else None)
        else:
            summary["shutdown_origin"] = None
        summary["consumer_progress"] = progress_summary(observed)
        summary["analysis_wait_lag"] = wait_lag_summary(observed)
        summary["late_wake_queues"] = wake_queue_summary(observed)
        summary["writer_queue_arrivals"] = arrival_summary(observed)
        summary["writer_first_pop"] = first_pop_summary(observed)
        summary["poll_gap_summary"] = poll_summary(observed, arm["idle_load_metrics"]["poll_gap_us"])
        summary["dispatch_coverage"] = dispatch_coverage(observed)
        summary["writer_files"] = writer_file_totals(observed)
        summary["diagnostic_residence"] = residence_summary(diagnostics)
        summary["diagnostic_budgets"] = budget_summary(observed)
        summary["unclocked_slots"] = [s["slot"] for s in observed if s["diagnostic_residence"] is None]
        summary["shutdown_boundaries"] = shutdown_boundary_summary(observed)
        summary["writer_limit_shutdown"] = writer_limit_summary(observed)
        summary["post_turn"] = post_turn_summary([s["post_turn"] for s in observed])
        summary["late_queue"] = late_queue_summary([s["late_queue"] for s in observed])
        summary["late_page_work"] = late_work_summary(observed)
        if plan["schema"] in PAIRED["SHORT_PLANS"]:
            summary["overdue_requests"] = overdue_summary(observed)
        arms[side] = summary
    slots.sort(key=lambda s: s["slot"])
    timing = {key: report[key] for key in ("capture_queue_limit", "capture_request_count", "short_after_pages",
                                           "short_after_publications", "idle_window_ms", "writer_runtime_enabled",
                                           "worker_delivery_enabled", "worker_activity_enabled",
                                           "recheck_exercised", "recheck_deferred_pairs",
                                           "diagnostic_fill_depth",
                                           "fill_not_before_ms", "diagnostic_not_before_ms",
                                          "consumer_sampling_ms", "consumer_state_sampling_ms",
                                          "observer_timing_required", "observer_timing_required_by_side")
              if key in report}
    if plan["schema"] in PAIRED["SHORT_PLANS"]:
        timing["request_close_comparison"] = compare_request_close(slots, report["pressure_pairs"])
        timing["overdue_request_comparison"] = compare_progress(
            slots, report["pressure_pairs"], "overdue_request", "overdue_requests")
    return dict(**timing, schema="kn.page_backlog.v1", plan_sha256=plan_sha, snapshot_sha256=snapshot_sha,
                reader_sha256=C["sha"](Path(__file__).read_bytes()), pressure_builds=plan["pressure_builds"],
                idle_load_limits=plan["idle_load_limits"], complete=report["complete"], verdict=report["verdict"],
                page_backlog_arms=arms,
                page_backlog_slots=slots, image_comparison=compare_images(slots, report["pressure_pairs"]),
                shutdown_origin_comparison=compare_progress(slots, report["pressure_pairs"], "shutdown_origin",
                                                            "shutdown_origin"),
                post_turn_comparison=compare_progress(slots, report["pressure_pairs"], "post_turn", "post_turn"),
                late_queue_comparison=compare_progress(slots, report["pressure_pairs"], "late_queue", "late_queue"),
                page_cost_comparison=compare_progress(slots, report["pressure_pairs"], "page_cost", "page_cost"),
                capture_comparison=compare_progress(slots, report["pressure_pairs"], "capture", "capture_timing"),
                writer_progress_comparison=compare_progress(slots, report["pressure_pairs"], "writer_progress",
                                                            "writer_progress"))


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
