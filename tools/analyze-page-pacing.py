"""Reconcile the paced page producer against completed diagnostic drains in the owned fixture."""
import argparse
from bisect import bisect_left, bisect_right
from itertools import combinations
import json
from pathlib import Path
import runpy
import sys


PEAKS = runpy.run_path(str(Path(__file__).with_name("pipeline_delay_peaks.py")))
W = PEAKS["W"]
A, C, R, B = (W[name] for name in ("A", "C", "R", "B"))
u, check, LIMITS = W["u"], W["check"], W["LIMITS"]
FREE = "pressure-short-writing-unpaced"
PACED = "pressure-short-writing-paced"
FIXED = "pressure-short-writing-flush-fixed"
ADAPTIVE = "pressure-short-writing-flush-adaptive"
START_192 = "pressure-short-writing-start-192"
START_128 = "pressure-short-writing-start-128"
STARTS = {START_192: 192, START_128: 128}
MEAN32 = "pressure-short-writing-window-32"
DUAL = "pressure-short-writing-window-dual"
WINDOWS = {MEAN32: "mean32", DUAL: "dual"}
DEPTH_128 = "pressure-short-writing-depth-128"
DEPTH_16 = "pressure-short-writing-depth-16"
DEPTHS = {DEPTH_128: 128, DEPTH_16: 16}
LAUNCH = {f"pressure-short-writing-{first}-first-{size}": (size, first + "_first")
          for size in (16, 128) for first in ("image", "writer")}
LIMIT112 = "pressure-short-writing-limit-112"
LIMIT32 = "pressure-short-writing-limit-32"
RESTORE = "pressure-short-writing-restore-112"
ORDINARY = {LIMIT112: 112, LIMIT32: 32, RESTORE: 32}
RESTORE_FIELDS = "restore_after_close restored_read_ceiling"
RESTORE_ORDER = (LIMIT112, LIMIT32, RESTORE)
RESTORE_CYCLE = tuple(RESTORE_ORDER["ABC".index(i)] for i in "ABCBCACABCBABACACB")
ORDINARY_FIELDS = "read_ahead_ceiling injected_writer_waits"
ENTRY_COSTS = ("ceiling_only_permits", "ceiling_only_wait_us", "short_ceiling_only_permits", "short_ceiling_only_wait_us")
REQUEST_SPLIT = ("before_short_submit_us", "after_short_close_us", "pages_after_short_close",
                 "after_short_permit_us", "after_short_flush_us")
ORDINARY_KEYS = {*ORDINARY_FIELDS.split(), *ENTRY_COSTS, *REQUEST_SPLIT, "limit_112_recording", "limit_32_recording"}
ORDINARY_KEYS |= {*RESTORE_FIELDS.split(), "granted_ceiling", "restored_permits", "restored_over_32",
                  "restore_crossings", "restore_block", "fixed_recording_index", "restored_recording"}
HOLD112 = "pressure-short-writing-hold-112"
HOLD16 = "pressure-short-writing-hold-16"
HOLDS = {HOLD112: 112, HOLD16: 16, "pressure-short-writing-hold-32": 32, "pressure-short-writing-hold-48": 48}
# Every ceiling appears once per position and follows every other
# ceiling once inside a block across each 16-record cycle.
CEILING_ORDER = (16, 32, 112, 48, 32, 48, 16, 112, 48, 112, 32, 16, 112, 16, 48, 32)
CEILING_TIMES = ("fill_to_first_image_read_us", "unheld_overdue_us")
CEILING_KEYS = {*CEILING_TIMES, "ceiling_block", "lower_ceiling_recording", "higher_ceiling_recording"}
HELD_PAGES = tuple(range(160, 273, 16))
HOLD_FIELDS = "held_after_page hold_begin_us hold_return_us"
HOLD_TIMES = ("held_writer_us", "held_at_peak_us", "held_overdue_us", "overdue_wall_us",
              "overdue_pages", "peak_overdue_pages", "short_submit_to_first_us", "short_read_span_us",
              "short_read_tail_us", "held_before_short_read_us", "held_in_short_span_us", "held_in_short_tail_us")
HOLD_KEYS = {*CEILING_KEYS, "held_read_ceiling", "writer_holds", *HOLD_FIELDS.split(), *HOLD_TIMES,
             "hold_112_recording", "hold_16_recording"}
LAUNCH_FIELDS = ("fill_to_writer_us", "last_fill_to_close_us", "first_image_call_us",
                 "page_service_during_image_us", "closes_during_image", "fill_to_manifest_us",
                 "fill_to_bundle_us", "fill_to_short_us", "fill_to_first_poll_us")
DEPTH_TIMES = ("first_31_max_us", "pages_32_to_128_max_us", "after_128_max_us",
               "writer_start_to_128_us", "page_128_to_submit_us")
DEPTH_LATE = ("first_31_late", "pages_32_to_128_late", "after_128_late")
START_TIMES = ("first_128_max_us", "next_64_max_us", "after_192_max_us", "first_128_elapsed_us")
START_LATE = ("first_128_late", "next_64_late", "after_192_late")
INITIAL, LEAD, PAGES = 192, 96, 1024
EVENTS = 2 * PAGES + 22
PROFILE = "page_lead drain_releases read_permits"
KEYS = {"page_pacing", *PROFILE.split(), "pops_before", "pops_after"}
FEEDBACK = "flush_policy flush_updates"
CLOSES = "closed_before closed_after"
RESERVED = KEYS | W["PROBE_KEYS"] | {*FEEDBACK.split(), *CLOSES.split(), "ahead_limit", "flush_post_us"}
RESERVED |= {*START_TIMES, *START_LATE, "startup_fill_pages", "start_192_recording", "start_128_recording"}
WINDOW_FIELDS = ("recent_tighter_updates", "recent_only_blocks", "recent_only_wait_us", "recent_excess_at_grant")
RESERVED |= {*WINDOW_FIELDS, "recent_ahead_limit", "mean32_recording", "dual_recording",
             PEAKS["PAGE"], PEAKS["WAIT"], "mixed_page_peak", "mixed_wait_peak"}
RESERVED |= {*DEPTH_TIMES, *DEPTH_LATE, "depth_128_recording", "depth_16_recording",
             PEAKS["RESUME"], "mixed_resume", "resume_verified"}
RESERVED |= PEAKS["PHASE_KEYS"] | PEAKS["PHASE_OUTPUT"] | PEAKS["CLOSURE_OUTPUT"] | HOLD_KEYS | ORDINARY_KEYS
RESERVED |= {PEAKS["WORK"], "mixed_work", "work_verified", "poll_work"}
RESERVED |= {*LAUNCH_FIELDS, "launch_order", "writer_first_recording", "image_first_recording"}


def releases(trial, records, actions):
    """One cumulative release per nonempty event call, before leaving its turn."""
    batches = trial["drain_batches"]
    ends = [u(turn["end_us"]) for turn in trial["analysis_turns"]
            for decision in turn["decisions"] if decision["selected"] == "pipeline_events"]
    calls = [i for i, action in enumerate(actions) if action[0] == "events"]
    check(type(records) is list and len(calls) == len(ends) == len(batches) - 1, "wrong drain coverage")
    times, counts = [], [0]
    for i, batch, end in zip(calls, batches[:-1], ends, strict=True):
        count = len(batch["removals"])
        if not count:
            continue
        check(len(times) < len(records), "missing release")
        row = records[len(times)]
        C["fields"](row, "pops at_us", "drain release")
        tick, total = u(row["at_us"]), u(row["pops"])
        check(actions[i][2] <= tick <= min(end, actions[i + 1][1]) and total == counts[-1] + count,
              "release outside the completed event stage")
        times.append(tick)
        counts.append(total)
    check(len(times) == len(records) and counts[-1] + len(batches[-1]["removals"]) == EVENTS, "wrong release count")
    return times, counts


def ahead(costs, width):
    total = sum(costs[-width:])
    return 112 if len(costs) < width or not total else max(16, min(112, width * 1_000_000 // total))


def flush_feedback(pages, updates, adaptive, *, window_mode=None):
    """Recompute each update from completed, nonoverlapping writer flushes."""
    check(type(updates) is list and len(updates) == len(pages) == PAGES, "wrong flush population")
    ticks, limits, costs = [], [112], []
    fields = "flush_post_us ahead_limit" + (" recent_ahead_limit" if window_mode else "")
    for page, update in zip(pages, updates, strict=True):
        C["fields"](update, fields, "flush update")
        tick = u(update["flush_post_us"])
        a, b = u(page["flush_start_us"]), u(page["flush_end_us"])
        check((not ticks or ticks[-1] <= a) and a <= b <= u(page["close_end_us"]) <= tick <=
              u(page["reporting"]["hash_start_us"]), "flush update outside completed write")
        costs.append(b - a)
        limit = ahead(costs, 32)
        if window_mode:
            recent = ahead(costs, 8)
            check(u(update["recent_ahead_limit"]) == recent, "wrong short window")
            if window_mode == DUAL:
                limit = min(recent, limit)
        check(u(update["ahead_limit"]) == limit, "wrong flush-based limit")
        ticks.append(tick)
        limits.append(limit)
    return ticks, limits, adaptive


def ceiling_at(ceiling, closed, restore):
    return 112 if restore and closed >= restore else ceiling


def restoration(trial, pages, profile):
    """Use the actual short request and the writer's serial publication order."""
    req = trial["capture_request_profile"]["requests"][1]
    short = [(n, p["id"]) for n, p in enumerate(pages, 1) if p["id"].split(":")[0] == req["id"]]
    check([key for _, key in short] == [f"{req['id']}:{4096 * i}" for i in range(64)],
          "incomplete short close sequence")
    final = short[-1][0]
    check(128 < final < len(pages) and u(profile["restore_after_close"]) == final and
          u(profile["restored_read_ceiling"]) == 112, "wrong restoration boundary")
    return final


def restore_costs(permits, restore):
    lifted = used = crossing = 0
    for n, row in enumerate(permits, 129):
        before, after = u(row["closed_before"]), u(row["closed_after"])
        lifted += after >= restore
        used += after >= restore and n - after > 32
        crossing += before < restore <= after
    return dict(restore_after_close=restore, restored_read_ceiling=112, restored_permits=lifted,
                restored_over_32=used, restore_crossings=crossing)


def window_costs(pages, profile, mode, *, initial=128, ceiling=112, restore=0):
    """Charge the whole pause to the conditions at entry, including later changes."""
    costs, slow, fast = [], [112], [112]
    for p in pages:
        costs.append(u(p["flush_end_us"]) - u(p["flush_start_us"]))
        slow.append(ahead(costs, 32))
        fast.append(ahead(costs, 8))
    blocks = duration = excess = 0
    for n, row in enumerate(profile["read_permits"], initial + 1):
        left, right = u(row["closed_before"]), u(row["closed_after"])
        if (mode == DUAL and u(row["pops_before"]) >= 2 * max(0, n - LEAD) and
                fast[left] < n - left <= min(ceiling_at(ceiling, left, restore), slow[left])):
            blocks += 1
            duration += u(row["finish_us"]) - u(row["start_us"])
        excess += n - right > fast[right]
    return dict(recent_tighter_updates=sum(a < b for a, b in zip(fast, slow, strict=True)),
                recent_only_blocks=blocks, recent_only_wait_us=duration, recent_excess_at_grant=excess)


def close_costs(pages, durations, initial=INITIAL):
    """Locate the first maximum and clip earlier flushes to its queue residence."""
    i = durations.index(max(durations))
    start, end = (u(pages[i][key]) for key in ("queued_us", "dispatched_us"))
    overlap = sum(max(0, min(end, u(p["flush_end_us"])) - max(start, u(p["flush_start_us"])))
                  for p in pages[:i])
    check(0 <= overlap <= end - start, "overlapping writer flushes")
    limit = LIMITS["read_to_close_us"]
    return dict(slowest_page=i + 1, slowest_queue_us=end - start, preceding_flush_us=overlap,
                late_initial_pages=sum(t > limit for t in durations[:initial]),
                late_permitted_pages=sum(t > limit for t in durations[initial:]))


def start_costs(pages, durations, initial):
    """Compare the same ordinals even though permission starts at a different page."""
    groups = (durations[:128], durations[128:192], durations[192:])
    limit = LIMITS["read_to_close_us"]
    return dict(startup_fill_pages=initial,
                first_128_elapsed_us=u(pages[127]["close_end_us"]) - u(pages[0]["read_start_us"]),
                **{key: max(group) for key, group in zip(START_TIMES[:3], groups, strict=True)},
                **{key: sum(t > limit for t in group) for key, group in zip(START_LATE, groups, strict=True)})


def initial_pages(mode):
    if mode in HOLDS or mode in ORDINARY:
        return 128
    if mode in LAUNCH:
        return LAUNCH[mode][0]
    if mode in DEPTHS:
        return DEPTHS[mode]
    if mode in WINDOWS:
        return 128
    return STARTS[mode]


def depth_costs(trial, pages, durations, permits):
    """Keep the previously late ordinals fixed across both queue depths."""
    groups = (durations[:31], durations[31:128], durations[128:])
    writer, = (u(a["begin_us"]) for a in trial["consumer_activities"] if a["task"] == "writer_start")
    submit = u(trial["capture_request_profile"]["requests"][1]["begin_us"])
    returned = u(pages[127]["writer_return_us"])
    check(writer <= returned <= submit, "short request before 128 completed pages")
    check(writer <= u(permits[0]["start_us"]), "permit before writer launch")
    # Before permit n the producer has queued n-1 pages and has observed
    # space. The writer may have removed one page without closing it yet.
    for i, grant in enumerate(permits):
        check(u(grant["closed_before"]) >= i, "permit before queue space")
    limit = LIMITS["read_to_close_us"]
    return dict(writer_start_to_128_us=returned - writer, page_128_to_submit_us=submit - returned,
                **{k: max(g) for k, g in zip(DEPTH_TIMES[:3], groups, strict=True)},
                **{k: sum(t > limit for t in g) for k, g in zip(DEPTH_LATE, groups, strict=True)})


def launch_costs(trial, pages, initial, order):
    """Measure actual writer activity during the first synchronous image call."""
    actions = trial["consumer_activities"]
    writer, = (a for a in actions if a["task"] == "writer_start")
    scan = next(a for a in actions if a["task"] == "image")
    submit = next(a for a in actions if a["task"] == "bundle")
    call = actions.index(writer)
    writer_first = order == "writer_first"
    start = call if writer_first else call - 2
    expected = [writer, scan, submit] if writer_first else [scan, submit, writer]
    check(order in ("image_first", "writer_first") and start > 0 and actions[start:start + 3] == expected and
          actions[start - 1]["task"] == actions[start + 3]["task"] == "poll", "wrong launch sequence")
    barrier = u(actions[start - 1]["end_us"])
    first_poll = u(actions[start + 3]["begin_us"])
    last = pages[initial - 1]
    fill, close = u(last["queued_us"]), u(last["close_end_us"])
    launch, launched = u(writer["begin_us"]), u(writer["end_us"])
    a, b = u(scan["begin_us"]), u(scan["end_us"])
    offered, accepted = u(submit["begin_us"]), u(submit["end_us"])
    check(fill <= barrier <= min(a, launch) and a <= b <= offered <= accepted and launch <= launched and
          (launched <= a if writer_first else accepted <= launch) and
          max(launched, accepted) <= first_poll and launch <= close, "reversed launch boundaries")
    short = u(trial["capture_request_profile"]["requests"][1]["begin_us"])
    image = next(j for j in trial["jobs"] if j.get("family") == "image_reads")
    bundle = next(j for j in trial["jobs"] if j.get("family") == "evidence_bundle")
    sweep = trial["sweeps"][0]
    manifest, returned = u(sweep["manifest_end_us"]), u(bundle["writer_return_us"])
    check(sweep["trigger_read_set_id"] == image["id"] and
          a <= u(image["queued_us"]) <= b and offered <= u(bundle["queued_us"]) <= accepted and
          max(launch, u(image["queued_us"])) <= manifest and
          max(launch, u(bundle["queued_us"])) <= returned and first_poll <= short,
          "first peer receipts or short submission outside launch")
    # The writer is serial. Clip each page service interval to the image
    # call. A close tied with either endpoint has no definite order.
    overlap = sum(max(0, min(b, u(p["writer_return_us"])) - max(a, u(p["dispatched_us"]))) for p in pages)
    closed = sum(a < u(p["close_end_us"]) < b for p in pages)
    check(overlap <= b - a and (writer_first or not (overlap or closed)), "impossible startup overlap")
    return dict(launch_order=order, fill_to_writer_us=launch - fill, last_fill_to_close_us=close - fill,
                first_image_call_us=b - a, page_service_during_image_us=overlap, closes_during_image=closed,
                fill_to_manifest_us=manifest - fill, fill_to_bundle_us=returned - fill,
                fill_to_short_us=short - fill, fill_to_first_poll_us=first_poll - fill)


def permits(pages, records, times, counts, paced, feedback=None, *, initial=INITIAL, restore=0):
    """An observation tied with a release may precede or follow that release."""
    check(type(records) is list and len(records) == PAGES - initial and len(pages) == PAGES, "wrong permit count")
    position = {total: i for i, total in enumerate(counts)}
    previous = blocked = elapsed = longest = spent = 0
    last_closed = limited = both = beyond = peak = 0
    fields = "start_us pops_before finish_us pops_after"
    if feedback:
        posts, limits, adaptive = feedback
        fields += " " + CLOSES
        if restore:
            fields += " granted_ceiling"

    def observed(tick, pops):
        return pops in position and bisect_left(times, tick) <= position[pops] <= bisect_right(times, tick)

    for number, row in enumerate(records, initial + 1):
        C["fields"](row, fields, "read permit")
        start, end = u(row["start_us"]), u(row["finish_us"])
        before, after = u(row["pops_before"]), u(row["pops_after"])
        check(u(pages[number - 2]["queued_us"]) <= start <= end <= u(pages[number - 1]["read_start_us"]),
              "permit outside successive page operations")
        check(previous <= before <= after and observed(start, before) and observed(end, after),
              "permit did not observe completed drains")
        need = 2 * max(0, number - LEAD)
        wait = paced and before < need
        if feedback:
            left, right = u(row["closed_before"]), u(row["closed_after"])
            check(last_closed <= left <= right < number and
                  bisect_left(posts, start) <= left <= bisect_right(posts, start) and
                  bisect_left(posts, end) <= right <= bisect_right(posts, end), "wrong closed page count")
            if restore:
                check(u(row["granted_ceiling"]) == ceiling_at(32, right, restore), "wrong grant ceiling")
            short = number - left > limits[left]
            limited += short
            both += short and wait
            beyond += number - right > limits[right]
            peak = max(peak, number - right)
            wait = wait or (adaptive and short)
            # Tightening during a drain wait must affect the final grant.
            check(not adaptive or number - right <= limits[right], "page exceeds current flush limit")
            check(wait or left == right, "flush update inside a nonwaiting permit")
            last_closed = right
        if wait:
            check(after >= need, "read released too soon")
            blocked += 1
            elapsed += end - start
            longest = max(longest, end - start)
        else:
            check(before == after, "cursor advanced inside a nonwaiting permit")
        previous = after
        spent += end - start
    result = dict(permit_checks=len(records), permit_elapsed_us=spent, paced_waits=blocked,
                  paced_wait_us=elapsed, longest_paced_wait_us=longest, last_permit_pops=previous)
    if feedback:
        result.update(min_ahead_limit=min(limits), max_pages_ahead=peak, over_limit_at_entry=limited,
                      both_limits_at_entry=both, over_limit_at_grant=beyond)
    return result


def short_intervals(trial, pages, reads):
    # A tighter ceiling can move the wait before the last read. Start
    # at the observed call boundary, not the unobserved admission time.
    request = trial["capture_request_profile"]["requests"][1]
    short = [period for p, period in zip(pages, reads, strict=True) if p["id"].split(":")[0] == request["id"]]
    check(len(short) == 64, "wrong short request population")
    submit, first = u(request["begin_us"]), short[0][0]
    last, close = short[-1]
    check(submit <= first <= last <= close, "invalid short read span")
    return request["id"], submit, first, last, close


def ceiling_entries(pages, permits, limits, ceiling, short_id, restore=0):
    """Classify a permit at entry. Drain or flush constraints can change during its wait."""
    count = elapsed = short_count = short_elapsed = 0
    for n, row in enumerate(permits, 129):
        closed = u(row["closed_before"])
        if u(row["pops_before"]) >= 2 * (n - LEAD) and ceiling_at(ceiling, closed, restore) < n - closed <= limits[closed]:
            duration = u(row["finish_us"]) - u(row["start_us"])
            count += 1
            elapsed += duration
            if pages[n - 1]["id"].split(":")[0] == short_id:
                short_count += 1
                short_elapsed += duration
    return dict(ceiling_only_permits=count, ceiling_only_wait_us=elapsed,
                short_ceiling_only_permits=short_count, short_ceiling_only_wait_us=short_elapsed)


def after_short_costs(pages, permits, short_id, submit, close):
    """Split elapsed time at submission and the final short page close."""
    first, last = u(pages[0]["read_start_us"]), u(pages[-1]["close_end_us"])
    check(first <= submit <= close <= last, "short completion outside page run")
    final = max(i for i, p in enumerate(pages) if p["id"].split(":")[0] == short_id)
    check(u(pages[final]["close_end_us"]) == close, "wrong short close")

    def overlap(records, begin, end):
        return sum(max(0, min(last, u(r[end])) - max(close, u(r[begin]))) for r in records)

    # Permit and flush intervals can overlap each other. Keep them separate.
    return dict(before_short_submit_us=submit - first, after_short_close_us=last - close,
                pages_after_short_close=len(pages) - final - 1,
                after_short_permit_us=overlap(permits, "start_us", "finish_us"),
                after_short_flush_us=overlap(pages, "flush_start_us", "flush_end_us"))


def ordinary_costs(trial, pages, profile, limits, ceiling, restore=0):
    reads = B["LOAD"]["intervals"](pages, "read_start_us", "close_end_us")
    short_id, submit, first, last, close = short_intervals(trial, pages, reads)
    late = PEAKS["page_closure"](trial, LIMITS["read_to_close_us"])["late_closure"]
    entries = ceiling_entries(pages, profile["read_permits"], limits, ceiling, short_id, restore)
    split = after_short_costs(pages, profile["read_permits"], short_id, submit, close)
    return dict(read_ahead_ceiling=ceiling, injected_writer_waits=0, **entries, **split,
                short_submit_to_first_us=first - submit, short_read_span_us=last - first,
                short_read_tail_us=close - last, overdue_wall_us=late["overdue_wall_us"],
                overdue_pages=late["overdue_pages"], peak_overdue_pages=late["peak_overdue_pages"])


def hold_costs(trial, pages, profile, ceiling):
    """A hold starts after close and ends before the writer posts that close."""
    rows = profile["writer_holds"]
    check(u(profile["held_read_ceiling"]) == ceiling and type(rows) is list and
          len(rows) == len(HELD_PAGES), "wrong hold population or read ceiling")
    holds = []
    for n, row in zip(HELD_PAGES, rows, strict=True):
        C["fields"](row, HOLD_FIELDS, "writer hold")
        page, begin, end = (u(row[k]) for k in HOLD_FIELDS.split())
        post = u(profile["flush_updates"][n - 1]["flush_post_us"])
        check(page == n and u(pages[n - 1]["close_end_us"]) <= begin <= end <= post and
              end - begin >= 400000, "hold outside its completed page or shorter than requested")
        holds.append((begin, end))
    limit = LIMITS["read_to_close_us"]
    closure = PEAKS["page_closure"](trial, limit)
    late = closure["late_closure"]
    reads = B["LOAD"]["intervals"](pages, "read_start_us", "close_end_us")
    overdue = [(a + limit, b) for a, b in reads if b - a > limit]
    # Windows are the disjoint holds. Merge overlapping overdue pages
    # before measuring time in them, even if hundreds are late together.
    covered = B["LOAD"]["covered"]
    peak = closure["slowest_close"]
    at_peak = sum(covered(holds, [reads[peak["page_attempt"] - 1]]))
    during = sum(covered(holds, overdue))
    check(during <= sum(late["outside_page_flush"].values()) and
          at_peak <= sum(peak["outside_page_flush"].values()), "hold counted as flush")
    _, submit, first, last, close = short_intervals(trial, pages, reads)
    before, middle, tail = covered([(submit, first), (first, last), (last, close)], holds)
    return dict(held_read_ceiling=ceiling, held_writer_us=sum(b - a for a, b in holds),
                short_submit_to_first_us=first - submit, short_read_span_us=last - first,
                short_read_tail_us=close - last, held_before_short_read_us=before,
                held_in_short_span_us=middle, held_in_short_tail_us=tail,
                held_at_peak_us=at_peak, held_overdue_us=during,
                overdue_wall_us=late["overdue_wall_us"], overdue_pages=late["overdue_pages"],
                peak_overdue_pages=late["peak_overdue_pages"])


def ceiling_measurements(runs, pages, pacing, known):
    """Keep the complete controls and the initial image in the comparison."""
    check([r["name"] for r in runs] == ["pages", "mixed", "capacity", "stop_in_page"],
          "wrong ceiling trials")
    spans = []
    for run in runs:
        events = run["consumer_activities"]
        start, end = u(events[0]["begin_us"]), u(events[-1]["end_us"])
        check(start <= end and (not spans or spans[-1][1] < start), "overlapping ceiling trials")
        spans.append((start, end))
    R["register_page_times"](runs[0], known)
    mixed = runs[1]
    fill = u(pages[127]["queued_us"])
    call = next(x for x in mixed["consumer_activities"] if x["task"] == "image")
    image = next(x for x in mixed["jobs"] if x.get("family") == "image_reads")
    first = u(image["first_read_start_us"])
    check(fill <= u(call["begin_us"]) <= first <= u(image["last_read_end_us"]) <=
          u(image["queued_us"]) <= u(call["end_us"]), "first image read outside its call")
    pacing["fill_to_first_image_read_us"] = first - fill
    if "held_overdue_us" in pacing:
        pacing["unheld_overdue_us"] = pacing["overdue_wall_us"] - pacing["held_overdue_us"]
    return spans[0][0], spans[-1][1]


def analyze(raw, known, *, ceilings=False):
    occurrences = {}

    def unique(items):
        obj = B["LOAD"]["unique_object"](items)
        for key in RESERVED.intersection(obj):
            occurrences[key] = occurrences.get(key, 0) + 1
        return obj

    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique)
    mode = data["mode"]
    held = mode in HOLDS
    check(not ceilings or held, "expected a writer hold recording")
    ordinary = mode in ORDINARY
    launch = ordinary or held or mode in LAUNCH
    depth = mode in DEPTHS or launch
    windows = mode in WINDOWS or depth
    window_mode = DUAL if depth else mode if windows else None
    start = mode in STARTS or windows
    initial = initial_pages(mode) if start else INITIAL
    sampled = start or mode in (FIXED, ADAPTIVE)
    check((mode in (FREE, PACED) and data["schema"] == "kn.page_pacing_test.v1") or
          (mode in (FIXED, ADAPTIVE) and data["schema"] == "kn.page_pacing_test.v2") or
          (mode in STARTS and data["schema"] == "kn.page_pacing_test.v3") or
          (mode in WINDOWS and data["schema"] == "kn.page_pacing_test.v4") or
          (mode in DEPTHS and data["schema"] == "kn.page_pacing_test.v5") or
          (mode in LAUNCH and data["schema"] == "kn.page_pacing_test.v6") or
          (held and data["schema"] == "kn.page_pacing_test.v7") or
          (ordinary and mode != RESTORE and data["schema"] == "kn.page_pacing_test.v8") or
          (mode == RESTORE and data["schema"] == "kn.page_pacing_test.v9"), "wrong pacing fixture")
    expected = dict.fromkeys(KEYS, 1)
    expected.update(pops_before=PAGES - initial, pops_after=PAGES - initial)
    if sampled:
        expected.update(dict.fromkeys(FEEDBACK.split(), 1))
        expected.update(dict.fromkeys(CLOSES.split(), PAGES - initial))
        expected.update(ahead_limit=PAGES, flush_post_us=PAGES)
    if windows:
        expected.update({PEAKS["PAGE"]: 4, PEAKS["WAIT"]: 4, "recent_ahead_limit": PAGES})
    if depth:
        expected[PEAKS["RESUME"]] = 4
    if launch:
        expected["launch_order"] = 1
    if held:
        expected.update(held_read_ceiling=1, writer_holds=1)
        expected.update(dict.fromkeys(HOLD_FIELDS.split(), len(HELD_PAGES)))
    if ordinary:
        expected.update(dict.fromkeys(ORDINARY_FIELDS.split(), 1))
    if mode == RESTORE:
        expected.update(dict.fromkeys(RESTORE_FIELDS.split(), 1), granted_ceiling=PAGES - initial)
    check(occurrences == expected, "missing or misplaced pacing fields")
    if windows:
        check(len(data["runs"]) == 4, "missing window control")
        saved = [(r["status"].pop(PEAKS["PAGE"]), r["status"].pop(PEAKS["WAIT"])) for r in data["runs"]]
    if depth:
        snapshots = [r["status"].pop(PEAKS["RESUME"]) for r in data["runs"]]
    trial = data["runs"][1]
    check("page_pacing" in trial and type(trial["page_pacing"]) is dict, "missing mixed pacing")
    profile = trial.pop("page_pacing")
    fields = PROFILE + (" " + FEEDBACK if sampled else "")
    if held:
        fields += " held_read_ceiling writer_holds"
    if ordinary:
        fields += " " + ORDINARY_FIELDS
        if mode == RESTORE:
            fields += " " + RESTORE_FIELDS
        check(u(profile["read_ahead_ceiling"]) == ORDINARY[mode] and u(profile["injected_writer_waits"]) == 0,
              "wrong ordinary read ceiling or injected writer wait")
    C["fields"](profile, fields + (" launch_order" if launch else ""), "page pacing")
    writer_first = False
    if launch:
        order = "writer_first" if ordinary or held else LAUNCH[mode][1]
        check(profile["launch_order"] == order, "wrong launch order")
        writer_first = order == "writer_first"
    if sampled:
        policy = WINDOWS.get(window_mode, "adaptive" if start or mode == ADAPTIVE else "fixed")
        check(profile["flush_policy"] == policy, "wrong flush policy")
    paced = mode != FREE
    check(profile["page_lead"] == ("96" if paced else "0"), "wrong page lead")
    # Use the selected depth for the physical queue and initial fill.
    # The first ordinary wave still requires 128 completed pages.
    workload = f"pressure-short-writing-start-{initial}" if start else "pressure-short-writing-192"
    base = dict(data, schema="kn.idle_load_test.v11", mode=workload)
    report = A["analyze"](base, start_fill=initial if start else None, writer_first=writer_first)
    actions = list(A["stream"](trial))
    pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
    times, counts = releases(trial, profile["drain_releases"], actions)
    feedback = flush_feedback(pages, profile["flush_updates"], start or mode == ADAPTIVE,
                              window_mode=window_mode) if sampled else None
    ceiling = ORDINARY.get(mode, HOLDS.get(mode, 112))
    restore = restoration(trial, pages, profile) if mode == RESTORE else 0
    if ordinary or held:
        posts, limits, adaptive = feedback
        clipped = [min(ceiling_at(ceiling, i, restore), limit) for i, limit in enumerate(limits)]
        feedback = (posts, clipped, adaptive)
    pacing = permits(pages, profile["read_permits"], times, counts, paced, feedback, initial=initial, restore=restore)
    if restore:
        pacing.update(restore_costs(profile["read_permits"], restore))
    values, _ = C["measurements"](A, trial, report)
    close = [u(p["close_end_us"]) - u(p["read_start_us"]) for p in pages]
    if sampled:
        pacing.update(close_costs(pages, close, initial))
    if start:
        pacing.update(start_costs(pages, close, initial))
    if depth:
        pacing.update(depth_costs(trial, pages, close, profile["read_permits"]))
    if launch:
        pacing.update(launch_costs(trial, pages, initial, order))
    close.sort()
    values.update(read_to_close_us=close, run_wait_us=[sum(values["writer_wait_us"])])
    maxima = {key: max(items, default=None) for key, items in values.items()}
    exceeded = [k for k, v in maxima.items() if v is not None and v > LIMITS[k]]
    check(maxima["shutdown_pops"] == EVENTS - counts[-1] and
          (not paced or maxima["shutdown_pops"] <= EVENTS - 2 * (PAGES - LEAD)), "shutdown population mismatch")
    bounds = {name: req["from_admission_us"]["last_close"] for name, req in
              zip(("long", "short"), report["request_fairness"]["requests"], strict=True)}
    pacing.update(page_lead=u(profile["page_lead"]), drain_releases=len(times),
                  page_close_p99_us=close[(99 * len(close) - 1) // 100],
                  capture_backpressure_us=report["capture_backpressure_us"],
                  first_read_to_last_close_us=report["first_read_to_last_close_us"])
    R["register_page_times"](trial, known)
    result = dict(receipt_sha256=C["sha"](raw), mode=mode, page_pacing=pacing, pressure_maxima=maxima,
                  exceeded=exceeded, request_close_bounds_us=bounds)
    if windows:
        page, wait = PEAKS["reconcile"](data, saved)
        result.update(mixed_page_peak=page, mixed_wait_peak=wait)
        pacing.update(window_costs(pages, profile, window_mode, initial=initial, ceiling=ceiling, restore=restore))
    if held:
        pacing.update(hold_costs(trial, pages, profile, HOLDS[mode]))
    if depth:
        observed = [PEAKS["progress_for"](r) for r in data["runs"]]
        check(observed == snapshots, "poll status differs from the recorded timeline")
        result.update(mixed_resume=observed[1], resume_verified=True)
    if ordinary:
        # Classify entry using the recomputed flush limits before clipping.
        pacing.update(ordinary_costs(trial, pages, profile, limits, ceiling, restore))
    if ceilings or ordinary:
        return result, ceiling_measurements(data["runs"], pages, pacing, known)
    return result, (actions[0][1], actions[-1][2])


def differences(baseline, candidate, extra, *, producer):
    changes = {}
    for key in LIMITS:
        a, b = baseline["pressure_maxima"][key], candidate["pressure_maxima"][key]
        changes[key] = None if a is None or b is None else b - a
    for key in ("page_close_p99_us", "capture_backpressure_us", "paced_wait_us",
                "first_read_to_last_close_us", *extra):
        changes[key] = candidate["page_pacing"][key] - baseline["page_pacing"][key]
    if producer:
        changes["producer_wait_us"] = changes["capture_backpressure_us"] + changes["paced_wait_us"]
    close = {}
    for name in ("long", "short"):
        a, b = (row["request_close_bounds_us"][name] for row in (baseline, candidate))
        close[name] = dict(lower=b["lower"] - a["upper"], upper=b["upper"] - a["lower"])
    return dict(pacing_delta=changes, request_close_delta_us=close)


def compare_ceilings(rows, order):
    """Pair only within blocks. Subtract the smaller ceiling from the larger."""
    check(len(rows) == len(order) and len(rows) in (16, 32), "expected one or two complete ceiling cycles")
    check(all(a[1] < b[0] for a, b in zip(order, order[1:])), "ceiling recordings out of order")
    caps = [HOLDS.get(r["mode"]) for r in rows]
    check(tuple(caps) == CEILING_ORDER * (len(rows) // 16), "wrong ceiling order")
    fields = (*START_TIMES, *START_LATE, *DEPTH_TIMES, *DEPTH_LATE, *LAUNCH_FIELDS, *HOLD_TIMES,
              *CEILING_TIMES, "max_pages_ahead", "slowest_queue_us")
    pairs = []
    for i in range(0, len(rows), 4):
        ranked = sorted(range(i, i + 4), key=caps.__getitem__)
        for left, right in combinations(ranked, 2):
            delta = differences(rows[left], rows[right], fields, producer=True)
            pairs.append(dict(ceiling_block=i // 4 + 1, lower_ceiling_recording=left + 1,
                              higher_ceiling_recording=right + 1, **delta))
    return pairs


ORDINARY_TIMES = (*ENTRY_COSTS, *REQUEST_SPLIT, "fill_to_first_image_read_us", "max_pages_ahead", "slowest_queue_us",
                 "short_submit_to_first_us", "short_read_span_us", "short_read_tail_us",
                 "overdue_pages", "overdue_wall_us", "peak_overdue_pages")


def compare_restoration(rows, order):
    """In every triplet compare restoration with each fixed ceiling."""
    check(len(rows) == len(order) and len(rows) in (18, 36), "expected complete restoration cycles")
    check(all(a[1] < b[0] for a, b in zip(order, order[1:])), "restoration recordings out of order")
    modes = tuple(row["mode"] for row in rows)
    check(modes == RESTORE_CYCLE * (len(rows) // 18), "wrong restoration order")
    fields = (*START_TIMES, *START_LATE, *DEPTH_TIMES, *DEPTH_LATE, *LAUNCH_FIELDS, *ORDINARY_TIMES)
    pairs = []
    for i in range(0, len(rows), 3):
        indices = {modes[k]: k for k in range(i, i + 3)}
        right = indices[RESTORE]
        for mode in (LIMIT112, LIMIT32):
            left = indices[mode]
            delta = differences(rows[left], rows[right], fields, producer=True)
            pairs.append(dict(restore_block=i // 3 + 1, fixed_recording_index=left + 1,
                              restored_recording=right + 1, **delta))
    return pairs


def compare(rows, order):
    check(len(rows) == len(order) and 4 <= len(rows) <= 32 and len(rows) % 4 == 0, "incomplete pacing block")
    check(all(a[1] < b[0] for a, b in zip(order, order[1:])), "pacing recordings out of order")
    first = rows[0]["mode"]
    held = first in HOLDS
    ordinary = first in ORDINARY
    launch = ordinary or held or first in LAUNCH
    depth = launch or first == DEPTH_128
    windows = rows[0]["mode"] == MEAN32
    start = depth or windows or rows[0]["mode"] == START_192
    sampled = rows[0]["mode"] == FIXED
    modes = ((DEPTH_128, DEPTH_16) if depth else (MEAN32, DUAL) if windows else
             (START_192, START_128) if start else
             (FIXED, ADAPTIVE) if sampled else (FREE, PACED))
    if ordinary:
        modes = (LIMIT112, LIMIT32)
    elif held:
        modes = (HOLD112, HOLD16)
    elif launch:
        size = initial_pages(first)
        modes = (f"pressure-short-writing-image-first-{size}", f"pressure-short-writing-writer-first-{size}")
    extra = ()
    if start:
        extra += (*START_TIMES, *START_LATE)
    if depth:
        extra += (*DEPTH_TIMES, *DEPTH_LATE)
    if launch:
        extra += LAUNCH_FIELDS
    if held:
        extra += HOLD_TIMES
    if ordinary:
        extra += ORDINARY_TIMES
    pairs = []
    for i in range(0, len(rows), 2):
        left, right = (i, i + 1) if i % 4 == 0 else (i + 1, i)
        baseline, candidate = rows[left], rows[right]
        check((baseline["mode"], candidate["mode"]) == modes, "expected one pacing family in ABBA order")
        delta = differences(baseline, candidate, extra, producer=sampled or start)
        if ordinary:
            indices = dict(limit_112_recording=left + 1, limit_32_recording=right + 1)
        elif held:
            indices = dict(hold_112_recording=left + 1, hold_16_recording=right + 1)
        elif launch:
            indices = dict(image_first_recording=left + 1, writer_first_recording=right + 1)
        elif depth:
            indices = dict(depth_128_recording=left + 1, depth_16_recording=right + 1)
        elif windows:
            indices = dict(mean32_recording=left + 1, dual_recording=right + 1)
        elif start:
            indices = dict(start_192_recording=left + 1, start_128_recording=right + 1)
        elif sampled:
            indices = dict(fixed_recording=left + 1, adaptive_recording=right + 1)
        else:
            indices = dict(unpaced_recording=left + 1, paced_recording=right + 1)
        pairs.append(dict(**indices, **delta))
    return pairs


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", required=True, nargs=2, metavar=("RECORDING", "SHA256"),
                        help="one recording (including hold-32 or hold-48), or ABBA blocks of "
                             "unpaced/paced, flush-fixed/adaptive, "
                             "start-192/128, window-32/dual, depth-128/16, image-first/writer-first at one depth, "
                             "hold-112/16 or limit-112/32 without added waits")
    comparisons = parser.add_mutually_exclusive_group()
    comparisons.add_argument("--compare-restoration", action="store_true",
                             help="compare fixed 112/32 with restore-112 in one or two balanced 18-run cycles")
    comparisons.add_argument("--compare-ceilings", action="store_true",
                             help="compare 16/32/48/112-page writer hold ceilings in one or two balanced 16-run cycles")
    options = parser.parse_args(args)
    inputs = options.input
    if options.compare_ceilings:
        check(len(inputs) in (16, 32), "expected one or two complete ceiling cycles")
    if options.compare_restoration:
        check(len(inputs) in (18, 36), "expected one or two complete restoration cycles")
    else:
        check(len(inputs) == 1 or (len(inputs) <= 32 and len(inputs) % 4 == 0), "expected one record or complete blocks")
    known, rows, order = set(), [], []
    for path, digest in inputs:
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        check(C["sha"](raw) == C["pin"](digest), "wrong pacing digest")
        row, span = analyze(raw, known, ceilings=options.compare_ceilings)
        rows.append(row)
        order.append(span)
    if options.compare_restoration:
        pairs = compare_restoration(rows, order)
    elif options.compare_ceilings:
        pairs = compare_ceilings(rows, order)
    else:
        pairs = compare(rows, order) if len(rows) > 1 else []
    first = rows[0]["mode"]
    schema = ("kn.page_pacing.v10" if options.compare_restoration or first == RESTORE else
              "kn.page_pacing.v9" if first in ORDINARY else "kn.page_pacing.v8" if options.compare_ceilings else
              "kn.page_pacing.v7" if first in HOLDS else "kn.page_pacing.v6" if first in LAUNCH else
              "kn.page_pacing.v5" if first in DEPTHS else
              "kn.page_pacing.v4" if first in WINDOWS else "kn.page_pacing.v3" if first in STARTS else
              "kn.page_pacing.v2" if first in (FIXED, ADAPTIVE) else "kn.page_pacing.v1")
    result = dict(schema=schema, reference_limits=LIMITS, pacing_recordings=rows, pacing_pairs=pairs)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, AssertionError, LookupError, AttributeError, StopIteration,
            RecursionError, OverflowError) as error:
        print(f"page pacing analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
