"""Check diagnostic queue clock order, consumer overlap and optional native recordings."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import runpy
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("analyze-diagnostic-drain.py")
M = runpy.run_path(str(SCRIPT))
Oracle = M["CHECK"]["Oracle"]
histogram = M["histogram"]


def reject(oracle, check, label):
    try:
        check()
    except (AssertionError, KeyError, TypeError, ValueError):
        oracle.check(True, label)
    else:
        raise AssertionError(f"accepted {label}")


def handoff_controls(oracle):
    # Only the first outstanding crossing starts the clock. Keep each
    # decision distinct, including the probe that ends at exactly 1 ms.
    def row(n, depth, crossing, sent, removed, unlocked, returned, cpu, ready, begin, done, back):
        return dict(pop_number=str(n), depth_before_pop=str(depth), removed_us=str(removed),
                    pop_check_us=str(removed), record_begin_us=str(begin), record_end_us=str(begin),
                    record_cost=dict(record_thread_cpu=dict(start_us=str(cpu), finish_us=str(begin))),
                    pop_handoff=dict(deferred_crossing=crossing, space_notice=sent, unlocked_us=str(unlocked),
                                     pop_return_us=str(returned), entry_check_us=str(ready),
                                     completion_check_us=str(done), completion_return_us=str(back)))

    first = row(1, 384, True, "none", 0, 1, 2, 3, 4, 4, 5, 5)
    second = row(2, 384, True, "entry", 998, 999, 999, 999, 1000, 1010, 1010, 1010)
    batch = dict(removals=[first, second], shutdown=False, exit_check_us="1011",
                 drain_end_us="1013", exit_space_notice=False)
    trial = dict(drain_batches=[batch], pop_handoff_schema="kn.pop_handoff.v1")
    cursor = dict(wait_pops="0", relief_pop="2", relief_us="998", resume_pops="2", resumed_us="1011")
    page = dict(reporting=dict(consumer_wait=cursor, stop_observed=False, first_wait_us="0"))

    def replay():
        return M["pop_handoffs"](oracle, trial, [page])["pop_handoff_metrics"]

    def signals():
        return list(M["batch_notices"](oracle, batch))

    oracle.check(signals() == [([1, 2], "entry_deadline", 1000, 1010)], "refill preserves oldest deadline")
    for resume, position, after in ((999, "before", 0), (1000, "within_or_tied", 0), (1009, "within_or_tied", 0),
                                    (1010, "within_or_tied", 0), (1011, "after", 1)):
        cursor["resumed_us"] = str(resume)
        page["reporting"]["pressure_sleep_us"] = str(resume)
        out = replay()
        oracle.check(out["deferred_crossings"] == 2 and sum(out["notice_counts"].values()) == 1 and
                     out["writer_handoffs"][0]["deferred_notice"] ==
                     dict(origin_pop=1, reason="entry_deadline", to_notice_us=2, notice_bracket_us=10,
                          resume_position=position, after_notice_us=after), "resume compared with notification bracket")
    page["reporting"]["pressure_sleep_us"] = "1"
    reject(oracle, replay, "claimed crossing before the writer registered")
    page["reporting"]["pressure_sleep_us"] = "1011"
    hand = second["pop_handoff"]
    for obj, key, value in ((batch, "shutdown", True), (batch, "exit_space_notice", True),
                            (second, "depth_before_pop", "383"), (hand, "deferred_crossing", 1),
                            (hand, "unlocked_us", "997"), (hand, "pop_return_us", "1000"),
                            (hand, "entry_check_us", "999"), (hand, "completion_check_us", "1009"),
                            (hand, "completion_return_us", "1012"), (hand, "space_notice", "none"),
                            (first["pop_handoff"], "deferred_crossing", False)):
        old, obj[key] = obj[key], value
        reject(oracle, replay, "invalid handoff " + key)
        obj[key] = old
    reject(oracle, lambda: M["pop_handoffs"](Oracle(), trial, []), "unmatched registration")
    batch["removals"] = [row(1, 384, True, "pop", 0, 1000, 1001, 1001, 1002, 1002, 1003, 1003)]
    oracle.check(signals() == [([1], "unlock_deadline", 1000, 1001)], "unlock delay alone expires the head start")
    batch["removals"] = [row(1, 384, True, "completion", 0, 1, 2, 3, 999, 999, 1000, 1002)]
    oracle.check(signals() == [([1], "completion_deadline", 1000, 1002)], "completion check can release")
    batch.update(removals=[first], exit_space_notice=True)
    oracle.check(signals() == [([1], "drain_exit", 1011, 1013)], "exit flush after last record")
    batch["exit_check_us"] = None
    oracle.check(signals() == [([1], "drain_exit", 5, 1013)], "capacity exit has no last clock check")
    middle = [row(n, 385 - n, False, "none", *([6] * 8)) for n in range(2, 128)]
    batch.update(removals=[first, *middle, row(128, 257, False, "pop", 20, 21, 22, 23, 24, 24, 25, 25)],
                 exit_check_us="1011", exit_space_notice=False)
    oracle.check(signals() == [([1], "low_water", 21, 22)], "depth release before 1 ms")
    # A new writer can start waiting after a pop, during the interval
    # before that event is recorded. Clip the previous entry to that wait.
    batch["removals"] = [row(1, 385, False, "none", 1, 5, 6, 7, 10, 10, 14, 14),
                         row(2, 384, False, "none", 20, 21, 22, 23, 24, 24, 25, 25)]
    cursor.update(wait_pops="1", relief_us="20", resumed_us="22")
    page["reporting"].update(first_wait_us="4", pressure_sleep_us="2")
    reject(oracle, replay, "missing last registered crossing even with a tied clock")
    page["reporting"]["pressure_sleep_us"] = "0"
    wake = replay()["writer_handoffs"][0]
    oracle.check(wake["deferred_notice"] is None and wake["other_to_first_pop_us"] == 10 and
                 wake["previous_entry_us"] == dict(through_unlock=1, pop_policy=1, to_cpu_query=1,
                                                    cpu_query_to_check=3, entry_policy=0),
                 "previous removal only and no inferred signal before registration")


def lock_controls(oracle):
    batch = dict(removals=[], shutdown=False, exit_reason="empty", exit_check_us="25",
                 drain_end_us="30", exit_space_notice=False)
    trial = dict(drain_batches=[batch], pop_handoff_schema="kn.pop_handoff.v1")
    lock = dict(lock_request_us="26", lock_acquired_us="28")

    def replay():
        return M["pop_handoffs"](oracle, trial, [])["pop_handoff_metrics"]

    oracle.check("empty_lock_parts_us" not in replay(), "older traces cannot measure locks")
    batch["empty_pop_lock"] = lock
    for schema in ("kn.pop_handoff.v1", None):
        if schema is None:
            del trial["pop_handoff_schema"]
        reject(oracle, replay, "undeclared empty lock")
    trial["pop_handoff_schema"] = "kn.pop_handoff.v2"
    result = replay()
    oracle.check({k: v["sum_us"] for k, v in result["empty_lock_parts_us"].items()} ==
                 dict(check_to_lock=1, lock_acquisition=2) and
                 all(v["samples"] == 0 for v in result["pop_lock_parts_us"].values()),
                 "an empty pop has no removal or measured release")
    for value in (None, {}, dict(lock, extra="1"), dict(lock, lock_request_us=False),
                  dict(lock, lock_request_us="026"), dict(lock, lock_request_us="24"),
                  dict(lock, lock_acquired_us="25"), dict(lock, lock_acquired_us="31")):
        batch["empty_pop_lock"] = value
        reject(oracle, replay, "bad empty clock")
    del batch["empty_pop_lock"]
    reject(oracle, replay, "missing empty lock")
    batch.update(empty_pop_lock=lock, exit_reason="budget")
    reject(oracle, replay, "budget exit has no attempted pop")
    batch["empty_pop_lock"] = None
    oracle.check(not replay()["empty_lock_parts_us"]["check_to_lock"]["samples"], "explicit absent attempt")
    tied = M["pop_lock_spans"](dict(lock_request_us="1", lock_acquired_us="1"), 1, 1)
    oracle.check(list(tied.values()) == [(1, 1)] * 3, "same clock allowed at every step")


def steady_check_controls(oracle, empty):
    # A zero-pop budget exit, a late removal admitted 1 us before
    # expiry, then a full queue with no terminal check.
    first = dict(drain_start_us="300", prepared_us="310", first_check_us="10300", first_check_ms="10",
                 drain_end_us="10301", exit_check_ms="10", exit_check_us="10300", exit_reason="budget",
                 removals=[], budget_ms="10", final=False, shutdown=False)

    def pop(n, depth, decision, removed, end):
        return dict(pop_number=str(n), depth_before_pop=str(depth), pop_check_us=str(decision),
                    removed_us=str(removed), record_begin_us=str(removed), record_end_us=str(end))

    rows = [pop(1, 2, 10305, 10306, 10307), pop(2, 1, 20303, 20304, 20306)]
    delayed = dict(first, drain_start_us="10304", prepared_us="10305", first_check_us="10305",
                   first_check_ms="0", drain_end_us="20307", exit_check_us="20306", removals=rows)
    full = dict(first, drain_start_us="20309", prepared_us="20310", first_check_us="20310", first_check_ms="0",
                drain_end_us="20311", exit_reason="limit", exit_check_us=None, exit_check_ms=None,
                removals=[pop(i + 3, 512 - i, 20310, 20310, 20310) for i in range(512)])
    totals = dict(empty, drain_calls="3", events_popped="514", peak_batch="512", record_elapsed_us="3",
                  first_budget_exits="1", budget_exits="2", limit_exits="1", relief_crossings="1",
                  to_first_check=histogram([9990, 0, 0]), between_drains=histogram([3, 2]),
                  drain_setup=histogram([10, 1, 1]), to_first_pop=histogram([2, 1]),
                  record_calls=histogram([0, 3, 0]), drain_elapsed=histogram([10001, 10003, 2]))
    summary = dict(schema="kn.diagnostic_drain.v3", collection_id="1", clock_domain="collector_steady_us",
                   percentiles="log2_bucket_upper_bounds", normal=totals, shutdown=empty)
    trial = dict(name="owned", drain_batches=[first, delayed, full], drain_summary=summary)

    def read():
        return M["drains"](oracle, trial, "1", False, record_fixture=True)

    runs, pops = read()
    oracle.check(len(pops) == 514 and [r["count"] for r in runs] == [0, 2, 512],
                 "admission controls the budget even when the lock returns late")
    for obj, key, wrong in (
            (first, "exit_check_us", "10301"), (first, "first_check_ms", "11"),
            (rows[0], "pop_check_us", "10306"), (rows[1], "pop_check_us", "10306"),
            (rows[1], "pop_check_us", "20304"), (rows[1], "pop_check_us", True),
            (delayed, "exit_check_us", "20305"), (delayed, "exit_check_ms", "11"),
            (full, "exit_check_us", "20310"), (full["removals"][-1], "pop_check_us", "20311"),
            (summary, "schema", "kn.diagnostic_drain.v2")):
        saved, obj[key] = obj[key], wrong
        reject(oracle, read, "invalid steady check " + key)
        obj[key] = saved
    for obj, key in ((rows[1], "pop_check_us"), (full, "exit_check_us")):
        saved = obj.pop(key)
        reject(oracle, read, "missing steady sample " + key)
        obj[key] = saved
    oracle.check(read() == (runs, pops), "restored steady receipt remains valid")


def first_check_controls(oracle):
    # An exhausted first check followed by a full batch. Neither case
    # samples an exit clock after a successful pop.
    first = dict(drain_start_us="0", prepared_us="2", first_check_us="5", first_check_ms="10",
                 drain_end_us="11", exit_check_ms="10", exit_reason="budget", removals=[],
                 budget_ms="10", final=False, shutdown=False)
    rows = [dict(pop_number=str(i + 1), depth_before_pop=str(512 - i), removed_us="14",
                 record_begin_us="14", record_end_us="14") for i in range(512)]
    full = dict(first, drain_start_us="13", prepared_us="14", first_check_us="14", first_check_ms="9",
                drain_end_us="15", exit_check_ms=None, exit_reason="limit", removals=rows)
    empty = dict(drain_calls="0", events_popped="0", relief_crossings="0", final_calls="0", peak_batch="0",
                 record_elapsed_us="0", invalid_timelines="0", empty_exits="0", budget_exits="0", limit_exits="0",
                 first_budget_exits="0", to_first_check=histogram([]), record_cost=dict(schema="kn.record_cost.v3"),
                 **{key: histogram([]) for key in M["BATCH_INTERVALS"]})
    totals = dict(empty, drain_calls="2", events_popped="512", relief_crossings="1", peak_batch="512",
                  first_budget_exits="1", budget_exits="1", limit_exits="1", to_first_check=histogram([3, 0]),
                  between_drains=histogram([2]), drain_setup=histogram([2, 1]), to_first_pop=histogram([1]),
                  record_calls=histogram([0, 0]), drain_elapsed=histogram([11, 2]))
    summary = dict(schema="kn.diagnostic_drain.v2", collection_id="1", clock_domain="collector_steady_us",
                   percentiles="log2_bucket_upper_bounds", normal=totals, shutdown=empty)
    trial = dict(name="owned", drain_batches=[first, full], drain_summary=summary)

    def read():
        return M["drains"](oracle, trial, "1", False, record_fixture=True)

    runs, pops = read()
    oracle.check(len(pops) == 512 and [r["to_first_check"] for r in runs] == [3, 0],
                 "zero-pop first check and count-limit check have separate outcomes")
    empty["record_cost"] = dict(schema="kn.record_cost.v4")
    reject(oracle, read, "mixed recording versions even with no shutdown samples")
    totals["record_cost"] = dict(schema="kn.record_cost.v4")
    oracle.check(read() == (runs, pops), "both recording versions preserve the batch clock")
    steady_check_controls(oracle, empty)
    for obj, key in ((rows[0], "pop_check_us"), (full, "exit_check_us")):
        obj[key] = None
        reject(oracle, read, "steady check in a legacy drain")
        del obj[key]
    for group in (totals, empty):
        group["record_cost"]["schema"] = "kn.record_cost.v3"
    for row, key, value in ((first, "first_check_us", "1"), (first, "first_check_us", "12"),
                            (first, "first_check_ms", "11"), (full, "first_check_ms", "10"),
                            (full, "first_check_us", "15"), (totals, "first_budget_exits", "0"),
                            (totals, "to_first_check", histogram([0, 0]))):
        saved, row[key] = row[key], value
        reject(oracle, read, "inconsistent " + key)
        row[key] = saved
    summary["schema"] = "kn.diagnostic_drain.v1"
    reject(oracle, read, "first check mislabeled as v1")
    for row in (first, full):
        del row["first_check_us"], row["first_check_ms"]
    reject(oracle, read, "first check summary mislabeled as v1")
    for group in (totals, empty):
        del group["first_budget_exits"], group["to_first_check"]
    for group in (totals, empty):
        group["record_cost"]["schema"] = "kn.record_cost.v4"
    reject(oracle, read, "v4 measurements without a timed drain")
    for group in (totals, empty):
        group["record_cost"]["schema"] = "kn.record_cost.v3"
    runs, pops = read()
    oracle.check(len(pops) == 512 and all("to_first_check" not in r for r in runs), "v1 has no first check")
    summary["schema"] = "kn.diagnostic_drain.v2"
    reject(oracle, read, "v2 without any check samples")


def wait_controls(oracle):
    # Two batches, a gap, one refill, and several ties. The first
    # removal is at the writer tick, but ordered after the depth read.
    runs = [dict(start=0, prepared=3, end=10), dict(start=13, prepared=15, end=21)]
    pops = [(5, 385, 5, 7), (9, 384, 9, 10), (15, 384, 15, 17), (17, 383, 18, 19), (19, 382, 20, 21)]
    cursor = dict(wait_depth="385", wait_pops="0", wait_crossings="0", resume_depth="382",
                  resume_pops="4", resume_crossings="2", relief_pop="3", relief_us="15", resumed_us="18")
    detail = dict(consumer_wait=cursor, pressure_waits="3", first_wait_us="5", pressure_sleep_us="11",
                  pressure_peak="385", stop_observed=False, push_start_us="20")
    page = dict(reporting=detail, writer_shutdown=False, capture_shutdown=False)
    empty = dict(wait_stopped="0", wait_invalid="0", wait_refilled="0", throttled_pages="0",
                 wait_to_relief=histogram([]), relief_to_resume=histogram([]))
    full = dict(empty, wait_refilled="1", throttled_pages="1",
                wait_to_relief=histogram([10]), relief_to_resume=histogram([3]))
    summary = dict(normal=dict(reporting=full), shutdown=dict(reporting=empty))

    def analyze(o):
        return M["waits"](o, [page], summary, runs, pops)

    oracle.check(analyze(oracle) == [dict(wait_to_first_pop=0, first_pop_to_relief=10, wait_to_relief=10,
                                          relief_to_resume=3, wait_to_resume=13, resume_to_push=2,
                                          refilled=True, outside_drain=3, preparing=2, recording=5, other_drain=3)],
                 "last crossing, connected wait and clipped consumer work")
    for key, wrong in (("wait_pops", "1"), ("wait_crossings", "1"), ("wait_depth", "383"),
                       ("resume_depth", "384"), ("resume_depth", "381"), ("resume_pops", "3"),
                       ("relief_pop", "2"), ("resume_crossings", "1"), ("relief_us", "9"),
                       ("resumed_us", "14"), ("resumed_us", "21")):
        old = cursor[key]
        try:
            cursor[key] = wrong
            reject(oracle, lambda: analyze(Oracle()), key)
        finally:
            cursor[key] = old
    detail["stop_observed"] = True
    reject(oracle, lambda: analyze(Oracle()), "stop credited as resume")
    for key in ("resumed_us", "relief_us", "relief_pop", "resume_pops", "resume_depth", "resume_crossings"):
        cursor[key] = None
    summary["normal"]["reporting"] = dict(empty, throttled_pages="1", wait_stopped="1")
    oracle.check(analyze(oracle) == [], "stop carries no latency sample")


def depth_controls(oracle):
    # Enumerate real locked schedules, with multiple pops per tick and
    # arbitrary intervening admissions. A depth cannot fall without a pop.
    rng = random.Random(43)
    for _ in range(80):
        events, reads = [], []
        tick = pending = 0
        for _ in range(48):
            tick += rng.randrange(2)
            pending += rng.randrange(3)
            reads.append((tick, len(events), pending))
            if pending and rng.randrange(2):
                events.append((tick, pending))
                pending -= 1
        while pending:
            events.append((tick, pending))
            pending -= 1
        ticks = [r[0] for r in events]
        for when, count, depth in reads:
            M["observed_depth"](oracle, events, ticks, when, count, depth)
        reject(oracle, lambda: M["observed_depth"](Oracle(), events, ticks, tick + 1, 0, 1),
               "stale ordinal after final pop")


def interval_controls(oracle):
    rng = random.Random(340786)
    empty = dict(wait_stopped="0", wait_invalid="0", wait_refilled="0", throttled_pages="0",
                 wait_to_relief=histogram([]), relief_to_resume=histogram([]))
    for _ in range(256):
        # Mark each integer tick directly, independently of interval merging.
        # Other producers can refill before the writer next observes room.
        marks, pops, batches, releases = [], [], [], []

        def advance(category, maximum):
            marks.extend([category] * rng.randrange(maximum))

        first = rng.randrange(384, 416)
        for j in range(rng.randrange(1, 5)):
            advance("outside_drain", 12)
            start = len(marks)
            advance("preparing", 7)
            ready = len(marks)
            depth = first if not j else rng.randrange(384, 393)
            while depth >= 384:
                advance("other_drain", 4)
                removed = len(marks)
                if depth == 384:
                    releases.append(removed)
                advance("other_drain", 2)
                begin = len(marks)
                advance("recording", 8)
                pops.append((removed, depth, begin, len(marks)))
                depth -= 1
            advance("other_drain", 10)
            batches.append(dict(start=start, prepared=ready, end=len(marks)))
        advance("outside_drain", 8)
        end = len(marks)
        resume = rng.randrange(releases[-1], end + 1)
        cursor = dict(wait_pops="0", wait_crossings="0", wait_depth=str(first), relief_pop=str(len(pops)),
                      relief_us=str(releases[-1]), resume_pops=str(len(pops)), resumed_us=str(resume),
                      resume_depth="383", resume_crossings=str(len(releases)))
        report = dict(consumer_wait=cursor, pressure_waits="1", first_wait_us="0", pressure_peak=str(first),
                      pressure_sleep_us="0", stop_observed=False, push_start_us=str(resume))
        pages = [dict(reporting=report, writer_shutdown=False, capture_shutdown=False)]
        g = dict(empty, wait_refilled=str(int(len(releases) > 1)), throttled_pages="1",
                 wait_to_relief=histogram([releases[-1]]), relief_to_resume=histogram([resume - releases[-1]]))
        summary = dict(normal=dict(reporting=g), shutdown=dict(reporting=empty))
        # The depth of 383 must be supported by subsequent removals after join.
        reject(oracle, lambda: M["waits"](Oracle(), pages, summary, batches, pops), "missing final drain")
        pops.extend((end, k, end, end) for k in range(383, 0, -1))
        batches.append(dict(start=end, prepared=end, end=end))
        actual = M["waits"](oracle, pages, summary, batches, pops)[0]
        for key in ("outside_drain", "preparing", "recording", "other_drain"):
            oracle.check(actual[key] == marks[:resume].count(key), "enumerated consumer interval")


def extra_event(data):
    # Append a zero-time removal to a final empty-exit batch. Maintain
    # every consumer statistic, but there is no producer for this event.
    raw = data["trials" if "trials" in data else "runs"][0]
    last = raw["drain_batches"][-1]
    assert last["exit_reason"] == "empty" and len(last["removals"]) < 511
    total = sum(len(b["removals"]) for b in raw["drain_batches"])
    tick = last["drain_end_us"]
    stats = raw["drain_summary"]["shutdown"]
    if not last["removals"]:
        stats["to_first_pop"] = histogram([int(tick) - int(last["drain_start_us"])])
    last["removals"].append(dict(pop_number=str(total + 1), depth_before_pop="1",
                                 removed_us=tick, record_begin_us=tick, record_end_us=tick))
    stats["peak_batch"] = stats["events_popped"] = str(len(last["removals"]))
    return data


def native(oracle, path):
    raw = path.read_bytes()
    data = json.loads(raw, object_pairs_hook=M["LOAD"]["unique_object"])
    result = M["analyze"](data)
    expected = dict(result, receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=None)
    controlled = data["schema"] == "kn.page_reporting_test.v1"
    oracle.check(result["all_receipts_present"] is (not controlled), "loss is explicit")
    for flags, code in (([], 0), (["--require-complete"], 3 if controlled else 0)):
        proc = subprocess.run([sys.executable, "-B", str(SCRIPT), "--input", str(path), *flags],
                              timeout=120, capture_output=True)
        oracle.check(proc.returncode == code and json.loads(proc.stdout) == expected, "coverage exit and replay identity")
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "duplicate.json"
        bad.write_bytes(raw.replace(b"{", b'{"schema":"a",', 1))
        proc = subprocess.run([sys.executable, "-B", str(SCRIPT), "--input", str(bad)],
                              timeout=120, capture_output=True)
        oracle.check(proc.returncode == 1 and not proc.stdout, "duplicate JSON field fails closed")
    injected = extra_event(json.loads(raw))
    reject(oracle, lambda: M["analyze"](injected), "extra consumer event with internally consistent counters")
    if not controlled:
        return
    draining, resumed, stopped = data["trials"]
    held = resumed["drain_batches"]
    first = next(b["removals"][0] for b in held[1:] if b["removals"])
    consumer = resumed["io"][192]["reporting"]["consumer_wait"]
    shutdown = stopped["drain_summary"]["shutdown"]
    stopped_pop = stopped["drain_batches"][1]
    first_checks = ()
    if resumed["drain_summary"]["schema"] in ("kn.diagnostic_drain.v2", "kn.diagnostic_drain.v3"):
        stats = resumed["drain_summary"]["normal"]
        oracle.check(held[0]["first_check_ms"] == held[0]["exit_check_ms"] and
                     int(stats["first_budget_exits"]) >= 1, "controlled zero allowance spent on entry")
        first_checks = (
            (held[0], "first_check_ms", str(int(held[0]["exit_check_ms"]) + 1)),
            (held[0], "first_check_us", str(int(held[0]["drain_end_us"]) + 1)),
            (held[0], "first_check_ms", True), (held[0], "first_check_us", None),
            (stats, "first_budget_exits", "0"), (stats["to_first_check"], "samples", "0"),
            (stopped_pop, "first_check_ms", stopped_pop["budget_ms"]),
            (resumed["drain_summary"], "schema", "kn.diagnostic_drain.v1"),
        )
    if resumed["drain_summary"]["schema"] == "kn.diagnostic_drain.v3":
        first_checks += (
            (held[0], "exit_check_us", None),
            (first, "pop_check_us", str(int(first["removed_us"]) + 1)),
            (stopped_pop, "exit_check_us", "0"),
            (resumed["drain_summary"], "schema", "kn.diagnostic_drain.v2"),
        )
    if "pop_handoff_schema" in resumed:
        hand = first["pop_handoff"]
        first_checks += (
            (resumed, "pop_handoff_schema", "kn.pop_handoff.v3"),
            (held[0], "exit_space_notice", 0), (held[0], "exit_space_notice", True),
            (first, "pop_handoff", {}), (hand, "deferred_crossing", 0),
            (hand, "unlocked_us", str(int(first["removed_us"]) - 1)), (hand, "space_notice", "unknown"),
            (hand, "completion_return_us", str(int(held[-1]["drain_end_us"]) + 1)),
        )
    if resumed.get("pop_handoff_schema") == "kn.pop_handoff.v2":
        empty = next(b for b in held if b["exit_reason"] == "empty")
        first_checks += (
            (resumed, "pop_handoff_schema", "kn.pop_handoff.v1"), (first, "pop_lock", None),
            (first["pop_lock"], "lock_request_us", str(int(first["pop_check_us"]) - 1)),
            (first["pop_lock"], "lock_acquired_us", str(int(first["removed_us"]) + 1)),
            (empty, "empty_pop_lock", None), (held[0], "empty_pop_lock", first["pop_lock"]),
        )
    for obj, key, value in (
        *first_checks,
        (resumed, "drain_batches", held[1:]), (draining, "drain_summary", None),
        (resumed["drain_summary"], "collection_id", "0"), (resumed["drain_summary"], "clock_domain", "unrelated"),
        (held[0], "exit_reason", "empty"), (held[0], "budget_ms", "10"),
        (held[1], "prepared_us", "0"), (held[1], "drain_end_us", "0"),
        (held[1], "shutdown", True), (held[-1], "final", False), (held[1], "exit_check_ms", False),
        (first, "depth_before_pop", "384"), (first, "pop_number", "2"),
        (first, "record_begin_us", "0"), (first, "record_end_us", "0"), (first, "removed_us", None),
        (consumer, "wait_depth", "384"), (consumer, "wait_pops", "1"), (consumer, "relief_pop", "1"),
        (consumer, "relief_us", "0"), (consumer, "resume_crossings", "0"),
        (consumer, "resume_pops", "0"), (consumer, "resumed_us", "0"),
        (stopped["io"][192]["reporting"]["consumer_wait"], "resume_depth", "0"),
        (stopped_pop, "exit_check_ms", "0"), (stopped_pop, "exit_reason", "empty"),
        (stopped_pop, "removals", stopped_pop["removals"][:-1]),
        (shutdown, "events_popped", "511"), (shutdown, "relief_crossings", "0"),
        (shutdown["drain_elapsed"], "samples", "0"), (shutdown["record_calls"], "p99_upper_us", "2"),
        (stopped["summary"]["normal"]["reporting"], "wait_stopped", "0"),
        (resumed["summary"]["normal"]["reporting"]["wait_to_relief"], "samples", "0"),
    ):
        old = obj[key]
        try:
            obj[key] = value
            reject(oracle, lambda: M["analyze"](data), key)
        finally:
            obj[key] = old
    oracle.check(M["analyze"](data) == result, "unchanged original still replays")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, action="append", default=[], help="page-reporting or publication-load recording")
    args = parser.parse_args()
    oracle = Oracle()
    first_check_controls(oracle)
    handoff_controls(oracle)
    lock_controls(oracle)
    wait_controls(oracle)
    depth_controls(oracle)
    interval_controls(oracle)
    for path in args.input:
        native(oracle, path)
    print(f"diagnostic consumer checks={oracle.checks} recordings={len(args.input)} passed")


if __name__ == "__main__":
    main()
