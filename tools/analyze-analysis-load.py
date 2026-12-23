"""Replay the owned analysis rotation against native scheduler and publication clocks."""
import argparse
from bisect import bisect_left, bisect_right
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

GAP = runpy.run_path(str(Path(__file__).with_name("analyze-consumer-gaps.py")))
SCHED = runpy.run_path(str(Path(__file__).with_name("test-analysis-scheduling.py")))
IDLE = runpy.run_path(str(Path(__file__).with_name("analyze-analysis-idle.py")))
DRAIN = GAP["RECORD"]["DRAIN"]
STAGES = SCHED["STAGES"]
LIVE, TI, EVENTS, IMAGES = 2, 3, 5, 8
ACTIVE = (LIVE, TI, EVENTS, IMAGES)
u = GAP["unsigned"]
dist = GAP["distribution"]


class Rotation:
    """Replay each selection using readiness before that callback."""

    def __init__(self, oracle, idle_budget=False):
        self.oracle = oracle
        self.idle_budget = idle_budget
        self.extended_drains = 0
        self.ready = SCHED["ReadyLedger"]()
        self.cursor = self.exhausted = self.last_ms = 0
        self.turns, self.budgets = [], []
        self.starts = [[] for _ in STAGES]
        self.ends = [[] for _ in STAGES]
        self.late = [0] * 9
        self.deferred = [0] * 9

    def begin(self, ticks, size, deadline=None):
        # Begin, a selection and return pair per callback, one terminal
        # selection, then turn end. At most four stages are enabled.
        self.oracle.check(isinstance(ticks, list) and 1 <= size <= 5 and len(ticks) == size * 2 + 1,
                          "complete millisecond selection trace")
        self.borrowed = deadline is not None
        self.ticks = list(map(u, ticks))
        self.oracle.check([self.last_ms, *self.ticks] == sorted([self.last_ms, *self.ticks]),
                          "scheduler clock order within and across turns")
        self.last_ms = self.ticks[-1]
        self.turns.append(self.last_ms - self.ticks[0])
        self.budgets.append(250 if deadline is None else min(250, max(0, deadline - self.ticks[0])))
        self.visited = set()

    def choose(self, i, row):
        now = self.ticks[2 * i + 1]
        remaining = self.budgets[-1] - (now - self.ticks[0])
        self.oracle.check(type(row["status_due"]) is bool, "explicit status readiness")
        pending = [0] * 9
        pending[LIVE], pending[TI] = u(row["live"]), u(row["ti"])
        pending[EVENTS], pending[IMAGES] = u(row["events"]) + row["status_due"], u(row["images"])
        ready = [bool(v) for v in pending]
        candidates = [k for k in range(9) if ready[k] and k not in self.visited]
        if remaining <= 0:
            self.exhausted += 1
            for k in candidates:
                self.deferred[k] += 1
            candidates = []
        choice = min(candidates, key=lambda k: (k - self.cursor) % 9, default=None)
        self.oracle.check(row["selected"] == (None if choice is None else STAGES[choice]) and
                          (choice is None) == (2 * i + 3 == len(self.ticks)), "rotation, deferral and terminal check")
        self.ready.sample(now, ready, choice)
        self.pending = pending
        if choice is None:
            self.oracle.check(row["allowance_ms"] == "0" and row["peer_left"] == "0", "no phantom callback")
            return None
        # A pending status report neither consumes a slot nor blocks
        # the writer. Test the sampled depth before adding that report.
        extended = (self.idle_budget and self.borrowed and choice == EVENTS and
                    u(row["events"]) >= 384 and remaining >= 75)
        allowance = 50 if extended else min(25, remaining)
        self.extended_drains += extended
        self.oracle.check(u(row["allowance_ms"]) == allowance, "real remaining turn allowance")
        end = self.ticks[2 * i + 2]
        self.starts[choice].append(now)
        self.ends[choice].append(end)
        self.late[choice] += end - now > allowance
        self.visited.add(choice)
        self.cursor = (choice + 1) % 9
        return choice

    def verify(self, report):
        oracle = self.oracle
        SCHED["report"](oracle, report)
        self.ready.verify(oracle, report)
        oracle.check(report["clock_domain"] == "GetTickCount64_ms" and
                     report["next_stage"] == STAGES[self.cursor] and report["active_stage"] is None and
                     report["active_allowance_ms"] == "0" and report["active_service_ms"] is None and
                     report["stopped_turns"] == report["invalid_clocks"] == report["reentrant_calls"] == "0" and
                     report.get("deadline_limited_turns", "0") == str(sum(b < 250 for b in self.budgets)) and
                     u(report["turns"]) == len(self.turns) and u(report["exhausted_turns"]) == self.exhausted and
                     u(report["turn_overruns"]) == sum(t > b for t, b in zip(self.turns, self.budgets)),
                     "full and deadline-limited turn accounting")
        oracle.histogram(report["turn_service"], self.turns)
        for k, stage in enumerate(report["stages"]):
            start, end = self.starts[k], self.ends[k]
            oracle.check(stage["dispatches"] == stage["returned"] == str(len(start)) and stage["faults"] == "0" and
                         stage["last_dispatch_ms"] == (str(start[-1]) if start else None) and
                         stage["last_return_ms"] == (str(end[-1]) if end else None) and
                         u(stage["overruns"]) == self.late[k] and u(stage["budget_deferrals"]) == self.deferred[k],
                         "dispatch counts, allowance overruns and unfinished work")
            if k in ACTIVE:
                oracle.check(u(stage["pending"]) == self.pending[k] and
                             stage["dependency"] == ("none" if self.pending[k] else "empty"),
                             "terminal readiness of each owned stage")
            oracle.histogram(stage["service"], [b - a for a, b in zip(start, end)])
            oracle.histogram(stage["dispatch_gap"], [b - a for a, b in zip(start, start[1:])])
            oracle.histogram(stage["failed_service"], [])


class Progress:
    """Measure queue work separately from stage eligibility and selection."""

    def __init__(self):
        self.since = self.last = None
        self.first, self.revisit, self.dispatch = [], [], []
        self.selected = self.empty = self.idle = self.items = 0

    def observe(self, at, count):
        if not count:
            self.since = self.last = None
        elif self.since is None:
            self.since = at

    def service(self, begin, popped, first=None, last=None):
        self.selected += 1
        if self.since is None:
            # A due status can also consume entries arriving after selection.
            self.idle += 1
        if not popped:
            self.empty += 1
            return
        self.items += popped
        if first is not None:
            self.dispatch.append(first - begin)
        else:
            first = last = begin
        if self.since is None:
            return
        if self.last is None:
            self.first.append(first - self.since)
        else:
            self.revisit.append(first - self.last)
        self.last = last

    def summary(self):
        return dict(calls=self.selected, empty_at_selection=self.idle, no_progress=self.empty, items=self.items,
                    observed_to_first=dist(self.first), revisit=dist(self.revisit),
                    dispatch_to_pop=dist(self.dispatch),
                    waiting_for_first=self.since is not None and self.last is None)


def stream(trial):
    """Merge ordinary drain entries and caller actions using their ordinals."""
    n = 0
    for action in trial["consumer_activities"]:
        while n < u(action["after_drains"]):
            batch = trial["drain_batches"][n]
            tail = batch["drain_tail"]
            costs = tail["post_drain_ends_us"]
            yield "events", u(tail["consumer_entry_us"]), u(costs.get("status_record", costs["drain_accounting"]))
            n += 1
        yield action["task"], u(action["begin_us"]), u(action["end_us"])


PREP = runpy.run_path(str(Path(__file__).with_name("test-image-reference-preparation.py")))
LOAD_MODES = ("blocking", "overlap")
SHORT_AFTER = {"pressure-short-ready": 0, "pressure-short-late": 384, "pressure-short-writing": "writing",
               "pressure-short-writing-192": "writing", "pressure-short-writing-100ms": "writing",
               "pressure-short-writing-runtime": "writing", "pressure-short-writing-notify": "writing",
               "pressure-short-writing-workers": "writing"}
RECHECK_MODES = ("pressure-recheck-direct", "pressure-recheck-routed")
POLL_ONLY_WAVE = 2
IDLE_MODES = ("timer", "signal", "handoff", "pressure", "pressure-early", "pressure-midpoint", "pressure-cycles", "pressure-state",
              "pressure-early-state", "pressure-held-state", "pressure-pages-192", "pressure-requests-4", *SHORT_AFTER)
TRACE_KEYS = ("queued_us", "started_us", "finished_us", "ready_us", "taken_us")
COSTS = ("queue_us", "worker_us", "publish_us", "ready_to_take_us")


def transfer(oracle, row, ticket):
    oracle.check(set(row) == {*TRACE_KEYS, "ticket", "episode"} and u(row["ticket"]) == ticket and
                 u(row["episode"]) > 0, "one preparation ticket per image and phase")
    stamps = [u(row[key]) for key in TRACE_KEYS]
    oracle.check(stamps[0] > 0 and stamps == sorted(stamps), "ordered queue, worker, publication and transfer")
    return dict(zip(COSTS, (b - a for a, b in zip(stamps, stamps[1:]))))


def check_phase(oracle, report, phase, costs):
    PREP["contract"](oracle.check, report, phase == "content")
    oracle.check(report["clock_domain"] == "GetTickCount64_ms" and report["stopping"] is False and
                 all(report[k] == "0" for k in ("resident", "invalid", "refused", "expired_ready", "discarded_ready",
                                                "stale_completions", "abandoned", "cancelled_queued")) and
                 report["admitted"] == report["applied"] == report["normal"]["prepared"] ==
                 report["normal"]["attempts"] == "4" and report["shutdown"]["attempts"] == "0",
                 "all four preparations consumed and applied normally")
    delivery = report["preparation_delivery"]
    expected = {key: str(sum(row[key] for row in costs)) for key in COSTS}
    oracle.check(delivery["prepared"] == dict(samples="4", invalid="0", **expected) and
                 delivery["other"]["samples"] == "0", "each phase agrees with the native transfer totals")


def offer(oracle, wave, checks, eligible, admit, ready, start, polls, images, sweeps):
    """Replay the sole producer's observation of two routine recording slots."""
    oracle.check(isinstance(checks, list) and checks, "at least one routine slot check after bootstrap")
    # Blocking tries at admission. Overlap cannot try until a later poll
    # observes ready content. A result can arrive partway through a poll.
    spans = [(a, b) for a, b in polls if admit[1] <= a and b <= start]
    if ready is None:
        spans.insert(0, admit)
    else:
        first = u(checks[0]["begin_us"])
        oracle.check(ready <= first and not any(ready < a <= b < first for a, b in spans),
                     "first slot check when content must be ready")
        spans = [(a, b) for a, b in spans if b >= first]
    oracle.check(len(spans) >= len(checks), "slot checks need caller actions")
    last = 0
    for j, check in enumerate(checks):
        a, b = spans[j]
        begin, end = u(check["begin_us"]), u(check["end_us"])
        oracle.check(set(check) == {"begin_us", "end_us", "available"} and last <= begin and
                     a <= begin <= end <= b and check["available"] is (j == len(checks) - 1),
                     "one check per opportunity until a slot is free")
        if not check["available"]:
            # Only the writer releases a ticket. It does so after returning
            # from the image job and before publishing that image's manifest.
            oracle.check(wave >= 2 and begin <= u(sweeps[wave - 2]["manifest_end_us"]),
                         "two outstanding routine recordings possible at denial")
        last = end
    oracle.check(last == eligible <= start and
                 (wave < 2 or u(images[wave - 2]["writer_return_us"]) <= last),
                 "eligibility needs a real opening before dispatch")
    return len(checks) - 1, last - u(checks[0]["begin_us"])


def recheck_trials(oracle, runs):
    # The recheck recording has a fixed observer set. The ordinary pressure
    # reader also supports older trials and unrelated sampling experiments.
    names = ("pages", "mixed", "capacity", "stop_in_page")
    common = {"name", "jobs", "sweeps", "reopened", "status", "segments", "replayed",
              "stop_before_us", "stop_after_us", "pop_handoff_schema", "classification_schema",
              "drain_summary", "drain_batches", "consumer_activities", "pipeline_status_events"}
    mixed = {"analysis_report", "analysis_turns", "peer_ingested", "peer_dropped", "preparation_waves",
             "metadata_preparation", "content_preparation", "wait_handoff_schema", "idle_windows",
             "last_record_dispatch", "diagnostic_admissions", "idle_report", "content_handoff", "shutdown_queue"}
    oracle.check(type(runs) is list and len(runs) == len(names), "expected four recheck trials")
    for name, run in zip(names, runs, strict=True):
        expected = common | mixed if name == "mixed" else common
        # Volume readings are optional context and never an extra observation.
        if name == "mixed" and "page_volume_space" in run:
            expected.add("page_volume_space")
        oracle.check(set(run) == expected and run["name"] == name, "wrong recheck trial or observer set")
    oracle.check(runs[1]["idle_report"]["schema"] == "kn.analysis_idle.v4" and
                 runs[1]["drain_summary"]["schema"] == "kn.diagnostic_drain.v3",
                 "recheck needs the ordinary return and diagnostic ledgers")


def recheck_trace(oracle, trial, mode):
    """Extract the first caller lookup. The ordinary replay checks both workers and all four waves."""
    check = oracle.check
    direct = mode == "pressure-recheck-direct"
    waves = trial["preparation_waves"]
    check(len(waves) == 4 and "reference_recheck" not in waves[0], "unexpected recheck population")
    polls = [(u(a["begin_us"]), u(a["end_us"])) for a in trial["consumer_activities"] if a["task"] == "poll"]
    samples = []
    for i, wave in enumerate(waves[1:], 1):
        lookup = wave["reference_recheck"]
        check(type(lookup) is dict and set(lookup) == {"lookup_begin_us", "lookup_end_us", "prequeued", "cached_open"},
              "invalid reference recheck")
        a, b = u(lookup["lookup_begin_us"]), u(lookup["lookup_end_us"])
        app, content = wave["metadata_apply"], wave["content"]
        installed = u(app["apply_end_us"])
        queued, ready = u(content["queued_us"]), u(content["ready_us"])
        first = u(wave["slot_checks"][0]["begin_us"])
        start, end = u(wave["compare_start_us"]), u(wave["compare_end_us"])
        check(installed <= a <= b <= first <= start <= end and ready <= first, "lookup outside preparation")
        # A worker may finish in the middle of the lookup. Use the actual
        # branch and only reject a clock order that makes that branch impossible.
        check(any(x <= a <= b <= y for x, y in polls) and not any(installed < y < a for _, y in polls),
              "lookup outside the first metadata poll")
        prior = app["slot_open"] is True and not wave["handoff_no_budget"]
        check(lookup["prequeued"] is prior, "prequeued flag disagrees with metadata handoff")
        if i == POLL_ONLY_WAVE:
            check(app["slot_open"] is None and not prior, "middle wave must use caller submission")
        if prior:
            check(queued <= installed, "handoff must precede lookup")
        elif direct:
            check(any(x <= a <= b <= queued <= y for x, y in polls), "direct request must follow lookup")
        else:
            check(a <= queued <= b, "routed request must be inside lookup")
        opened = lookup["cached_open"]
        if opened is None:
            check(not direct and ready >= a, "only pending routed content can defer the check")
            open_us = None
        else:
            clocks = "open_begin_us open_end_us compared_us closed_us"
            check(type(opened) is dict and set(opened) == set(clocks.split()), "invalid cached file check")
            lo, hi, matched, closed = (u(opened[k]) for k in clocks.split())
            check(a <= lo <= hi <= matched <= closed <= b and (direct or ready <= lo),
                  "impossible cached file check")
            open_us = hi - lo
        samples.append(dict(wave=i, prequeued=prior, deferred=opened is None, lookup_us=b - a,
                            cached_open_us=open_us, compare_us=end - start, apply_to_compare_end_us=end - installed))
    return samples


def metadata_application(oracle, t, mode, *, recheck=False):
    # All four images use serial metadata and content pools. Queue capacity
    # and worker signals are independent of the consumer's idle notices.
    check = oracle.check
    signals = {}
    for phase in ("metadata", "content"):
        status = t[phase + "_preparation"]
        counts = PREP["worker_signals"](status, 4)
        check(counts == dict(after_submit=4, after_take=0, after_cancel=0, after_abandon=0, after_expiry=0),
              "serial preparation cannot wake a worker by returning a result")
        signals[phase] = counts
    calls = [b for b in t["drain_batches"] if not b["shutdown"]]
    polls = [(x, y) for k, x, y in stream(t) if k == "poll"]
    bootstrap = next((x, y) for k, x, y in stream(t) if k == "image")
    stages = ("take_return_us", "matched_us", "disposition_us", "installed_us")
    fields = {"ticket", "episode", *stages, "slot_checked_us", "slot_open", "handoff_elapsed_ms", "apply_end_us"}
    applications = []
    for i, wave in enumerate(t["preparation_waves"]):
        m, a = wave["metadata"], wave["metadata_apply"]
        check(set(a) == fields and a["ticket"] == m["ticket"] and a["episode"] == m["episode"],
              "metadata application belongs to this delivery")
        taken, queued = u(m["taken_us"]), u(wave["content"]["queued_us"])
        end = u(a["apply_end_us"])
        stamps = [taken, *(u(a[k]) for k in stages)]
        check(stamps == sorted(stamps) and stamps[-1] <= end, "application follows ownership transfer")
        parts = dict(zip(("release", "match", "disposition", "install"),
                         (y - x for x, y in zip(stamps, stamps[1:]))))
        drains = [b for b in calls if u(b["drain_start_us"]) <= taken <= u(b["prepared_us"])]
        owner = "bootstrap" if not i else "drain" if drains else "poll"
        if owner == "drain":
            check(len(drains) == 1 and end <= u(drains[0]["prepared_us"]), "application ends in the same setup")
        else:
            spans = [bootstrap] if not i else polls
            check(not drains and any(x <= taken <= end <= queued <= y for x, y in spans),
                  "a synchronous content request follows application in the same caller")
        attempted = owner == "drain" and mode in ("handoff", "pressure") and not (recheck and i == POLL_ONLY_WAVE)
        outcome = "ordinary"
        if attempted:
            slot = u(a["slot_checked_us"])
            check(stamps[-1] <= slot <= end and type(a["slot_open"]) is bool, "handoff eligibility after install")
            parts["eligibility"] = slot - stamps[-1]
            stamps.append(slot)
            b = drains[0]
            if a["slot_open"]:
                elapsed = u(a["handoff_elapsed_ms"])
                if t.get("drain_summary", {}).get("schema") == "kn.diagnostic_drain.v3":
                    check(elapsed == (slot - u(b["drain_start_us"])) // 1000,
                          "content admission shares the diagnostic start and slot sample")
                check(elapsed <= u(b["first_check_ms"]), "handoff check precedes the first removal check")
                outcome = "budget" if elapsed >= u(b["budget_ms"]) else "queued"
            else:
                check(a["handoff_elapsed_ms"] is None, "a full lane stops before checking the budget")
                outcome = "full"
            if outcome == "queued":
                check(slot <= queued <= end, "worker submission belongs to this application")
                parts["submit"] = queued - slot
                stamps.append(queued)
            else:
                check(u(b["prepared_us"]) < queued, "a deferred request cannot be submitted in the drain")
        else:
            check(all(a[k] is None for k in ("slot_checked_us", "slot_open", "handoff_elapsed_ms")) and end <= queued,
                  "ordinary pickup cannot claim a handoff check")
        check(wave["handoff_no_budget"] is (outcome == "budget"), "budget deferral and decision agree")
        parts["finish"] = end - stamps[-1]
        check(sum(parts.values()) == end - taken, "metadata application is partitioned exactly once")
        rest = u(drains[0]["prepared_us"]) - end if drains else None
        applications.append(dict(wave=i, owner=owner, outcome=outcome, metadata_parts_us=parts,
                                 apply_us=end - taken, remaining_setup_us=rest))
    return dict(worker_signals=signals, applications=applications)


def preparation(oracle, t, mode, deferred=False, application=False):
    waves = t["preparation_waves"]
    ops = list(stream(t))
    images = [j for j in t["jobs"] if j.get("family") == "image_reads"]
    scans = [(a, b) for k, a, b in ops if k == "image"]
    admits = [(a, b) for k, a, b in ops if k == "admit"]
    polls = [(a, b) for k, a, b in ops if k == "poll"]
    bundles = [(a, b) for k, a, b in ops if k == "bundle"]
    pops = [u(r["removed_us"]) for b in t["drain_batches"] for r in b["removals"]]
    oracle.check(isinstance(waves, list) and len(waves) == len(images) == len(scans) == len(bundles) == 4 and
                 len(admits) == 3, "bootstrap plus three scheduled images")
    episodes, rows = set(), []
    for i, w in enumerate(waves):
        fields = {"wave", "metadata", "content", "slot_checks", "eligible_us", "compare_start_us", "compare_end_us"}
        if application:
            fields.add("metadata_apply")
        if deferred:
            fields.add("handoff_no_budget")
            oracle.check(type(w["handoff_no_budget"]) is bool and
                         (not w["handoff_no_budget"] or i and mode in ("handoff", "pressure")),
                         "only explicitly requested post-bootstrap handoffs can run out of budget")
        oracle.check(set(w) == fields and u(w["wave"]) == i, "one trace per ordered wave")
        m, c = w["metadata"], w["content"]
        metadata = transfer(oracle, m, i + 1)
        content = transfer(oracle, c, i + 1)
        oracle.check(m["episode"] == c["episode"] and m["episode"] not in episodes,
                     "one retained episode for both preparations, no cross-wave reuse")
        episodes.add(m["episode"])
        start, end = scans[i]
        compare, done = u(w["compare_start_us"]), u(w["compare_end_us"])
        read, submitted = u(images[i]["first_read_start_us"]), u(images[i]["queued_us"])
        publish = u(t["sweeps"][i]["manifest_end_us"])
        mq, mt, cq, cr, ct = u(m["queued_us"]), u(m["taken_us"]), u(c["queued_us"]), u(c["ready_us"]), u(c["taken_us"])
        oracle.check(mt <= cq and cr <= compare <= ct <= read <= submitted <= done <= end <= bundles[i][0] and
                     start <= compare and submitted <= publish, "phase chain through scan, first read and publication")
        asynchronous = (mode in IDLE_MODES or mode == "overlap") and i > 0
        denied = slot_span = 0
        if i:
            denied, slot_span = offer(oracle, i, w["slot_checks"], u(w["eligible_us"]), admits[i - 1],
                                      cr if asynchronous else None, start, polls, images, t["sweeps"])
        else:
            oracle.check(w["eligible_us"] is None and w["slot_checks"] == [], "bootstrap with empty writer")
        if asynchronous:
            oracle.check(admits[i - 1][0] <= mq <= admits[i - 1][1] <= mt and
                         (any(a <= cq <= b for a, b in polls) or
                          (mode in ("handoff", "pressure") and any(not b["shutdown"] and
                           u(b["drain_start_us"]) <= mt <= cq <= u(b["prepared_us"]) for b in t["drain_batches"]))),
                         "one admission followed by an authorized content request")
        else:
            oracle.check(start <= mq, "blocking preparation inside image call")
        # Closed time bounds at microsecond resolution. Overlap with a
        # preparation interval does not attribute caller time to the worker.
        rows.append(dict(wave=i, metadata=metadata, content=content,
                         slot_denials=denied, slot_check_span_us=slot_span,
                         between_phases_us=cq - mt, ready_to_compare_us=compare - cr,
                         prepare_to_ready_us=cr - mq, ready_to_read_us=read - cr,
                         before_compare_us=compare - start, compare_us=done - compare,
                         image_us=end - start, image_and_bundle_us=bundles[i][1] - start,
                         compare_to_read_us=read - compare, read_to_manifest_us=publish - read,
                         peer_calls_while_preparing=sum(mq <= a and b <= cr for k, a, b in ops if k in ("live", "ti")),
                         pops_while_preparing=sum(mq <= at <= cr for at in pops)))
    for phase in ("metadata", "content"):
        check_phase(oracle, t[phase + "_preparation"], phase, [row[phase] for row in rows])
    return rows


def content_handoff(oracle, trial, mode, polls, *, recheck=False):
    """Locate each pickup and submission on the single consumer's clock."""
    check = oracle.check
    candidates = 0
    report = trial["content_handoff"]
    fields = ("candidates", "queued", "busy", "no_slot", "not_due", "no_budget", "refused", "faults")
    check(set(report) == {"schema", *fields} and report["schema"] == "kn.image_content_handoff.v1",
          "complete diagnostic handoff counters")
    counts = {k: u(report[k]) for k in fields}
    check(counts["candidates"] == sum(counts[k] for k in fields[1:]) and
          not any(counts[k] for k in ("busy", "not_due", "refused", "faults")),
          "one outstanding file at most in this fixed workload")
    calls = [(u(b["drain_start_us"]), u(b["prepared_us"]), b)
             for b in trial["drain_batches"] if not b["shutdown"]]
    pickups = submitted = spent = full = 0
    exact = "handoff_no_budget" in trial["preparation_waves"][0]
    intervals, origins = [], []
    for i, wave in enumerate(trial["preparation_waves"][1:], 1):
        taken = u(wave["metadata"]["taken_us"])
        queued = u(wave["content"]["queued_us"])
        eligible = u(wave["eligible_us"])
        drains = [(a, b, batch) for a, b, batch in calls if a <= taken <= b]
        same = any(a <= taken <= queued <= b for a, b in polls)
        check(taken <= queued <= eligible and (len(drains) == 1) != same and len(drains) <= 1,
              "one diagnostic preparation or the same poll owns the metadata pickup")
        early = exhausted = False
        if drains:
            pickups += 1
            enabled = mode in ("handoff", "pressure") and not (recheck and i == POLL_ONLY_WAVE)
            candidates += int(enabled)
            a, b, batch = drains[0]
            early = queued <= b
            if early:
                check(enabled and b <= eligible, "content can start in a diagnostic drain only on request")
                submitted += 1
            else:
                check(any(b <= x <= queued <= y for x, y in polls), "deferred content needs a later poll")
                if enabled:
                    budget_possible = batch["exit_reason"] == "budget" and not batch["removals"]
                    slot_possible = i >= 2 and taken <= u(trial["sweeps"][i - 2]["manifest_end_us"])
                    check(budget_possible or slot_possible, "every deferral needs its own possible cause")
                    if exact:
                        exhausted = wave["handoff_no_budget"]
                        check(budget_possible if exhausted else slot_possible, "specific reason for this deferral")
                        budget_possible, slot_possible = exhausted, not exhausted
                    spent += budget_possible
                    full += slot_possible
            intervals.append(queued - taken)
        if exact:
            check(wave["handoff_no_budget"] is exhausted, "budget deferral requires a diagnostic pickup")
            if exhausted:
                ready = u(wave["metadata"]["ready_us"])
                check(not any(ready < x <= y < taken for x, y in polls) and
                      not any(ready < x <= y < taken for x, y, _ in calls),
                      "an earlier consumer would already have taken this metadata")
                first_poll = next(((x, y) for x, y in polls if b <= x), None)
                check(first_poll and first_poll[0] <= queued <= first_poll[1],
                      "a deferred request must use the very next poll")
        origins.append("drain" if early else "later_poll" if drains else "same_poll")
    check(counts["candidates"] == candidates and counts["queued"] == submitted and
          counts["no_budget"] <= spent and counts["no_slot"] <= full,
          "handoff disposition agrees with diagnostic times, recording slots and drain budget")
    return dict(**counts, metadata_in_drain=pickups, content_origins=origins,
                drain_to_request_us=dist(intervals))


def deferred_claim(oracle, waves, claim, mask, preceding_poll_end, wait_start, file_ready):
    """One pending metadata hint can outlive its pickup in the preceding turn."""
    ticket = u(claim["deferred_metadata_ticket"])
    expected = [u(w["metadata"]["ticket"]) for w in waves[1:] if w["handoff_no_budget"] and
                preceding_poll_end <= u(w["metadata"]["taken_us"]) <= wait_start and
                wait_start <= u(w["content"]["queued_us"])]
    oracle.check(len(expected) <= 1 and
                 ticket == (expected[0] if expected and mask & 1 else 0) and (not ticket or file_ready),
                 "one current metadata claim for the deferred ticket, never a pressure-only claim")
    return ticket


def image_admission_intervals(oracle, trial, images):
    """Partition every page-to-first-read delay on the consumer and preparation clock."""
    activities = list(stream(trial))
    prior_ends = [end for kind, _, end in activities if kind == "bundle"][:-1]
    admissions = [start for kind, start, _ in activities if kind == "admit"]
    claims = {}
    for window in trial["idle_windows"]:
        for check in window["checks"]:
            ticket = u(check["deferred_metadata_ticket"])
            if ticket:
                oracle.check(ticket not in claims, "only one claim per deferred ticket")
                claims[ticket] = "extra_poll" if window["deadline_ms"] is not None else "late"
    keys = ("prior_bundle_us", "wait_for_admission_us", "admit_to_metadata_us", "metadata_to_pickup_us",
            "pickup_to_request_us", "request_to_ready_us", "ready_to_first_read_us")
    for row, wave, prior, admitted in zip(images, trial["preparation_waves"][1:], prior_ends, admissions, strict=True):
        page = admitted - row["page_to_admit_us"]
        metadata, content = wave["metadata"], wave["content"]
        points = [page, max(page, prior), admitted, u(metadata["queued_us"]), u(metadata["taken_us"]),
                  u(content["queued_us"]), u(content["ready_us"]), page + row["page_to_read_us"]]
        oracle.check(points == sorted(points), "nonnegative admission intervals through the first read")
        claim = claims.get(u(metadata["ticket"]))
        if wave["handoff_no_budget"] and not claim:
            claim = "unclaimed"
        row.update(handoff_no_budget=wave["handoff_no_budget"], deferred_metadata_claim=claim,
                   admission_intervals_us=dict(zip(keys, (b - a for a, b in zip(points, points[1:])), strict=True)))


def writer_waits(trial):
    for job in trial["jobs"]:
        if job["schema"] == "kn.page_io.v1":
            report = job["reporting"]
            if report["consumer_wait"]:
                yield u(report["first_wait_us"]), report["consumer_wait"]


def writer_wait_parts(episodes, windows):
    """Intersect each writer wait with the two sides of each condition deadline."""
    parts = {reason: dict(before_us=0, late_us=0) for reason in ("notice", "due", "end")}
    for w in windows:
        for r in w["wait_requests"]:
            if r["wake"] == "expired":
                continue
            a, d, b = (u(r[k]) for k in ("entry_us", "deadline_us", "return_us"))
            out = parts[r["reason"]]
            for start, record in episodes:
                lo, hi = max(start, a), min(u(record["resumed_us"]), b)
                out["before_us"] += max(0, min(hi, d) - lo)
                out["late_us"] += max(0, hi - max(lo, d))
    return parts


def writer_end_parts(episodes, windows):
    """Split each writer overlap where the consumer left its stop-only wait."""
    totals = dict(end_wait_us=0, end_wait_late_us=0, end_relock_us=0, end_relock_late_us=0)
    for w in windows:
        for r in w["wait_requests"]:
            if r["reason"] != "end" or r["wake"] == "expired":
                continue
            entry, wake, back, deadline = (u(r[k]) for k in ("entry_us", "end_wake_us", "return_us", "deadline_us"))
            for start, record in episodes:
                resume = u(record["resumed_us"])
                for key, a, b in (("end_wait", entry, wake), ("end_relock", wake, back)):
                    lo, hi = max(start, a), min(resume, b)
                    totals[key + "_us"] += max(0, hi - lo)
                    totals[key + "_late_us"] += max(0, hi - max(lo, deadline))
    return totals


def writer_wakeups(oracle, trial, mode, polls):
    """Match a pressure notice to the actual throttle crossing and extra turn."""
    check = oracle.check
    summary = trial["idle_report"]["page_pressure"]
    counters = ("signals", "claims", "replaced", "page_only_turns")
    check(set(summary) == set(counters), "complete writer notice ledger")
    totals = {k: u(summary[k]) for k in counters}
    enabled = mode == "pressure"
    episodes = list(writer_waits(trial))
    # One producer. Each completed wait needs at least one distinct
    # transition from 384 queued events to 383 before the next wait.
    waits = {u(r["wait_crossings"]): (a, r) for a, r in episodes}
    check(len(episodes) == len(waits) and list(waits) == sorted(waits) and
          totals["signals"] == (len(episodes) if enabled else 0), "one notice per throttled page")
    requests = [(u(r["entry_us"]), u(r["return_us"])) for w in trial["idle_windows"]
                for r in w["wait_requests"] if r["wake"] != "expired"]
    pops = [p for b in trial["drain_batches"] for p in b["removals"]]
    relief = [i for i, p in enumerate(pops, 1) if u(p["depth_before_pop"]) == 384]
    blocked, sleeping, first = [], [], []
    for generation, (start, record) in waits.items():
        resume = u(record["resumed_us"])
        check(generation < len(relief) and u(record["wait_pops"]) < relief[generation] <= u(record["relief_pop"]),
              "first threshold crossing inside this wait")
        at = u(pops[relief[generation] - 1]["removed_us"])
        check(start <= at <= resume, "ordered writer wait, first crossing and resume")
        first.append(at - start)
        blocked.append(resume - start)
        sleeping.append(sum(max(0, min(resume, end) - max(start, begin)) for begin, end in requests))

    # Adjacent turns can share a microsecond. Count removals from the
    # selected drain calls, leaving the shutdown batch outside the turns.
    prefix = [0]
    batch = 0
    batches = trial["drain_batches"]
    for step in trial["analysis_turns"]:
        end = prefix[-1]
        for decision in step["decisions"]:
            if decision["selected"] == STAGES[EVENTS]:
                end += len(batches[batch]["removals"])
                batch += 1
        prefix.append(end)
    check(batch + 1 == len(batches), "each diagnostic drain belongs to one turn or shutdown")

    claimed, active, turns, only, helped, sole = [], 0, 0, 0, 0, 0
    split = "writer_interrupts" in trial["idle_report"].get("blocking_waits", {})
    early_claims = early_helped = 0
    notice, checks = [], []
    prior = -1
    for window in trial["idle_windows"]:
        turn = u(window["after_turn"])
        extra = window["deadline_ms"] is not None
        limit = polls[turn][0] if extra else u(window["return_us"])
        begin = u(window["start_us"])
        for i, claim in enumerate(window["checks"]):
            mask = u(claim["hint"])
            if not mask & 4:
                continue
            early = split and u(claim["claimed_ms"]) < u(window["start_ms"]) + 50
            early_claims += early
            row = claim["writer_check"]
            check(enabled and set(row) == {"wait_crossings", "raised_us", "checked_us", "depth", "pops",
                                           "crossings", "file_ready"} and type(row["file_ready"]) is bool,
                  "writer hint needs a recorded queue check")
            generation, raised, at, depth, removed, crossed = (
                u(row[k]) for k in ("wait_crossings", "raised_us", "checked_us", "depth", "pops", "crossings"))
            check(generation in waits and generation > prior, "only one claim for each distinct writer wait")
            start, record = waits[generation]
            check(start <= raised <= u(record["resumed_us"]) and raised <= at and begin <= at <= limit,
                  "one observed writer and an idle check before service")
            for call in window["wait_requests"]:
                check(u(call["return_us"]) <= at if u(call["checks_before"]) <= i else at <= u(call["decided_us"]),
                      "queue check outside the condition waits")
            check(u(record["wait_pops"]) <= removed == prefix[turn] <= len(pops) and
                  (not removed or u(pops[removed - 1]["removed_us"]) <= begin) and
                  (removed == len(pops) or u(pops[removed]["removed_us"]) >= limit) and
                  crossed == sum(n <= removed for n in relief) >= generation,
                  "no diagnostic pop during the check and exact crossing cursor")
            # The writer may be descheduled between observing the queue
            # and posting. A completed wait proves the post happened.
            check(not any(other > generation and u(later["resumed_us"]) < begin
                          for other, (_, later) in waits.items()),
                  "a newer completed writer episode supersedes an unclaimed notice")
            lower = u(pops[removed - 1]["depth_before_pop"]) - 1 if removed else 0
            check(max(lower, u(record["wait_depth"]) + u(record["wait_pops"]) - removed) <= depth <=
                  (u(pops[removed]["depth_before_pop"]) if removed < len(pops) else 0),
                  "queue depth between observed removals")
            current = generation == crossed
            check((not current or depth >= 384 and at <= u(record["resumed_us"])) and
                  claim["current"] == (current or row["file_ready"]), "refilling cannot revive a prior wait")
            prior = generation
            claimed.append(generation)
            notice.append(raised - start)
            checks.append(at - start)
            active += current
            if extra and claim["current"]:
                only += mask == 4
                if current:
                    turns += 1
                    if removed < relief[generation] <= prefix[turn + 1]:
                        helped += 1
                        early_helped += early
                        sole += mask == 4
    pending = len(episodes) - len(claimed) - totals["replaced"] if enabled else 0
    check(totals["claims"] == len(claimed) and totals["page_only_turns"] == only and
          pending == int(enabled and bool(waits) and prior != max(waits)) and
          (enabled or not any(totals.values())), "each writer notice claimed, replaced or pending")
    detail = {}
    if split:
        parts = writer_wait_parts(episodes, trial["idle_windows"])
        check(sum(sum(row.values()) for row in parts.values()) == sum(sleeping),
              "the six intervals partition writer waits inside the condition variable")
        detail.update(writer_wait_parts=parts, early_writer_claims=early_claims, early_writer_relief=early_helped)
        if "end_wait_us" in trial["idle_report"]["blocking_waits"]:
            end = writer_end_parts(episodes, trial["idle_windows"])
            check(end["end_wait_us"] + end["end_relock_us"] == sum(parts["end"].values()) and
                  end["end_wait_late_us"] + end["end_relock_late_us"] == parts["end"]["late_us"],
                  "stop-only wait and state relock cover each end overlap exactly once")
            detail["writer_end_parts"] = end
    return dict(**totals, **detail, pending=pending, current=active, stale=len(claimed) - active, pressure_turns=turns,
                first_relief_in_turn=helped, page_only_relief=sole, first_crossing_us=dist(first),
                writer_wait_us=dist(blocked), wait_in_condition_us=dist(sleeping),
                wait_to_notice_us=dist(notice), wait_to_claim_us=dist(checks))


def split_notices(oracle, trial, polls, phases):
    """Follow file and writer bits separately when only the writer can be claimed."""
    check = oracle.check
    claimed = {bit: 0 for bit, _ in phases}
    latest = {bit: -1 for bit, _ in phases}
    known, need_file = 0, False
    for w in trial["idle_windows"]:
        begin = u(w["start_us"])
        limit = polls[u(w["after_turn"])][0] if w["deadline_ms"] is not None else u(w["return_us"])
        for bit, times in phases:
            if any(ready > latest[bit] and taken <= begin for ready, taken in times):
                known |= bit
        # Requests are ordered and bounded by the wait replay. An early
        # pressure claim may leave both sources pending across windows.
        checks = w["checks"]
        for n in range(len(checks) + 1):
            for r in w["wait_requests"]:
                if u(r["checks_before"]) != n or r["reason"] == "end":
                    continue
                due = r["reason"] == "due"
                check(not known & 4 and (due or not (known or need_file)),
                      "cannot sleep past a latched signal")
                at, back = u(r["decided_us"]), u(r["return_us"])
                if due:
                    check(any(bit & 3 and sum(a <= at for a, _ in times) > claimed[bit]
                              for bit, times in phases), "only a file hint can start a due wait")
                    need_file = True
                if r["wake"] in ("writer", "notice"):
                    post = r.get("notice_handoff", {}).get("first_post")
                    writer = r["wake"] == "writer" or bool(post and post["kind"] == "writer")
                    file = bool(post and post["kind"] == "file")
                    need_file |= file
                    check(any((not writer or bit == 4) and (not file or bit != 4) and
                              sum(a <= back for a, _ in times) > claimed[bit]
                              and any(a <= back and b >= at for a, b in times) for bit, times in phases),
                          "a waking notice must have a matching publication")
                    if writer:
                        known |= 4
            if n == len(checks):
                break
            c = checks[n]
            mask, held = u(c["hint"]), u(c["held_file_hints"])
            seen = mask | held
            check(seen & known == known and (not need_file or seen & 3), "no missing latched source")
            for bit, times in phases:
                if seen & bit:
                    check(sum(a <= limit for a, _ in times) > claimed[bit], "held or consumed signal exists")
                if mask & bit:
                    latest[bit] = limit
                    claimed[bit] += 1
            known, need_file = held, False
        if w.get("backlog_turn_ms") is not None:
            check(not known and not need_file, "local service cannot skip latched writer or due file hints")
    ledger = trial["idle_report"]
    remaining = (u(ledger["metadata_signals"]) + u(ledger["content_signals"]) - u(ledger["coalesced"])
                 - claimed[1] - claimed[2])
    if remaining < max(int(need_file), bool(known & 1) + bool(known & 2)):
        raise ValueError("held file hints missing from final pending count")


def wait_notices(oracle, trial, polls, pressure=False):
    """A Take follows Notify under the file lock. Only an idle claim clears the bit."""
    check = oracle.check
    phases = [(bit, [(u(w[k]["ready_us"]), u(w[k]["taken_us"])) for w in trial["preparation_waves"]])
              for bit, k in ((1, "metadata"), (2, "content"))]
    split = "writer_interrupts" in trial.get("idle_report", {}).get("blocking_waits", {})
    if pressure:
        # A claimed notice has an exact posting time under the wait
        # mutex. Replaced notices have only the writer's outer interval.
        posted = {}
        if split:
            for w in trial["idle_windows"]:
                for c in w["checks"]:
                    if u(c["hint"]) & 4:
                        row = c["writer_check"]
                        tick = u(row["raised_us"])
                        posted[u(row["wait_crossings"])] = (tick, tick)
        phases.append((4, [posted.get(u(r["wait_crossings"]), (start, u(r["resumed_us"])))
                           for start, r in writer_waits(trial)]))
    if split:
        return split_notices(oracle, trial, polls, phases)
    # Both bootstrap takes precede the first wait. Later, only infer a
    # pending bit when even the latest possible prior claim predates Ready.
    claimed = {bit: 0 for bit, _ in phases}
    latest = -1
    for w in trial["idle_windows"]:
        known = sum(bit for bit, times in phases
                    if any(ready > latest and taken <= u(w["start_us"]) for ready, taken in times))
        masks = [u(c["hint"]) for c in w["checks"]]
        if masks:
            check(masks[0] & known == known, "the first check must claim all known pending queues")
            latest = polls[u(w["after_turn"])][0] if w["deadline_ms"] is not None else u(w["return_us"])
        for r in w["wait_requests"]:
            n = u(r["checks_before"])
            check(n or not known or r["reason"] != "notice", "cannot wait for a notice already latched")
            due = r["reason"] == "due"
            if due or r["wake"] == "notice":
                at = u(r["decided_us" if due else "return_us"])
                check(any(sum(a <= at for a, _ in times) > claimed[bit] + sum(bool(m & bit) for m in masks[:n])
                          and (due or any(a <= at and b >= u(r["decided_us"]) for a, b in times))
                          for bit, times in phases), "a pending or waking notice needs another published result")
        for bit, _ in phases:
            claimed[bit] += sum(bool(m & bit) for m in masks)


def notice_parts(request, start, end):
    """Split a whole wait or its intersection with one writer, in steady microseconds."""
    handoff = request["notice_handoff"]
    wake = u(handoff["wake_us"])
    post = handoff["first_post"]

    def clip(tick):
        return min(end, max(start, tick))

    # A post during relock can affect the predicate at return. It cannot
    # explain an earlier gate exit, even when the two readings tie.
    ready = handoff["observed_at_wake"]
    published = clip(u(post["posted_us"])) if ready else start
    notified = clip(u(post["notify_us"])) if ready else start
    return dict(before_post_us=published - start, post_to_notify_us=notified - published,
                notify_to_wake_us=clip(wake) - notified if ready else 0,
                timeout_wait_us=0 if ready else clip(wake) - start, notice_relock_us=end - clip(wake))


def holding_local(trial, window, request):
    """Only the owned timing variants can shorten an interruptible notice wait."""
    return (request["reason"] == "notice" and
            (trial.get("fill_not_before_ms") == "100" or trial.get("diagnostic_not_before_ms") == "100") and
            u(request["until_ms"]) == u(window["window_tick_ms"]) + 100)


def notice_handoffs(oracle, trial, mode):
    """Reconcile the first eligible post with the queue and the subsequent predicate."""
    check = oracle.check
    writers = {u(r["wait_crossings"]): (s, u(r["resumed_us"])) for s, r in writer_waits(trial)}
    claims = {u(c["writer_check"]["wait_crossings"]): u(c["writer_check"]["raised_us"])
              for w in trial["idle_windows"] for c in w["checks"] if "writer_check" in c}
    files = [(u(w[k]["ready_us"]), u(w[k]["taken_us"])) for w in trial["preparation_waves"]
             for k in ("metadata", "content")]
    last_writer = -1
    rows = []
    for window in trial["idle_windows"]:
        fill = window["queue_fill"]
        for index, request in enumerate(window["wait_requests"], 1):
            reason, result = request["reason"], request["wake"]
            if reason == "end" or result == "expired":
                continue
            enter, deadline, back = (u(request[k]) for k in ("entry_us", "deadline_us", "return_us"))
            handoff = request["notice_handoff"]
            check(isinstance(handoff, dict) and set(handoff) == {"wake_us", "first_post", "observed_at_wake"},
                  "complete notice handoff")
            wake = u(handoff["wake_us"])
            ready, post = handoff["observed_at_wake"], handoff["first_post"]
            check(isinstance(ready, bool) and enter <= wake <= back and
                  (ready or deadline <= wake) and (post is None) == (result == "timeout") and
                  (not ready or post is not None), "a wait without a visible post exits only at its deadline")
            kind, generation, notify = None, None, back
            if post is not None:
                kind = post["kind"]
                keys = {"kind", "posted_us", "notify_us"}
                check(kind in ("file", "fill", "writer") and
                      set(post) == (keys | {"wait_crossings"} if kind == "writer" else keys),
                      "one typed publication per wait")
                at, notify = u(post["posted_us"]), u(post["notify_us"])
                check(enter <= at <= notify <= back and (notify <= wake if ready else wake <= notify),
                      "notify under the wait lock before observation or during relock")
                check((kind == "writer" or reason == "notice") and (kind == "fill" or result != "fill") and
                      (mode == "pressure" or kind == "file"), "first source eligible for this predicate")
                if kind == "writer":
                    generation = u(post["wait_crossings"])
                    check(generation in writers and generation > last_writer and
                          writers[generation][0] <= at <= notify <= writers[generation][1] and
                          claims.get(generation, at) == at, "first writer post matches its episode and any claim")
                    last_writer = generation
                elif kind == "fill":
                    check(fill is not None and at == u(fill["posted_us"]), "same fill as the queue crossing")
                else:
                    check(any(a <= at <= notify <= b for a, b in files), "file post while the result is available")
                if holding_local(trial, window, request):
                    check(kind != "fill", "an observed crossing cannot post again")
                elif reason == "notice" and fill is not None:
                    check(notify <= u(fill["posted_us"]) or kind == "fill", "an earlier fill wins publication")
            # A known pressure post cannot be skipped. Allow ties with the
            # entry or return sample, which cannot establish lock order.
            check(all(not enter < tick < back or tick >= notify or generation == n
                      for n, tick in claims.items()), "first eligible post precedes any other known writer")
            parts = notice_parts(request, enter, back)
            check(min(parts.values()) >= 0 and sum(parts.values()) == back - enter, "wait partition")
            rows.append(dict(after_turn=u(window["after_turn"]), request=index, reason=reason, wake=result,
                             first_source=kind, observed_at_wake=ready, **parts,
                             wake_late_us=max(0, wake - deadline), relock_late_us=max(0, back - max(wake, deadline))))
    return dict(samples=rows, posts_during_relock=sum(r["first_source"] is not None and not r["observed_at_wake"]
                                                     for r in rows),
                notice_relock_us=dist(r["notice_relock_us"] for r in rows),
                notify_to_wake_us=dist(r["notify_to_wake_us"] for r in rows if r["observed_at_wake"]))


def wait_breakdown(oracle, trial, mode, polls):
    """Rebuild the steady deadlines and separate blocking from the rest of a poll gap."""
    check = oracle.check
    window_ms = u(trial.get("idle_window_ms", "200"))
    ledger = trial["idle_report"]["blocking_waits"]
    signals = 0 if mode == "timer" else 8
    writers = u(trial["idle_report"]["page_pressure"]["signals"]) if mode == "pressure" else 0
    fills = u(trial["idle_report"].get("fill_windows", "0"))
    totals = IDLE["wait_totals"](check, ledger, 0, signals + writers, writers, fills)
    split = "writer_interrupts" in totals
    separate = "end_wait_us" in ledger
    handoffs = "wait_handoff_schema" in trial
    end_wait, relock, wait_late = [], [], []
    observed = dict.fromkeys(totals, 0)
    blocked, entry, lag, overrun, tail, other = [], [], [], [], [], []
    longest = None
    pending = False
    for w in trial["idle_windows"]:
        index = u(w["after_turn"])
        start = u(w["window_tick_ms"])
        end, due = start + window_ms, u(w["start_ms"]) + 50
        begin_us, end_us = u(w["start_us"]), u(w["return_us"])
        finish = u(w["return_ms"])
        checks = [u(c["checked_ms"]) for c in w["checks"]]
        taken = [u(c["claimed_ms"]) for c in w["checks"]] if split else checks
        extra = w["deadline_ms"] is not None
        requests = w["wait_requests"]
        check(u(w["start_ms"]) <= start and end <= finish and (not checks or start <= taken[0]) and
              (not extra or u(w["deadline_ms"]) == end) and isinstance(requests, list) and len(requests) <= 32,
              "fixed internal deadline and complete bounded trace")
        if extra:
            turn = trial["analysis_turns"][index]
            service_end = u(turn["end_us"])
            service_tick = u(turn["selection_ms"][-1])
            retry = w.get("backlog_turn_ms")
            check((u(retry) if retry is not None else checks[-1]) < end, "turn selected before the deadline")
        previous, tick, seen = begin_us, start, 0
        waited = excess = after = 0
        for request in requests:
            reason, wake = request["reason"], request["wake"]
            fields = {"reason", "wake", "checks_before", "decided_ms", "until_ms", "return_ms",
                      "decided_us", "entry_us", "deadline_us", "return_us"}
            measured = separate and reason == "end" and wake != "expired"
            if measured:
                fields.add("end_wake_us")
            if handoffs and reason != "end" and wake != "expired":
                fields.add("notice_handoff")
            check(set(request) == fields, "complete wait request")
            before, now, until, back = (u(request[k]) for k in
                                         ("checks_before", "decided_ms", "until_ms", "return_ms"))
            decision, enter, deadline, returned = (u(request[k]) for k in
                                                   ("decided_us", "entry_us", "deadline_us", "return_us"))
            check(seen <= before <= len(checks) and tick <= now < until and now <= back <= finish and
                  (not before or checks[before - 1] <= now) and (before == len(checks) or back <= taken[before]),
                  "ordered wait decisions around actual queue checks")
            check(previous <= decision <= enter <= returned <= end_us and
                  deadline == decision + (until - now) * 1000,
                  "only the scheduler duration crosses into the steady deadline")
            if before > seen:
                pending = False
            post = extra and before == len(checks)
            if w.get("backlog_turn_ms") is not None and reason != "end":
                # A local turn adds no claim. Both an entry hold and a
                # fresh crossing may precede it without changing 'before'.
                post = False
                check(back <= u(w["backlog_turn_ms"]), "wait returns before the local turn starts")
            held = holding_local(trial, w, request)
            if held:
                entry_held = "diagnostic_not_before_ms" in trial and w.get("entry_backlog") is True
                fresh = w.get("queue_fill") is not None and u(w["queue_fill"]["seen_us"]) <= decision
                check(mode == "pressure" and entry_held != fresh and wake != "fill",
                      "a midpoint wait needs an eligible entry or an observed fill")
            check(reason in ("notice", "due", "end") and (reason == "end") == post and
                  (until == due and mode != "timer" if reason == "due" else held or until == end) and
                  (not pending or reason == "due") and (post or not before or not w["checks"][before - 1]["current"]),
                  "wait for a notice, a pending due time, or the remainder")
            if extra:
                check((decision >= service_end and now >= service_tick) if post else returned <= polls[index][0],
                      "no blocking request overlaps the extra poll or service")
            valid = {"timeout": returned >= deadline, "expired": returned == enter,
                     "notice": reason == "notice" and mode != "timer",
                     "fill": "fill_wakes" in totals and reason == "notice" and mode == "pressure",
                     "writer": split and reason == "due" and mode == "pressure"}
            check(valid.get(wake, False) and (wake == "expired") == (enter >= deadline),
                  "valid predicate or expired deadline")
            if measured:
                # The mixed fixture never stops mid-window. Even when
                # relocking is slow, the timeout itself must be due.
                left = u(request["end_wake_us"])
                check(wake == "timeout" and enter < deadline <= left <= returned,
                      "stop-only wait expired before the state lock was reacquired")
                end_wait.append(left - enter)
                relock.append(returned - left)
                wait_late.append(left - deadline)
            observed["for_" + reason] += 1
            observed[{"timeout": "timeouts", "notice": "notices", "writer": "writer_interrupts",
                      "fill": "fill_wakes", "expired": "expired_at_entry"}[wake]] += 1
            pending = reason == "due" or wake == "notice"
            previous, tick, seen = returned, back, before
            entry.append(enter - decision)
            lag.append(max(0, returned - deadline))
            if wake != "expired":
                duration = returned - enter
                blocked.append(duration)
                waited += duration
                excess += lag[-1]
                if post:
                    after += duration
        if len(checks) > seen:
            pending = False
        if extra:
            tail.append(after)
            other.append(end_us - service_end - after)
        overrun.append(excess)
        origin, resume = polls[index - 1][0], polls[index + extra][0]
        if longest is None or resume - origin > longest["gap_us"]:
            longest = dict(after_turn=index, gap_us=resume - origin, before_window_us=begin_us - origin,
                           blocked_us=waited, wait_overrun_us=excess, outside_waits_us=end_us - begin_us - waited,
                           after_window_us=resume - end_us, extra=extra)
    check(totals == observed, "measured request reasons and outcomes agree with the final counters")
    histograms = {"blocked_us": blocked, "return_lag_us": lag}
    detail = {}
    if handoffs:
        detail["notice_handoffs"] = notice_handoffs(oracle, trial, mode)
    if separate:
        histograms.update(end_wait_us=end_wait, end_relock_us=relock)
        check(sum(end_wait) + sum(relock) == sum(tail), "every post-turn request split once")
        detail.update(end_wait_us=dist(end_wait), end_relock_us=dist(relock),
                      end_wait_late_us=dist(wait_late))
    for key, samples in histograms.items():
        summary = dist(samples)
        h = ledger[key]
        check(u(h["samples"]) == len(samples) and u(h["max_us"]) == (summary["max_us"] or 0) and
              all(u(h[f"p{p}_upper_us"]) == (1 << (summary[f"p{p}_us"] or 0).bit_length()) - 1
                  for p in (50, 95, 99)), "replay exact histogram buckets from individual wait samples")
    return dict(**observed, **detail, entry_delay_us=dist(entry), blocked_us=dist(blocked), return_lag_us=dist(lag),
                wait_overrun_us=dist(overrun), post_turn_blocked_us=dist(tail), post_turn_outside_us=dist(other),
                longest=longest)


def idle_plan(oracle, trial, mode, polls):
    """Map a real wait to its ordinary turn, optional extra turn and next poll."""
    window_ms = u(trial.get("idle_window_ms", "200"))
    turns, waits = trial["analysis_turns"], trial["idle_windows"]
    deferred = "handoff_no_budget" in trial["preparation_waves"][0]
    ledger = trial["idle_report"]
    check = oracle.check
    check(mode in IDLE_MODES and isinstance(waits, list) and waits and len(polls) == len(turns) + 1,
          "one poll per turn plus final observation")
    entry = IDLE["ordinary_return"](ledger)
    tracked = entry or ledger["schema"] == "kn.analysis_idle.v3"
    retry = tracked or ledger["schema"] == "kn.analysis_idle.v2"
    check((retry or ledger["schema"] == "kn.analysis_idle.v1") and ledger["clock_domain"] == "GetTickCount64_ms" and
          ledger["hard_deadline_enforced"] is ledger["waiting"] is False and
          ledger["maximum_extra_turns_per_window"] == "1", "cooperative wait completed")
    deliveries = {bit: [(u(w[phase]["ready_us"]), u(w[phase]["taken_us"])) for w in trial["preparation_waves"]]
                  for bit, phase in ((1, "metadata"), (2, "content"))}
    offered = {}
    resumed = {}
    after, claims, stale, late, overruns = 1, 0, 0, 0, 0
    hints = {1: 0, 2: 0}
    uninterrupted = possible_overruns = 0
    minimum_service = []
    elapsed, cadence, to_next = [], [], []
    fields = {"after_turn", "start_us", "return_us", "start_ms", "return_ms", "deadline_ms", "checks"}
    split = "writer_interrupts" in ledger.get("blocking_waits", {})
    if retry:
        fields.update(("idle_entry_queue", "backlog_turn_ms"))
    if entry:
        fields.add("entry_backlog")
    if tracked:
        fields.add("queue_fill")
    if "blocking_waits" in ledger:
        fields.update(("window_tick_ms", "wait_requests"))
    for wait in waits:
        check(set(wait) == fields and u(wait["after_turn"]) == after <= len(turns),
              "one window after each ordinary turn")
        begin, end, start, finish = (u(wait[key]) for key in ("start_us", "return_us", "start_ms", "return_ms"))
        ordinary = turns[after - 1]
        deadline = wait["deadline_ms"]
        extra = deadline is not None
        next_poll = after + extra
        check(next_poll <= len(turns) and u(ordinary["selection_ms"][-1]) <= start and
              start + window_ms <= finish and (next_poll == len(turns) or finish <= u(turns[next_poll]["selection_ms"][0])),
              "whole scheduler interval before next ordinary turn")
        previous = u(ordinary["end_us"])
        resume = polls[next_poll][0]
        check(polls[after - 1][0] <= previous <= begin < end <= resume, "wait separated from ordinary turns")
        elapsed.append(end - begin)
        to_next.append(resume - previous)
        cadence.append(resume - polls[after - 1][0])
        resumed[after - 1] = resume
        limit = polls[after][0] if extra else end
        checks = wait["checks"]
        check(isinstance(checks, list) and (mode != "timer" or not checks), "timer has no file notices")
        local = retry and wait["backlog_turn_ms"] is not None
        uninterrupted += not checks and not local
        current = False
        last = start if split else start + 50
        for claim in checks:
            mask, tick = u(claim["hint"]), u(claim["checked_ms"])
            claim_fields = {"hint", "checked_ms", "current"}
            if split:
                claim_fields.update(("claimed_ms", "held_file_hints"))
                claimed, held = u(claim["claimed_ms"]), u(claim["held_file_hints"])
                check(last <= claimed <= tick and claimed < u(wait["window_tick_ms"]) + window_ms and
                      (mask == 4 and held <= 3 if claimed < start + 50 else held == 0),
                      "only the writer can be claimed early and only file hints can remain")
            if deferred:
                claim_fields.add("deferred_metadata_ticket")
            if mask & 4:
                claim_fields.add("writer_check")
            check(set(claim) == claim_fields and 1 <= mask <= (7 if mode == "pressure" else 3) and
                  type(claim["current"]) is bool and not current and last <= tick <= finish,
                  "ordered queue checks, no claims after a ready result")
            last, current = tick, claim["current"]
            claims += 1
            stale += not current
            candidates = []
            for bit in hints:
                if bit & mask:
                    hints[bit] += 1
                    check(hints[bit] <= sum(a <= limit for a, _ in deliveries[bit]),
                          "a claim needs a prior signal for that queue")
                    candidates.extend(deliveries[bit])
            # The queue check precedes the extra poll. Publication may race
            # the check, but the sole consumer cannot take while waiting.
            file_ready = claim["writer_check"]["file_ready"] if mask & 4 else current
            ticket = deferred and deferred_claim(oracle, trial["preparation_waves"], claim, mask,
                                                  polls[after - 1][1], begin, file_ready)
            check((ticket or any(a <= limit <= b for a, b in candidates)) if file_ready else
                  not any(a < begin and limit < b for a, b in candidates),
                  "claimed result compatible with actual publication and take times")
        if local:
            tick = u(wait["backlog_turn_ms"])
            check(mode == "pressure" and extra and not current and
                  max(last, u(wait["window_tick_ms"])) <= tick < u(wait["window_tick_ms"]) + window_ms,
                  "backlog uses one available turn after any stale checks")
            last = tick
        if extra:
            deadline = u(deadline)
            turn = turns[after]
            first_ms, last_ms = (u(turn["selection_ms"][i]) for i in (0, -1))
            first_check = u(checks[0]["checked_ms"]) if checks else last
            check((current or local) and start + window_ms <= deadline <= min(finish, first_check + window_ms) and
                  last <= first_ms <= last_ms <= finish and
                  begin <= limit <= u(turn["begin_us"]) <= u(turn["end_us"]) <= end,
                  "extra poll and one shortened turn enclosed by this wait")
            offered[after] = deadline
            resumed[after] = resume
            overruns += last_ms > deadline
            possible_overruns += finish > deadline
            minimum_service.append(last_ms - first_ms)
        else:
            late += current
        after = next_poll + 1

    signals = 0 if mode == "timer" else 4  # Includes the ordinary bootstrap.
    expected = dict(windows=len(waits), completed=len(waits), interrupted=0, suppressed=0,
                    turns=len(offered), claims=claims, stale=stale, late=late, cancelled=0, faults=0,
                    metadata_signals=signals, content_signals=signals)
    check(after == len(turns) + 1 and all(u(ledger[k]) == v for k, v in expected.items()),
          "every ordinary and extra turn and both preparation producers accounted for")
    outstanding = 2 * signals - sum(hints.values()) - u(ledger["coalesced"])
    check(sum(n == 0 and bool(signals) for n in hints.values()) <= outstanding <=
          sum(n < signals for n in hints.values()) and overruns <= u(ledger["overruns"]) <= possible_overruns,
          "at most one pending bit per queue and bounded overruns")
    check(u(trial["analysis_report"]["deadline_limited_turns"]) == len(offered),
          "each and only each extra turn uses a deadline")
    # Without a claim or local turn the whole interval is spent waiting.
    # Service spans enclose the inner scheduler timestamps, with room for
    # caller-side polling on either side. These are lower bounds only.
    for key, minimum in (("wait", [window_ms] * uninterrupted + [0] * (len(waits) - uninterrupted)),
                         ("service", minimum_service)):
        observed = ledger[key]
        lower = sorted(minimum)[(len(minimum) * 95 - 1) // 100] if minimum else 0
        check(u(observed["max_ms"]) >= max(minimum, default=0) and u(observed["p95_upper_ms"]) >= lower,
              "idle histograms cover observed work")
    for key, count in (("service", len(offered)), ("wait", len(waits)), ("signal_to_claim", claims)):
        h = ledger[key]
        high, upper = u(h["max_ms"]), u(h["p95_upper_ms"])
        check(u(h["samples"]) == count and (count or not (high or upper)) and
              upper & (upper + 1) == 0 and upper <= (1 << high.bit_length()) - 1 and
              (count >= 20 or upper == (1 << high.bit_length()) - 1),
              "idle timing populations and bucket bounds")
    return offered, resumed, dict(windows=len(waits), extra_turns=len(offered), stale=stale, late=late,
                                   overruns=u(ledger["overruns"]), window_us=dist(elapsed),
                                   end_to_ordinary_poll_us=dist(to_next), ordinary_poll_gap_us=dist(cadence))


def fill_depth(trial):
    # The early fixture is the only mode allowed to carry this marker.
    # Historical pressure receipts use the half-capacity trigger.
    return 128 if "diagnostic_fill_depth" in trial else 256


def backlog_retry(oracle, trial, mode):
    """Account for local work separately from file and page notices."""
    check = oracle.check
    ledger = trial["idle_report"]
    entry_policy = IDLE["ordinary_return"](ledger)
    batches = trial["drain_batches"]
    prefix = [(0, 0)]
    for turn in trial["analysis_turns"]:
        calls, removed = prefix[-1]
        for decision in turn["decisions"]:
            if decision["selected"] == STAGES[EVENTS]:
                removed += len(batches[calls]["removals"])
                calls += 1
        prefix.append((calls, removed))
    check(prefix[-1][0] + 1 == len(batches), "one final drain outside analysis turns")

    windows = []
    for w in trial["idle_windows"]:
        index = u(w["after_turn"])
        turn = trial["analysis_turns"][index - 1]
        calls, removed = prefix[index]
        point = w["idle_entry_queue"]
        depth = u(point["depth"])
        check(set(point) == {"after_drains", "pops", "depth", "at_us"} and
              (u(point["after_drains"]), u(point["pops"])) == (calls, removed) and
              u(turn["end_us"]) <= u(point["at_us"]) <= u(w["start_us"]) and depth <= 512,
              "locked queue sample after the ordinary turn")
        decisions = turn["decisions"]
        if decisions and decisions[-1]["selected"] is None:
            check(u(decisions[-1]["events"]) <= depth, "no removals after the terminal selection")
        reason = batches[calls - 1]["exit_reason"] if calls > prefix[index - 1][0] else None
        eligible = mode == "pressure" and depth >= fill_depth(trial) and (entry_policy or reason == "budget")
        check(("entry_backlog" in w) == entry_policy and
              (not entry_policy or w["entry_backlog"] is eligible),
              "ordinary return and locked entry depth determine the retry")
        local = w["backlog_turn_ms"] is not None
        check(not local or eligible or w.get("queue_fill") is not None,
              "local work requires an eligible entry or a fresh crossing")
        if local and "diagnostic_not_before_ms" in trial:
            check(u(w["backlog_turn_ms"]) >= u(w["window_tick_ms"]) + 100,
                  "the local diagnostic turn cannot precede the midpoint")
        if not eligible:
            continue
        check(all(r["reason"] != "notice" or ("diagnostic_not_before_ms" in trial and holding_local(trial, w, r))
                  for r in w["wait_requests"]), "entry backlog may only wait for notices during a registered hold")
        extra = w["deadline_ms"] is not None
        end_calls, end_pops = prefix[index + int(extra)]
        windows.append(dict(after_turn=index, pending=depth,
                            service="backlog" if local else "notice" if extra else "expired",
                            event_calls=end_calls - calls, removals=end_pops - removed))
        if entry_policy:
            windows[-1]["ordinary_drain_exit"] = reason
    last = trial["idle_windows"][-1]
    check(last["idle_entry_queue"] == trial["shutdown_queue"]["before_idle"],
          "same final entry sample at both boundaries")
    retries = [r for r in windows if r["service"] == "backlog"]
    check(u(ledger["backlog_windows"]) == len(windows) and u(ledger["backlog_turns"]) == len(retries),
          "each eligible window and local turn accounted for")
    extra_fields = {} if not entry_policy else dict(
        backlog_policy=ledger["backlog_policy"],
        entry_without_budget=sum(r["ordinary_drain_exit"] != "budget" for r in windows))
    return dict(**extra_fields, eligible_windows=len(windows), backlog_turns=len(retries),
                notice_turns=sum(r["service"] == "notice" for r in windows),
                expired_windows=sum(r["service"] == "expired" for r in windows),
                retry_pops=sum(r["removals"] for r in retries), retry_windows=windows)


def queue_refill(oracle, trial, mode, polls):
    """A new crossing can use a free turn only before the consumer next pops."""
    check = oracle.check
    rows = []
    for window in trial["idle_windows"]:
        fill = window["queue_fill"]
        waits = window["wait_requests"]
        wakes = [r for r in waits if r["wake"] == "fill"]
        if fill is None:
            check(not wakes, "a fill wake needs a matching insertion")
            continue
        entry = window["idle_entry_queue"]
        depth = u(entry["depth"])
        check(mode == "pressure" and depth < fill_depth(trial) and
              set(fill) == {"pops", "inserted_us", "posted_us", "seen_us"} and
              u(fill["pops"]) == u(entry["pops"]), "one crossing since the locked entry sample")
        after = u(window["after_turn"])
        extra = window["deadline_ms"] is not None
        local = window["backlog_turn_ms"] is not None
        limit = polls[after][0] if extra else u(window["return_us"])
        inserted, posted, seen = (u(fill[k]) for k in ("inserted_us", "posted_us", "seen_us"))
        check(u(entry["at_us"]) <= inserted <= posted <= seen <= limit and u(window["start_us"]) <= seen and
              len(wakes) <= 1, "fill publication and first observation before service or expiry")
        if local and "fill_not_before_ms" in trial:
            check(u(window["backlog_turn_ms"]) >= u(window["window_tick_ms"]) + 100,
                  "the local fill turn cannot precede the midpoint")
        for request in waits:
            decided = u(request["decided_us"])
            entered, returned = u(request["entry_us"]), u(request["return_us"])
            check(seen <= decided or returned <= seen, "a wait cannot contain a consumer decision")
            if request["reason"] == "notice" and not holding_local(trial, window, request):
                check(entered <= posted and (request["wake"] not in ("timeout", "expired") or returned <= posted),
                      "never wait past an already posted fill")
            if request["wake"] == "fill":
                check(request["reason"] == "notice" and entered <= posted <= returned <= seen,
                      "fill predicate won a notice wait")
            if request["reason"] != "end" and posted < decided:
                check(seen <= decided, "observe the posted fill before another wait")
        count = removed = 0
        if extra:
            turn = trial["analysis_turns"][after]
            count = sum(d["selected"] == STAGES[EVENTS] for d in turn["decisions"])
            start = u(entry["after_drains"])
            removed = sum(len(b["removals"]) for b in trial["drain_batches"][start:start + count])
        rows.append(dict(after_turn=after, entry_depth=depth, woke_wait=bool(wakes),
                         service="fill" if local else "notice" if extra else "expired",
                         insert_to_post_us=posted - inserted, post_to_seen_us=seen - posted,
                         post_to_poll_us=limit - posted if extra else None, event_calls=count, removals=removed))
    ledger = trial["idle_report"]
    local_rows = [r for r in rows if r["service"] == "fill"]
    check(u(ledger["fill_windows"]) == len(rows) and u(ledger["fill_turns"]) == len(local_rows),
          "observed fills and turns started for a fill")
    return dict(observed_windows=len(rows), fill_turns=len(local_rows), fill_wakes=sum(r["woke_wait"] for r in rows),
                notice_turns=sum(r["service"] == "notice" for r in rows),
                expired_windows=sum(r["service"] == "expired" for r in rows),
                fill_pops=sum(r["removals"] for r in local_rows), crossings=rows)


def check_selection_depth(oracle, ticks, arrived, start, finish):
    # The depth was sampled after the preceding callback but before the
    # decision timestamp. A producer can run on either side of that sample.
    oracle.check(0 <= arrived <= len(ticks) and
                 (not arrived or u(ticks[arrived - 1]) <= finish) and
                 (arrived == len(ticks) or u(ticks[arrived]) >= start),
                 "selection depth conflicts with locked insertion clocks")


def replay(oracle, t, mode, ready_ticks=None, idle_mode=None, short_after=None, *, writer_first=False, recheck=False):
    turns, batches = t["analysis_turns"], t["drain_batches"]
    pages = [j for j in t["jobs"] if j["schema"] == "kn.page_io.v1"]
    images = [j for j in t["jobs"] if j.get("family") == "image_reads"]
    ops = list(stream(t))
    index = next(i for i, op in enumerate(ops) if op[0] == "writer_start") + 1
    trace = Rotation(oracle, DRAIN["idle_drain_budget"](t))
    progress = {k: Progress() for k in ACTIVE}
    pops = [(u(r["removed_us"]), u(r["depth_before_pop"])) for b in batches for r in b["removals"]]
    ticks = [r[0] for r in pops]
    admission_ticks = None
    if "diagnostic_admissions" in t:
        admission_ticks = t["diagnostic_admissions"]["inserted_us"]
        oracle.check(isinstance(admission_ticks, list) and len(admission_ticks) == len(pops),
                     "insertion count must match the removal population")
    calls = removed = inserted = due = wave = previous = 0
    peers = {LIVE: 0, TI: 0}
    arrivals = 640 if mode == "peers" else 0
    pending = eligible = False
    admitted = 0
    observed = []
    multi = joint = 0

    def take(task):
        nonlocal index
        name, a, b = ops[index]
        oracle.check(name == task, "scheduled work matches the caller order")
        index += 1
        return a, b

    if writer_first:
        take("image")
        take("bundle")
    offered, resumed, timing = {}, {}, None
    split = idle_mode and "writer_interrupts" in t["idle_report"].get("blocking_waits", {})
    image_due = {u(w["after_turn"]): u(w["start_ms"]) + 50 for w in t["idle_windows"]
                 if w["deadline_ms"] is not None} if split else {}
    if idle_mode:
        polls = [(a, b) for task, a, b in ops[index:] if task == "poll"]
        offered, resumed, timing = idle_plan(oracle, t, idle_mode, polls)
        timing.update(extra_pops=0, extra_images=0, extra_peers=0)
        if t["idle_report"]["schema"] in ("kn.analysis_idle.v3", "kn.analysis_idle.v4"):
            timing["queue_refill"] = queue_refill(oracle, t, idle_mode, polls)
        if t["idle_report"]["schema"] in ("kn.analysis_idle.v2", "kn.analysis_idle.v3", "kn.analysis_idle.v4"):
            timing["backlog_retry"] = backlog_retry(oracle, t, idle_mode)
        if "blocking_waits" in t["idle_report"]:
            timing["wait_breakdown"] = wait_breakdown(oracle, t, idle_mode, polls)
            if idle_mode != "timer":
                wait_notices(oracle, t, polls, idle_mode == "pressure")
        if "page_pressure" in t["idle_report"]:
            timing["writer_wakeups"] = writer_wakeups(oracle, t, idle_mode, polls)
        if "content_handoff" in t:
            timing["content_handoff"] = content_handoff(oracle, t, idle_mode, polls, recheck=recheck)
    for ordinal, turn in enumerate(turns):
        extra = ordinal in offered
        while ops[index + 1][0] == "sleep":
            take("poll")
            _, sleep_end = take("sleep")
            oracle.check(not eligible and not any(peers.values()) and
                         (not pending or ready_ticks is not None and sleep_end <= ready_ticks[wave]),
                         "no sleep while an owned input is eligible")
        a, b = take("poll")
        if pending and not eligible and ready_ticks is not None and ready_ticks[wave] <= b:
            oracle.check(a <= ready_ticks[wave], "first observed eligibility belongs to this poll")
            eligible = True
        count = u(turn["pages"])
        oracle.check(previous <= count <= len(pages) and
                     (not count or u(pages[count - 1]["writer_return_us"]) <= b) and
                     (count + 1 >= len(pages) or a <= u(pages[count + 1]["dispatched_us"])),
                     "monotone completed-page barrier inside the observed writer sequence")
        previous = count
        if not extra and not pending and wave < 3 and count >= (wave + 1) * 128:
            pending = True
            if short_after == "writing" and not wave:
                take("short_request")
                gate = t["capture_request_profile"]["short_submission"]
                oracle.check(u(gate["before"]["completed_pages"]) >= count, "short request follows the wave poll")
            admitted, b = take("admit")
            eligible = ready_ticks is None or ready_ticks[wave] <= b
            for k in peers:
                peers[k] += arrivals
        points = turn["decisions"]
        cursor = u(turn["begin_us"])
        oracle.check(isinstance(points, list) and b <= cursor, "turn begins after the triggering poll or admission")
        trace.begin(turn["selection_ms"], len(points), offered.get(ordinal))
        for i, row in enumerate(points):
            at, depth = u(row["at_us"]), u(row["events"])
            start_ms = trace.ticks[2 * i + 1]
            image_ready = eligible
            if split:
                sample = u(row["image_check_ms"])
                oracle.check(trace.ticks[2 * i] <= sample <= start_ms and (sample >= due) == row["status_due"],
                             "image and status readiness sampled together inside this selection")
                image_ready = eligible and sample >= image_due.get(ordinal, 0)
            elif "image_check_ms" in row:
                raise ValueError("unexpected image eligibility sample")
            oracle.check(cursor <= at and u(row["live"]) == peers[LIVE] and u(row["ti"]) == peers[TI] and
                         u(row["images"]) == int(image_ready), "readiness and peer work conservation")
            choice = trace.choose(i, row)
            oracle.check(start_ms >= due if row["status_due"] else trace.ticks[2 * i] < due,
                         "status decision lies between the adjacent budget samples")
            DRAIN["observed_depth"](oracle, pops, ticks, at, removed, depth)
            if admission_ticks is not None:
                check_selection_depth(oracle, admission_ticks, removed + depth, cursor, at)
            oracle.check(removed + depth >= inserted, "insertion count cannot run backward")
            inserted = removed + depth
            if i == 0:
                if not idle_mode:
                    oracle.check(eligible or any(peers.values()) or depth >= 32, "observed trigger for this turn")
                multi += bool(depth and image_ready)
                joint += bool(depth and image_ready and all(peers.values()))
            for k, n in ((LIVE, peers[LIVE]), (TI, peers[TI]), (EVENTS, depth), (IMAGES, image_ready)):
                progress[k].observe(at, n)
            cursor = at
            if choice is None:
                continue
            if choice not in peers:
                oracle.check(row["peer_left"] == "0", "only ingestion stages change peer counts")
            if choice in peers:
                begin, cursor = take("live" if choice == LIVE else "ti")
                left = u(row["peer_left"])
                count_out = peers[choice] - left
                oracle.check(0 <= count_out <= 512, "one bounded ingestion call")
                peers[choice] = left
                progress[choice].service(begin, count_out)
                if extra:
                    timing["extra_peers"] += count_out
            elif choice == EVENTS:
                begin, cursor = take("events")
                batch = batches[calls]
                rows = batch["removals"]
                tail = batch["drain_tail"]
                checked = u(tail["status_checked_ms"])
                oracle.check(start_ms <= checked <= trace.ticks[2 * i + 2] and
                             (rows or not depth or batch["exit_reason"] == "budget"),
                             "status and zero-progress event calls stay within the selected budget clock")
                if checked >= due:
                    due = checked + 5000
                first = u(rows[0]["removed_us"]) if rows else None
                last = u(rows[-1]["removed_us"]) if rows else None
                progress[EVENTS].service(begin, len(rows), first, last)
                calls += 1
                removed += len(rows)
                if extra:
                    timing["extra_pops"] += len(rows)
            else:
                begin, end = take("image")
                _, cursor = take("bundle")
                pending = eligible = False
                wave += 1
                page = u(pages[128 * wave - 1]["writer_return_us"])
                first = u(images[wave]["first_read_start_us"])
                published = u(t["sweeps"][wave]["manifest_end_us"])
                oracle.check(page <= admitted <= begin <= first <= end and first <= published,
                             "ordered page return, submission, scan and manifest")
                progress[IMAGES].service(begin, 1)
                observed.append(dict(wave=wave, page_to_admit_us=admitted - page, admit_to_read_us=first - admitted,
                                     page_to_read_us=first - page, page_to_manifest_us=published - page))
                if idle_mode:
                    observed[-1].update(in_extra_turn=extra, read_to_ordinary_poll_us=resumed[ordinal] - first)
                    timing["extra_images"] += extra
            oracle.check(at <= begin, "decision precedes its real callback")
        oracle.check(cursor <= u(turn["end_us"]) <= ops[index][1], "terminal check precedes the next poll")
    while ops[index + 1][0] == "sleep":
        take("poll")
        take("sleep")
    take("poll")
    oracle.check(not pending and wave == 3 and not any(peers.values()) and calls + 1 == len(batches) and
                 [item[0] for item in ops[index:]] == ["worker_join", "writer_join"] and
                 u(t["peer_ingested"]) == 3 * arrivals and t["peer_dropped"] == "0", "finish and join every stage")
    trace.verify(t["analysis_report"])
    oracle.check(removed + len(batches[-1]["removals"]) == len(pops), "explicit shutdown population")
    idle_fields = dict(idle_timing=timing) if idle_mode else {}
    if trace.idle_budget:
        idle_fields["diagnostic_idle_budget"] = dict(t["diagnostic_idle_budget"], extended_drains=trace.extended_drains)
    return dict(**idle_fields, turns=len(turns), exhausted=trace.exhausted, events_with_image=multi, all_four_ready=joint,
                scheduled_images=observed, shutdown_pops=len(pops) - removed,
                stage_opportunities={STAGES[k]: dict(progress[k].summary(), overruns=trace.late[k],
                                                     budget_deferrals=trace.deferred[k]) for k in ACTIVE},
                read_end_to_close=dist(u(p["close_end_us"]) - u(p["read_end_us"]) for p in pages))


def writing_progress(sample, pages, max_waits, page_limit=384):
    """Check one ordered sample while both I/O threads can still advance."""
    keys = {"begin_us", "end_us", "read_pages", "queued_pages", "completed_pages", "throttle_waits"}
    if not isinstance(sample, dict) or set(sample) != keys:
        raise ValueError("missing writer progress")
    row = {k: u(v) for k, v in sample.items()}
    a, b = row["begin_us"], row["end_us"]
    reads, queued, done = row["read_pages"], row["queued_pages"], row["completed_pages"]
    if not (page_limit in (16, 128, 192, 384) and a <= b and page_limit <= reads < 960 and 128 <= done <= 1024 and
            1 <= row["throttle_waits"] <= max_waits):
        raise ValueError("arrival requires an unfinished long request and observed page completions")
    # ReadBytes advances after Push and before the next read. Attempts
    # advances after writer return and before the next page dispatch.
    # Each thread can already be working on the next page without
    # counting it. Starting the page after that proves a missing count.
    if (u(pages[reads - 1]["queued_us"]) > b or u(pages[reads + 1]["read_start_us"]) < a or
            u(pages[done - 1]["writer_return_us"]) > b or
            (done + 1 < len(pages) and u(pages[done + 1]["dispatched_us"]) < a)):
        raise ValueError("page progress contradicts the worker or writer timeline")
    # Read count precedes depth, which precedes completed count. One
    # popped page may still be in service. The queue stamp precedes Push
    # and the dispatch stamp follows Pop, so neither is a lock timestamp.
    pushed_at_most = sum(u(p["queued_us"]) <= b for p in pages)
    popped_at_least = sum(u(p["dispatched_us"]) < a for p in pages)
    if not max(0, reads - done - 1) <= queued <= min(page_limit, pushed_at_most - popped_at_least):
        raise ValueError("impossible depth during short submission")
    return row


def writing_service(gate, pages, order, short, begin, end, max_waits, page_limit=384):
    if not isinstance(gate, dict) or set(gate) != {"before", "after"}:
        raise ValueError("two samples must bracket the short request")
    before, after = (writing_progress(gate[k], pages, max_waits, page_limit) for k in ("before", "after"))
    if not (u(short["begin_us"]) <= before["begin_us"] <= before["end_us"] <= begin <= end <=
            after["begin_us"] <= after["end_us"] <= u(short["end_us"])):
        raise ValueError("progress samples must enclose the short submission")
    if any(after[k] < before[k] for k in ("read_pages", "completed_pages", "throttle_waits")):
        raise ValueError("progress went backwards")
    starts = [u(p["read_start_us"]) for p in pages]
    first = order.index(2)
    if first < before["read_pages"] or starts[first] < begin:
        raise ValueError("short read before the short request")
    # Reads can race QueueCapture, including ties in the microsecond
    # clock. Keep the first certain long read and widen its lower bound
    # to zero when an earlier read may have followed admission.
    definite = next((i for i, t in enumerate(starts) if t > end), len(starts))
    long_next = order.index(1, definite)
    prior = max(i for i in range(long_next) if order[i] == 1)
    long_inside, short_inside = (sum(begin <= t <= end and request == k for t, request in zip(starts, order))
                                 for k in (1, 2))
    tick = starts[long_next]
    return dict(progress_before=before, progress_after=after,
                long_reads_in_call=long_inside, short_reads_in_call=short_inside,
                short_first_page=first + 1, long_next_page=long_next + 1,
                long_pages_before_short=max(0, first - definite), short_pages_before_long=long_next - definite,
                long_next_read_us=dict(lower=0 if long_inside else tick - end, upper=tick - begin),
                long_revisit_us=tick - u(pages[prior]["read_end_us"]))


def short_request_service(trial, pages, order, after, page_limit):
    """Reconcile progress on the long request with the second submission."""
    actions = trial["consumer_activities"]
    short, = [a for a in actions if a["task"] == "short_request"]
    worker, = [a for a in actions if a["task"] == "worker_start"]
    writer, = [a for a in actions if a["task"] == "writer_start"]
    gate = trial["capture_request_profile"]["short_submission"]
    row = trial["capture_request_profile"]["requests"][1]
    begin, end = u(row["begin_us"]), u(row["end_us"])
    max_waits = u(trial["status"]["capture_backpressure_waits"])
    # The writer cannot remove a page before launch. The worker has
    # already filled the queue at the final successful poll.
    launch = u(writer["begin_us"])
    poll = next(a for a in reversed(actions[:actions.index(writer)]) if a["task"] == "poll")
    if not u(pages[page_limit - 1]["queued_us"]) <= u(poll["end_us"]) <= launch <= u(pages[page_limit]["read_start_us"]):
        raise ValueError("no observed initial fill before the writer")
    if after == "writing":
        return writing_service(gate, pages, order, short, begin, end, max_waits, page_limit)
    if not isinstance(gate, dict) or set(gate) != {"read_pages", "queued_pages", "throttle_waits"}:
        raise ValueError("missing short request progress")
    waits = u(gate["throttle_waits"])
    if (after not in (0, 384) or u(gate["read_pages"]) != after or u(gate["queued_pages"]) != after or
            (waits > 0) != bool(after) or waits > max_waits):
        raise ValueError("wrong capture progress or queue depth at short submission")
    if after:
        if order[:after] != [1] * after or not u(poll["end_us"]) <= u(short["begin_us"]) <= u(short["end_us"]) <= launch:
            raise ValueError("late request must follow the first 384 long pages")
    elif u(short["end_us"]) > u(worker["begin_us"]):
        raise ValueError("ready request must precede worker launch")
    long_next, first = order.index(1, after), order.index(2)
    long_tick = u(pages[long_next]["read_start_us"])
    if min(long_tick, u(pages[first]["read_start_us"])) < end:
        raise ValueError("service before short submission returned")
    return dict(read_pages=after, queued_pages=after, throttle_waits=waits,
                short_first_page=first + 1, long_next_page=long_next + 1,
                long_pages_before_short=first - after, short_pages_before_long=long_next - after,
                long_next_read_us=dict(lower=long_tick - end, upper=long_tick - begin),
                long_revisit_us=long_tick - u(pages[after - 1]["read_end_us"]) if after else None)


def capture_request_fairness(trial, count, short_after=None, *, page_limit=384):
    """Bound admission inside the measured QueueCapture call, in the collector clock."""
    outer, = [a for a in trial["consumer_activities"] if a["task"] == "request"]
    worker, = [a for a in trial["consumer_activities"] if a["task"] == "worker_start"]
    start, stop = u(outer["begin_us"]), u(outer["end_us"])
    if not 0 < start <= stop <= u(worker["begin_us"]):
        raise ValueError("submit the initial request before starting the reader")
    if ((count == 2) != (short_after is not None) or
            (page_limit != 384 and (page_limit not in (16, 128, 192) or short_after != "writing"))):
        raise ValueError("wrong arrival mode")
    sizes = GAP["LOAD"]["request_sizes"](count)
    if count in (2, 4):
        profile = trial["capture_request_profile"]
        fields = {"schema", "requests", "short_submission"} if count == 2 else {"schema", "requests"}
        schema = ("kn.capture_requests.v3" if short_after == "writing" else
                  "kn.capture_requests.v2" if count == 2 else "kn.capture_requests.v1")
        if (not isinstance(profile, dict) or set(profile) != fields or
                profile["schema"] != schema or not isinstance(profile["requests"], list) or
                len(profile["requests"]) != count):
            raise ValueError("exact request profile required")
        inputs = profile["requests"]
    elif count == 1 and "capture_request_profile" not in trial:
        inputs = [dict(id="1", pages="1024", begin_us=outer["begin_us"], end_us=outer["end_us"],
                       result_sequence=trial["shutdown_queue"]["capture_result_sequence"])]
    else:
        raise ValueError("unexpected request population")

    pages = [j for j in trial["jobs"] if j["schema"] == "kn.page_io.v1"]
    ordinals = GAP["LOAD"]["request_ordinals"](trial, count)
    order = [ordinals[u(p["id"].split(":")[0])] for p in pages]
    if len(order) != 1024 or u(pages[0]["read_start_us"]) < u(worker["begin_us"]):
        raise ValueError("complete page population after worker launch required")
    previous, results = start, []
    for key, row in enumerate(inputs, 1):
        if key == 2 and count == 2:
            short, = [a for a in trial["consumer_activities"] if a["task"] == "short_request"]
            previous, stop = u(short["begin_us"]), u(short["end_us"])
        size = sizes[key - 1]
        if (not isinstance(row, dict) or set(row) != {"id", "pages", "begin_us", "end_us", "result_sequence"}
                or ordinals.get(u(row["id"])) != key or u(row["pages"]) != size or not u(row["result_sequence"])):
            raise ValueError("wrong request identity, size or traversal")
        begin, end = u(row["begin_us"]), u(row["end_us"])
        if not previous <= begin <= end <= stop:
            raise ValueError("overlapping or unbounded submissions")
        previous = end
        indices = [i for i, request in enumerate(order) if request == key]
        if len(indices) != size:
            raise ValueError("missing request pages")
        first, last = indices[0], indices[-1]
        # Stop the gap at the next read start. Include ties as zero-length gaps.
        gaps = [(u(pages[b]["read_start_us"]) - u(pages[a]["read_end_us"]), a, b)
                for a, b in zip(indices, indices[1:])]
        longest, a, b = max(gaps, key=lambda gap: gap[0])
        times = dict(first_read=u(pages[first]["read_start_us"]), last_read=u(pages[last]["read_end_us"]),
                     first_close=u(pages[first]["close_end_us"]), last_close=u(pages[last]["close_end_us"]))
        results.append(dict(request=key, pages=len(indices), submission_us=end - begin,
                            first_page=first + 1, last_page=last + 1,
                            from_admission_us={k: dict(lower=max(0, t - end), upper=t - begin) for k, t in times.items()},
                            revisit_gaps=len(gaps), longest_gap_us=longest, gap_after_page=a + 1,
                            gap_before_page=b + 1, max_intervening_pages=max(j - i - 1 for _, i, j in gaps)))
    result = dict(submission_span_us=stop - start, page_order=order, requests=results)
    if count == 2:
        result["short_arrival"] = short_request_service(trial, pages, order, short_after, page_limit)
        if short_after == "writing":
            for r, source in zip(results, inputs):
                r["capture_id"] = u(source["id"])
    return result


def traversal_positions(trial, sequence):
    """Locate each worker result among all removals, even on a shared tick."""
    last = u(trial["shutdown_queue"]["capture_result_sequence"])
    results = [last]
    if "capture_request_profile" in trial:
        profile = trial["capture_request_profile"]
        if not isinstance(profile, dict):
            raise ValueError("invalid traversal profile")
        count = 2 if profile.get("schema") in ("kn.capture_requests.v2", "kn.capture_requests.v3") else 4
        results = [u(r["result_sequence"]) for r in profile["requests"]]
        if len(results) != count or max(results) != last or len(set(results)) != count:
            raise ValueError("distinct traversal results and final worker sequence required")
    if any(not key or sequence.count(key) != 1 for key in results):
        raise ValueError("each traversal must have one diagnostic removal")
    return [sequence.index(key) for key in results]


def diagnostic_arrivals(oracle, trial, rows, worker_end, writer_end, complete):
    """Bounds on each enqueue in removal order, for the owned no-loss workload."""
    check = oracle.check
    jobs = trial["jobs"]
    # The single writer emits a result and receipt per job. A manifest
    # follows its image, with at most one verified intervening job.
    manifests = {}
    sweeps = iter(trial["sweeps"])
    for i, job in enumerate(jobs):
        if job.get("family") == "image_reads":
            sweep = next(sweeps, None)
            check(sweep is not None and sweep["trigger_read_set_id"] == job["id"], "image and manifest order")
            manifests[i + int(sweep["interleaved_family"] is not None)] = sweep

    bounds = []
    last_page = receipt = None
    for i, job in enumerate(jobs):
        start, end = u(job["dispatched_us"]), u(job["writer_return_us"])
        check(end <= complete, "job completed before observing the publication barrier")
        if job["schema"] == "kn.page_io.v1":
            page = job["reporting"]
            bounds.append((u(page["push_start_us"]), u(page["push_end_us"]), u(page["capture_depth_before"])))
            last_page = u(job["queued_us"])
        else:
            bounds.append((start, end, None))
        following = u(jobs[i + 1]["dispatched_us"]) if i + 1 < len(jobs) else writer_end
        manifest = manifests.get(i)
        receipt = len(bounds)
        bounds.append((end, u(manifest["manifest_start_us"]) if manifest else following, None))
        if manifest:
            bounds.append((u(manifest["manifest_end_us"]), min(complete, following), None))

    # The worker emits each traversal after the final page of that
    # request and before starting the next read. Only its last result
    # and the writer's last receipt may trail the completion poll.
    queue = trial["shutdown_queue"]
    sequence = [u(row["record_cost"]["event_sequence"]) for row in rows]
    positions = traversal_positions(trial, sequence)
    check(last_page is not None and len(bounds) + len(positions) == len(rows), "complete traversal population")
    terminals = [(positions[0], last_page, worker_end)]
    if len(positions) > 1:
        pages = [j for j in jobs if j["schema"] == "kn.page_io.v1"]
        sizes = GAP["LOAD"]["request_sizes"](len(positions))
        ordinals = GAP["LOAD"]["request_ordinals"](trial, len(positions))
        terminals = []
        for i, page in enumerate(pages):
            capture_id, offset = map(u, page["id"].split(":"))
            request = ordinals[capture_id]
            if offset == (sizes[request - 1] - 1) * 4096:
                high = u(pages[i + 1]["read_start_us"]) if i + 1 < len(pages) else worker_end
                terminals.append((positions[request - 1], u(page["queued_us"]), high))
        check([p for p, _, _ in terminals] == sorted(positions), "worker traversals follow terminal page order")
    for worker, low, high in terminals:
        bounds.insert(worker, (low, high, None))
        receipt += worker <= receipt
    check(u(queue["last_receipt_sequence"]) == sequence[receipt], "last publication receipt in FIFO order")
    return bounds, worker, receipt


def pin_diagnostic_admissions(oracle, profile, bounds):
    """Intersect the locked insertion readings with the original producer intervals."""
    check = oracle.check
    check(isinstance(profile, dict) and set(profile) == {"schema", "inserted_us", "depth_before"} and
          profile["schema"] == "kn.diagnostic_admissions.v1" and
          all(isinstance(profile[k], list) and len(profile[k]) == len(bounds)
              for k in ("inserted_us", "depth_before")), "one locked insertion per removed diagnostic")
    previous = 0
    for i, (start, end, known) in enumerate(bounds):
        tick, depth = u(profile["inserted_us"][i]), u(profile["depth_before"][i])
        check(0 < tick and previous <= tick and start <= tick <= end and
              depth < 512 and known in (None, depth), "insertion conflicts with producer, fill or queue depth")
        bounds[i] = tick, tick, depth
        previous = tick


def check_admissions(oracle, trial, rows, bounds, points, track_fills=False):
    # At pop i exactly i + depth items have arrived. This fixes the
    # relative order of every push, pop and locked observation, even at
    # tied timestamps. Do not substitute the writer's return for a push.
    check = oracle.check
    observations = [(i + u(row["depth_before_pop"]), i, u(row["removed_us"]), True)
                    for i, row in enumerate(rows)]
    locked = trial.get("pop_handoff_schema") == DRAIN["LOCK_SCHEMA"]
    if locked:
        # No other producer or locked observer can enter between the
        # acquired sample and the removal. An empty attempt sees i arrivals.
        observations.extend((i + u(row["depth_before_pop"]), i, u(row["pop_lock"]["lock_acquired_us"]), False)
                            for i, row in enumerate(rows))
        popped = 0
        for batch in trial["drain_batches"]:
            popped += len(batch["removals"])
            if batch["empty_pop_lock"] is not None:
                observations.append((popped, popped, u(batch["empty_pop_lock"]["lock_acquired_us"]), False))
    observations.extend((pops + depth, pops, tick, False) for pops, depth, tick in points.values())
    # A plausible depth between adjacent pops can still contradict
    # either the writer's locked wait ledger or a consumer notice check.
    for start, wait in writer_waits(trial):
        for prefix, tick in (("wait", start), ("resume", u(wait["resumed_us"]))):
            pops, depth = u(wait[prefix + "_pops"]), u(wait[prefix + "_depth"])
            observations.append((pops + depth, pops, tick, False))
    for window in trial["idle_windows"]:
        if "idle_entry_queue" in window:
            row = window["idle_entry_queue"]
            pops = u(row["pops"])
            observations.append((pops + u(row["depth"]), pops, u(row["at_us"]), False))
            threshold = fill_depth(trial)
            index = pops + threshold - 1
            if window.get("queue_fill") is not None:
                fill = window["queue_fill"]
                inserted, posted = u(fill["inserted_us"]), u(fill["posted_us"])
                check(index < len(bounds), "crossing identifies a real event")
                begin, end, prior = bounds[index]
                check(begin <= inserted <= posted <= end and prior in (None, threshold - 1),
                      "the producer owns the insertion and posts before returning")
                # Pin the push itself, including when other samples have
                # the same tick. Only the crossing push can post.
                bounds[index] = inserted, inserted, threshold - 1
                observations.append((index + 1, pops, inserted, False))
            elif track_fills and u(row["depth"]) < threshold and index < len(bounds):
                # If the producer already returned while the consumer
                # was waiting, a delayed notification cannot explain
                # an absent crossing on the next loop iteration.
                upper = bounds[index][1]
                check(u(window["start_us"]) <= upper and all(
                      r["reason"] == "end" or u(r["return_us"]) <= upper for r in window["wait_requests"]),
                      "completed producer cannot hide a fill before entry or during an active wait")
        for claim in window["checks"]:
            if "writer_check" in claim:
                row = claim["writer_check"]
                pops = u(row["pops"])
                observations.append((pops + u(row["depth"]), pops, u(row["checked_us"]), False))
    # A push can precede its notification. Keep the original producer's
    # return bound for absent fills above, then replay exact insertions
    # against every locked depth and pop, including same-tick samples.
    if "diagnostic_admissions" in trial:
        pin_diagnostic_admissions(oracle, trial["diagnostic_admissions"], bounds)
    arrived = removed = clock = 0
    for count, pops, tick, popping in sorted(observations):
        check(arrived <= count <= len(bounds) and removed == pops and clock <= tick, "ordered queue observations")
        if locked and not popping and pops < len(rows):
            check(tick <= u(rows[pops]["pop_lock"]["lock_acquired_us"]),
                  "a locked observation before a pop cannot follow its acquisition")
        for i in range(arrived, count):
            begin, end, depth = bounds[i]
            clock = max(begin, clock)
            check(clock <= min(end, tick) and (depth is None or depth == i - removed),
                  "enqueue between adjacent observations at the locked depth")
        # A row describes the state before a removal. Account for that
        # pop before a subsequent insertion, even at the same timestamp.
        arrived, removed, clock = count, pops + popping, tick


def shutdown_timing(oracle, trial, backlog, track_fills=False):
    check = oracle.check
    batches, turns = trial["drain_batches"], trial["analysis_turns"]
    queue = trial["shutdown_queue"]
    window = trial["idle_windows"][-1]
    actions = trial["consumer_activities"]
    polls = [a for a in actions if a["task"] == "poll"]
    service, done = polls[-2 if window["deadline_ms"] is None else -3], polls[-1]
    worker, writer = actions[-2:]
    ordinary = u(window["after_turn"]) - 1
    drains = [0]
    rows = []
    for batch in batches:
        rows.extend(batch["removals"])
        drains.append(len(rows))
    points = {}

    def mark(key, calls, begin, end=None):
        sample = queue[key]
        check(set(sample) == {"after_drains", "pops", "depth", "at_us"}, "locked queue sample")
        pops, depth, tick = (u(sample[k]) for k in ("pops", "depth", "at_us"))
        check(u(sample["after_drains"]) == calls and pops == drains[calls] and depth <= 512 and
              begin <= tick and (end is None or tick <= end), "queue observation at the recorded consumer boundary")
        points[key] = pops, depth, tick

    normal = len(batches) - 1
    n = u(service["after_drains"])
    turn = turns[ordinary]
    before = n + sum(d["selected"] == STAGES[EVENTS] for d in turn["decisions"])
    mark("last_service_poll", n, u(service["begin_us"]), u(service["end_us"]))
    mark("before_idle", before, u(turn["end_us"]), u(window["start_us"]))
    mark("completion_poll", normal, u(done["begin_us"]), u(done["end_us"]))
    mark("capture_joined", normal, u(worker["end_us"]), u(writer["begin_us"]))
    final = batches[-1]["drain_tail"]
    mark("writer_joined", normal, u(writer["end_us"]), u(final["consumer_entry_us"]))
    status = u(final["post_drain_ends_us"]["status_record"])
    mark("after_drain", normal + 1, status)
    ordered = list(points)
    # The last event callback can be earlier than the last ordinary
    # turn, inside that turn, or inside the optional extra turn.
    prior = batches[-2]["drain_tail"]["post_drain_ends_us"]
    limits = [u(t["decisions"][j + 1]["at_us"]) if j + 1 < len(t["decisions"]) else u(t["end_us"])
              for t in turns for j, d in enumerate(t["decisions"]) if d["selected"] == STAGES[EVENTS]]
    mark("last_event_return", normal, u(prior.get("status_record", prior["drain_accounting"])), limits[-1])
    check(set(queue) == set(points) | {"capture_result_sequence", "last_receipt_sequence"},
          "exact shutdown queue fields")
    position = 0 if n == normal else 1 if before == normal else 2
    ordered.insert(position, "last_event_return")
    complete = points["completion_poll"][2]
    bounds, capture, receipt = diagnostic_arrivals(oracle, trial, rows, u(worker["end_us"]), u(writer["end_us"]), complete)
    check_admissions(oracle, trial, rows, bounds, points, track_fills)
    counts = {key: pops + depth for key, (pops, depth, _) in points.items()}
    check(all(points[a][2] <= points[b][2] and counts[a] <= counts[b] for a, b in zip(ordered, ordered[1:])),
          "locked snapshots follow consumer order")
    check(counts["capture_joined"] > capture and
          all(i in (capture, receipt) for i in range(counts["completion_poll"], len(rows))) and
          counts["writer_joined"] == counts["after_drain"] == len(rows) and
          points["writer_joined"][1] == backlog and points["after_drain"][1] == 0,
          "only the last result and receipt can follow completion, neither can outlive its producer")

    def interval(a, b):
        return dict(arrivals=counts[b] - counts[a], removals=points[b][0] - points[a][0],
                    elapsed_us=points[b][2] - points[a][2])

    return dict(queue_depths={name: point[1] for name, point in points.items()},
                last_ordinary_turn=interval("last_service_poll", "before_idle"),
                final_idle_window=interval("before_idle", "completion_poll"),
                through_capture_join=interval("completion_poll", "capture_joined"),
                through_writer_join=interval("capture_joined", "writer_joined"),
                final_cleanup=interval("writer_joined", "after_drain"),
                after_last_callback=interval("last_event_return", "completion_poll"),
                late_capture_result=capture >= counts["completion_poll"],
                late_writer_receipt=receipt >= counts["completion_poll"],
                capture_join_us=u(worker["end_us"]) - u(worker["begin_us"]),
                writer_join_us=u(writer["end_us"]) - u(writer["begin_us"]),
                completion_to_status_us=status - u(done["begin_us"]))


def refill_interval(oracle, ticks, finish, pops, due):
    """No pop between this turn and the qualifying wait deadline. Keep ties separate."""
    before = bisect_left(ticks, finish)
    after = bisect_right(ticks, finish)
    limit = bisect_left(ticks, due)
    oracle.check(finish < due and 0 <= limit - pops <= 512, "invalid deadline depth or turn boundary")
    return dict(remaining_us=due - finish, at_turn_end=after - before,
                admitted_before_deadline=limit - after, at_deadline=bisect_right(ticks, due) - limit,
                queued_before_deadline=limit - pops)


def refill_timing(oracle, trial):
    """Use the first actual end wait after each extra turn, including repeats only once."""
    ticks = list(map(u, trial["diagnostic_admissions"]["inserted_us"]))
    windows = trial["idle_windows"]
    extra = []
    final = None
    for window in windows:
        index = u(window["after_turn"])
        calls = window["wait_requests"]
        if window["deadline_ms"] is None:
            # Without an extra turn the last request can itself be late,
            # including a fill first observed after the deadline.
            if window is windows[-1] and calls:
                call = calls[-1]
                due = u(call["deadline_us"])
                if call["wake"] != "expired" and due <= u(call["return_us"]):
                    finish = u(trial["analysis_turns"][index - 1]["end_us"])
                    pops = u(window["idle_entry_queue"]["pops"])
                    final = dict(reason=call["reason"], wait_request=len(calls),
                                 **refill_interval(oracle, ticks, finish, pops, due))
            continue

        turn = trial["analysis_turns"][index]
        finish = u(turn["end_us"])
        entry = window["idle_entry_queue"]
        first = u(entry["after_drains"])
        count = sum(d["selected"] == STAGES[EVENTS] for d in turn["decisions"])
        batches = trial["drain_batches"][first:first + count]
        pops = u(entry["pops"]) + sum(len(batch["removals"]) for batch in batches)
        ends = [(n, c) for n, c in enumerate(calls, 1) if c["reason"] == "end"]
        attempted = [(n, c) for n, c in ends if c["wake"] != "expired"]
        measured = None
        if attempted:
            n, call = attempted[0]
            due = u(call["deadline_us"])
            oracle.check(finish <= u(call["entry_us"]) < due <= u(call["end_wake_us"]),
                         "end wait must follow the extra turn")
            measured = dict(reason="end", wait_request=n, **refill_interval(oracle, ticks, finish, pops, due))
        extra.append(dict(after_turn=index, end_attempts=len(attempted), skipped_requests=len(ends) - len(attempted),
                          first_end=measured))
        if window is windows[-1]:
            final = measured
    measured = [row["first_end"] for row in extra if row["first_end"] is not None]
    return dict(insertions=len(ticks), extra_turns=len(extra), measured_turns=len(measured),
                admitted_before_deadline=sum(r["admitted_before_deadline"] for r in measured),
                extra_turn_refills=extra, final_interval=final)


def shutdown_origin(oracle, trial, backlog):
    """Partition the exact FIFO suffix still present after both producers joined."""
    q = trial["shutdown_queue"]
    removed = u(q["writer_joined"]["pops"])

    def remaining(key):
        # The earlier sample can precede removals in the last extra turn.
        return max(0, u(q[key]["pops"]) + u(q[key]["depth"]) - removed)

    carried = remaining("before_idle")
    callback = max(carried, remaining("last_event_return"))
    done, capture, joined = (remaining(k) for k in ("completion_poll", "capture_joined", "writer_joined"))
    totals = dict(carried_into_idle=carried, through_extra_callback=callback - carried,
                  through_completion_poll=done - callback, through_capture_join=capture - done,
                  through_writer_join=joined - capture)
    oracle.check(all(n >= 0 for n in totals.values()) and sum(totals.values()) == backlog,
                 "shutdown sources must partition the final removals")
    return dict(shutdown_origin_totals=totals, final_extra_turn=trial["idle_windows"][-1]["deadline_ms"] is not None,
                refill_timing=refill_timing(oracle, trial) if "diagnostic_admissions" in trial else None)


def last_extra_records(trial):
    for index, window in enumerate(trial["idle_windows"], 1):
        if window["deadline_ms"] is None:
            continue
        turn = trial["analysis_turns"][u(window["after_turn"])]
        if any(d["selected"] == STAGES[EVENTS] for d in turn["decisions"]):
            batch = trial["drain_batches"][u(window["idle_entry_queue"]["after_drains"])]
            if batch["removals"]:
                yield index, batch["removals"][-1], u(batch["drain_end_us"])


def last_record_dispatch(oracle, trial):
    """Validate the two switch readings around the last record of each extra drain."""
    profile = trial["last_record_dispatch"]
    check = oracle.check
    check(isinstance(profile, dict) and set(profile) == {"schema", "enable_win32", "disable_win32", "samples"}
          and profile["schema"] == "kn.last_record_dispatch.v1" and isinstance(profile["samples"], list),
          "one consumer dispatch profile")
    enable_status = u(profile["enable_win32"])
    check(enable_status < 2**32 and profile["disable_win32"] == (None if enable_status else "0"),
          "only an opened profile needs a successful close")
    expected = [(row, end) for _, row, end in last_extra_records(trial)]
    check(len(profile["samples"]) == (0 if enable_status else len(expected)), "one pair per nonempty extra drain")
    result = dict(enable_win32=enable_status, eligible_records=len(expected), with_switch=0, without_switch=0,
                  unavailable=len(expected) if enable_status else 0, samples=[])
    if enable_status:
        return result

    prior = 0

    def reading(row, low, high):
        nonlocal prior
        check(isinstance(row, dict) and set(row) == {"start_us", "end_us", "win32_status", "context_switches"}
              and low <= u(row["start_us"]) <= u(row["end_us"]) <= high, "switch read outside recording boundary")
        error = u(row["win32_status"])
        check(error < 2**32 and (row["context_switches"] is None) == bool(error),
              "preserve unavailable switch readings")
        if error:
            return None
        value = u(row["context_switches"])
        check(prior <= value < 2**32, "consumer switch counter discontinuity")
        prior = value
        return value

    for sample, (record, end) in zip(profile["samples"], expected, strict=True):
        check(isinstance(sample, dict) and set(sample) == {"pop_number", "before", "after"} and
              sample["pop_number"] == record["pop_number"], "wrong final removal for dispatch sample")
        cpu = record["record_cost"]["record_thread_cpu"]
        a, b = sample["before"], sample["after"]
        hand = record.get("pop_handoff")
        low = u(hand["pop_return_us"]) if hand else u(record["removed_us"])
        high = u(hand["completion_check_us"]) if hand else end
        before = reading(a, low, u(cpu["start_us"]))
        after = reading(b, u(cpu["finish_us"]), high)
        delta = after - before if before is not None and after is not None else None
        result["unavailable" if delta is None else "with_switch" if delta else "without_switch"] += 1
        result["samples"].append(dict(pop_number=u(sample["pop_number"]), switch_delta=delta,
                                      dispatch_bracket_us=u(b["end_us"]) - u(a["start_us"])))
    return result


def cycle_readings(oracle, profile, start, finish):
    """Require the observer to enclose the mixed writer and the final drain."""
    check = oracle.check
    check(isinstance(profile, dict) and set(profile) == {
        "schema", "open_win32", "close_win32", "start_us", "end_us", "interval_ms",
        "capacity", "capacity_reached", "samples"} and profile["schema"] == "kn.consumer_cycles.v1",
        "one consumer cycle profile")
    status, rows = u(profile["open_win32"]), profile["samples"]
    left, right = u(profile["start_us"]), u(profile["end_us"])
    check(status < 2**32 and profile["close_win32"] == (None if status else "0") and
          left <= start <= finish <= right and profile["interval_ms"] == "5" and profile["capacity"] == "8192" and
          isinstance(rows, list) and len(rows) <= 8192 and profile["capacity_reached"] is (len(rows) == 8192)
          and (not status or not rows), "profile bounds, handle lifetime and sampling limit")
    values, previous, earliest = [], 0, left
    for row in rows:
        check(isinstance(row, dict) and set(row) == {"start_us", "end_us", "win32_status", "consumer_cycles"},
              "cycle reading fields")
        a, b, code = (u(row[k]) for k in ("start_us", "end_us", "win32_status"))
        check(earliest <= a <= b <= right and code < 2**32 and (row["consumer_cycles"] is None) == bool(code),
              "ordered cycle queries with explicit failures")
        cycles = None if code else u(row["consumer_cycles"])
        if cycles is not None:
            check(previous <= cycles, "consumer cycle counter decreased")
            previous = cycles
        values.append((a, b, cycles))
        earliest = b + 5000
    return values


def cycle_interval(rows, starts, low, high):
    """Strictly interior adjacent reads only. Never bridge a failed query."""
    first = bisect_right(starts, low)
    limit = bisect_left(starts, high, lo=first)
    if limit > first and rows[limit - 1][1] >= high:
        limit -= 1
    count = limit - first
    changes = []
    same = failed = 0
    for i in range(first + 1, limit):
        a, _, earlier = rows[i - 1]
        _, b, later = rows[i]
        if earlier is None or later is None:
            failed += 1
        elif earlier == later:
            same += 1
        else:
            changes.append(dict(first_sample=i, start_offset_us=a - low, end_offset_us=b - low,
                                added_cycles=later - earlier))
    state = "increase" if changes else "unchanged" if same else "unmeasured"
    return dict(duration_us=high - low, observation=state, interior_samples=count,
                unchanged_pairs=same, failed_pairs=failed, cycle_increases=changes)


STATE_NAMES = {1: "ready", 2: "running", 3: "standby", 5: "waiting", None: "failed"}


def state_counts(values):
    counts = dict.fromkeys((*STATE_NAMES.values(), "other"), 0)
    for value in values:
        counts[STATE_NAMES.get(value, "other")] += 1
    return counts


TIMED_STATES = "kn.consumer_states.v2"


def state_readings(oracle, profile, cycles, close):
    """Each snapshot follows one cycle query. The observer then waits 5 ms."""
    check = oracle.check
    check(isinstance(profile, dict) and set(profile) == {"schema", "state_readings"} and
          profile["schema"] in ("kn.consumer_states.v1", TIMED_STATES) and isinstance(profile["state_readings"], list) and
          len(profile["state_readings"]) == len(cycles), "one state attempt per cycle attempt")
    fields = {"start_us", "end_us", "win32_status", "scheduler_state"}
    if profile["schema"] == TIMED_STATES:
        fields.update(("state_call", "sampler_wait"))
    rows = []
    for i, row in enumerate(profile["state_readings"]):
        check(isinstance(row, dict) and set(row) == fields, "state reading fields")
        start, end, code = (u(row[k]) for k in ("start_us", "end_us", "win32_status"))
        right = cycles[i + 1][0] - 5000 if i + 1 < len(cycles) else close
        check(cycles[i][1] <= start <= end <= right, "state query outside observation interval")
        # Allocation, invalid record, query failure, insufficient storage,
        # unavailable provider and missing thread. A failed query has no state.
        check(code in (0, 8, 13, 31, 122, 127, 1168) and (row["scheduler_state"] is None) == bool(code),
              "state query status or missing value")
        value = None if code else u(row["scheduler_state"])
        check(value is None or value < 2**32, "state value exceeds the native field")
        rows.append((start, end, value))
    return rows


def state_interval(rows, starts, low, high, notify):
    """Keep whole query brackets strictly inside the interval. Do not interpolate."""
    samples, boundary = [], []
    # Only the immediately preceding query could straddle the left endpoint.
    first = max(0, bisect_left(starts, low) - 1)
    for i in range(first, bisect_right(starts, high)):
        start, end, value = rows[i]
        if end < low:
            continue
        if start <= low or end >= high:
            boundary.append(i + 1)
            continue
        phase = ("unobserved" if notify is None else "before" if end < notify else
                 "after" if start > notify else "overlap")
        samples.append(dict(sample=i + 1, start_offset_us=start - low, end_offset_us=end - low,
                            scheduler_state=value, relative_to_notify=phase))
    return dict(state_counts=state_counts(r["scheduler_state"] for r in samples),
                state_boundary_queries=boundary, interior_state_samples=samples)


def dispatch_readings(trial, cycles, states, check):
    """Check the observer and the last-record reader against their one shared profile."""
    if "consumer_dispatch_profile" not in trial:
        return None
    profile = trial["consumer_dispatch_profile"]
    check(states is not None and "last_record_dispatch" in trial and
          isinstance(profile, dict) and set(profile) == {"schema", "dispatch_readings"} and
          profile["schema"] == "kn.consumer_dispatch.v1" and isinstance(profile["dispatch_readings"], list),
          "invalid consumer dispatch profile")
    source = trial["last_record_dispatch"]
    rows = profile["dispatch_readings"]
    enabled = u(source["enable_win32"]) == 0
    check(len(rows) == (len(states) if enabled else 0), "dispatch and state populations differ")
    close = u(trial["consumer_cycle_profile"]["end_us"])
    readings = []
    prior = 0
    for i, row in enumerate(rows):
        check(isinstance(row, dict) and set(row) == {"start_us", "end_us", "win32_status", "context_switches"},
              "invalid dispatch sample fields")
        a, b, error = (u(row[k]) for k in ("start_us", "end_us", "win32_status"))
        limit = cycles[i + 1][0] - 5000 if i + 1 < len(cycles) else close
        check(states[i][1] <= a <= b <= limit, "dispatch sample outside its observation")
        check(error < 2**32 and (row["context_switches"] is None) == bool(error), "dispatch failure must lack a count")
        value = None if error else u(row["context_switches"])
        if value is not None:
            check(prior <= value < 2**32, "dispatch counter discontinuity")
            prior = value
        readings.append((a, b, value, error))

    # The native readers exclude one another for successful reads. A
    # simultaneous failed attempt may overlap any bracket. On equal ticks
    # the two streams alone do not establish an order between point reads.
    ordered = [(a, b, v) for a, b, v, _ in readings if v is not None]
    for record in source["samples"]:
        for key in ("before", "after"):
            row = record[key]
            if row["context_switches"] is not None:
                ordered.append(tuple(u(row[k]) for k in ("start_us", "end_us", "context_switches")))
    finish = last = 0
    for a, b, value in sorted(ordered):
        check(finish <= a and last <= value, "conflicting dispatch readers")
        finish, last = b, value
    return readings


OBSERVER_PARTS = ("no_state_call", "to_state_call", "system_query", "response_handling", "buffer_clear",
                  "from_state_call", "to_sampler_wait", "sampler_period", "past_sampler_period",
                  "to_next_attempt", "stop_wait", "observer_close")


def observer_timing(trial, cycles, states, dispatch, check):
    """Split the state bracket and each gap after the final query of an attempt."""
    profile = trial.get("consumer_state_profile")
    if not profile or profile["schema"] != TIMED_STATES:
        return None
    check(dispatch is not None, "timed states need a dispatch profile, even when disabled")
    close = u(trial["consumer_cycle_profile"]["end_us"])
    drained = u(trial["shutdown_queue"]["after_drain"]["at_us"])
    timings = []
    for i, row in enumerate(profile["state_readings"]):
        a, b, _ = states[i]
        call, wait = row["state_call"], row["sampler_wait"]
        check((call is None) == (u(row["win32_status"]) in (8, 127)), "state call availability")
        if call is None:
            parts = [("no_state_call", a, b)]
        else:
            fields = ("request_us", "response_us", "clear_us", "cleared_us")
            check(isinstance(call, dict) and set(call) == set(fields), "state call fields")
            start, end, clear, cleared = (u(call[k]) for k in fields)
            check(a <= start <= end <= clear <= cleared <= b, "state call clocks outside state query")
            parts = [("to_state_call", a, start), ("system_query", start, end),
                     ("response_handling", end, clear), ("buffer_clear", clear, cleared),
                     ("from_state_call", cleared, b)]

        # The observer holds its mutex outside wait_for. A timeout always leads
        # to another attempt. Only the capacity limit skips the final wait.
        tail = dispatch[i][1] if dispatch else b
        last = i + 1 == len(cycles)
        right = close if last else cycles[i + 1][0]
        check((wait is None) == (i + 1 == 8192), "only capacity ends sampling without waiting")
        if wait is None:
            parts.append(("observer_close", tail, close))
        else:
            check(isinstance(wait, dict) and set(wait) == {"start_us", "return_us", "stopped"} and
                  wait["stopped"] is last, "sampler stop must end the observations")
            begin, resumed = u(wait["start_us"]), u(wait["return_us"])
            check(tail <= begin <= resumed <= right, "sampler wait outside the observation gap")
            parts.append(("to_sampler_wait", tail, begin))
            if last:
                check(drained <= resumed, "observer stopped before the final drain")
                parts.extend((("stop_wait", begin, resumed), ("observer_close", resumed, close)))
            else:
                due = begin + 5000
                check(due <= resumed, "sampler returned before the requested period")
                parts.extend((("sampler_period", begin, due), ("past_sampler_period", due, resumed),
                              ("to_next_attempt", resumed, right)))
        check(sum(y - x for _, x, y in parts) == b - a + right - tail, "incomplete observer timing")
        timings.append(parts)
    return timings


def consumer_cycles(oracle, trial, dispatch, *, require_dispatch=False):
    profile = trial["consumer_cycle_profile"]
    start = next(u(op["begin_us"]) for op in trial["consumer_activities"] if op["task"] == "writer_start")
    finish = u(trial["shutdown_queue"]["after_drain"]["at_us"])
    rows = cycle_readings(oracle, profile, start, finish)
    starts = [r[0] for r in rows]
    states = None
    if "consumer_state_profile" in trial:
        states = state_readings(oracle, trial["consumer_state_profile"], rows, u(profile["end_us"]))
        state_starts = [r[0] for r in states]
    timings = None
    if require_dispatch or trial.get("consumer_state_profile", {}).get("schema") == TIMED_STATES:
        switches = dispatch_readings(trial, rows, states, oracle.check)
        oracle.check(switches is not None, "sampled comparison requires the dispatch profile, including disabled status")
        timings = observer_timing(trial, rows, states, switches, oracle.check)
    pages = (j for j in trial["jobs"] if j["schema"] == "kn.page_io.v1")
    writers = [(i, u(j["reporting"]["first_wait_us"]), u(j["reporting"]["consumer_wait"]["resumed_us"]))
               for i, j in enumerate(pages, 1) if j["reporting"]["consumer_wait"]]
    switches = {r["pop_number"]: r["switch_delta"] for r in dispatch["samples"]}
    waits, records = [], []
    for wi, window in enumerate(trial["idle_windows"], 1):
        for ri, call in enumerate(window["wait_requests"], 1):
            if call["wake"] == "expired":
                continue
            due = u(call["deadline_us"])
            wake = u(call["end_wake_us"] if call["reason"] == "end" else call["notice_handoff"]["wake_us"])
            if wake <= due:
                continue
            overlaps = [dict(writer_page=i, **cycle_interval(rows, starts, max(a, due), min(b, wake)))
                        for i, a, b in writers if max(a, due) < min(b, wake)]
            waits.append(dict(window=wi, request=ri, reason=call["reason"], writer_overlaps=overlaps,
                              **cycle_interval(rows, starts, due, wake)))
            if states is not None:
                hand = call.get("notice_handoff", {})
                notify = u(hand["first_post"]["notify_us"]) if hand.get("observed_at_wake") else None
                waits[-1]["state_observations"] = state_interval(states, state_starts, due, wake, notify)
    for wi, record, _ in last_extra_records(trial):
        pop = u(record["pop_number"])
        stages = record["record_cost"]["record_stage_ends_us"]
        whole = cycle_interval(rows, starts, u(record["record_begin_us"]), u(record["record_end_us"]))
        part = cycle_interval(rows, starts, u(stages["state_copy"]), u(stages["filter"]))
        records.append(dict(window=wi, pop_number=pop, switch_delta=switches.get(pop),
                            state_copy_to_filter=part, **whole))
    oracle.check(len(records) == dispatch["eligible_records"], "all last records even without switch readings")
    result = dict(open_win32=u(profile["open_win32"]), capacity_reached=profile["capacity_reached"],
                  samples=len(rows), failed_samples=sum(r[2] is None for r in rows),
                  query_us=dist(b - a for a, b, _ in rows),
                  between_queries_us=dist(b[0] - a[1] for a, b in zip(rows, rows[1:])),
                  late_wakes=waits, last_records=records)
    if states is not None:
        groups = [w["state_observations"]["interior_state_samples"] for w in waits]
        observed = sum(any(r["scheduler_state"] is not None for r in group) for group in groups)
        result["state_queries"] = dict(
            state_counts=state_counts(r[2] for r in states), query_us=dist(b - a for a, b, _ in states),
            late_state_counts=state_counts(r["scheduler_state"] for group in groups for r in group),
            late_wakes_with_state=observed, late_wakes_without_state=len(waits) - observed)
        if timings is not None:
            durations = {k: [] for k in OBSERVER_PARTS}
            for attempt in timings:
                for key, a, b in attempt:
                    durations[key].append(b - a)
            result["state_queries"]["observer_timing_us"] = {k: dist(v) for k, v in durations.items()}
    return result


def page_depth_costs(trial, pages, depth):
    """Compare producer and queue times including the initial fill before writer startup."""
    status = trial["status"]
    origin, = (u(a["begin_us"]) for a in trial["consumer_activities"] if a["task"] == "writer_start")
    if (depth not in (16, 128, 192, 384) or len(pages) != 1024 or u(status["persistence_queue_peak"]) != depth or
            not u(pages[depth - 1]["queued_us"]) <= origin <= u(pages[depth]["read_start_us"])):
        raise ValueError("wrong initial capture population")
    waits = u(status["capture_backpressure_waits"])
    relieved = u(status["capture_backpressure_relieved"])
    expired = u(status["capture_backpressure_timeouts"])
    elapsed = u(status["capture_backpressure_us"])
    if not expired or not elapsed or waits != relieved + expired or relieved > len(pages) - depth + 1:
        raise ValueError("wrong producer wait population")
    first, last = u(pages[0]["read_start_us"]), u(pages[-1]["read_end_us"])
    close = u(pages[-1]["close_end_us"])
    queued = [u(p["dispatched_us"]) - u(p["queued_us"]) for p in pages]
    if not first <= origin <= last <= close or min(queued) < 0:
        raise ValueError("reversed capture clocks")
    # The dispatch stamp follows removal. The page just removed can still
    # lack a stamp when reading resumes, but its predecessor must have one.
    for i in range(depth + 1, len(pages)):
        if u(pages[i - depth - 1]["dispatched_us"]) > u(pages[i]["read_start_us"]):
            raise ValueError("read before the writer could release enough slots")
    return dict(capture_queue_limit=depth, capture_backpressure_waits=waits,
                capture_backpressure_relieved=relieved, capture_backpressure_timeouts=expired,
                capture_backpressure_us=elapsed, capture_queue_sum_us=sum(queued),
                capture_queue_p99_us=sorted(queued)[(99 * len(queued) - 1) // 100],
                first_read_to_last_read_us=last - first, first_read_to_last_close_us=close - first,
                writer_to_last_read_us=last - origin, writer_to_last_close_us=close - origin)


def page_volume_space(record):
    if (not isinstance(record, dict) or set(record) != {"schema", "before", "after"} or
            record["schema"] != "kn.page_volume_space.v1"):
        raise ValueError("invalid page volume recording")
    result = {}
    for endpoint in ("before", "after"):
        raw = record[endpoint]
        if raw is None:
            result[endpoint] = None
            continue
        if not isinstance(raw, dict) or set(raw) != {"caller_available_bytes", "volume_free_bytes"}:
            raise ValueError("invalid page volume sample")
        available, free = u(raw["caller_available_bytes"]), u(raw["volume_free_bytes"])
        if available > free:
            raise ValueError("caller allowance exceeds free space")
        result[endpoint] = dict(caller_available_bytes=available, volume_free_bytes=free)
    return result


WRITER_PHASES = {"flush": 1024, "image_reads": 4, "evidence_bundle": 4, "manifest": 4}


def writer_phases(trial):
    """Use the existing file clocks in both arms, including the probe cost when enabled."""
    spans = []
    for job in trial["jobs"]:
        if job["schema"] == "kn.page_io.v1":
            spans.append((u(job["flush_start_us"]), u(job["flush_end_us"]), "flush"))
        else:
            spans.append((u(job["dispatched_us"]), u(job["writer_return_us"]), job["family"]))
    spans.extend((u(s["manifest_start_us"]), u(s["manifest_end_us"]), "manifest") for s in trial["sweeps"])
    spans.sort()
    counts = dict.fromkeys(WRITER_PHASES, 0)
    previous = 0
    for start, end, phase in spans:
        if phase not in counts or not previous <= start <= end:
            raise ValueError("unexpected or overlapping writer phase")
        counts[phase] += 1
        previous = end
    if counts != WRITER_PHASES:
        raise ValueError("incomplete writer phases")
    return spans


RUNTIME_COUNTERS = ("kernel_100ns", "user_100ns", "cycles")


def runtime_reading(check, r, previous):
    check(isinstance(r, dict) and set(r) == {*RUNTIME_COUNTERS, "start_us", "end_us", "times_win32", "cycles_win32"},
          "unexpected thread reading")
    start, end = u(r["start_us"]), u(r["end_us"])
    times, cycles = u(r["times_win32"]), u(r["cycles_win32"])
    check(start <= end and max(times, cycles) < 1 << 32, "invalid thread reading")
    values = {}
    for field in RUNTIME_COUNTERS:
        failed = cycles if field == "cycles" else times
        check((r[field] is None) == bool(failed), "thread counter and Win32 status disagree")
        values[field] = None if failed else u(r[field])
        if not failed:
            check(values[field] >= previous.get(field, 0), "thread counter moved backwards")
            previous[field] = values[field]
    return start, end, values


def activity_counters(check, before, after, readings, release, returned):
    """Inner deltas require two whole queries of this worker inside the same wait."""
    inside = [r for r in readings if release <= r[0] and r[1] <= returned]

    def describe(fields):
        def value(r):
            return None if r[2][fields[0]] is None else sum(r[2][k] for k in fields)

        start, end = value(before), value(after)
        outer = None if start is None or end is None else end - start
        observed = [r for r in inside if value(r) is not None]
        span, delta = 0, None
        if len(observed) >= 2:
            span = observed[-1][0] - observed[0][1]
            delta = value(observed[-1]) - value(observed[0])
            check(0 <= span <= returned - release and (outer is None or delta <= outer),
                  "inner observations exceed the enclosing interval")
        return dict(enclosing_delta=outer, inside_delta=delta, successful_inside=len(observed),
                    between_queries_us=span, outside_pair_us=returned - release - span,
                    failed_reads=sum(value(r) is None for r in (before, *readings, after)))

    return dict(inside_samples=len(inside), excluded_samples=len(readings) - len(inside),
                cpu_100ns=describe(("kernel_100ns", "user_100ns")), cycles=describe(("cycles",)))


def worker_activity(oracle, trial):
    check = oracle.check
    profile = trial["worker_activity_profile"]
    check(isinstance(profile, dict) and set(profile) == {"schema", "clock_domain", "metadata", "content"} and
          profile["schema"] == "kn.preparation_worker_activity.v1" and profile["clock_domain"] == "collector_steady_us",
          "unknown worker activity profile")
    result = {}
    for phase in ("metadata", "content"):
        pool = profile[phase]
        check(isinstance(pool, dict) and set(pool) == {"start_us", "end_us", "capacity", "capacity_reached",
              "period_ms", "round_count", "windows", "rounds"} and pool["period_ms"] == "2" and pool["capacity"] == "1024",
              "unexpected worker sampler")
        windows, rounds = pool["windows"], pool["rounds"]
        delivery = trial["worker_delivery_profile"][phase]
        bootstrap = next(a for k, a, _ in stream(trial) if k == "image")
        start, end = u(pool["start_us"]), u(pool["end_us"])
        check(isinstance(windows, list) and len(windows) == len(delivery) == 4 and isinstance(rounds, list) and
              len(rounds) == u(pool["round_count"]) <= 1024 and pool["capacity_reached"] is (len(rounds) == 1024) and
              bootstrap <= start <= u(delivery[0]["queued_us"]) and end >= u(trial["preparation_waves"][-1][phase]["taken_us"]),
              "worker sampler population or lifetime")

        # Each lane is sequential. An observer can be descheduled after
        # claiming a ticket, even until the next ticket has started.
        def pair(values, previous):
            check(isinstance(values, list) and len(values) == 2, "two owned worker counters per query")
            a, b = [runtime_reading(check, r, last) for r, last in zip(values, previous, strict=True)]
            check(a[1] <= b[0], "worker query order")
            return a, b

        endpoints = []
        last_boundary = [{}, {}]
        for w, row in zip(windows, delivery, strict=True):
            check(isinstance(w, dict) and set(w) == {"ticket", "episode", "before", "after"} and
                  all(row[k] == w[k] for k in ("ticket", "episode")), "worker measurement identity")
            before = pair(w["before"], last_boundary)
            after = pair(w["after"], last_boundary)
            check(u(row["queued_us"]) <= before[0][0] and before[1][1] <= u(row["notify_begin_us"]) and
                  u(row["wait_return_us"]) <= after[0][0] and after[1][1] <= u(row["picked_us"]),
                  "worker counters must enclose notification through return")
            endpoints.append((before, after))

        samples = [[] for _ in windows]
        last_sample, previous, cursor = [{}, {}], 1, start
        for r in rounds:
            check(isinstance(r, dict) and set(r) == {"ticket", "claimed_us", "workers"}, "unknown worker round")
            ticket, claimed = u(r["ticket"]), u(r["claimed_us"])
            check(previous <= ticket <= 4, "observer ticket moved backwards")
            before, after = endpoints[ticket - 1]
            readings = pair(r["workers"], last_sample)
            check(cursor <= claimed <= readings[0][0] and before[1][1] <= claimed <= after[0][0] and
                  readings[1][1] <= end, "worker observation outside its claim or lifetime")
            samples[ticket - 1].append(readings)
            previous, cursor = ticket, readings[1][1]

        requests = []
        for i, (row, bounds, group) in enumerate(zip(delivery, endpoints, samples, strict=True)):
            before, after = bounds
            release, returned = u(row["release_us"]), u(row["wait_return_us"])
            workers = []
            for worker in (0, 1):
                readings = [s[worker] for s in group]
                # A claim always follows the opening pair. The last round
                # can race the closing pair, so order only disjoint calls.
                for a, b, values in readings:
                    for field in RUNTIME_COUNTERS:
                        v = values[field]
                        if v is None:
                            continue
                        left, right = before[worker][2][field], after[worker][2][field]
                        check((left is None or v >= left) and (b > returned or right is None or v <= right),
                              "sample violates the enclosing worker counters")
                        for opening, closing in endpoints:
                            for x, y, readings_at_edge in (opening[worker], closing[worker]):
                                edge = readings_at_edge[field]
                                if edge is not None:
                                    check((b >= x or v <= edge) and (a <= y or v >= edge),
                                          "disjoint worker counters moved backwards")
                stats = activity_counters(check, before[worker], after[worker], readings, release, returned)
                workers.append(dict(worker=worker, registered=bool(u(row["waiter_mask"]) & (1 << worker)), **stats))
            selected = u(row["worker"])
            requests.append(dict(wave=i, release_to_return_us=returned - release, claimed_rounds=len(group),
                                 boundary_read_us=sum(p[1][1] - p[0][0] for p in bounds),
                                 selected=workers[selected], peer=workers[1 - selected]))
        result[phase] = dict(capacity_reached=pool["capacity_reached"], rounds=len(rounds),
                             observer_read_us=sum(p[1][1] - p[0][0] for group in samples for p in group),
                             requests=requests)
    return result


def writer_runtime_rows(oracle, trial):
    """Bind each pair of same-thread reads to one operation on the collector clock."""
    check = oracle.check
    profile = trial["writer_runtime_profile"]
    check(set(profile) == {"schema", "spans"} and profile["schema"] == "kn.writer_runtime.v1" and
          isinstance(profile["spans"], list), "invalid writer runtime profile")
    previous = {}

    counts = dict.fromkeys(WRITER_PHASES, 0)
    for row, (start, end, phase) in zip(profile["spans"], writer_phases(trial), strict=True):
        check(set(row) == {"phase", "before", "after"} and row["phase"] == phase, "wrong writer operation")
        a, b, before = runtime_reading(check, row["before"], previous)
        c, d, after = runtime_reading(check, row["after"], previous)
        check(start <= a <= b <= c <= d <= end, "writer readings outside the recorded operation")

        def delta(key):
            return None if before[key] is None or after[key] is None else after[key] - before[key]
        kernel, user = delta("kernel_100ns"), delta("user_100ns")
        counts[phase] += 1
        measured = dict(ordinal=counts[phase], elapsed_us=end - start, between_reads_us=c - b,
                        reading_us=b - a + d - c, cpu_100ns=None if kernel is None else kernel + user,
                        cycles=delta("cycles"))
        yield start, end, phase, measured


def writer_runtime(oracle, trial):
    groups = {phase: [] for phase in WRITER_PHASES}
    for _, _, phase, measured in writer_runtime_rows(oracle, trial):
        groups[phase].append(measured)

    def summarize(rows):
        timed = [r for r in rows if r["cpu_100ns"] is not None]
        cycles = [r["cycles"] for r in rows if r["cycles"] is not None]
        # Accounting ticks are coarse. Do not clamp, infer time asleep or convert cycles to time.
        return dict(operations=len(rows), elapsed_us=sum(r["elapsed_us"] for r in rows),
                    reading_us=sum(r["reading_us"] for r in rows),
                    timed_operations=len(timed), timed_elapsed_us=sum(r["elapsed_us"] for r in timed),
                    cpu_100ns=sum(r["cpu_100ns"] for r in timed) if timed else None,
                    cpu_above_elapsed=sum(r["cpu_100ns"] > 10 * r["elapsed_us"] for r in timed),
                    zero_cpu_with_cycles=sum(r["cpu_100ns"] == 0 and bool(r["cycles"]) for r in timed),
                    cycle_operations=len(cycles), cycles=sum(cycles) if cycles else None,
                    longest=max(rows, key=lambda r: r["elapsed_us"]))

    return {phase: summarize(rows) for phase, rows in groups.items()}


DELIVERY_STAMPS = ("queued_us", "notify_begin_us", "notify_end_us", "release_us", "wait_return_us",
                   "picked_us", "started_us")
DELIVERY_PARTS = ("queue_to_notify", "notify", "notify_to_release", "release_to_return",
                  "return_to_pick", "pick_to_start")


def worker_delivery(oracle, trial):
    """Reconcile the selected worker's predicate wait with each serial submission."""
    check = oracle.check
    profile = trial["worker_delivery_profile"]
    check(isinstance(profile, dict) and set(profile) == {"schema", "clock_domain", "metadata", "content"} and
          profile["schema"] == "kn.preparation_worker_delivery.v1" and profile["clock_domain"] == "collector_steady_us",
          "unexpected worker delivery profile")
    waves = trial["preparation_waves"]
    bootstrap = next(a for k, a, _ in stream(trial) if k == "image")
    result = {}
    for phase in ("metadata", "content"):
        # These fixture pools are started lazily by their first Submit.
        earliest = bootstrap if phase == "metadata" else u(waves[0]["metadata"]["taken_us"])
        rows = profile[phase]
        pool = trial[phase + "_preparation"]
        check(isinstance(rows, list) and len(rows) == len(waves) == 4 and pool["workers"] == "2",
              "four serial submissions to two workers")
        launches, previous_ready = {}, {}
        samples, dispatch = [], []
        for i, (r, wave) in enumerate(zip(rows, waves, strict=True)):
            item = wave[phase]
            check(isinstance(r, dict) and set(r) == {*DELIVERY_STAMPS, "ticket", "episode", "worker",
                  "waiter_mask", "run_us", "wait_enter_us", "last_false_us"} and
                  all(r[k] == item[k] for k in ("ticket", "episode", "queued_us", "started_us")),
                  "worker observations belong to this transfer")
            stamps = [u(r[k]) for k in DELIVERY_STAMPS]
            queued, _, _, release, returned, picked, started = stamps
            worker, mask = u(r["worker"]), u(r["waiter_mask"])
            run, enter = u(r["run_us"]), u(r["wait_enter_us"])
            check(worker < 2 and mask < 4 and stamps == sorted(stamps) and earliest <= run <= enter <= returned and
                  run == launches.setdefault(worker, run) and enter >= previous_ready.get(worker, 0),
                  "ordered delivery on a single worker lifetime")
            previous_ready[worker] = u(item["ready_us"])
            # All registrations, predicate checks and queue changes use the same mutex.
            # A registered waiter might still return via a timeout or a spurious wake.
            registered = bool(mask & (1 << worker))
            if registered:
                check(enter <= u(r["last_false_us"]) <= queued, "registered before notification")
            else:
                check(r["last_false_us"] is None and release <= enter, "predicate true at first check")
            for prior in rows[:i]:
                present = u(prior["waiter_mask"]) & (1 << worker)
                check((not present or run <= u(prior["queued_us"])) and
                      (present or enter >= u(prior["release_us"])), "wait contradicts earlier registrations")
            parts = dict(zip(DELIVERY_PARTS, (b - a for a, b in zip(stamps, stamps[1:])), strict=True))
            samples.append(dict(wave=i, worker=worker, registered=registered, waiters=mask.bit_count(),
                                queue_us=started - queued, parts_us=parts,
                                release_to_run_us=max(0, run - release),
                                release_to_wait_enter_us=max(0, enter - release)))
            dispatch.append(dict(ticket=r["ticket"], episode=r["episode"], waiters=str(mask.bit_count()),
                                 sole_request=True, signalled=True, queue_to_release_us=str(release - queued),
                                 release_to_pick_us=str(picked - release), pick_to_start_us=str(started - picked)))
        # The native ledger retains the first longest row, including ties.
        longest = dispatch[max(range(4), key=lambda i: samples[i]["queue_us"])]
        totals = {k: str(sum(u(row[k]) for row in dispatch))
                  for k in ("queue_to_release_us", "release_to_pick_us", "pick_to_start_us")}
        expected = dict(schema="kn.preparation_dispatch.v1", clock_domain=profile["clock_domain"],
                        samples="4", invalid="0", sole_requests="4", signalled="4",
                        with_waiters=str(sum(bool(r["waiters"]) for r in samples)), longest=longest, **totals)
        record = pool["worker_dispatch"]
        check(record == expected and record["longest"]["sole_request"] is True and
              record["longest"]["signalled"] is True, "worker delivery differs from native dispatch totals")
        result[phase] = samples
    return result


def analyze(data, *, require_dispatch=False, start_fill=None, writer_first=False):
    if writer_first and start_fill not in (16, 128):
        raise ValueError("wrong launch workload")
    oracle = SCHED["Oracle"]()
    recheck = data["schema"] == "kn.routed_pressure_test.v1"
    oracle.check(recheck == (data["mode"] in RECHECK_MODES), "recheck requires its own recording schema")
    if recheck:
        runs = data["runs"]
        recheck_trials(oracle, runs)
        samples = recheck_trace(oracle, runs[1], data["mode"])
        waves = [{k: v for k, v in wave.items() if k != "reference_recheck"}
                 for wave in runs[1]["preparation_waves"]]
        data = dict(data, runs=[runs[0], dict(runs[1], preparation_waves=waves), *runs[2:]])
    held = data["mode"] == "pressure-held-state"
    sampled_early = held or data["mode"] == "pressure-early-state"
    require_dispatch = sampled_early or require_dispatch
    if start_fill is not None and not (type(start_fill) is int and start_fill in (16, 128, 192) and
                                       data["mode"] == f"pressure-short-writing-start-{start_fill}" and
                                       data["schema"] == "kn.idle_load_test.v11"):
        raise ValueError("wrong initial fill comparison")
    shallow = start_fill is not None or data["mode"] in ("pressure-pages-192", "pressure-short-writing-192")
    runtime = data["mode"] == "pressure-short-writing-runtime"
    worker_counters = data["mode"] == "pressure-short-writing-workers"
    delivery = worker_counters or data["mode"] == "pressure-short-writing-notify"
    short_window = data["mode"] == "pressure-short-writing-100ms"
    page_limit = start_fill if start_fill is not None else (192 if shallow else 384)
    short_after = "writing" if start_fill is not None else SHORT_AFTER.get(data["mode"])
    requests = 2 if short_after is not None else 4 if data["mode"] == "pressure-requests-4" else 1
    early = sampled_early or shallow or requests > 1 or data["mode"] == "pressure-early"
    midpoint = data["mode"] == "pressure-midpoint"
    states = sampled_early or data["mode"] == "pressure-state"
    cycles = states or data["mode"] == "pressure-cycles"
    mode = "pressure" if recheck or early or midpoint or cycles else data["mode"]
    application = recheck or data["schema"] == "kn.idle_load_test.v11"
    timed = application or data["schema"] == "kn.idle_load_test.v10"
    published = timed or data["schema"] == "kn.idle_load_test.v9"
    tracked = published or data["schema"] == "kn.idle_load_test.v8"
    retry = tracked or data["schema"] == "kn.idle_load_test.v7"
    shutdown = retry or data["schema"] == "kn.idle_load_test.v6"
    deferred = shutdown or data["schema"] == "kn.idle_load_test.v5"
    separate = deferred or data["schema"] == "kn.idle_load_test.v4"
    split = separate or data["schema"] == "kn.idle_load_test.v3"
    traced = split or data["schema"] == "kn.idle_load_test.v2"
    idle = traced or data["schema"] == "kn.idle_load_test.v1"
    preparing = idle or data["schema"] == "kn.preparation_load_test.v1"
    valid = (mode in IDLE_MODES if idle else mode in LOAD_MODES if preparing else
             data["schema"] == "kn.analysis_load_test.v1" and mode in ("rotation", "peers"))
    oracle.check(valid and
                 set(data) == {"schema", "mode", "driver_loaded", "clock_domain", "passed", "runs"} and
                 isinstance(data["runs"], list), "private rotation workload")
    if states and any(isinstance(r.get("consumer_state_profile"), dict) and
                      r["consumer_state_profile"].get("schema") == TIMED_STATES for r in data["runs"]):
        require_dispatch = True
    for run in data["runs"]:
        extra = {"analysis_report", "analysis_turns", "peer_ingested", "peer_dropped"}
        if requests > 1 and "consumer_dispatch_profile" in run:
            raise ValueError("request comparison excludes dispatch sampling")
        if "page_volume_space" in run and not (application and mode == "pressure" and run["name"] == "mixed"):
            raise ValueError("page volume sample outside a mixed v11 pressure trial")
        keys = {"preparation_waves", "metadata_preparation", "content_preparation"}
        windows = {"idle_report", "idle_windows"}
        if require_dispatch and (not states or ("consumer_dispatch_profile" in run) != (run["name"] == "mixed")):
            raise ValueError("sampled depth comparison needs dispatch readings on each mixed trial")
        if ("consumer_state_profile" in run) != (states and run["name"] == "mixed"):
            raise ValueError("state readings required only in the sampled mixed workload")
        if states and run["name"] == "mixed" and run["idle_report"]["schema"] != "kn.analysis_idle.v4":
            raise ValueError("state observations require the ordinary return ledger")
        if cycles and run["name"] == "mixed":
            oracle.check(application and {"consumer_cycle_profile", "last_record_dispatch", "wait_handoff_schema",
                                          "diagnostic_admissions"} <= run.keys() and
                         run["drain_summary"]["schema"] == "kn.diagnostic_drain.v3" and
                         "diagnostic_idle_budget" not in run, "cycle observer requires the steady pressure trial")
        elif "consumer_cycle_profile" in run:
            raise ValueError("cycle readings outside the sampled mixed workload")
        if ("worker_activity_profile" in run) != (worker_counters and run["name"] == "mixed"):
            raise ValueError("worker activity required only in the sampled mixed workload")
        if ("worker_delivery_profile" in run) != (delivery and run["name"] == "mixed"):
            raise ValueError("worker delivery required only in the instrumented mixed workload")
        if ("writer_runtime_profile" in run) != (runtime and run["name"] == "mixed"):
            raise ValueError("writer readings required only in the instrumented mixed workload")
        if short_window and run["name"] == "mixed":
            oracle.check(run.get("idle_window_ms") == "100", "short window requires its fixed 100 ms marker")
        elif "idle_window_ms" in run:
            raise ValueError("idle window marker outside the shorter mixed trial")
        if early and run["name"] == "mixed":
            oracle.check(application and run.get("diagnostic_fill_depth") == "128" and
                         run["idle_report"]["schema"] == "kn.analysis_idle.v4" and
                         {"diagnostic_admissions", "last_record_dispatch", "wait_handoff_schema"} <= run.keys() and
                         run["drain_summary"]["schema"] == "kn.diagnostic_drain.v3" and
                         "diagnostic_idle_budget" not in run, "fixed early pressure workload")
        elif "diagnostic_fill_depth" in run:
            raise ValueError("fill depth outside the early pressure trial")
        if midpoint and run["name"] == "mixed":
            oracle.check(application and run.get("fill_not_before_ms") == "100" and
                         "wait_handoff_schema" in run and "diagnostic_admissions" in run and
                         "diagnostic_idle_budget" not in run, "fixed midpoint pressure workload")
        elif "fill_not_before_ms" in run:
            raise ValueError("fill timing outside a midpoint pressure trial")
        if held and run["name"] == "mixed":
            oracle.check(run.get("diagnostic_not_before_ms") == "100" and
                         run["consumer_state_profile"]["schema"] == TIMED_STATES,
                         "fixed midpoint and observer clocks for both local triggers")
        elif "diagnostic_not_before_ms" in run:
            raise ValueError("local timing outside the held pressure trial")
        if "wait_handoff_schema" in run and not (application and run["name"] == "mixed" and
                                                 run["wait_handoff_schema"] == "kn.wait_handoff.v1"):
            raise ValueError("wait handoffs outside a mixed v11 idle trial")
        if "diagnostic_admissions" in run and not (application and mode == "pressure" and run["name"] == "mixed"):
            raise ValueError("diagnostic admissions outside the mixed v11 pressure trial")
        if "last_record_dispatch" in run and not (application and mode == "pressure" and run["name"] == "mixed"):
            raise ValueError("dispatch profile outside the mixed v11 pressure trial")
        if "diagnostic_idle_budget" in run and not (application and run["name"] == "mixed"):
            raise ValueError("diagnostic idle budget outside the mixed v11 workload")
        if ("shutdown_queue" in run) != (shutdown and run["name"] == "mixed"):
            raise ValueError("shutdown queue observations require a mixed workload from v6 onward")
        if traced or mode in ("handoff", "pressure") or "content_handoff" in run:
            windows.add("content_handoff")
            if "content_handoff" in run and (not idle or run["name"] != "mixed"):
                raise ValueError("handoff outside the mixed idle trial")
        oracle.check(windows.intersection(run) == (windows if idle and run["name"] == "mixed" else set()) and
                     keys.intersection(run) == (keys if preparing and run["name"] == "mixed" else set()) and
                     "io" not in run and extra.intersection(run) == (extra if run["name"] == "mixed" else set()) and
                     not {"image_opportunities", "wait_depths"}.intersection(run), "one unambiguous caller")
    trial = data["runs"][1]
    if idle:
        ledger = trial["idle_report"]
        expected = "kn.analysis_idle.v3" if tracked else "kn.analysis_idle.v2" if retry else "kn.analysis_idle.v1"
        if IDLE["ordinary_return"](ledger) and application:
            expected = "kn.analysis_idle.v4"
        if ledger["schema"] != expected or any((key in ledger) != tracked for key in ("fill_windows", "fill_turns")):
            raise ValueError("crossing counters require the matching idle workload")
        if any((key in ledger) != retry for key in ("backlog_windows", "backlog_turns")):
            raise ValueError("backlog accounting must match the idle workload version")
    if idle and ("blocking_waits" in trial["idle_report"]) != traced:
        raise ValueError("wait counters require exactly the traced idle workload")
    wait_schema = "kn.analysis_waits.v3" if separate else "kn.analysis_waits.v2" if split else "kn.analysis_waits.v1"
    if tracked:
        wait_schema = "kn.analysis_waits.v4"
    if traced and trial["idle_report"]["blocking_waits"]["schema"] != wait_schema:
        raise ValueError("condition ledger must match the idle load version")
    if ((mode == "pressure" or split) and "page_pressure" not in trial["idle_report"]) or (
            idle and not traced and "page_pressure" in trial["idle_report"]):
        raise ValueError("writer pressure requires a traced idle workload with a notice ledger")
    turns = trial["analysis_turns"]
    oracle.check(isinstance(turns, list) and turns, "observed scheduler turns required")
    budgets = [u(d["allowance_ms"]) for t in turns for d in t["decisions"] if d["selected"] == STAGES[EVENTS]]
    # Use all existing page, file, artifact, event, status and shutdown checks.
    # The rotation below independently recomputes the supplied allowances.
    rotation = "peers" if preparing else mode
    prior = GAP["analyze"](dict(data, schema="kn.publication_load_test.v1", mode=rotation),
                           image_mode="idle" if idle else rotation, analysis_budgets=budgets,
                           mixed_page_limit=page_limit, mixed_requests=requests, short_after=short_after,
                           writer_first=writer_first)
    mixed = prior["trials"][1]
    oracle.check(prior["all_receipts_present"] and mixed["name"] == "mixed" and
                 mixed["diagnostic_drops"] == 0 and mixed["events_popped"] == 2068 + requests,
                 "complete mixed population")
    extra, ready_ticks = {}, None
    schema = "kn.analysis_load_analysis.v1"
    if preparing:
        schema = "kn.idle_load_analysis.v1" if idle else "kn.preparation_load_analysis.v1"
        if traced:
            schema = data["schema"].replace("_test.", "_analysis.")
        if idle and any((key in trial[phase + "_preparation"]) != application
                        for phase in ("metadata", "content") for key in ("worker_signals", "worker_waiters")):
            raise ValueError("worker signals must match the idle workload version")
        rows = preparation(oracle, trial, mode, deferred, application)
        extra = {"bootstrap": rows[0], "preparation_waves": rows[1:]}
        if application:
            extra["metadata_application"] = metadata_application(oracle, trial, mode, recheck=recheck)
        if recheck:
            extra["reference_recheck"] = samples
        ready_ticks = [u(w["eligible_us"]) for w in trial["preparation_waves"][1:]]
    if idle and ("first_budget_check" in mixed["normal"]) != timed:
        raise ValueError("first budget checks must match the idle workload version")
    if "first_budget_check" in mixed["normal"]:
        extra["first_budget_check"] = {p: mixed[p]["first_budget_check"] for p in ("normal", "shutdown")}
    if idle and ("ring_publication" in mixed["normal"]) != published:
        raise ValueError("ring publication stages must match the idle workload version")
    if "ring_publication" in mixed["normal"]:
        extra["ring_publication"] = {p: mixed[p]["ring_publication"] for p in ("normal", "shutdown")}
    if "pop_handoff_metrics" in mixed:
        extra["pop_handoff_metrics"] = mixed["pop_handoff_metrics"]
    if "wait_during_record" in mixed:
        fields = ("prepare_part_metrics", "record_cpu_samples", "longest_prepare")
        if "wait_during_classification" in mixed:
            fields += ("classification_metrics", "longest_classification")
            extra["wait_during_classification"] = mixed["wait_during_classification"]
        detail = {p: {k: mixed[p][k] for k in fields} for p in ("normal", "shutdown")}
        extra.update(record_preparation=detail, wait_during_record=mixed["wait_during_record"])
    if requests > 1:
        extra["request_fairness"] = capture_request_fairness(trial, requests, short_after, page_limit=page_limit)
    result = replay(oracle, trial, rotation, ready_ticks, mode if idle else None, short_after,
                    writer_first=writer_first, recheck=recheck)
    if "last_record_dispatch" in trial:
        extra["last_record_dispatch"] = last_record_dispatch(oracle, trial)
    if deferred:
        image_admission_intervals(oracle, trial, result["scheduled_images"])
    if shutdown:
        extra["shutdown_timing"] = shutdown_timing(oracle, trial, result["shutdown_pops"], tracked and mode == "pressure")
    if application and mode == "pressure":
        extra["shutdown_origin"] = shutdown_origin(oracle, trial, result["shutdown_pops"])
        if "page_volume_space" in trial:
            extra["page_volume_space"] = page_volume_space(trial["page_volume_space"])
    if cycles:
        extra["consumer_cycle_observations"] = consumer_cycles(
            oracle, trial, extra["last_record_dispatch"], require_dispatch=require_dispatch)
    if early:
        extra["diagnostic_fill_depth"] = fill_depth(trial)
    if delivery:
        extra["worker_delivery_observations"] = worker_delivery(oracle, trial)
    if worker_counters:
        extra["worker_activity_observations"] = worker_activity(oracle, trial)
    if runtime:
        extra["writer_runtime_observations"] = writer_runtime(oracle, trial)
    if short_window:
        extra["idle_window_ms"] = u(trial["idle_window_ms"])
    if shallow:
        pages = [j for j in trial["jobs"] if j["schema"] == "kn.page_io.v1"]
        extra.update(page_depth_costs(trial, pages, page_limit))
    if midpoint:
        extra["fill_not_before_ms"] = 100
    if held:
        extra["diagnostic_not_before_ms"] = 100
    return dict(schema=schema, mode=data["mode"], checks=oracle.checks + prior["checks"], **extra,
                events_popped=mixed["events_popped"], diagnostic_drops=mixed["diagnostic_drops"],
                writer_wait=mixed["wait_decomposition"]["wait_to_resume"],
                wait_outside=mixed["wait_decomposition"]["outside_drain"],
                wait_during_image=mixed["wait_outside_stages"]["image"], **result)


def writer_intervals(trial, wakeups):
    """Explain one page at a time after validating the complete mixed recording."""
    crossings = [u(p["removed_us"]) for b in trial["drain_batches"] for p in b["removals"]
                 if u(p["depth_before_pop"]) == 384]
    requests = [(wi, ri, call) for wi, w in enumerate(trial["idle_windows"], 1)
                for ri, call in enumerate(w["wait_requests"], 1) if call["wake"] != "expired"]
    totals = {reason: dict(before_us=0, late_us=0) for reason in ("notice", "due", "end")}
    end_parts = dict(end_wait_us=0, end_wait_late_us=0, end_relock_us=0, end_relock_late_us=0)
    rows = []
    pages = (job for job in trial["jobs"] if job["schema"] == "kn.page_io.v1")
    for page, job in enumerate(pages, 1):
        reporting = job["reporting"]
        cursor = reporting["consumer_wait"]
        if cursor is None:
            continue
        start, resumed = u(reporting["first_wait_us"]), u(cursor["resumed_us"])
        before, after = u(cursor["wait_crossings"]), u(cursor["resume_crossings"])
        if not before < after <= len(crossings):
            raise ValueError("missing writer crossing")
        first, last = crossings[before], crossings[after - 1]
        if not start <= first <= last == u(cursor["relief_us"]) <= resumed:
            raise ValueError("invalid writer relief sequence")
        overlaps = []
        previous = start
        for window, request, r in requests:
            a, b = max(start, u(r["entry_us"])), min(resumed, u(r["return_us"]))
            if a >= b:
                continue
            if a < previous:
                raise ValueError("overlapping consumer waits")
            previous = b
            deadline = u(r["deadline_us"])
            late = max(0, b - max(a, deadline))
            parts = totals[r["reason"]]
            parts["before_us"] += b - a - late
            parts["late_us"] += late
            overlap = dict(window=window, request=request, reason=r["reason"], wake=r["wake"],
                           overlap_begin_us=a - start, overlap_end_us=b - start,
                           writer_start_minus_deadline_us=start - deadline,
                           consumer_return_lag_us=max(0, u(r["return_us"]) - deadline),
                           before_us=b - a - late, late_us=late)
            if r["reason"] == "end":
                relock = max(0, b - max(a, u(r["end_wake_us"])))
                relock_late = min(relock, late)
                overlap.update(end_relock_us=relock, end_relock_late_us=relock_late)
                end_parts["end_relock_us"] += relock
                end_parts["end_relock_late_us"] += relock_late
                end_parts["end_wait_us"] += b - a - relock
                end_parts["end_wait_late_us"] += late - relock_late
            elif "notice_handoff" in r:
                handoff = r["notice_handoff"]
                post = handoff["first_post"]
                overlap["notice_handoff"] = dict(
                    first_source=post["kind"] if post else None, observed_at_wake=handoff["observed_at_wake"],
                    post_minus_writer_start_us=u(post["posted_us"]) - start if post else None,
                    notify_minus_writer_start_us=u(post["notify_us"]) - start if post else None,
                    wake_minus_writer_start_us=u(handoff["wake_us"]) - start, **notice_parts(r, a, b))
            overlaps.append(overlap)
        rows.append(dict(writer_page=page, pressure_waits=u(reporting["pressure_waits"]),
                         pressure_sleep_us=u(reporting["pressure_sleep_us"]), wait_to_resume_us=resumed - start,
                         to_first_relief_us=first - start, between_reliefs_us=last - first,
                         additional_reliefs=after - before - 1, last_relief_to_resume_us=resumed - last,
                         condition_intersections=overlaps))
    if (totals != wakeups["writer_wait_parts"] or end_parts != wakeups["writer_end_parts"] or
            dist(r["wait_to_resume_us"] for r in rows) != wakeups["writer_wait_us"] or
            dist(r["to_first_relief_us"] for r in rows) != wakeups["first_crossing_us"]):
        raise ValueError("per-page pressure intervals disagree with the mixed trial")
    return dict(schema="kn.writer_intervals.v1", episodes=rows)


def read(raw, *, include_writer_waits=False):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=GAP["LOAD"]["unique_object"])
    result = analyze(data)
    if include_writer_waits:
        wakeups = result.get("idle_timing", {}).get("writer_wakeups", {})
        if "writer_end_parts" not in wakeups:
            raise ValueError("writer wait details need idle-load v4 or later")
        result["writer_intervals"] = writer_intervals(data["runs"][1], wakeups)
    result["receipt_sha256"] = hashlib.sha256(raw).hexdigest()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private native analysis-load, preparation-load or idle-load recording")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--mode", choices=("rotation", "peers", *LOAD_MODES, *IDLE_MODES, *RECHECK_MODES), help="required with --exe")
    parser.add_argument("--writer-waits", action="store_true",
                        help="include per-page queue relief and consumer deadline overlaps for idle-load v4 or later")
    args = parser.parse_args()
    if bool(args.exe) != bool(args.mode):
        parser.error("specify --mode only and always with --exe")
    if args.exe and args.writer_waits and args.mode not in (*IDLE_MODES, *RECHECK_MODES):
        parser.error("--writer-waits requires an idle-load mode")
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        case = "idle-load" if args.mode in (*IDLE_MODES, *RECHECK_MODES) else "preparation-load" if args.mode in LOAD_MODES else "analysis-load"
        raw = subprocess.check_output([str(exe), "--self-test", case, args.mode], timeout=300)
        report = read(raw, include_writer_waits=args.writer_waits)
        if report["mode"] != args.mode or hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("binary or mode changed")
        report["binary_sha256"] = binary
    else:
        report = read(args.input.read_bytes(), include_writer_waits=args.writer_waits)
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"analysis rotation replay failed ({reason})", file=sys.stderr)
        sys.exit(1)
