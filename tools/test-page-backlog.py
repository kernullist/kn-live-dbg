"""Check backlog boundaries and the real reader on a private frozen series."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


TOOL = Path(__file__).resolve().with_name("analyze-page-backlog.py")
M = runpy.run_path(str(TOOL))
C = M["C"]
SAVED = None


def example():
    def page(read, queued, dispatch, wait=False):
        clocks = dict(zip(("dispatched_us", "write_start_us", "write_end_us", "flush_start_us",
                           "flush_end_us", "close_end_us", "writer_return_us"),
                          (str(dispatch + step) for step in (0, 2, 4, 5, 8, 9, 20))))
        reporting = dict(first_wait_us="22" if wait else None,
                         consumer_wait=dict(resumed_us="27") if wait else None)
        return dict(read_source="owned", read_start_us=str(read), read_end_us=str(read + 1),
                    queued_us=str(queued), reporting=reporting, **clocks)
    return dict(idle_windows=[], jobs=[page(1, 3, 10, True),
                      dict(family="image_reads", queued_us="9", dispatched_us="31", writer_return_us="34"),
                      dict(family="evidence_bundle", queued_us="8", dispatched_us="35", writer_return_us="38"),
                      page(4, 6, 50), page(10, 16, 72)],
                sweeps=[dict(manifest_start_us="38", manifest_end_us="44")])


class RequestClose(unittest.TestCase):
    @staticmethod
    def inputs():
        trial = example()
        pages = [p for p in trial["jobs"] if "family" not in p]
        for p, ident, tick in zip(pages, ("1:0", "7:0", "1:4096"), (1, 22, 25)):
            p.update(id=ident, read_start_us=str(tick), read_end_us=str(tick + 1), queued_us=str(tick + 2))
        rows = M["account"](trial, 100)[0]
        requests = [dict(id="1", begin_us="0", end_us="1", pages="2"),
                    dict(id="7", begin_us="17", end_us="19", pages="1")]
        summaries = [dict(request=1, last_page=3, pages=2, from_admission_us=dict(last_close=dict(lower=80, upper=81))),
                     dict(request=2, last_page=2, pages=1, from_admission_us=dict(last_close=dict(lower=40, upper=42)))]
        waits = [(1, 22, dict(resumed_us="27"))]
        return trial, rows, requests, dict(requests=summaries, page_order=[1, 2, 1]), waits

    def test_clipped_wait_follows_the_page_owner(self):
        result = M["request_close"](*self.inputs())
        short, long = result["short"], result["long"]
        self.assertEqual((short["writer_page"], long["writer_page"]), (2, 3))
        self.assertEqual(short["until_last_read_us"], dict(lower=3, upper=5))
        self.assertEqual(short["last_page_stages_us"], dict(read=1, to_queue=1, queue=26, file=9))
        self.assertEqual(short["prior_wait_overlap_us"], dict(read=1, to_queue=1, queued_same=0, queued_other=3))
        self.assertEqual(short["queue_without_pressure_us"], 23)
        self.assertEqual(long["waits_before_last_read_us"], dict(lower=3, upper=3))
        self.assertEqual(long["prior_wait_overlap_us"], dict(read=1, to_queue=1, queued_same=0, queued_other=0))
        self.assertEqual(long["page_queue_parts_us"]["pressure"], 0)
        self.assertEqual(long["read_to_close_us"], 56)
        for record in result.values():
            self.assertEqual(sum(record["last_page_stages_us"].values()), record["read_to_close_us"])

    def test_wait_across_submission_and_read_inside_call(self):
        args = self.inputs()
        args[2][1].update(begin_us="20", end_us="24")
        args[3]["requests"][1]["from_admission_us"]["last_close"] = dict(lower=35, upper=39)
        short = M["request_close"](*args)["short"]
        self.assertEqual(short["until_last_read_us"], dict(lower=0, upper=2))
        self.assertEqual(short["until_last_close_us"], dict(lower=35, upper=39))
        args = self.inputs()
        args[2][1].update(begin_us="20", end_us="22")
        args[3]["requests"][1]["from_admission_us"]["last_close"] = dict(lower=37, upper=39)
        args[4][0] = (1, 21, dict(resumed_us="27"))
        self.assertEqual(M["request_close"](*args)["short"]["waits_before_last_read_us"], dict(lower=0, upper=1))

    def test_wait_from_same_request_ends_while_queued(self):
        trial, _, requests, fairness, waits = self.inputs()
        trial["jobs"][-1].update(read_start_us="23", read_end_us="24", queued_us="25")
        rows = M["account"](trial, 100)[0]
        long = M["request_close"](trial, rows, requests, fairness, waits)["long"]
        self.assertEqual(long["prior_wait_overlap_us"], dict(read=1, to_queue=1, queued_same=2, queued_other=0))
        self.assertEqual(long["queue_without_pressure_us"], 45)

    def test_reject_wrong_terminal_reference_or_pressure(self):
        for bad in ("page", "close", "queue", "receipt", "wait"):
            trial, rows, requests, fairness, waits = self.inputs()
            if bad == "page":
                fairness["requests"][1]["last_page"] = 3
            elif bad == "close":
                fairness["requests"][1]["from_admission_us"]["last_close"]["upper"] += 1
            elif bad == "queue":
                rows[1]["page_queue_parts_us"]["flush"] += 1
            elif bad == "receipt":
                trial["jobs"][-2]["id"] = "2:0"
            else:
                waits[0][2]["resumed_us"] = "26"
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                M["request_close"](trial, rows, requests, fairness, waits)

    def test_pairs_preserve_sign_uncertainty_and_missing_slots(self):
        def slot(index, side, delay, exceeded):
            detail = M["request_close"](*self.inputs())
            detail["short"]["until_last_close_us"] = dict(lower=delay[0], upper=delay[1])
            return dict(slot=index, side=side, pair=(index + 1) // 2, outcome="observed",
                        exceeded=exceeded, request_close=detail)
        both = ["shutdown_pops", "run_wait_us"]
        slots = [slot(1, "baseline", (10, 12), []), slot(2, "candidate", (12, 17), both),
                 slot(3, "candidate", (16, 16), ["shutdown_pops"]), slot(4, "baseline", (19, 21), ["run_wait_us"]),
                 dict(slot=5, side="baseline", pair=3, outcome="short_request_refused"),
                 slot(6, "candidate", (30, 40), []), slot(7, "candidate", (9, 9), []), slot(8, "baseline", (9, 9), []),
                 slot(9, "baseline", (3, 6), []), slot(10, "candidate", (8, 11), both)]
        registered = [dict(pair=p, first=side, candidate_minus_baseline=dict(
            short_last_close_lower_us=low, short_last_close_upper_us=high)) for p, side, low, high in
            [(1, "baseline", 0, 7), (2, "candidate", -5, -3), (4, "candidate", 0, 0), (5, "baseline", 2, 8)]]
        result = M["compare_request_close"](slots, registered)
        self.assertEqual(result["planned_pairs"], 5)
        pairs = result["request_close_pairs"]
        self.assertEqual([p["pair"] for p in pairs], [1, 2, 4, 5])
        self.assertEqual([p["short_close_change"] for p in pairs], ["uncertain", "earlier", "equal", "later"])
        self.assertEqual(pairs[1]["candidate_minus_baseline"]["short"]["until_last_close_us"], dict(lower=-5, upper=-3))
        for group in result["by_short_close"].values():
            self.assertEqual(group["pairs"], 1)
        self.assertEqual(result["by_short_close"]["later"]["limit_overlap"]["candidate"]["both"], 1)
        self.assertEqual(result["by_short_close"]["earlier"]["limit_overlap"]["baseline"]["run_wait_only"], 1)
        self.assertEqual(result["by_short_close"]["earlier"]["limit_overlap"]["candidate"]["shutdown_only"], 1)
        registered[0]["candidate_minus_baseline"]["short_last_close_lower_us"] = 1
        with self.assertRaises(ValueError):
            M["compare_request_close"](slots, registered)


class OverdueRequests(unittest.TestCase):
    def inputs(self, limit, order=(1, 2, 1)):
        trial = example()
        pages = [p for p in trial["jobs"] if "family" not in p]
        rows, _, _, late = M["account"](trial, limit)
        requests = [dict(id="8", pages="2"), dict(id="31", pages="1")]
        for i, (page, owner) in enumerate(zip(pages, order, strict=True)):
            page["id"] = requests[owner - 1]["id"] + ":" + str(order[:i].count(owner) * 4096)
        return pages, rows, requests, list(order), late, M["writer_intervals"](trial)[-1]

    def test_work_in_each_overdue_interval(self):
        totals = M["overdue_requests"](*self.inputs(5))["overdue_request_totals"]
        # [9,10) and [16,50) have both requests waiting. Only the
        # short request waits during the first tick of page 1's flush.
        expected = {
            "long_only": dict(before_first_dispatch=3, prepare=2, write=2, to_flush=1,
                              flush=3, close=1, report=11, between_jobs=2),
            "short_only": dict(prepare=2, write=2, to_flush=1, flush=1),
            "both": dict(before_first_dispatch=1, flush=2, close=1, report=6, pressure=5,
                         image_reads=3, evidence_bundle=3, manifest=6, between_jobs=8),
        }
        for group, parts in expected.items():
            actual = {k: totals[f"{group}_{k}_us"] for k in M["QUEUE"]}
            self.assertEqual(actual, dict(dict.fromkeys(M["QUEUE"], 0), **parts))
            self.assertEqual(sum(actual.values()), totals[group + "_us"])

    def test_work_must_match_original_phase_totals(self):
        args = self.inputs(5)
        reference = args[4]["late_queue_totals"]
        # Preserve both the union and the flush ledger while shifting
        # one tick from reporting into a consumer wait.
        reference["pressure_us"] += 1
        reference["report_us"] -= 1
        with self.assertRaisesRegex(ValueError, "overdue work"):
            M["overdue_requests"](*args)

    def test_two_waiters_one_flush_and_one_owner_change(self):
        result = M["overdue_requests"](*self.inputs(5))
        # Long waits at [6,10) and [16,72). Short waits at [9,50).
        totals = result["overdue_request_totals"]
        self.assertEqual((totals["long_only_us"], totals["short_only_us"], totals["both_us"]), (25, 6, 35))
        self.assertEqual((totals["long_page_wait_us"], totals["short_page_wait_us"]), (60, 41))
        self.assertEqual(result["overdue_flushes"], [
            dict(writer_page=1, request="long", long_only_us=0, short_only_us=1, both_us=2),
            dict(writer_page=2, request="short", long_only_us=3, short_only_us=0, both_us=0)])
        self.assertEqual((totals["long_flush_short_only_us"], totals["long_flush_both_us"],
                          totals["short_flush_long_only_us"]), (1, 2, 3))

    def test_overlapping_pages_from_same_request_and_own_late_file(self):
        result = M["overdue_requests"](*self.inputs(12, (2, 1, 1)))
        totals = result["overdue_request_totals"]
        self.assertEqual((totals["short_late_pages"], totals["short_waiting_pages"]), (1, 0))
        self.assertEqual((totals["long_late_pages"], totals["long_waiting_pages"]), (2, 2))
        self.assertEqual((totals["long_page_wait_us"], totals["long_only_us"], totals["both_us"]), (84, 56, 0))
        self.assertEqual((totals["short_flush_long_only_us"], totals["long_flush_long_only_us"]), (2, 3))

    def test_touching_waits_exact_deadline_and_empty_population(self):
        totals = M["overdue_requests"](*self.inputs(6))["overdue_request_totals"]
        self.assertEqual((totals["long_only_us"], totals["short_only_us"], totals["both_us"]), (25, 6, 34))
        empty = M["overdue_requests"](*self.inputs(71))
        self.assertFalse(empty["overdue_flushes"])
        self.assertFalse(any(empty["overdue_request_totals"].values()))
        self.assertIsNone(M["overdue_summary"]([]))
        observed = M["overdue_summary"]([dict(overdue_requests=empty)])
        self.assertEqual(observed["observed_runs"], 1)
        self.assertEqual(observed["overdue_request_totals"], empty["overdue_request_totals"])

    def test_wrong_capture_offset_or_population(self):
        for change in ("owner", "offset", "count", "union_us", "flush_us", "page_wait_us"):
            pages, rows, requests, order, late, service = self.inputs(5)
            if change == "owner":
                order[0] = 2
            elif change == "offset":
                pages[2]["id"] = "8:0"
            elif change == "count":
                requests[0]["pages"] = "3"
            else:
                late["late_queue_totals"][change] += 1
            with self.subTest(change=change), self.assertRaises(ValueError):
                M["overdue_requests"](pages, rows, requests, order, late, service)


class LatePageWork(unittest.TestCase):
    def replay(self, limit, selected=None, slot=1, trial=None):
        trial = trial or example()
        pages = [p for p in trial["jobs"] if "family" not in p]
        rows, _, _, late = M["account"](trial, limit)
        return M["late_page_work"](pages, rows, late, slot, selected)

    def test_on_time_source_two_late_pages_and_no_double_counting(self):
        view = self.replay(18, 3)
        full, past = view["full_late_wait"], view["overdue_wait"]
        # The first file closes exactly at its deadline but its flush
        # overlaps the queues of pages 2 and 3 for three and two ticks.
        self.assertEqual(full["prior_flushes"], [
            dict(slot=1, writer_page=1, duration_us=3, waiting_pages=2, flush_union_us=3, queued_page_us=5),
            dict(slot=1, writer_page=2, duration_us=3, waiting_pages=1, flush_union_us=3, queued_page_us=3)])
        self.assertEqual(full["phase_page_counts"]["flush"], 2)
        self.assertEqual(full["phase_page_counts"]["manifest"], 2)
        self.assertEqual(full["phase_page_wait_us"]["flush"], 8)
        self.assertEqual(full["flush_union_us"], 6)
        self.assertEqual(full["selected_prior_flushes"], [
            dict(writer_page=1, flush_overlap_us=2), dict(writer_page=2, flush_overlap_us=3)])
        self.assertEqual(past["prior_flushes"], full["prior_flushes"][1:])
        self.assertEqual(past["selected_prior_flushes"], full["selected_prior_flushes"][1:])
        self.assertEqual(past["phase_page_counts"]["flush"], 1)
        self.assertIsNone(self.replay(18, 1)["full_late_wait"]["selected_prior_flushes"])

    def test_deadline_inside_flush_and_overrun_only_during_own_file(self):
        past = self.replay(12, 2)["overdue_wait"]
        self.assertEqual(past["prior_flushes"][0], dict(
            slot=1, writer_page=1, duration_us=3, waiting_pages=1, flush_union_us=2, queued_page_us=2))
        self.assertEqual(past["selected_prior_flushes"], [dict(writer_page=1, flush_overlap_us=2)])
        self.assertEqual(past["largest_prior_waits"], past["prior_flushes"][::-1])
        self.assertEqual(past["longest_prior_flushes"], past["prior_flushes"])
        self.assertEqual(self.replay(14)["overdue_wait"]["prior_flushes"][0]["writer_page"], 2)
        view = self.replay(68, 3)
        self.assertEqual(view["full_late_wait"]["phase_page_counts"]["flush"], 1)
        self.assertEqual(view["overdue_wait"]["selected_prior_flushes"], [])
        self.assertFalse(any(view["overdue_wait"]["phase_page_counts"].values()))

    def test_zero_duration_flush_and_wait_do_not_count(self):
        trial = example()
        trial["jobs"][0]["flush_end_us"] = "15"
        trial["jobs"][-1]["queued_us"] = "72"
        for view in self.replay(5, trial=trial).values():
            self.assertNotIn("selected_prior_flushes", view)
            self.assertEqual(view["prior_flush_count"], 0)
            self.assertEqual(view["prior_flushes"], [])
            self.assertEqual(view["phase_page_counts"]["flush"], 0)

    def test_inconsistent_elapsed_or_page_cost_is_rejected(self):
        trial = example()
        pages = [p for p in trial["jobs"] if "family" not in p]
        rows, _, _, late = M["account"](trial, 12)
        late["late_queue_totals"]["flush_us"] += 1
        with self.assertRaisesRegex(ValueError, "overdue queue"):
            M["late_page_work"](pages, rows, late, 1)
        rows[1]["page_queue_parts_us"]["flush"] -= 1
        with self.assertRaisesRegex(ValueError, "late page exposure"):
            M["late_page_work"](pages, rows, late, 1)

    def test_independent_runs_have_separate_clocks_and_deterministic_ties(self):
        runs = [dict(late_page_work=self.replay(18, slot=i)) for i in (3, 1)]
        summary = M["late_work_summary"](runs)["full_late_wait"]
        self.assertEqual(summary["flush_union_us"], 12)
        self.assertEqual(summary["prior_flush_count"], 4)
        self.assertEqual(summary["phase_page_counts"]["flush"], 4)
        self.assertEqual([r["slot"] for r in summary["largest_prior_waits"]], [1, 3])
        self.assertEqual([r["slot"] for r in summary["longest_prior_flushes"]], [1, 1])
        self.assertNotIn("prior_flushes", summary)
        self.assertIsNone(M["late_work_summary"]([]))
        self.assertEqual(self.replay(71)["full_late_wait"]["prior_flush_count"], 0)


class ObserverPhases(unittest.TestCase):
    def clock(self, low, high, dispatch=True):
        cycles = [(10, 12, 0), (50, 52, 1)]
        states = [(13, 27, 5), (52, 54, None)]
        counters = [(28, 29, 3, 0), (54, 58, None, 170)] if dispatch else None
        return M["observer_phases"](cycles, [10, 50], states, counters, low, high)

    def test_straddling_query_is_time_without_an_interior_sample(self):
        self.assertEqual(self.clock(14, 20)["state_query"], 6)
        self.assertEqual(self.clock(32, 50)["between_attempts"], 18)
        self.assertEqual(self.clock(52, 54)["state_query"], 2)
        self.assertEqual(self.clock(56, 62)["dispatch_query"], 2)
        self.assertEqual(self.clock(56, 62)["after_last"], 4)
        self.assertEqual(self.clock(12, 30)["between_attempts"], 1)
        self.assertEqual(self.clock(12, 30, False)["between_attempts"], 3)
        self.assertNotIn("dispatch_query", self.clock(10, 50, False))
        self.assertEqual(M["observer_phases"]([], [], [], [], 100, 103), dict(no_attempts=3))

    def test_all_endpoints_with_failures_and_tied_timestamps(self):
        expected = (["before_first"] * 10 + ["cycle_query"] * 2 + ["cycle_to_state"] +
                    ["state_query"] * 14 + ["state_to_dispatch", "dispatch_query"] +
                    ["between_attempts"] * 21 + ["cycle_query"] * 2 + ["state_query"] * 2 +
                    ["dispatch_query"] * 4 + ["after_last"] * 2)
        for i in range(61):
            for j in range(i, 61):
                actual = self.clock(i, j)
                self.assertEqual({k: expected[i:j].count(k) for k in actual}, actual)
        with self.assertRaises(ValueError):
            self.clock(8, 7)


class ObserverTiming(unittest.TestCase):
    def setUp(self):
        self.cycles = [(10, 11, 1), (5050, 5051, 2)]
        self.states = [(11, 20, 5), (5051, 5053, None)]
        self.dispatch = [(20, 22, 7, 0), (5053, 5055, None, 170)]
        self.call = dict(request_us="12", response_us="16", clear_us="17", cleared_us="19")
        self.pause = dict(start_us="24", return_us="5047", stopped=False)
        self.stop = dict(start_us="5059", return_us="5066", stopped=True)
        self.raw = [dict(win32_status="0", state_call=self.call, sampler_wait=self.pause),
                    dict(win32_status="8", state_call=None, sampler_wait=self.stop)]
        self.trial = dict(consumer_state_profile=dict(schema="kn.consumer_states.v2", state_readings=self.raw),
                          shutdown_queue=dict(after_drain=dict(at_us="5065")),
                          consumer_cycle_profile=dict(end_us="5070"))

    def timing(self):
        return M["ANALYSIS"]["observer_timing"](self.trial, self.cycles, self.states, self.dispatch, M["check"])

    def test_clipped_state_and_wait_phases_conserve_the_original_brackets(self):
        expected = ([""] * 11 + ["to_state_call"] + ["system_query"] * 4 + ["response_handling"] +
                    ["buffer_clear"] * 2 + ["from_state_call"] + [""] * 2 + ["to_sampler_wait"] * 2 +
                    ["sampler_period"] * 5000 + ["past_sampler_period"] * 23 + ["to_next_attempt"] * 3 +
                    [""] + ["no_state_call"] * 2 + [""] * 2 + ["to_sampler_wait"] * 4 +
                    ["stop_wait"] * 7 + ["observer_close"] * 4)
        self.assertEqual(len(expected), 5070)
        starts = [10, 5050]
        timings = self.timing()
        endpoints = [*range(0, 26), 1300, *range(5023, 5071)]
        for low in endpoints:
            for high in endpoints:
                if low > high:
                    continue
                phases = M["observer_phases"](self.cycles, starts, self.states, self.dispatch, low, high)
                actual = M["observer_detail"](timings, starts, phases, low, high)
                self.assertEqual(actual, {k: expected[low:high].count(k) for k in actual})
        self.assertFalse(any(M["observer_detail"]([], [], {"no_attempts": 8}, 1, 9).values()))

    def test_malformed_calls_skipped_waits_and_wrong_stop_order(self):
        for container, key, value in [
                (self.call, "request_us", "10"), (self.call, "response_us", "018"),
                (self.call, "clear_us", "15"), (self.call, "cleared_us", "21"),
                (self.raw[0], "state_call", None), (self.raw[1], "state_call", self.call),
                (self.pause, "start_us", "21"), (self.pause, "return_us", "5023"),
                (self.pause, "return_us", "5051"), (self.pause, "stopped", 0),
                (self.pause, "stopped", True), (self.raw[1], "sampler_wait", None),
                (self.stop, "return_us", "5064"), (self.stop, "return_us", "5071"),
                (self.stop, "stopped", False)]:
            with self.subTest(key=key, mutation=value), patch.dict(container, {key: value}):
                with self.assertRaises(ValueError):
                    self.timing()
        self.dispatch = None
        with self.assertRaises(ValueError):
            self.timing()
        self.dispatch = []
        self.raw[0]["win32_status"] = "31"
        self.call.update(request_us="11", response_us="11", clear_us="11", cleared_us="11")
        self.assertIn(("to_sampler_wait", 20, 24), self.timing()[0])
        self.trial["consumer_state_profile"]["schema"] = "kn.consumer_states.v1"
        self.assertIsNone(self.timing())

    def test_only_capacity_omits_the_last_wait(self):
        self.dispatch = []
        self.cycles, self.states = [], []
        self.raw.clear()
        for i in range(8192):
            t = i * 5000
            self.cycles.append((t, t, 0))
            self.states.append((t, t, None))
            self.raw.append(dict(win32_status="127", state_call=None,
                                 sampler_wait=dict(start_us=str(t), return_us=str(t + 5000), stopped=False)))
        self.trial["consumer_cycle_profile"]["end_us"] = str(t + 9000)
        with self.assertRaises(ValueError):
            self.timing()
        self.raw[-1]["sampler_wait"] = None
        self.assertEqual(self.timing()[-1], [("no_state_call", t, t), ("observer_close", t, t + 9000)])


class LateWakeQueues(unittest.TestCase):
    @staticmethod
    def activity(a, b, *, include_states):
        if not include_states:
            raise AssertionError("need an explicit state query")
        return dict(writer_overlaps=[], state_observations=dict(bounds=(a, b)))

    def sample(self, last, *, seen=False, notify=31, ceiling=384):
        call = dict(notice_handoff=dict(observed_at_wake=seen,
                                        first_post=dict(kind="writer", notify_us=str(notify))))
        return M["late_wake_depth"]([1] * 383 + [last], 0, 383, ceiling, 10, 20, 30, call, self.activity)

    def test_tied_admissions_are_not_exact_depths(self):
        for tick, status, offset, high in [
                (1, "already_throttled", None, 10), (10, "already_throttled", -10, 10),
                (19, "already_throttled", -1, 10), (20, "deadline_tie", 0, 10),
                (21, "reached_after_deadline", 1, 9), (30, "wake_tie", 10, 0),
                (31, "below_throttle", None, 0)]:
            with self.subTest(tick=tick):
                row = self.sample(tick)
                self.assertEqual((row["throttle_timing"], row["throttle_from_deadline_us"]), (status, offset))
                self.assertEqual(row["deadline_depth"], dict(minimum=383 + (tick < 20), maximum=383 + (tick <= 20)))
                self.assertEqual(sum(p["duration_us"] for p in row["phases"]
                                     if p["from_deadline_us"] >= 0 and p["throttled"]), high)
                self.assertIsNone(row["observed_post"])  # A post during relock does not count.
        self.assertEqual(self.sample(30, ceiling=383)["throttle_timing"], "below_throttle")

    def test_chronological_cuts_apply_to_sampling(self):
        for notify, tick in [(10, 21), (16, 21), (21, 21), (24, 21), (24, 30), (30, 17)]:
            row = self.sample(tick, seen=True, notify=notify)
            cuts = sorted({10, 20, 30, notify, tick})
            self.assertEqual([p["state_observations"]["bounds"] for p in row["phases"]],
                             list(zip(cuts, cuts[1:])))
            self.assertEqual(sum(p["duration_us"] for p in row["phases"] if p["notified"]), 30 - notify)
            self.assertEqual(row["notify_from_deadline_us"], notify - 20)
        with self.assertRaises(ValueError):
            self.sample(25, seen=True)

    def test_empty_before_extra_then_post_turn_pop_on_boundary(self):
        call = dict(entry_us="20", deadline_us="25", return_us="35", end_wake_us="30",
                    reason="end", wake="timeout")
        point = dict(pops="0", depth="0", after_drains="0")
        trial = dict(wait_handoff_schema="kn.wait_handoff.v1",
                     diagnostic_admissions=dict(inserted_us=["15", "20", "25", "30"]),
                     idle_windows=[dict(idle_entry_queue=point, after_turn="1", deadline_ms="100",
                                        wait_requests=[dict(wake="expired"), call])],
                     analysis_turns=[{}, dict(decisions=[dict(selected="pipeline_events"),
                                                         dict(selected=None, events="1")])],
                     drain_batches=[dict(removals=[dict(depth_before_pop="2", removed_us="20")]),
                                    dict(removals=[dict(depth_before_pop=str(n), removed_us="30")
                                                   for n in (2, 1, 1)])])
        read = M["late_wake_queues"]
        row, = read(trial, self.activity)
        self.assertEqual((row["window"], row["request"], row["after_turn"]), (1, 2, 1))
        self.assertEqual(row["entry_depth"], dict(minimum=1, maximum=1))
        self.assertEqual(row["deadline_depth"], dict(minimum=1, maximum=2))
        self.assertEqual(row["wake_depth"], dict(minimum=2, maximum=2))
        trial["drain_batches"][1]["removals"][0]["removed_us"] = "29"
        with self.assertRaises(ValueError):
            read(trial, self.activity)
        trial["drain_batches"][1]["removals"][0]["removed_us"] = "30"
        call["end_wake_us"] = "25"
        self.assertEqual(read(trial, self.activity), [])
        self.assertIsNone(read(trial, None))
        del trial["wait_handoff_schema"]
        self.assertIsNone(read(trial, self.activity))

    def test_arm_reports_missing_clocks_and_reconciles_overlap(self):
        row = dict(reason="due", throttle_timing="deadline_tie", gate_lag_us=10, phases=[
            dict(from_deadline_us=-7, duration_us=7, throttled=False, writer_overlaps=[dict(overlap_us=4)]),
            dict(from_deadline_us=0, duration_us=10, throttled=True, writer_overlaps=[dict(overlap_us=8)])])
        totals = {k: dict(total_lag_us=14 if k == "due" else 0, skipped_lag_us=1 if k == "due" else 0,
                          relock_lag_us=3 if k == "due" else 0) for k in M["CONDITIONS"]}
        lag = dict(by_reason=totals, late_writer_intervals=[
            dict(reason="due", lag_part="after_notify_lag_us", duration_us=8),
            dict(reason="due", lag_part="relock_lag_us", duration_us=3)])
        missing = dict(slot=2, late_wake_queues=None)
        data = [dict(slot=1, late_wake_queues=[row], analysis_wait_lag=lag), missing]
        analyze = M["wake_queue_summary"]
        self.assertIsNone(analyze([missing]))
        result = analyze(data)
        self.assertEqual((result["measured_runs"], result["unmeasured_slots"]), (1, [2]))
        due = result["by_reason"]["due"]
        self.assertEqual((due["late_wakes"], due["throttled_us"], due["throttled_writer_us"]), (1, 10, 8))
        self.assertEqual(due["throttle_timing"]["deadline_tie"], 1)
        row["phases"][1]["writer_overlaps"][0]["overlap_us"] = 7
        with self.assertRaises(ValueError):
            analyze(data)
        row["phases"][1]["duration_us"] = 11
        with self.assertRaisesRegex(ValueError, "gate time"):
            analyze(data)


class OrdinaryPolls(unittest.TestCase):
    def setUp(self):
        # A bootstrap poll, two ordinary turns, one extra turn and the
        # final completion poll. Count the extra inside the first gap.
        self.actions = [("poll", 1, 2), ("writer_start", 12, 19), ("poll", 100, 101),
                        ("poll", 150, 155), ("poll", 240, 240), ("poll", 320, 321)]
        self.first = dict(reason="notice", wake="fill", entry_us="120", deadline_us="130", return_us="148",
                          notice_handoff=dict(wake_us="145", observed_at_wake=True,
                                              first_post=dict(kind="fill", notify_us="135")))
        self.last = dict(reason="end", wake="timeout", entry_us="167", deadline_us="170", return_us="210",
                         end_wake_us="200")
        self.early = dict(reason="due", wake="writer", entry_us="270", deadline_us="290", return_us="300",
                          notice_handoff=dict(wake_us="280", observed_at_wake=True,
                                              first_post=dict(kind="writer", notify_us="279")))
        self.skip = dict(reason="notice", wake="expired", entry_us="257", deadline_us="256", return_us="257")
        self.windows = [dict(after_turn="1", deadline_ms="42", start_us="115", return_us="220",
                             wait_requests=[self.first, self.last]),
                        dict(after_turn="3", deadline_ms=None, start_us="255", return_us="305",
                             wait_requests=[self.skip, self.early])]
        self.trial = dict(analysis_turns=[dict(end_us=str(n)) for n in (110, 160, 252)], idle_windows=self.windows)

    def replay(self, limit=80, measure=None):
        return M["poll_gaps"](self.trial, self.actions, limit, measure)

    def test_extra_turn_in_gap_and_completion_at_limit(self):
        a, b = self.replay()
        self.assertEqual([a["gap_us"], b["gap_us"]], [140, 80])
        self.assertEqual([a["poll_excess_us"], b["poll_excess_us"]], [60, 0])
        self.assertEqual({k: v for k, v in a["poll_phases_us"].items() if v},
                         dict(ordinary_turn=10, to_window=5, to_next_poll=20, idle_control=24, extra_turn=10,
                              before_deadline=13, before_notify_lag=5, after_notify_lag=10, no_post_lag=30,
                              relock_lag=13))
        self.assertEqual([(r["phase"], r["from_poll_us"], r["duration_us"], r["request"])
                          for r in a["past_poll_limit"]],
                         [("no_post_lag", 80, 20, 2), ("relock_lag", 100, 10, 2),
                          ("idle_control", 110, 10, None), ("to_next_poll", 120, 20, None)])
        self.assertTrue(all(r["poll_progress"] is None for r in a["past_poll_limit"]))
        self.assertEqual(b["past_poll_limit"], [])
        self.assertEqual((b["poll_phases_us"]["early_relock"], b["poll_phases_us"]["relock_lag"]), (10, 10))

    def test_every_limit_matches_the_one_microsecond_partition(self):
        phases = [r["phase"] for row in self.replay(0) for r in row["past_poll_limit"]
                  for _ in range(r["duration_us"])]
        self.assertEqual(len(phases), 220)
        for limit in range(142):
            for row, source in zip(self.replay(limit), [phases[:140], phases[140:]], strict=True):
                pieces = row["past_poll_limit"]
                self.assertEqual([r["phase"] for r in pieces for _ in range(r["duration_us"])], source[limit:])
                if pieces:
                    self.assertEqual(pieces[0]["from_poll_us"], limit)

    def test_observe_only_the_clipped_interval(self):
        calls = []

        def measure(a, b, *, include_states):
            self.assertTrue(include_states)
            calls.append((a, b))
            return dict(duration_us=b - a)

        a, b = self.replay(98, measure)
        self.assertEqual(calls, [(198, 200), (200, 210), (210, 220), (220, 240)])
        self.assertEqual([r["poll_progress"]["duration_us"] for r in a["past_poll_limit"]], [2, 10, 10, 20])
        self.assertFalse(b["past_poll_limit"])

    def test_post_during_relock_and_unmeasured_legacy_wait(self):
        self.first["notice_handoff"].update(observed_at_wake=False, first_post=dict(kind="writer", notify_us="147"))
        a, _ = self.replay()
        self.assertEqual(a["poll_phases_us"]["no_post_lag"], 45)
        self.assertEqual(a["poll_phases_us"]["after_notify_lag"], 0)
        del self.first["notice_handoff"]
        a, _ = self.replay()
        self.assertEqual(a["poll_phases_us"]["unmeasured_wait"], 28)
        self.assertEqual(a["poll_phases_us"]["relock_lag"], 10)

    def test_reversed_overlapping_or_missing_boundaries(self):
        for row, key, bad in [(self.last, "entry_us", "159"), (self.first, "return_us", "151"),
                              (self.skip, "return_us", "258"), (self.last, "end_wake_us", "211"),
                              (self.windows[1], "after_turn", "2"), (self.windows[1], "return_us", "321")]:
            saved, row[key] = row[key], bad
            with self.assertRaises(ValueError):
                self.replay()
            row[key] = saved
        self.actions.pop()
        with self.assertRaises(ValueError):
            self.replay()

    def test_summary_keeps_missing_and_actual_zero_separate(self):
        summary = M["poll_summary"]
        self.assertIsNone(summary([], dict(C["summary"]([], 10), exceeded_slots=[]))["poll_excess_by_phase_us"])
        measured = dict(C["summary"]([140, 80], 80), exceeded_slots=[3])
        rows = [dict(slot=3, poll_gaps=self.replay())]
        result = summary(rows, measured)
        self.assertEqual(result["over_limit"], 1)
        self.assertEqual(sum(result["poll_excess_by_phase_us"].values()), 60)
        for key, value in [("samples", 1), ("p50", 140), ("over_limit", 0), ("exceeded_slots", [1])]:
            with self.assertRaises(ValueError):
                summary(rows, dict(measured, **{key: value}))


class ConsumerDispatch(unittest.TestCase):
    def source(self):
        cycles = [(10, 11, 80), (6020, 6022, 90), (12030, 12032, 90)]
        states = [(13, 15, 5), (6025, 6026, 1), (12035, 12037, 2)]
        series = [dict(start_us=str(b + 1), end_us=str(b + 2), win32_status="0", context_switches=str(value))
                  for (_, b, _), value in zip(states, (2, 2, 4), strict=True)]
        return (dict(consumer_cycle_profile=dict(end_us="13000"),
                     last_record_dispatch=dict(enable_win32="0", samples=[]),
                     consumer_dispatch_profile=dict(schema="kn.consumer_dispatch.v1", dispatch_readings=series)),
                cycles, states)

    def test_switch_query_order_and_null_counts(self):
        for key, value in [("start_us", "14"), ("end_us", "1021"), ("end_us", "12"),
                           ("context_switches", "01"), ("context_switches", None), ("win32_status", "1"),
                           ("context_switches", "4294967296"), ("win32_status", "4294967296"), ("extra", "1")]:
            trial, cycles, states = self.source()
            trial["consumer_dispatch_profile"]["dispatch_readings"][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                M["dispatch_readings"](trial, cycles, states)
        trial, cycles, states = self.source()
        profile = trial["consumer_dispatch_profile"]
        profile["dispatch_readings"][-1]["end_us"] = "13001"
        with self.assertRaisesRegex(ValueError, "outside"):
            M["dispatch_readings"](trial, cycles, states)
        profile["dispatch_readings"].pop()
        with self.assertRaisesRegex(ValueError, "populations"):
            M["dispatch_readings"](trial, cycles, states)

    def test_shared_counter_checks_both_readers_even_across_failure(self):
        trial, cycles, states = self.source()
        series = trial["consumer_dispatch_profile"]["dispatch_readings"]
        series[1].update(win32_status="170", context_switches=None)
        series[2]["context_switches"] = "1"
        with self.assertRaisesRegex(ValueError, "discontinuity"):
            M["dispatch_readings"](trial, cycles, states)
        series[2]["context_switches"] = "4"
        first = dict(series[0], start_us="30", end_us="34", context_switches="3")
        second = dict(first, start_us="40", end_us="45", context_switches="4")
        trial["last_record_dispatch"]["samples"] = [dict(before=first, after=second)]
        self.assertEqual(M["dispatch_readings"](trial, cycles, states)[1], (6027, 6028, None, 170))
        second["context_switches"] = "5"
        with self.assertRaisesRegex(ValueError, "conflicting"):
            M["dispatch_readings"](trial, cycles, states)
        second.update(context_switches="4", end_us="12040")
        with self.assertRaisesRegex(ValueError, "conflicting"):
            M["dispatch_readings"](trial, cycles, states)

    def test_same_tick_bounds_and_no_bridging(self):
        trial, cycles, states = self.source()
        def sample(low, high):
            readings = M["dispatch_readings"](trial, cycles, states)
            result = M["ANALYSIS"]["state_interval"](states, [s[0] for s in states], low, high, None)
            M["join_dispatch"](result, readings, low, high)
            return result["interior_state_samples"], result["adjacent_dispatch_pairs"]
        rows, pairs = sample(12, 12040)
        self.assertEqual([p["switch_delta"] for p in pairs], [0, 2])
        self.assertEqual(pairs[1], dict(first_sample=2, switch_delta=2, dispatch_bracket_us=6012))
        rows, pairs = sample(13, 12039)
        self.assertEqual([r["counter_status"] for r in rows], ["observed", "boundary"])
        self.assertNotIn("context_switches", rows[1])
        self.assertEqual(pairs, [])
        states[1] = (*states[1][:2], None)
        self.assertEqual(sample(12, 13000)[1], [])
        states[1] = (*states[1][:2], 1)
        series = trial["consumer_dispatch_profile"]["dispatch_readings"]
        series[1].update(win32_status="170", context_switches=None)
        rows, pairs = sample(12, 13000)
        self.assertEqual((rows[1]["counter_status"], rows[1]["dispatch_win32"], pairs), ("failed", 170, []))
        self.assertEqual(M["dispatch_totals"](trial)["failed_dispatch_reads"], 1)

    def test_legacy_absent_disabled_and_misplaced(self):
        trial, cycles, states = self.source()
        with self.assertRaisesRegex(ValueError, "profile"):
            M["dispatch_readings"](trial, cycles, None)
        trial["last_record_dispatch"]["enable_win32"] = "5"
        with self.assertRaisesRegex(ValueError, "populations"):
            M["dispatch_readings"](trial, cycles, states)
        trial["consumer_dispatch_profile"]["dispatch_readings"] = []
        readings = M["dispatch_readings"](trial, cycles, states)
        result = dict(interior_state_samples=[dict(sample=1, scheduler_state=5)])
        M["join_dispatch"](result, readings, 10, 22)
        self.assertEqual(result["interior_state_samples"][0]["counter_status"], "disabled")
        self.assertEqual(result["adjacent_dispatch_pairs"], [])
        del trial["consumer_dispatch_profile"]
        self.assertIsNone(M["dispatch_readings"](trial, cycles, states))
        self.assertIsNone(M["dispatch_totals"](trial))

    def test_shutdown_crossing_and_post_during_relock(self):
        call = dict(entry_us="100", deadline_us="200", return_us="240", reason="notice",
                    notice_handoff=dict(observed_at_wake=True, wake_us="230",
                                        first_post=dict(kind="fill", notify_us="210")))
        trial = dict(idle_windows=[dict(wait_requests=[call])])
        bound = dict(wait_request=1, deadline=dict(first_excess_offset_us=14))
        origin = dict(shutdown_boundaries=bound, shutdown_excess=dict(admitted_minus_deadline_us=14))
        def spans():
            return M["shutdown_dispatch"](trial, origin, lambda a, b, **kw: dict(span=(a, b)))
        row = spans()
        self.assertEqual((row["span"], row["observed_post"], row["first_excess_from_start_us"]), ((210, 230), "fill", 4))
        call["notice_handoff"].update(observed_at_wake=False, wake_us="205")
        row = spans()
        self.assertEqual((row["span"], row["observed_post"], row["first_excess_from_start_us"]), ((100, 205), None, 114))
        del call["notice_handoff"]
        call.update(reason="end", end_wake_us="220")
        self.assertEqual(spans()["span"], (100, 220))
        origin["shutdown_boundaries"] = None
        self.assertIsNone(spans())

    def test_coverage_retains_missing_breaches_and_no_pair(self):
        profile = dict(enable_win32=0, dispatch_attempts=6, failed_dispatch_reads=1)
        def slot(n, values):
            joined = dict(state_observations=dict(adjacent_dispatch_pairs=[dict(switch_delta=v) for v in values]))
            return dict(slot=n, exceeded=["shutdown_pops"], shutdown_dispatch=joined if n != 4 else None,
                        dispatch_totals=profile if n != 4 else None, analysis_wait_lag=None)
        counts = M["dispatch_coverage"]([slot(1, [0]), slot(2, [1, 3]), slot(3, []), slot(4, [])])
        summary = counts["shutdown_waits"]
        self.assertEqual((counts["shutdown_over_limit"], counts["missing_shutdown_waits"]), (4, [4]))
        self.assertEqual((summary["intervals"], summary["with_dispatch_pair"], summary["with_switch_increase"]), (3, 2, 1))
        self.assertEqual((summary["unchanged_dispatch_pairs"], summary["increasing_dispatch_pairs"]), (1, 2))
        self.assertEqual((counts["dispatch_attempts"], counts["failed_dispatch_reads"]), (18, 3))
        self.assertEqual(M["dispatch_coverage"]([])["profiled_dispatch_runs"], 0)


class WriterFiles(unittest.TestCase):
    def test_initial_worker_queue_boundaries(self):
        def row(t):
            return dict(queued_us=str(t), notify_begin_us=str(t + 1), notify_end_us=str(t + 3),
                        release_us=str(t + 3), wait_return_us=str(t + 7), picked_us=str(t + 9),
                        started_us=str(t + 10))

        trial = dict(jobs=[dict(dispatched_us="40")],
                     worker_delivery_profile=dict(metadata=[row(10)], content=[row(25)]))
        read = lambda a, b: M["startup_delivery"](trial, (a, b))
        partial = read(12, 30)
        self.assertEqual((partial["before_first_dispatch_us"], partial["other_us"]), (18, 5))
        self.assertEqual(partial["parts_us"]["metadata"], dict(
            queue_to_notify=0, notify=1, notify_to_release=0, release_to_return=4, return_to_pick=2, pick_to_start=1))
        self.assertEqual(partial["parts_us"]["content"], dict(
            queue_to_notify=1, notify=2, notify_to_release=0, release_to_return=2, return_to_pick=0, pick_to_start=0))
        for a, b, outside in ((20, 25, 5), (30, 30, 0), (35, 50, 5), (40, 50, 0)):
            result = read(a, b)
            self.assertEqual(result["other_us"], outside)
            self.assertEqual(result["before_first_dispatch_us"], outside)
        trial["jobs"][0]["dispatched_us"] = "34"
        with self.assertRaises(ValueError):
            read(0, 40)

    def test_runtime_counts_whole_operations_and_keeps_boundary_time_separate(self):
        def flush(a, b, cpu, cycles):
            return a, b, "flush", dict(elapsed_us=b - a, reading_us=1, cpu_100ns=cpu, cycles=cycles)

        spans = [flush(0, 5, 100, 7), flush(5, 11, 0, 40), flush(12, 20, None, 11),
                 flush(21, 24, 500, None), flush(24, 32, 10, 10)]
        q = M["queue_runtime"](spans, (4, 26))
        self.assertEqual((q["queue_us"], q["other_us"]), (22, 2))
        self.assertEqual(q["phases"]["flush"], dict(
            overlap_us=20, whole_operations=3, boundary_us=3, reading_us=3, timed_operations=2,
            timed_elapsed_us=9, cpu_100ns=500, cycle_operations=2, cycles=51))
        for interval in ((1, 4), (0, 0), (5, 5), (11, 13), (32, 42)):
            part = M["queue_runtime"](spans, interval)["phases"]["flush"]
            self.assertIsNone(part["cpu_100ns"])
            self.assertIsNone(part["cycles"])
            self.assertEqual(part["boundary_us"], part["overlap_us"])
        self.assertEqual(M["queue_runtime"](spans, (5, 11))["phases"]["flush"]["cpu_100ns"], 0)

    def test_queue_exposure_counts_partial_flush_and_boundary_ties(self):
        windows = [(0, 10, 20, 30), (19, 40, 40, 40), (20, 50, 51, 56),
                   (25, 60, 61, 66), (30, 70, 80, 120)]
        pages = [dict(queued_us=str(q), dispatched_us=str(d), flush_start_us=str(a), flush_end_us=str(b))
                 for q, d, a, b in windows]
        costs = [dict(page_file_us=dict(flush=b - a),
                      page_queue_parts_us=dict(flush=sum(max(0, min(d, y) - max(q, x)) for _, _, x, y in windows)))
                 for q, d, a, b in windows]
        result = M["flush_exposure"](pages, costs, 2)
        self.assertEqual(result["flush_work_us"], 60)
        self.assertEqual(result["queued_page_us"], 40)
        self.assertEqual(result["longest_flush"]["writer_page"], 5)
        self.assertEqual(result["largest_flush_exposure"], dict(
            writer_page=1, duration_us=10, waiting_through_flush=2, joined_during_flush=1, queued_page_us=25))
        self.assertEqual(result["selected_flush"], dict(
            writer_page=2, duration_us=0, waiting_through_flush=0, joined_during_flush=0, queued_page_us=0))
        costs[2]["page_queue_parts_us"]["flush"] += 1
        with self.assertRaisesRegex(ValueError, "exposure mismatch"):
            M["flush_exposure"](pages, costs)

    def sample(self):
        keys = ("commit_entry_us", "members_verified_us", "segment_save_start_us", "segment_flush_start_us",
                "segment_flush_end_us", "segment_save_end_us", "chunk_start_us", "chunk_save_start_us",
                "chunk_flush_start_us", "chunk_flush_end_us", "chunk_save_end_us", "chunk_verified_us")
        clocks = dict(zip(keys, map(str, [*range(110, 170, 10), *range(180, 240, 10)]), strict=True))
        return dict(dispatched_us="10", reference_ready_us="15", primary_save_start_us="16", primary_save_end_us="25",
                    slice_ready_us="80", journal_start_us="100", segment_accepted_us="170", journal_return_us="240",
                    writer_return_us="245", journal_committed=True, journal_indexed=True, journal_reused=False,
                    segment_sequence="1", journal_steps=dict(schema="kn.journal_steps.v1", **clocks))

    def test_clip_new_steps_at_the_same_queued_page(self):
        row = M["journal_service"](self.sample(), M["IMAGE"], 1, (145, 202))
        self.assertEqual(sum(row["service_parts_us"].values()), 235)
        self.assertEqual(set(row["journal_parts_us"].values()), {10})
        overlap = row["p99_journal_overlap_us"]
        self.assertEqual((overlap["segment_flush"], overlap["chunk_flush"], sum(overlap.values())), (5, 2, 57))
        self.assertEqual(row["p99_service_overlap_us"]["acceptance_to_return"], 32)
        self.assertEqual(row["p99_service_overlap_us"]["journal_to_acceptance"], 25)

    def detailed(self, pinned=False):
        job = self.sample()
        job.update(primary_in_transaction=True, reference_reused=pinned)
        members = []
        for role, left, right in (("reads", "112", "117"), ("slice", "117", "117"), ("reference", "118", "120")):
            read = dict(open_start_us=left, open_end_us=left, stream_start_us=left,
                        stream_end_us=right, digest_end_us=right, document_end_us=right)
            if role == "reads":
                read.update(open_end_us="113", stream_start_us="113", stream_end_us="115", digest_end_us="116")
            if role == "reference":
                read = None if pinned else dict(read, document_end_us=None)
            members.append(dict(role=role, check_start_us=left, check_end_us=right, read=read))
        job["journal_steps"].update(schema="kn.journal_steps.v2", transaction_check_start_us="110",
                                    transaction_check_end_us="111", member_checks=members)
        return job

    def test_verification_partitions_every_queue_cut_including_ties(self):
        for pinned in (False, True):
            job = self.detailed(pinned)
            last = "pinned_reference" if pinned else "stream_and_hash"
            timeline = ["check_transaction", "between_checks", "file_open", "stream_and_hash", "stream_and_hash",
                        "finish_digest", "check_document", "between_checks", last, last]
            for left in range(109, 122):
                for right in range(left, 122):
                    row = M["journal_service"](job, M["IMAGE"], 1 + pinned, (left, right))
                    inside = [name for i, name in enumerate(timeline, 110) if left <= i < right]
                    for key, expected in (("verification_parts_us", timeline), ("p99_verification_overlap_us", inside)):
                        self.assertEqual(row[key], {k: expected.count(k) for k in row[key]})
                    self.assertEqual(row["verified_members"], dict(reads=1, slice=1, sweep=0,
                                     reference=int(not pinned), pinned_reference=int(pinned)))

    def ranked(self):
        def clocks(start):
            return dict(zip(("queued_us", "started_us", "finished_us", "ready_us", "taken_us"),
                            map(str, range(start, start + 5)), strict=True))
        activities = [dict(task=name, begin_us=str(a), end_us=str(b))
                      for name, a, b in (("image", 1, 9), ("bundle", 9, 9), ("writer_start", 9, 12))]
        image = dict(self.detailed(), family=M["IMAGE"], queued_us="8")
        page = example()["jobs"][0]
        page.update(reporting=dict(consumer_wait=None), **{k: str(int(page[k]) + 240) for k in M["CLOCKS"]})
        return dict(consumer_activities=activities, preparation_waves=[dict(metadata=clocks(1), content=clocks(5))],
                    jobs=[image, page], sweeps=[], idle_windows=[])

    def test_ranked_deadline_at_every_tick(self):
        # Read at 1, enqueue at 3, first dispatch at 10 inside thread launch,
        # image returns at 245, page dispatch at 250, close at 259.
        trial = self.ranked()
        for due in range(2, 261):
            rows, *_ = M["account"](trial, due - 1)
            report = M["writer_files"](trial, trial["jobs"][1:], rows, 258, None, due - 1)
            late = report["p99_overrun"]
            peer, = report["journal_service"]
            if due >= 259:
                self.assertIsNone(late)
                self.assertNotIn("p99_late_service_us", peer)
                continue
            self.assertEqual(late["excess_us"], 259 - due)
            self.assertEqual(late["before_queue_us"], int(due < 3))
            self.assertEqual(sum(late["file_us"].values()), 259 - max(due, 250))
            startup = late["ranked_startup_us"]
            self.assertEqual(sum(startup.values()), max(0, 10 - max(3, due)))
            self.assertEqual(startup["writer_launch"], int(due < 10))
            self.assertEqual(startup["after_writer_launch"], 0)
            self.assertEqual(sum(peer["p99_late_service_us"].values()), max(0, 245 - max(10, due)))
            self.assertEqual(sum(peer["p99_late_journal_us"].values()), max(0, 240 - max(100, due)))
            self.assertEqual(sum(peer["p99_late_verification_us"].values()), max(0, 120 - max(110, due)))
            self.assertEqual(peer["p99_late_verification_us"]["file_open"], int(due <= 112))
            gap = late["ranked_job_gaps"]
            self.assertEqual(gap["count"], int(due < 250))
            if due < 250:
                self.assertEqual(gap["longest"], dict(previous_family=M["IMAGE"], previous_ordinal=1,
                                 next_family=M["PAGE"], next_ordinal=1, gap_us=5, overlap_us=250 - max(due, 245)))
            else:
                self.assertIsNone(gap["longest"])

    def test_legacy_deadline_keeps_unmeasured_parts_absent(self):
        trial = self.ranked()
        for steps in (self.sample()["journal_steps"], None):
            if steps:
                trial["jobs"][0]["journal_steps"] = steps
            else:
                del trial["jobs"][0]["journal_steps"]
            rows, *_ = M["account"](trial, 110)
            peer, = M["writer_files"](trial, trial["jobs"][1:], rows, 258, 1, 110)["journal_service"]
            self.assertEqual("p99_late_journal_us" in peer, bool(steps))
            self.assertNotIn("p99_late_verification_us", peer)

    def test_ranked_startup_and_gaps_reject_inconsistent_clocks(self):
        for change in (lambda t: t["consumer_activities"].pop(), lambda t: t["consumer_activities"][2].update(begin_us="11"),
                       lambda t: t["preparation_waves"][0]["metadata"].update(taken_us="6"),
                       lambda t: t["consumer_activities"][1].update(begin_us="8")):
            trial = self.ranked()
            change(trial)
            with self.assertRaises(ValueError):
                M["ranked_startup"](trial, (250, 250))
        trial = self.ranked()
        with self.assertRaisesRegex(ValueError, "ranked gaps"):
            M["ranked_job_gaps"](trial, (246, 250), 5)
        trial["jobs"][0]["writer_return_us"] = "251"
        with self.assertRaisesRegex(ValueError, "overlapping jobs"):
            M["ranked_job_gaps"](trial, (246, 250), 0)

    def test_manifest_splits_gaps_and_equal_overlaps_keep_the_earlier_pair(self):
        trial = self.ranked()
        trial["sweeps"] = [dict(manifest_start_us="247", manifest_end_us="248")]
        result = M["ranked_job_gaps"](trial, (245, 250), 4)
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["longest"], dict(previous_family=M["IMAGE"], previous_ordinal=1,
                         next_family="manifest", next_ordinal=1, gap_us=2, overlap_us=2))

    def test_verification_rejects_malformed_members_and_spurious_reads(self):
        for change in (lambda m: m.reverse(), lambda m: m.pop(), lambda m: m.append(m[0]),
                       lambda m: m[1].update(extra="0"), lambda m: m[1].update(check_start_us="116"),
                       lambda m: m[0].update(read=None), lambda m: m[2].update(read=None),
                       lambda m: m[2].update(check_end_us="121"), lambda m: m[2]["read"].update(document_end_us="120"),
                       lambda m: m[0]["read"].update(stream_start_us="112"), lambda m: m[0]["read"].pop("digest_end_us"),
                       lambda m: m[0]["read"].update(open_start_us="0112"), lambda m: m[2]["read"].update(open_end_us=True),
                       lambda m: m[1]["read"].update(document_end_us=None), lambda m: m[2]["read"].update(path="x")):
            job = self.detailed()
            change(job["journal_steps"]["member_checks"])
            with self.assertRaises(ValueError):
                M["journal_service"](job, M["IMAGE"], 1, (0, 1))
        for pinned in (False, True):
            job = self.detailed(pinned)
            job["reference_reused"] = not pinned
            with self.assertRaises(ValueError):
                M["journal_service"](job, M["IMAGE"], 2 - pinned, (0, 1))
        for key, value in (("schema", "kn.journal_steps.v1"), ("transaction_check_start_us", "109"),
                           ("transaction_check_end_us", "113"), ("member_checks", None)):
            job = self.detailed()
            job["journal_steps"][key] = value
            with self.assertRaises(ValueError):
                M["journal_service"](job, M["IMAGE"], 1, (0, 1))

    def test_tied_clock_and_legacy_are_different(self):
        job = self.sample()
        job["journal_steps"]["chunk_flush_end_us"] = "200"
        row = M["journal_service"](job, M["IMAGE"], 1, (0, 300))
        self.assertEqual(row["journal_parts_us"]["chunk_flush"], 0)
        del job["journal_steps"]
        old = M["journal_service"](job, M["IMAGE"], 1, (0, 300))
        self.assertNotIn("journal_parts_us", old)
        self.assertEqual(old["service_parts_us"], row["service_parts_us"])
        def slot(i, service):
            return dict(slot=i, writer_files=dict(journal_service=[service], measured_journals=int("journal_parts_us" in service),
                        measured_verifications=int("verification_parts_us" in service), p99_overrun=None,
                        flush_exposure=dict(flush_work_us=5, queued_page_us=17)))
        total = M["writer_file_totals"]([slot(1, old), slot(4, row)])
        self.assertEqual((total["journal_attempts"], total["measured_journals"], total["unmeasured_journal_slots"]),
                         (2, 1, [1]))
        self.assertEqual(total["journal_parts_us"], row["journal_parts_us"])
        self.assertIsNone(total["verification_parts_us"])
        self.assertIsNone(total["p99_verification_overlap_us"])
        self.assertIsNone(total["verified_members"])
        new = M["journal_service"](self.detailed(), M["IMAGE"], 1, (0, 1))
        mixed = M["writer_file_totals"]([slot(1, old), slot(4, row), slot(5, new)])
        self.assertEqual((mixed["measured_verifications"], mixed["unmeasured_verification_slots"]), (1, [1, 4]))
        self.assertEqual(mixed["verification_parts_us"], new["verification_parts_us"])
        self.assertEqual(set(mixed["p99_verification_overlap_us"].values()), {0})
        self.assertIsNone(M["writer_file_totals"]([slot(1, old)])["journal_parts_us"])
        self.assertIsNone(M["writer_file_totals"]([]))

    def test_invalid_steps_do_not_create_fresh_measurements(self):
        for key, value in (("segment_flush_end_us", "139"), ("chunk_start_us", "169"), ("chunk_verified_us", "241"),
                           ("members_verified_us", "0120"), ("schema", "other"), ("extra", "1")):
            job = self.sample()
            job["journal_steps"][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M["journal_service"](job, M["IMAGE"], 1, (0, 300))
        for key, value in (("journal_reused", True), ("journal_indexed", False), ("journal_steps", None)):
            job = self.sample()
            job[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                M["journal_service"](job, M["IMAGE"], 1, (0, 300))
        job = self.sample()
        del job["journal_steps"]["segment_save_start_us"]
        with self.assertRaises(ValueError):
            M["journal_service"](job, M["IMAGE"], 1, (0, 300))


class ConsumerProgress(unittest.TestCase):
    def progress(self, samples=None, states=None, switches=None):
        # Event 82 is the sole traversal result. It shares a tick with
        # a writer admission but has its own FIFO position.
        queue = dict(capture_result_sequence="82", after_drain=dict(at_us="90000"))
        rows = [dict(record_cost=dict(event_sequence=str(n))) for n in (80, 81, 82, 83)]
        data = dict(shutdown_queue=queue, drain_batches=[dict(removals=rows)],
                    diagnostic_admissions=dict(inserted_us=["10", "20", "20", "30000"]))
        if samples is not None:
            readings = [dict(start_us=str(a), end_us=str(b), win32_status="5" if n is None else "0",
                             consumer_cycles=None if n is None else str(n)) for a, b, n in samples]
            data["consumer_cycle_profile"] = dict(schema="kn.consumer_cycles.v1", open_win32="0", close_win32="0",
                                                  start_us="1", end_us="90000", interval_ms="5", capacity="8192",
                                                  capacity_reached=False, samples=readings)
        if states is not None:
            rows = [dict(start_us=str(a), end_us=str(b), win32_status="31" if n is None else "0",
                         scheduler_state=None if n is None else str(n)) for a, b, n in states]
            data["consumer_state_profile"] = dict(schema="kn.consumer_states.v1", state_readings=rows)
        if switches is not None:
            rows = [dict(start_us=str(b + 1), end_us=str(b + 2), win32_status="0", context_switches=str(n))
                    for (_, b, _), n in zip(states, switches, strict=True)]
            data["last_record_dispatch"] = dict(enable_win32="0", samples=[])
            data["consumer_dispatch_profile"] = dict(schema="kn.consumer_dispatch.v1", dispatch_readings=rows)
        waits = [(3, 15, dict(resumed_us="27")), (4, 500, dict(resumed_us="37000"))]
        return M["interval_progress"](data, waits, 10)

    def test_switch_pairs_never_bridge_a_late_wake_boundary(self):
        starts = range(10, 37000, 6000)
        probe = self.progress([(a, a + 1, 10) for a in starts], [(a + 10, a + 11, 1) for a in starts],
                              [2, 2, 4, 5, 7, 8, 9])
        call = dict(notice_handoff=dict(observed_at_wake=True, first_post=dict(kind="writer", notify_us="18021")))
        result = M["late_wake_depth"]([1] * 383 + [24023], 0, 383, 384, 10, 11000, 37010, call, probe)
        parts = [p["state_observations"] for p in result["phases"]]
        self.assertEqual([[s["sample"] for s in p["interior_state_samples"]] for p in parts],
                         [[1, 2], [3], [5], [6, 7]])
        self.assertEqual([p["state_boundary_queries"] for p in parts], [[], [4], [4], []])
        self.assertEqual(parts[2]["interior_state_samples"][0]["counter_status"], "boundary")
        self.assertEqual([(r["first_sample"], r["switch_delta"]) for p in parts for r in p["adjacent_dispatch_pairs"]],
                         [(1, 0), (6, 1)])

    def lag_trial(self):
        hand = dict(wake_us="18020", observed_at_wake=True, first_post=dict(notify_us="6020"))
        call = dict(reason="notice", entry_us="20", deadline_us="100", return_us="19000",
                    wake="notice", notice_handoff=hand)
        trial = dict(wait_handoff_schema="kn.wait_handoff.v1", idle_windows=[dict(wait_requests=[call])],
                     idle_report=dict(blocking_waits=dict(return_lag_us=dict(samples="1", max_us="18900"))))
        return trial, call, dict(notice_late=0, due_late=0, end_late=0)

    def test_late_writer_splits_and_state_boundaries(self):
        trial, _, pressure = self.lag_trial()
        trial["consumer_state_profile"] = {}
        probe = self.progress([(i, i + 1, 10) for i in (10, 6010, 12010, 18010)],
                              [(20, 21, 5), (6020, 6021, 1), (12020, 12021, None), (18020, 18021, 5)])
        pressure["notice_late"] = 16500
        result = M["wait_lag"](trial, [(4, 2000, dict(resumed_us="18500"))], pressure, probe)
        self.assertEqual(result["by_reason"]["notice"], dict(
            requests=1, late_returns=1, total_lag_us=18900, max_lag_us=18900, skipped_lag_us=0,
            no_post_lag_us=0, before_notify_lag_us=5920, after_notify_lag_us=12000, relock_lag_us=980))
        rows = result["late_writer_intervals"]
        self.assertEqual([(r["lag_part"], r["after_deadline_us"], r["wait_offset_us"], r["duration_us"])
                          for r in rows], [("before_notify_lag_us", 1900, 0, 4020),
                                           ("after_notify_lag_us", 5920, 4020, 12000),
                                           ("relock_lag_us", 17920, 16020, 480)])
        states = rows[1]["state_observations"]
        self.assertEqual(states["state_boundary_queries"], [2, 4])
        self.assertEqual(states["state_counts"]["failed"], 1)
        self.assertEqual(states["state_counts"]["ready"], 0)
        totals = M["wait_lag_summary"]([dict(slot=2, analysis_wait_lag=result)])
        self.assertEqual(totals["late_writer_overlap"]["after_notify_lag_us"], dict(
            intervals=1, overlap_us=12000, intervals_with_profile=1, intervals_with_state=0))

    def test_post_first_seen_during_relock_and_early_wake(self):
        trial, call, pressure = self.lag_trial()
        call["notice_handoff"].update(observed_at_wake=False, first_post=dict(notify_us="18030"))
        row = M["wait_lag"](trial, [], pressure, None)["by_reason"]["notice"]
        self.assertEqual((row["no_post_lag_us"], row["after_notify_lag_us"], row["relock_lag_us"]), (17920, 0, 980))
        call["reason"] = "due"
        call["notice_handoff"].update(wake_us="90", observed_at_wake=True, first_post=dict(notify_us="70"))
        row = M["wait_lag"](trial, [], pressure, None)["by_reason"]["due"]
        self.assertEqual((row["before_notify_lag_us"], row["after_notify_lag_us"], row["relock_lag_us"]),
                         (0, 0, 18900))

    def test_stop_and_expired_entry_do_not_imply_notification(self):
        trial, call, pressure = self.lag_trial()
        del call["notice_handoff"]
        call.update(reason="end", end_wake_us="19000")
        pressure["end_late"] = 18900
        waits = [(8, 0, dict(resumed_us="20000"))]
        row, = M["wait_lag"](trial, waits, pressure, None)["late_writer_intervals"]
        self.assertEqual((row["lag_part"], row["duration_us"]), ("no_post_lag_us", 18900))
        self.assertNotIn("state_observations", row)
        del call["end_wake_us"]
        call.update(wake="expired", entry_us="19000")
        pressure["end_late"] = 0
        result = M["wait_lag"](trial, waits, pressure, None)
        self.assertEqual(result["by_reason"]["end"]["skipped_lag_us"], 18900)
        self.assertFalse(result["late_writer_intervals"])
        call.update(entry_us="100", return_us="100")
        trial["idle_report"]["blocking_waits"]["return_lag_us"]["max_us"] = "0"
        self.assertEqual(M["wait_lag"](trial, waits, pressure, None)["by_reason"]["end"]["late_returns"], 0)

    def test_wait_lag_summary_excludes_missing_clocks_and_uses_peak(self):
        trial, _, pressure = self.lag_trial()
        run = M["wait_lag"](trial, [], pressure, None)
        del trial["wait_handoff_schema"]
        self.assertIsNone(M["wait_lag"](trial, [], pressure, None))
        missing = dict(slot=4, analysis_wait_lag=None)
        self.assertIsNone(M["wait_lag_summary"]([missing]))
        total = M["wait_lag_summary"]([missing, dict(slot=5, analysis_wait_lag=run), dict(slot=8, analysis_wait_lag=run)])
        self.assertEqual((total["measured_runs"], total["unmeasured_slots"]), (2, [4]))
        row = total["by_reason"]["notice"]
        self.assertEqual((row["requests"], row["max_lag_us"], row["total_lag_us"]), (2, 18900, 37800))

    def test_wait_lag_rejects_clock_and_accounting_disagreements(self):
        for case in ("gate", "notify", "samples", "max_us", "writer"):
            trial, call, pressure = self.lag_trial()
            if case == "gate":
                del call["notice_handoff"]["wake_us"]
            elif case == "notify":
                call["notice_handoff"]["first_post"]["notify_us"] = "18021"
            elif case == "writer":
                pressure["notice_late"] = 1
            else:
                trial["idle_report"]["blocking_waits"]["return_lag_us"][case] = "0"
            with self.subTest(case=case), self.assertRaises(ValueError):
                M["wait_lag"](trial, [], pressure, None)

    def test_overrun_does_not_inherit_wake_or_boundary_observations(self):
        probe = self.progress([(i, i + 1, 10) for i in (10, 6010, 12010, 18010)],
                              [(20, 21, 5), (6020, 6021, 1), (12020, 12021, None), (18020, 18021, 5)])
        self.assertNotIn("state_observations", probe(21, 18020))
        observations = probe(21, 18020, include_states=True)["state_observations"]
        self.assertEqual(observations["state_boundary_queries"], [1, 4])
        self.assertEqual(observations["interior_state_samples"], [
            dict(sample=2, start_offset_us=5999, end_offset_us=6000, scheduler_state=1),
            dict(sample=3, start_offset_us=11999, end_offset_us=12000, scheduler_state=None)])
        self.assertEqual(observations["state_counts"]["ready"], 1)
        self.assertEqual(observations["state_counts"]["failed"], 1)

    def test_locked_producer_ties_and_partial_waits(self):
        measure = self.progress()
        result = measure(10, 30000)
        self.assertEqual(result, dict(duration_us=29990, writer_insertions=1, traversal_inserted=True,
                                      writer_overlaps=[dict(writer_page=3, overlap_us=12),
                                                       dict(writer_page=4, overlap_us=29500)], cycle_interval=None))
        for a, b in ((20, 20), (20, 30000), (10, 20)):
            self.assertEqual(measure(a, b)["writer_insertions"], 0)
            self.assertFalse(measure(a, b)["traversal_inserted"])
        self.assertEqual(measure(21, 26)["writer_overlaps"], [dict(writer_page=3, overlap_us=5)])
        with self.assertRaises(ValueError):
            measure(26, 21)

    def test_cycles_require_two_complete_adjacent_reads_inside_the_gap(self):
        sample = [(10, 11, 100), (6100, 6200, 110), (13000, 14000, None),
                  (20000, 21000, 115), (27000, 28000, 115), (34000, 35000, 120)]
        measure = self.progress(sample)
        gap = measure(10, 21001)["cycle_interval"]
        self.assertEqual((gap["interior_samples"], gap["failed_pairs"], gap["observation"]), (3, 2, "unmeasured"))
        self.assertEqual(measure(10, 35000)["cycle_interval"]["observation"], "unchanged")
        gap = measure(10, 35001)["cycle_interval"]
        self.assertEqual((gap["unchanged_pairs"], gap["failed_pairs"], gap["observation"]), (1, 2, "increase"))
        self.assertEqual(gap["cycle_increases"], [dict(first_sample=5, start_offset_us=26990,
                                                       end_offset_us=34990, added_cycles=5)])
        self.assertEqual(gap["between_cycle_reads"], [
            dict(first_sample=4, added_cycles=0, between_reads_us=6000, writer_insertions=0, traversal_inserted=False),
            dict(first_sample=5, added_cycles=5, between_reads_us=6000, writer_insertions=1, traversal_inserted=False)])
        sample[-1] = (34000, 35000, 114)
        with self.assertRaises(AssertionError):
            self.progress(sample)

    def test_count_only_insertions_provably_between_equal_reads(self):
        for end, start, count in ((29999, 35000, 1), (30000, 35000, 0), (24000, 30000, 0)):
            measure = self.progress([(20000, end, 7), (start, start + 1, 7)])
            span = measure(1000, 40000)
            pair, = span["cycle_interval"]["between_cycle_reads"]
            self.assertEqual((span["writer_insertions"], pair["writer_insertions"]), (1, count))
            record = dict(unlock_bounds=dict(post_unlock_intervals=[dict(post_unlock_progress=span)]))
            total = M["progress_summary"]([record])["post_unlock_progress"]
            self.assertEqual((total["equal_cycle_pairs"], total["writer_insertions_between_equal_reads"]), (1, count))

    def fill(self):
        post = dict(kind="fill", posted_us="70", notify_us="80")
        hand = dict(first_post=post, wake_us="100", observed_at_wake=True)
        call = dict(reason="notice", wake="notice", entry_us="40", deadline_us="90",
                    return_us="110", notice_handoff=hand)
        window = dict(queue_fill=dict(pops="1", inserted_us="60", posted_us="70", seen_us="120"),
                      after_turn="4", wait_requests=[call], deadline_ms=None, backlog_turn_ms=None)
        admissions = dict(inserted_us=["10"] * 256 + ["60"], depth_before=["0"] * 256 + ["255"])
        raw = dict(idle_windows=[window], diagnostic_admissions=admissions)
        return raw, window, call, hand, post

    def test_final_predicate_does_not_overwrite_first_post(self):
        raw, window, call, hand, post = self.fill()
        result = M["fill_observations"](raw, self.progress())[0]
        self.assertEqual((result["admission_number"], result["service"], result["fill_deadline_phase"]),
                         (257, "none", "wake"))
        receipt = result["fill_notification"]
        self.assertEqual((receipt["wake"], receipt["notify_minus_deadline_us"],
                          receipt["wake_minus_deadline_us"], receipt["fill_to_wake"]["duration_us"]),
                         ("notice", -10, 10, 20))
        window["deadline_ms"] = "600"
        self.assertEqual(M["fill_observations"](raw, self.progress())[0]["service"], "notice")
        window["backlog_turn_ms"] = "500"
        post["kind"] = "writer"
        row = M["fill_observations"](raw, self.progress())[0]
        self.assertEqual((row["service"], row["fill_deadline_phase"], row["fill_notification"]),
                         ("fill", "other", None))
        window["wait_requests"] = []
        self.assertEqual(row, M["fill_observations"](raw, self.progress())[0])

    def test_fill_deadline_boundaries_and_relock(self):
        raw, window, call, hand, post = self.fill()
        for t, phase in ((59, "insertion"), (65, "post"), (79, "notify"), (87, "wake"),
                         (101, "return"), (119, "seen"), (130, "before_deadline")):
            call["deadline_us"] = str(t)
            self.assertEqual(M["fill_observations"](raw, self.progress())[0]["fill_deadline_phase"], phase)
        for tie in (60, 70, 80, 100, 110, 120):
            call["deadline_us"] = str(tie)
            self.assertEqual(M["fill_observations"](raw, self.progress())[0]["fill_deadline_phase"], "deadline_tick")
        hand.update(wake_us="80", observed_at_wake=False)
        call.update(deadline_us="75")
        record = M["fill_observations"](raw, self.progress())[0]
        self.assertEqual(record["fill_deadline_phase"], "relock_only")
        self.assertIsNone(record["fill_notification"]["fill_to_wake"])
        hand["observed_at_wake"] = True
        self.assertEqual(M["fill_observations"](raw, self.progress())[0]["fill_notification"][
            "fill_to_wake"]["duration_us"], 0)

    def test_inconsistent_admission_and_duplicate_post_refused(self):
        raw, window, call, hand, post = self.fill()
        for obj, key, bad in [(raw["diagnostic_admissions"]["depth_before"], 256, "254"),
                              (post, "posted_us", "71"), (call, "reason", "due"),
                              (call, "return_us", "121"), (hand, "wake_us", "79"),
                              (window, "wait_requests", [call, call])]:
            saved = obj[key]
            obj[key] = bad
            with self.assertRaises(ValueError):
                M["fill_observations"](raw, self.progress())
            obj[key] = saved

    def test_progress_coverage_excludes_absent_and_missing_measurements(self):
        raw, *_ = self.fill()
        slots = [{}, dict(fill_observations=[])]
        for samples in (None, [], [(10, 11, 0)]):
            slots.append(dict(fill_observations=M["fill_observations"](raw, self.progress(samples))))
        summary = M["progress_summary"](slots)
        self.assertEqual((summary["fill_runs"], summary["unlock_runs"], summary["observed_fills"]), (4, 0, 3))
        self.assertEqual(summary["unused_fill_deadlines"]["wake"], 3)
        part = summary["fill_to_wake"]
        self.assertEqual((part["intervals"], part["no_sampler"], part["unmeasured"]), (3, 1, 2))


class FinalQueueWork(unittest.TestCase):
    def test_boundary_jobs_are_not_complete_samples(self):
        record = M["request_close"](*RequestClose.inputs())
        short = record["short"]["final_queue_work"]
        self.assertEqual(short["pages"], dict(complete_jobs=0, complete_job_us=0, partial_jobs=1, partial_job_us=6,
                                              zero_tick_jobs=0, job_overlap_us=6, mean_job_us=None))
        self.assertEqual(short["flush"]["job_overlap_us"], 0)
        self.assertEqual(short["image_reads"]["mean_job_us"], dict(numerator=3, denominator=1))
        self.assertEqual(short["evidence_bundle"]["complete_job_us"], 3)
        self.assertEqual(short["manifest"]["complete_job_us"], 6)
        long = record["long"]["final_queue_work"]
        self.assertEqual(long["pages"]["complete_jobs"], 1)
        self.assertEqual(long["pages"]["complete_job_us"], 20)
        self.assertEqual(long["pages"]["partial_job_us"], 3)
        self.assertEqual(long["flush"]["job_overlap_us"], 3)

    def test_tied_endpoints_and_inflight_flush(self):
        spans = [(1, 4), (4, 4), (4, 7), (7, 9), (9, 9), (9, 10)]
        sample = M["job_overlap"](spans, 4, 9)
        self.assertEqual(sample, dict(complete_jobs=2, complete_job_us=5, partial_jobs=0, partial_job_us=0,
                                      zero_tick_jobs=1, job_overlap_us=5, mean_job_us=dict(numerator=5, denominator=2)))
        self.assertEqual(M["job_overlap"](spans, 4, 4)["job_overlap_us"], 0)
        sample = M["job_overlap"](spans, 6, 9)
        self.assertEqual((sample["complete_jobs"], sample["partial_jobs"], sample["partial_job_us"]), (1, 1, 1))
        self.assertEqual(sample["mean_job_us"], dict(numerator=2, denominator=1))
        trial, rows, requests, fairness, waits = RequestClose.inputs()
        trial["jobs"][-2].update(read_start_us="15", read_end_us="16", queued_us="17")
        requests[1].update(begin_us="12", end_us="14")
        fairness["requests"][1]["from_admission_us"]["last_close"] = dict(lower=45, upper=47)
        work = M["request_close"](trial, M["account"](trial, 100)[0], requests, fairness, waits)
        flush = work["short"]["final_queue_work"]["flush"]
        self.assertEqual((flush["partial_job_us"], flush["complete_jobs"], flush["mean_job_us"]), (1, 0, None))

    def test_equal_totals_cannot_hide_changes_in_job_mix(self):
        one = M["job_overlap"]([(1, 7)], 1, 7)
        two = M["job_overlap"]([(1, 4), (4, 7)], 1, 7)
        change = M["job_delta"](one, two)
        self.assertEqual((change["job_overlap_us"], change["complete_jobs"]), (0, 1))
        self.assertEqual(change["count_term_us"], dict(numerator=9, denominator=2))
        self.assertEqual(change["mean_term_us"], dict(numerator=-9, denominator=2))
        self.assertEqual(change["mean_job_us"], dict(numerator=-3, denominator=1))
        self.assertEqual(change["one_sided_us"], 0)
        for name in ("mean_job_us", "count_term_us", "mean_term_us"):
            self.assertEqual(M["job_delta"](two, one)[name]["numerator"], -change[name]["numerator"])

    def test_missing_mean_and_signed_partial_change(self):
        a = M["job_overlap"]([(1, 6)], 3, 6)
        b = M["job_overlap"]([(1, 4), (5, 9)], 3, 9)
        change = M["job_delta"](a, b)
        for name in ("mean_job_us", "count_term_us", "mean_term_us"):
            self.assertIsNone(change[name])
        self.assertEqual((change["one_sided_us"], change["partial_job_us"], change["job_overlap_us"]), (4, -2, 2))
        self.assertEqual(M["job_delta"](b, a)["one_sided_us"], -4)
        summary = M["job_changes"]([change, M["job_delta"](a, a), M["job_delta"](b, b)])
        self.assertEqual((summary["comparable_means"], summary["higher_mean"]), (1, 0))
        self.assertEqual(summary["longer_job_overlap"], dict(pairs=1, more_complete_jobs=1, comparable_means=0,
                                                            higher_mean=0, both_increased=0))

    def test_reject_overlap_or_inconsistent_service(self):
        for spans in ([(4, 3)], [(1, 4), (3, 5)], [(4, 9)]):
            with self.subTest(spans=spans), self.assertRaises(ValueError):
                M["job_overlap"](spans, 2, 7)
        for key in ("flush", "manifest", "image_reads", "evidence_bundle"):
            args = RequestClose.inputs()
            parts = args[1][1]["page_queue_parts_us"]
            parts[key] += 1
            parts["between_jobs"] -= 1
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "job overlap"):
                M["request_close"](*args)


class Boundaries(unittest.TestCase):
    def test_post_unlock_lower_bound_uses_the_first_intervening_insertion(self):
        def row(depth, removed, end):
            return dict(depth_before_pop=str(depth), removed_us=str(removed),
                        pop_handoff=dict(unlocked_us=str(end)))

        # The second admission ties removal. The third occurs later in
        # the same gap. The fourth ties the second unlocked sample.
        rows = [row(1, 10, 20), row(2, 30, 40), row(2, 45, 50), row(1, 51, 51)]
        admissions = dict(inserted_us=["1", "10", "18", "40"], depth_before=["0", "0", "1", "1"])
        raw = dict(drain_batches=[dict(removals=rows[:1]), dict(removals=rows[1:])],
                   diagnostic_admissions=admissions)
        result = M["unlock_bounds"](raw)
        self.assertEqual(result, dict(removals=4, through_unlock_us=25, pops_with_insertion=2, positive_bounds=1,
                                      post_unlock_min_us=10, largest_bound=dict(
                                          pop_number=1, admission_number=2, through_unlock_us=10,
                                          to_insertion_us=0, post_unlock_min_us=10)))
        admissions["inserted_us"][1:3] = ["21", "22"]
        self.assertIsNone(M["unlock_bounds"](raw)["largest_bound"])
        admissions["inserted_us"][1] = "9"
        with self.assertRaises(ValueError):
            M["unlock_bounds"](raw)
        admissions["inserted_us"][1] = "11"
        admissions["depth_before"][1] = "1"
        with self.assertRaises(ValueError):
            M["unlock_bounds"](raw)

    def test_service_and_exposure_are_distinct(self):
        rows, work, pressure, _ = M["account"](example(), 55)
        self.assertEqual(pressure["outside"], 5)
        self.assertEqual([r["page_queue_us"] for r in rows], [7, 44, 56])
        self.assertEqual([r["read_to_close_us"] for r in rows], [18, 55, 71])
        self.assertEqual(work, dict(prepare=6, write=6, to_flush=3, flush=9, close=3, report=28,
                                    pressure=5, image_reads=3, evidence_bundle=3, manifest=6))
        self.assertEqual(rows[0]["page_queue_parts_us"]["before_first_dispatch"], 7)
        self.assertEqual(rows[1]["page_queue_parts_us"],
                         dict(prepare=2, write=2, to_flush=1, flush=3, close=1, report=6, pressure=5,
                              image_reads=3, evidence_bundle=3, manifest=6, before_first_dispatch=4, between_jobs=8))
        self.assertEqual(rows[2]["page_queue_parts_us"],
                         dict(prepare=2, write=2, to_flush=1, flush=5, close=2, report=17, pressure=5,
                              image_reads=3, evidence_bundle=3, manifest=6, before_first_dispatch=0, between_jobs=10))
        summary = M["groups"](rows, 55)
        self.assertEqual(summary["all_pages"]["page_queue_parts_us"]["pressure"], 10)
        self.assertEqual(summary["late_pages"]["pages"], 1)
        self.assertEqual(summary["late_pages"]["queue_over_limit"], 1)
        self.assertEqual(M["groups"](rows, 56)["late_pages"]["queue_over_limit"], 0)
        self.assertIsNone(M["groups"](rows, 71)["late_pages"]["page_queue_us"]["p99"])

    def test_every_read_to_close_boundary(self):
        trial = example()
        pages = [j for j in trial["jobs"] if "read_start_us" in j]
        # One tick at a time, independently of covered() or phase clipping.
        phases = ("prepare", "write", "to_flush", "flush", "close")
        occupied = ["between_jobs"] * 100
        occupied[:10] = ["before_first_dispatch"] * 10
        for start in (10, 50, 72):
            for i, name in enumerate(("prepare", "prepare", "write", "write", "to_flush",
                                      "flush", "flush", "flush", "close", *(["report"] * 11))):
                occupied[start + i] = name
        occupied[22:27] = ["pressure"] * 5
        occupied[31:34] = ["image_reads"] * 3
        occupied[35:38] = ["evidence_bundle"] * 3
        occupied[38:44] = ["manifest"] * 6

        for limit in range(1, 73):
            rows, work, _, late = M["account"](trial, limit)
            totals = M["page_costs"](rows)["page_cost_totals"]
            self.assertEqual(totals["excess_us"], sum(max(0, v - limit) for v in (18, 55, 71)))
            self.assertEqual(totals["first_setup_us"] + totals["later_setup_us"], work["prepare"])
            self.assertEqual(totals["flush_us"], work["flush"])
            # Reconstruct one active set per microsecond without interval
            # arithmetic. Multiple waits can cover the same writer work.
            depth = [sum(int(p["queued_us"]) <= t < int(p["dispatched_us"]) and
                         t >= int(p["read_start_us"]) + limit for p in pages) for t in range(100)]
            union = [phase for phase, d in zip(occupied, depth, strict=True) if d]
            affected = sum(int(p["dispatched_us"]) > int(p["read_start_us"]) + limit and
                           int(p["dispatched_us"]) > int(p["queued_us"]) for p in pages)
            self.assertEqual(late["peak_waiting_pages"], max(depth))
            self.assertEqual(late["late_queue_totals"], dict(
                waiting_pages=affected, page_wait_us=sum(depth), union_us=len(union),
                repeated_us=sum(max(0, d - 1) for d in depth), shared_us=sum(d > 1 for d in depth),
                **{k + "_us": union.count(k) for k in M["QUEUE"]}))
            for page, row in zip(pages, rows, strict=True):
                read, queued, dispatch, close = (int(page[k]) for k in
                    ("read_start_us", "queued_us", "dispatched_us", "close_end_us"))
                self.assertEqual(row["page_file_us"], {k: occupied[dispatch:close].count(k) for k in phases})
                due = read + limit
                if due >= close:
                    self.assertIsNone(row["page_overrun"])
                    continue
                waiting = occupied[max(queued, due):dispatch]
                own = occupied[max(dispatch, due):close]
                self.assertEqual(row["page_overrun"], dict(
                    before_queue_us=max(0, queued - due), excess_us=close - due,
                    waiting_us={k: waiting.count(k) for k in M["QUEUE"]}, file_us={k: own.count(k) for k in phases}))

    def test_late_queue_ties_and_separate_clocks(self):
        # Three waits share [5, 8), two end as another starts. A
        # zero-length wait contributes neither a page nor a time slice.
        windows = [(1, 8), (3, 8), (5, 10), (8, 11), (11, 11), (13, 14)]
        service = {k: [] for k in M["QUEUE"]}
        service["flush"] = [(5, 8)]
        rows = []
        for a, b in windows:
            flush = 3 if a <= 5 and b >= 8 else 0
            costs = dict.fromkeys(M["QUEUE"], 0)
            costs.update(flush=flush, between_jobs=b - a - flush)
            rows.append(dict(page_overrun=dict(waiting_us=costs)))
        result = M["late_queue"](windows, service, rows)
        costs = result["late_queue_totals"]
        self.assertEqual([costs[k] for k in ("waiting_pages", "union_us", "page_wait_us", "repeated_us",
                                             "shared_us", "flush_us", "between_jobs_us")], [5, 11, 21, 10, 7, 3, 8])
        summary = M["late_queue_summary"]([result, result])
        self.assertEqual(summary["late_queue_totals"], {k: v * 2 for k, v in costs.items()})
        self.assertEqual(summary["peak_waiting_pages"], 3)
        self.assertIsNone(M["late_queue_summary"]([]))
        # Same total exposure, wrong phase attribution.
        service["flush"] = [(6, 9)]
        with self.assertRaises(ValueError):
            M["late_queue"](windows, service, rows)
        with self.assertRaises(ValueError):
            M["late_queue"]([(1, 0)], service, [])

    def test_first_page_per_run_and_tied_clocks(self):
        a, _, _, _ = M["account"](example(), 55)
        trial = example()
        trial["jobs"][0]["write_start_us"] = "10"
        trial["jobs"][-1]["flush_end_us"] = trial["jobs"][-1]["flush_start_us"]
        b, _, _, _ = M["account"](trial, 55)
        summary = M["page_costs"](a + b)
        self.assertEqual(summary["first_setup_us"], C["summary"]([2, 0]))
        self.assertEqual(summary["later_setup_us"], C["summary"]([2] * 4))
        self.assertEqual(summary["page_flush_us"], C["summary"]([3] * 5 + [0]))
        self.assertEqual(summary["overrun_waiting_us"]["report"], 10)
        self.assertEqual(summary["overrun_waiting_us"]["between_jobs"], 4)
        self.assertEqual(summary["overrun_file_us"]["close"], 5)
        self.assertEqual(summary["page_cost_totals"]["excess_us"], 32)
        self.assertEqual(summary["page_cost_totals"]["late_page_count"], 2)
        self.assertIsNone(M["page_costs"]([]))
        ok, _, _, _ = M["account"](example(), 71)
        self.assertEqual(M["page_costs"](ok)["page_cost_totals"]["late_page_count"], 0)

    def test_clipped_and_touching_waits(self):
        for queued, expected in ((22, 5), (24, 3), (27, 0), (72, 0)):
            trial = example()
            trial["jobs"][-1]["queued_us"] = str(queued)
            rows, _, _, _ = M["account"](trial, 10)
            row = rows[-1]
            self.assertEqual(row["page_queue_parts_us"]["pressure"], expected)
            self.assertEqual(sum(row["page_queue_parts_us"].values()), 72 - queued)
            self.assertEqual(row["read_to_queue_us"] + row["page_queue_us"] + row["own_dispatch_to_close_us"], 71)

    def test_pressure_nested_in_queue_and_deadline(self):
        trial = example()
        trial["jobs"][-1]["queued_us"] = "24"
        calls = [dict(entry_us="20", deadline_us="21", return_us="23", reason="notice", wake="notice"),
                 dict(entry_us="23", deadline_us="23", return_us="24", reason="due", wake="expired"),
                 dict(entry_us="24", deadline_us="26", return_us="29", reason="end", wake="timeout")]
        trial["idle_windows"] = [dict(wait_requests=calls)]
        rows, work, pressure, _ = M["account"](trial, 10)
        self.assertEqual(pressure, dict(notice_before=0, notice_late=1, due_before=0, due_late=0,
                                        end_before=2, end_late=1, outside=1))
        self.assertEqual(sum(pressure.values()), work["pressure"])
        self.assertEqual(rows[-1]["queue_pressure_parts_us"], dict(pressure, notice_late=0, outside=0))
        counts = M["summarize"](rows, 10)
        self.assertEqual(sum(counts["queue_pressure_parts_us"].values()), counts["page_queue_parts_us"]["pressure"])
        self.assertEqual(counts["queue_pressure_parts_us"]["end_before"], 4)
        calls[2]["entry_us"] = "22"
        with self.assertRaises(ValueError):
            M["account"](trial, 10)

    def test_extra_drain_population_and_queue_balance(self):
        def removal(depth, time):
            keys = ("prepare", "state_lock", "state_copy", "watch_lock", "watch_copy", "filter", "return")
            stamps = dict.fromkeys(keys, str(time))
            cpu = dict(start_us=str(time), finish_us=str(time), before_100ns="0", after_100ns="0")
            cost = dict(log_state="filtered", print_queued=False, flush_succeeded=None, event_sequence="0",
                        record_thread_cpu=cpu, record_stage_ends_us=stamps)
            return dict(depth_before_pop=str(depth), removed_us=str(time), pop_number="3",
                        record_begin_us=str(time), record_end_us=str(time), record_cost=cost)

        # Selecting a peer first costs time. A status report is not a queued event.
        step = dict(at_us="10", selected="pipeline_events", events="384", status_due=True, allowance_ms="50")
        last = dict(at_us="95", selected=None, events="385")
        turn = dict(selection_ms=["100", "105", "108", "115", "170", "175", "175"],
                    decisions=[dict(selected="live_events"), step, last])
        window = dict(after_turn="1", deadline_ms="190", idle_entry_queue=dict(after_drains="1"))
        batch = dict(drain_start_us="12", drain_end_us="92", budget_ms="50", exit_reason="budget",
                     removals=[removal(v, 20) for v in (384, 384, 383)],
                     shutdown=False)
        summary = {phase: dict(record_cost=dict(schema="kn.record_cost.v3")) for phase in ("normal", "shutdown")}
        trial = dict(drain_summary=summary, idle_windows=[dict(deadline_ms=None), window], analysis_turns=[{}, turn],
                     drain_batches=[{}, batch])
        def read(data):
            return M["idle_diagnostic_drains"](data, [(92, 93, "events")])

        row, = read(trial)
        terminal = row.pop("terminal_record")
        self.assertEqual((terminal["dispatch_status"], terminal["switch_delta"], terminal["thread_100ns"]),
                         ("not_recorded", None, 0))
        self.assertEqual((terminal["before_record_us"], terminal["record_us"], terminal["after_record_us"]),
                         (0, 0, 72))
        self.assertIsNone(row.pop("admitted_after_image_selection"))
        self.assertEqual(row.pop("exit_to_decision_parts_us"),
                         dict(events=1, image=0, bundle=0, ti=0, live=0, unassigned=2))
        self.assertEqual([row], [dict(after_turn=1, selection_depth=384, remaining_ms=75,
                                          budget_ms=50, service_ms=55, exit_reason="budget", pops=3,
                                          space_crossings=2, last_decision_depth=385,
                                          admitted_to_last_decision=4, admitted_after_last_pop=3,
                                          last_pop_to_exit_us=72, exit_to_last_decision_us=3)])
        for target, key, bad in ((last, "events", "381"), (batch, "budget_ms", "25"),
                                 (batch, "drain_end_us", "96"), (batch, "shutdown", True),
                                 (batch["removals"][-1], "removed_us", "93"),
                                 (window, "deadline_ms", "164"), (last, "selected", "image_sweeps")):
            with self.subTest(key=key), patch.dict(target, {key: bad}), self.assertRaises(ValueError):
                read(trial)
        first = batch["removals"][-1]
        for error, count, expected in ((5, None, "profile_unavailable"), (0, None, "read_failed"),
                                       (0, 0, "measured"), (0, 4, "measured")):
            profile = dict(enable_win32=error, by_pop={3: dict(switch_delta=count, dispatch_bracket_us=12)})
            observed = M["terminal_record"](first, 92, profile, 3)
            self.assertEqual((observed["dispatch_status"], observed["switch_delta"], observed["dispatch_bracket_us"]),
                             (expected, count, None if error else 12))
        first["record_cost"]["record_thread_cpu"]["before_100ns"] = None
        self.assertIsNone(read(trial)[0]["terminal_record"]["thread_100ns"])
        with patch.dict(turn, decisions=[step, dict(selected="image_sweeps", events="383"), last],
                        selection_ms=["100", "115", "170", "171", "172", "175", "175"]):
            after, = M["idle_diagnostic_drains"](trial, [(92, 94, "image"), (94, 95, "bundle")])
            self.assertEqual(after["admitted_after_image_selection"], 2)
            self.assertEqual(after["exit_to_decision_parts_us"]["image"], 2)
            self.assertEqual(after["exit_to_decision_parts_us"]["bundle"], 1)
        # No pop is different from an observed pop with no later admissions.
        batch["removals"] = []
        step["allowance_ms"] = batch["budget_ms"] = "25"
        row, = read(trial)
        self.assertIsNone(row["terminal_record"])
        self.assertIsNone(row["admitted_after_last_pop"])
        self.assertIsNone(row["last_pop_to_exit_us"])
        self.assertEqual(row["exit_to_last_decision_us"], 3)
        self.assertEqual((row["pops"], row["space_crossings"], row["admitted_to_last_decision"]), (0, 0, 1))
        batch["removals"] = [removal(386, 92)]
        self.assertEqual(read(trial)[0]["admitted_after_last_pop"], 0)
        step["selected"] = "image_sweeps"
        self.assertEqual(read(trial), [])

    def test_extra_turn_and_refill(self):
        # Only the second turn belongs to this tail. A stage may be
        # selected twice in a turn or consume its budget before any pop.
        point = dict(at_us="10", depth="383", after_drains="1", pops="3")
        call = dict(reason="end", wake="timeout", entry_us="30", deadline_us="40",
                    end_wake_us="43", return_us="45")
        window = dict(wait_requests=[dict(call, wake="expired"), call],
                      deadline_ms="42", idle_entry_queue=point, after_turn="1")
        decision = dict(selected="pipeline_events", allowance_ms="25", events="385")
        extra = dict(begin_us="12", end_us="29", decisions=[decision, decision, dict(events="383", selected=None)])
        drain = dict(drain_start_us="13", drain_end_us="19", removals=[{}, {}], budget_ms="25", exit_reason="budget")
        trial = dict(idle_windows=[window], analysis_turns=[{}, extra],
                     drain_batches=[{}, drain, dict(drain, removals=[], drain_start_us="21", drain_end_us="27")])
        wait = dict(resumed_us="50", wait_pops="5", wait_depth="384")
        pressure = dict(end_before=10, end_late=5)
        match = M["end_wait_drains"]
        row, = match(trial, [(90, 28, wait)], pressure)
        self.assertEqual(row, dict(writer_page=90, after_turn=1, wait_request=2, idle_depth=383, writer_wait_depth=384,
                                   idle_to_writer_wait=dict(admitted=3, pops=2),
                                   extra_drains=[dict(budget_ms=25, elapsed_us=6, exit_reason="budget", pops=i)
                                                 for i in (2, 0)],
                                   last_decision_depth=383, last_selection=None,
                                   before_us=10, late_wake_us=3, relock_us=2))
        for start in (9, 10):
            first, = match(trial, [(2, start, wait)], pressure)
            self.assertIsNone(first["idle_to_writer_wait"])
        # Two consecutive waits after the same turn can intersect a
        # single writer episode. Preserve both identities and one turn ID.
        window["wait_requests"].append(dict(call, entry_us="46", deadline_us="48",
                                            end_wake_us="50", return_us="51"))
        both = match(trial, [(90, 28, wait)], dict(end_before=12, end_late=7))
        self.assertEqual([(x["after_turn"], x["wait_request"], x["before_us"]) for x in both],
                         [(1, 2, 10), (1, 3, 2)])
        window["wait_requests"].pop()
        with self.assertRaises(ValueError):
            match(trial, [(3, 28, wait)], dict(pressure, end_late=4))
        with self.assertRaises(ValueError):
            match(trial, [(3, 28, dict(wait, wait_pops="6"))], pressure)
        with self.assertRaises(ValueError):
            match(trial, [(3, 28, dict(wait, wait_depth="378"))], pressure)
        # A selected stage is not a terminal sample. Do not borrow a
        # neighbouring drain if the extra turn did not select events.
        extra["decisions"] = [dict(selected="live_events", events="380")]
        only, = match(trial, [(1, 28, dict(wait, wait_pops="3", resumed_us="41"))],
                      dict(end_before=10, end_late=1))
        self.assertEqual((only["extra_drains"], only["last_selection"], only["last_decision_depth"],
                          only["late_wake_us"], only["relock_us"]), ([], "live_events", 380, 1, 0))
        self.assertEqual(match(trial, [(1, 45, wait)], dict(end_before=0, end_late=0)), [])

    def test_crossings_are_not_wake_times(self):
        def pop(i, depth, sample):
            return dict(depth_before_pop=str(depth), removed_us="10", pop_number=str(i),
                        record_cost=dict(record_thread_cpu=dict(start_us=str(sample))))
        trial = dict(drain_batches=[dict(shutdown=False, removals=[
            pop(1, 384, 1010), pop(2, 384, 1011), pop(3, 383, 1200)]),
            dict(shutdown=True, removals=[pop(4, 384, 1300)])])
        waits = [(2, 7, dict(relief_pop="2"))]
        groups = M["crossing_samples"](trial, waits)
        self.assertEqual(groups, dict(at_resume=[1001], other=[1000]))
        summary = M["crossing_summary"](groups)
        self.assertEqual((summary["at_resume"]["over_1ms"], summary["other"]["over_1ms"]), (1, 0))
        self.assertIsNone(M["crossing_summary"](M["crossing_samples"](trial, []))["at_resume"]["maximum"])
        for broken in (waits * 2, [(2, 7, dict(relief_pop="3"))], [(2, 7, dict(relief_pop="4"))]):
            with self.assertRaises(ValueError):
                M["crossing_samples"](trial, broken)
        trial["drain_batches"][0]["removals"][1] = pop(2, 384, 9)
        with self.assertRaises(ValueError):
            M["crossing_samples"](trial, waits)

    def test_invalid_partition_is_rejected(self):
        for broken in ("pressure", "overlap", "order", "clock", "family"):
            trial = example()
            if broken == "pressure":
                trial["jobs"][0]["reporting"]["consumer_wait"]["resumed_us"] = "31"
            elif broken == "overlap":
                trial["sweeps"][0]["manifest_start_us"] = "37"
            elif broken == "order":
                trial["jobs"][-1]["flush_end_us"] = "76"
            elif broken == "clock":
                trial["jobs"][0]["queued_us"] = "0"
            else:
                trial["jobs"][1]["family"] = "unregistered"
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                M["account"](trial, 10)


class PostTurn(unittest.TestCase):
    def test_shutdown_excess_uses_only_survivors(self):
        trial = dict(diagnostic_admissions=dict(inserted_us=["1", "2", "8", "11", "15"]),
                     shutdown_queue=dict(writer_joined=dict(pops="2", depth="3")),
                     idle_windows=[dict(wait_requests=[dict(deadline_us="4"), dict(deadline_us="11")])])
        origin = dict(refill_timing=dict(final_interval=dict(wait_request=2)),
                      shutdown_origin_totals=dict(through_completion_poll=2, through_writer_join=1))
        read = M["shutdown_excess"]
        for limit, delta in ((0, -3), (1, 0), (2, 4)):
            self.assertEqual(read(trial, origin, limit),
                             dict(surviving_admission=limit + 3, admitted_minus_deadline_us=delta))
        self.assertIsNone(read(trial, origin, 3))
        self.assertIsNone(read({}, dict(refill_timing=None), 0))
        origin["refill_timing"]["final_interval"] = None
        self.assertEqual(read(trial, origin, 0), dict(surviving_admission=3, admitted_minus_deadline_us=None))
        trial["shutdown_queue"]["writer_joined"]["pops"] = "1"
        with self.assertRaises(ValueError):
            read(trial, origin, 0)

    def test_strict_shutdown_limit_and_ties(self):
        # Four earlier removals. A tied observation only supplies an
        # upper bound until a locked sample fixes the order.
        def measure(ticks, limit=2, floor=0, next_depth=None, wake=30):
            clock = [1] * 4 + ticks
            sample = M["ANALYSIS"]["refill_interval"](M["ANALYSIS"]["SCHED"]["Oracle"](), clock, 10, 4, 20)
            state = M["turn_occupancy"](clock, sample, 4, floor, 20, wake)
            pop = dict(removed_us=str(max(wake, ticks[-1])), depth_before_pop=str(
                len(ticks) if next_depth is None else next_depth))
            return M["shutdown_crossing"](clock, [None] * 4 + [pop], 4, state, (10, 20, wake, wake), limit)

        for third, phase, offset, early, late in (
                (9, "over_at_return", None, 10, 10), (10, "turn_tick", 0, 10, 10),
                (17, "before_deadline", 7, 3, 10), (20, "deadline_tick", 10, 0, 10),
                (24, "after_deadline", 14, 0, 6), (30, "wake_tick", 20, 0, 0),
                (31, "not_seen", None, 0, 0)):
            row = measure([2, 3, third])
            self.assertEqual(row, dict(crossing_phase=phase, turn_to_crossing_us=offset, remaining_us=10,
                                       wake_depth_min=2 + (third < 30), wake_depth_max=2 + (third <= 30),
                                       above_before_deadline_us=early, above_after_deadline_us=late))
        self.assertEqual(measure([2, 3, 10], floor=3)["crossing_phase"], "over_at_return")
        self.assertEqual(measure([2, 3, 20], wake=20)["crossing_phase"], "deadline_tick")
        self.assertEqual(measure([2, 3])["crossing_phase"], "not_seen")
        self.assertEqual(measure([19], limit=0)["turn_to_crossing_us"], 9)
        self.assertEqual(measure([1] * 512, limit=2069)["crossing_phase"], "not_seen")
        # A refill on the first pop's tick cannot retroactively make
        # the queue deeper than it was under the lock before that pop.
        bounded = measure([2, 3, 30], next_depth=2)
        self.assertEqual((bounded["crossing_phase"], bounded["wake_depth_max"]), ("not_seen", 2))
        with self.assertRaises(ValueError):
            measure([2, 3, 29], next_depth=2)
        empty = dict(turn_depth_min=0, turn_depth_max=0, queued_before_deadline=0)
        self.assertEqual(M["shutdown_crossing"]([], [], 0, empty, (1, 2, 3, 4), 0)["crossing_phase"],
                         "not_seen")
        with self.assertRaises(ValueError):
            M["shutdown_crossing"]([2], [dict(removed_us="3", depth_before_pop="1")], 0, empty, (1, 2, 3, 4), 0)

    def test_tied_admissions_and_deadline(self):
        measure = M["turn_occupancy"]
        ticks = [1] * 383 + [2, 3, 4, 5, 6]
        sample = dict(queued_before_deadline=385, admitted_before_deadline=1, at_turn_end=1, at_deadline=1)
        row = measure(ticks, sample, 0, 383, 4, 6)
        self.assertEqual(row, dict(turn_depth_min=383, turn_depth_max=384, turn_state="ambiguous",
                                   queued_before_deadline=385, at_deadline=1, after_deadline_before_wake=1))
        # The last locked sample saw the tied admission. A coincident
        # deadline and wake never count the same insertion twice.
        row = measure(ticks, sample, 0, 384, 4, 4)
        self.assertEqual((row["turn_state"], row["after_deadline_before_wake"]), ("throttled", 0))
        row = measure(ticks, dict(sample, queued_before_deadline=2), 383, 0, 4, 5)
        self.assertEqual(row["turn_state"], "ambiguous")
        with self.assertRaises(ValueError):
            measure(ticks, sample, 0, 385, 4, 6)
        with self.assertRaises(ValueError):
            measure(ticks, sample, 1, 383, 4, 6)

    def test_throttle_crossing_uses_fifo_ordinal(self):
        pop = dict(pop_number="2", depth_before_pop="384", removed_us="10", record_begin_us="12",
                   record_end_us="18", record_cost=dict(prepare_ends_us=dict(identity="14", observation="16")))
        read = M["last_pop_refill"]
        for tick, phase in [(11, "before_record"), (13, "identity"), (15, "observation"), (17, "rest_of_record"),
                            (19, "after_record"), *((t, "boundary") for t in (10, 12, 14, 16, 18))]:
            row = read([1] * 385 + [tick, 22], 2, pop)
            self.assertEqual(row, dict(depth_after_pop=383, throttle_phase=phase, pop_to_throttle_us=tick - 10))
        self.assertEqual(read([1] * 385 + [15], 2, dict(pop, record_cost={}))["throttle_phase"], "in_record")
        self.assertEqual(read([], 2, dict(pop, depth_before_pop="385"))["throttle_phase"], "still_throttled")
        with self.assertRaises(ValueError):
            read([1] * 386, 2, pop)

    def test_refill_before_turn_return_and_mixed_arms(self):
        pop = dict(pop_number="1", depth_before_pop="384", removed_us="10", record_begin_us="12",
                   record_end_us="18", record_cost=dict(prepare_ends_us=dict(identity="14", observation="16")))
        call = dict(reason="end", wake="timeout", entry_us="20", deadline_us="22", end_wake_us="23", return_us="24")
        window = dict(after_turn="1", return_us="25", deadline_ms="1", wait_requests=[call],
                      idle_entry_queue=dict(pops="0", depth="384", after_drains="0"))
        steps = [dict(selected="pipeline_events"), dict(selected=None, events="384")]
        trial = dict(analysis_turns=[{}, dict(decisions=steps, end_us="19")], idle_windows=[window],
                     diagnostic_admissions=dict(inserted_us=["1"] * 384 + ["15"]),
                     drain_batches=[dict(removals=[pop]), dict(removals=[dict(removed_us="27", depth_before_pop="384")])])
        timing = M["ANALYSIS"]["refill_timing"](M["ANALYSIS"]["SCHED"]["Oracle"](), trial)
        waits = [(4, 17, dict(wait_pops="1", resumed_us="30"))]
        measured, old = (M["post_turn"](trial, waits, t, dict(first_pop_us=10), 256) for t in (timing, None))
        row, = measured["post_turn_windows"]
        self.assertEqual(row["turn_occupancy"]["last_pop_refill"],
                         dict(depth_after_pop=383, throttle_phase="observation", pop_to_throttle_us=5))
        summary = M["post_turn_summary"]([measured, old])
        self.assertEqual(summary["timed_runs"], 1)
        self.assertIsNone(old["shutdown_crossings"])
        self.assertEqual(summary["shutdown_crossings"]["phases"]["over_at_return"], 1)
        self.assertEqual(summary["shutdown_crossings"]["above_before_deadline_us"], 3)
        self.assertEqual(summary["post_turn_totals"]["until_first_deadline_us"], 6)
        self.assertEqual(summary["occupancy_totals"]["throttled"]["until_first_deadline_us"], 3)
        self.assertEqual(summary["post_turn_totals"]["matched_pages"], 2)
        self.assertIsNone(M["post_turn_summary"]([]))

    def test_expired_repeated_and_unmeasured(self):
        call = dict(reason="end", wake="timeout", entry_us="10", deadline_us="20", end_wake_us="22", return_us="23")
        skipped = dict(call, wake="expired")
        second = dict(call, entry_us="24", deadline_us="26", end_wake_us="28", return_us="29")
        window = dict(after_turn="1", idle_entry_queue=dict(pops="0", depth="0", after_drains="0"),
                      return_us="30", deadline_ms="1", wait_requests=[skipped, call, second])
        trial = dict(analysis_turns=[{}, dict(decisions=[], end_us="9")], idle_windows=[window],
                     drain_batches=[dict(removals=[dict(removed_us="31", depth_before_pop="384")])])
        wait = dict(wait_pops="0", resumed_us="33")
        analyze = M["post_turn"]
        times = dict(first_pop_us=10)
        older = analyze(trial, [(15, 21, wait)], None, times, 256)
        self.assertIsNone(older["occupancy_totals"])
        row, = older["post_turn_windows"]
        self.assertIsNone(row["turn_occupancy"])
        self.assertEqual((row["wait_request"], row["end_attempts"]), (2, 2))
        self.assertEqual([row[k] for k in M["POST_TURN_PARTS"]], [0, 1, 8])
        trial["diagnostic_admissions"] = dict(inserted_us=["18"] * 383 + ["21"])
        timing = M["ANALYSIS"]["refill_timing"](M["ANALYSIS"]["SCHED"]["Oracle"](), trial)
        measured = analyze(trial, [(15, 21, wait)], timing, times, 256)
        self.assertEqual(measured["post_turn_totals"], older["post_turn_totals"])
        self.assertEqual(measured["shutdown_crossings"]["remaining_us"], 11)
        self.assertEqual(measured["shutdown_crossings"]["above_before_deadline_us"], 2)
        self.assertEqual(measured["shutdown_crossings"]["above_after_deadline_us"], 2)
        self.assertEqual(sum(measured["shutdown_crossings"]["phases"].values()), 1)
        self.assertEqual(measured["occupancy_totals"]["empty"]["waiting_windows"], 1)
        self.assertEqual(measured["occupancy_totals"]["empty"]["throttled_before_deadline"], 0)
        window["wait_requests"] = [skipped]
        self.assertEqual(analyze(trial, [], None, dict(first_pop_us=0), 256)["post_turn_windows"], [])

    def test_two_windows_one_wait_and_touching_endpoints(self):
        def delay(start, pop, ordinal=0):
            windows = [((10, 16, 17, 19), ordinal, dict(after_turn=1, writer_page=None)),
                       ((26, 28, 30, 31), ordinal, dict(after_turn=3, writer_page=None))]
            return M["post_turn_delays"](windows, [(7, start, dict(wait_pops="0", resumed_us="36"))],
                                         [dict(removed_us=str(pop))], dict(first_pop_us=pop - start))

        (row,), outside = delay(8, 35)
        self.assertEqual(outside, 0)
        self.assertEqual(row, dict(writer_page=7, after_turns=[1, 3], first_pop_us=27, first_to_resume_us=1,
                                   before_windows_us=2, between_windows_us=7, until_first_deadline_us=8,
                                   deadline_to_wake_us=3, wake_to_exit_us=3, exit_to_first_pop_us=4))
        self.assertEqual(delay(8, 10), ([], 2))
        self.assertEqual(delay(19, 26), ([], 7))
        self.assertEqual(delay(31, 31), ([], 0))
        with self.assertRaises(ValueError):
            delay(9, 14)
        with self.assertRaises(ValueError):
            delay(8, 35, 1)


class WriterQueueArrivals(unittest.TestCase):
    def fixture(self, worker=0):
        # 192 completed pages, one independent traversal and page 193.
        # All producer insertions use the locked depth, even when clocks tie.
        depth = 385 if worker == 0 else 384
        ticks = [900] * 382 + [1080, 1090]
        ticks.insert(worker, 900 if not worker else 1100)
        ticks += [1110, 1111]
        rows = [dict(pop_number=str(i + 1), record_cost=dict(event_sequence=str(11 + i)),
                     depth_before_pop=str(385 - i if i < 2 else 387 - i), removed_us=str(1102 if not i else 1104 if i == 1 else 1120))
                for i in range(387)]
        rows[0].update(pop_check_us="1070", pop_lock=dict(lock_request_us="1100", lock_acquired_us="1101"))
        trial = dict(jobs=[{} for _ in range(193)], sweeps=[], pop_handoff_schema="kn.pop_handoff.v2",
                     diagnostic_admissions=dict(inserted_us=list(map(str, ticks)),
                                                depth_before=list(map(str, [*range(385), 383, 384]))),
                     shutdown_queue=dict(capture_result_sequence=str(11 + worker)),
                     drain_batches=[dict(drain_start_us="102", budget_ms="1", exit_reason="budget",
                                         removals=rows[:1], shutdown=False),
                                    dict(removals=rows[1:2], shutdown=False), dict(removals=rows[2:], shutdown=True)])
        wait = dict(wait_pops="0", wait_depth=str(depth), relief_pop="2", resume_pops="2",
                    resume_depth="383", relief_us="1104", resumed_us="1105")
        return trial, [(193, 1100, wait)]

    def test_receipt_after_the_result_and_budget_tie(self):
        trial, waits = self.fixture()
        row, = M["writer_queue_arrivals"](trial, waits)
        self.assertEqual(row["threshold_admission"], dict(admission_number=384, source="page_result",
                         writer_page=192, depth_before=383, before_wait_us=20))
        self.assertEqual((row["last_admission"]["source"], row["last_admission"]["before_wait_us"]),
                         ("page_receipt", 10))
        self.assertEqual(row["wait_admissions"], {})
        self.assertEqual((row["first_pop_depth"], row["first_drain_number"], row["relief_drain_number"],
                          row["first_to_last_relief_us"]), (385, 1, 2, 2))
        self.assertTrue(row["first_pop_at_or_after_budget"])
        lock = row["pop_arrivals"]
        self.assertEqual((lock["check_to_request_us"], lock["request_to_acquired_us"]), (30, 1))
        self.assertEqual(lock["between_check_request"], {"page_result": 1, "page_receipt": 1})
        self.assertFalse(lock["on_boundary_tick"])

    def test_traversal_after_wait_at_same_tick_and_ambiguous_clocks(self):
        trial, waits = self.fixture(384)
        read = M["writer_queue_arrivals"]
        row, = read(trial, waits)
        self.assertEqual(row["threshold_admission"]["source"], "page_receipt")
        self.assertEqual(row["wait_admissions"], {"traversal": 1})
        self.assertEqual(row["pop_arrivals"]["on_boundary_tick"], {"traversal": 1})
        pop = trial["drain_batches"][0]["removals"][0]
        pop["pop_check_us"] = pop["pop_lock"]["lock_acquired_us"] = "1100"
        tied = read(trial, waits)[0]["pop_arrivals"]
        self.assertEqual(tied["on_boundary_tick"], {"traversal": 1})
        self.assertEqual(tied["between_check_request"], {})
        self.assertEqual(tied["between_request_acquired"], {})
        pop["pop_lock"].update(lock_request_us="1070", lock_acquired_us="1101")
        pop["pop_check_us"] = "1070"
        phases = read(trial, waits)[0]["pop_arrivals"]
        self.assertEqual(phases["between_request_acquired"], {"page_result": 1, "page_receipt": 1, "traversal": 1})

    def test_second_crossing_after_first_relief_does_not_replace_wait_entry(self):
        trial, waits = self.fixture(384)
        profile = trial["diagnostic_admissions"]
        profile["inserted_us"][384] = "1103"
        profile["depth_before"][384] = "383"
        trial["drain_batches"][0]["removals"][0]["depth_before_pop"] = "384"
        row, = M["writer_queue_arrivals"](trial, waits)
        self.assertEqual(row["threshold_admission"]["admission_number"], 384)
        self.assertEqual(row["wait_admissions"], {"traversal": 1})
        self.assertEqual((row["first_pop_depth"], row["relief_pop"]), (384, 2))
        self.assertFalse(row["pop_arrivals"]["on_boundary_tick"])
        self.assertEqual(row["first_to_last_relief_us"], 2)

    def test_unclocked_and_zero_wait_denominators(self):
        read = M["writer_queue_arrivals"]
        trial, waits = self.fixture()
        self.assertIsNone(read({}, waits))
        self.assertEqual(read(trial, []), [])
        trial.pop("pop_handoff_schema")
        row, = read(trial, waits)
        self.assertIsNone(row["pop_arrivals"])
        summary = M["arrival_summary"]([dict(slot=1, writer_queue_arrivals=None),
                                        dict(slot=2, writer_queue_arrivals=[]), dict(slot=3, writer_queue_arrivals=[row])])
        self.assertEqual((summary["measured_runs"], summary["unmeasured_slots"], summary["waits"]), (2, [1], 1))
        self.assertEqual(summary["threshold_sources"], {"page_result": 1})
        self.assertEqual(summary["later_drain_waits"], 1)
        self.assertEqual(summary["lock_timed_waits"], 0)
        self.assertIsNone(M["arrival_summary"]([]))

    def test_inconsistent_producer_and_locked_counts(self):
        for key, invalid in (("wait_depth", "384"), ("resume_depth", "382"), ("resume_pops", "1")):
            trial, waits = self.fixture()
            waits[0][2][key] = invalid
            with self.assertRaises(ValueError, msg=key):
                M["writer_queue_arrivals"](trial, waits)
        trial, waits = self.fixture()
        trial["shutdown_queue"]["capture_result_sequence"] = "0"
        with self.assertRaises(ValueError):
            M["writer_queue_arrivals"](trial, waits)

    def test_last_allowed_removal_hits_count_limit_before_next_budget_check(self):
        trial, waits = self.fixture()
        first, _, shutdown = trial["drain_batches"]
        prior = [dict(depth_before_pop="1", removed_us=str(i + 200)) for i in range(511)]
        first["removals"] = prior + first["removals"]
        first["exit_reason"] = "limit"
        trial["jobs"] = [{} for _ in range(449)]
        shutdown["removals"].append(dict(removed_us="1120"))
        rows = [r for b in trial["drain_batches"] for r in b["removals"]]
        for i, r in enumerate(rows, 1):
            r.update(pop_number=str(i), record_cost=dict(event_sequence=str(i)))
            if i > 513:
                r["depth_before_pop"] = str(len(rows) - i + 1)
        trial["shutdown_queue"]["capture_result_sequence"] = "899"
        profile = trial["diagnostic_admissions"]
        profile["inserted_us"] = [str(i + 200) for i in range(511)] + profile["inserted_us"] + ["1112"]
        profile["depth_before"] = ["0"] * 511 + profile["depth_before"] + ["385"]
        cursor = dict(waits[0][2], wait_pops="511", relief_pop="513", resume_pops="513")
        row, = M["writer_queue_arrivals"](trial, [(449, 1100, cursor)])
        self.assertTrue(row["first_pop_at_or_after_budget"])
        self.assertEqual((row["first_pop_number"], row["threshold_admission"]["admission_number"]), (512, 895))
        self.assertEqual(row["first_drain_exit"], "limit")

    def test_four_traversals_between_result_and_receipt_on_one_tick(self):
        trial = dict(jobs=[{}], shutdown_queue=dict(capture_result_sequence="5"), sweeps=[],
                     capture_request_profile=dict(requests=[dict(result_sequence=str(i)) for i in (2, 3, 4, 5)]),
                     diagnostic_admissions=dict(inserted_us=["10"] * 6))
        rows = [dict(record_cost=dict(event_sequence=str(i))) for i in range(1, 7)]
        trial["drain_batches"] = [dict(removals=rows)]
        self.assertEqual(M["writer_arrival_sources"](trial, rows),
                         [("page_result", 1)] + [("traversal", None)] * 4 + [("page_receipt", 1)])
        measure = M["interval_progress"](trial, [], 0)
        self.assertEqual(measure(9, 11)["traversal_insertions"], 4)
        self.assertEqual(measure(9, 11)["writer_insertions"], 2)
        self.assertEqual(measure(10, 11)["traversal_insertions"], 0)
        self.assertEqual(measure(9, 10)["traversal_insertions"], 0)
        rows[3]["record_cost"]["event_sequence"] = "2"
        with self.assertRaises(ValueError):
            M["writer_arrival_sources"](trial, rows)

    def test_artifact_and_interleaved_manifest_order(self):
        trial = dict(jobs=[dict(family=M["IMAGE"], id="7"), {}, dict(family=M["BUNDLE"])],
                     shutdown_queue=dict(capture_result_sequence="99"),
                     sweeps=[dict(trigger_read_set_id="7", interleaved_family=M["PAGE"])])
        rows = [dict(record_cost=dict(event_sequence=str(x))) for x in (1, 2, 3, 99, 4, 5, 6, 7)]
        read = M["writer_arrival_sources"]
        self.assertEqual(read(trial, rows), [("image_result", None), ("image_receipt", None),
                         ("page_result", 1), ("traversal", None), ("page_receipt", 1),
                         ("manifest", None), ("bundle_result", None), ("bundle_receipt", None)])
        trial["sweeps"][0]["interleaved_family"] = None
        self.assertEqual(read(trial, rows)[2], ("manifest", None))
        trial["sweeps"][0]["interleaved_family"] = M["BUNDLE"]
        with self.assertRaises(ValueError):
            read(trial, rows)


class WriterProgress(unittest.TestCase):
    limits = dict(writer_wait_us=7, run_wait_us=40)

    @staticmethod
    def fixture():
        pops = [dict(pop_number=str(i), depth_before_pop=str(386 - i), removed_us=str(10 + i))
                for i in range(1, 36)]
        batch = dict(shutdown=False, removals=pops)
        cursor = dict(wait_pops="0", relief_pop="2", resume_pops="35", relief_us="12", resumed_us="50")
        totals = dict(waiting_pages=1, first_pop_us=8, last_relief_to_resume_us=38, run_wait_us=47)
        return [batch], [(0, 5, "due_late"), (7, 13, "image")], [(625, 3, cursor)], 625, totals

    def test_first_pop_and_full_wait_are_tested_against_their_own_limits(self):
        waits = [dict(writer_page=i, first_pop_us=a, wait_to_resume_us=b)
                 for i, a, b in ((1, 7, 8), (8, 8, 8), (9, 6, 7))]
        limits = dict(writer_wait_us=7, run_wait_us=21)
        self.assertEqual(M["writer_overruns"](waits, limits), dict(
            waiting_pages=3, through_first_pop=dict(pages=[8], run_over_limit=False),
            through_resume=dict(pages=[1, 8], run_over_limit=True)))
        both = M["writer_overruns"](waits, dict(writer_wait_us=8, run_wait_us=20))
        self.assertEqual(both["through_resume"], dict(pages=[], run_over_limit=True))
        self.assertEqual(both["through_first_pop"], both["through_resume"])

    def test_boundary_includes_relief_and_excludes_later_batch(self):
        args = self.fixture()
        progress = M["writer_progress"](*args, self.limits)
        row = progress["selected_writer_wait"]
        self.assertEqual(progress["longest_writer_wait"], row)
        self.assertEqual(row["checkpoint_pop"], 33)
        self.assertEqual(row["same_drain_pops"], 34)
        self.assertEqual(progress["writer_progress_totals"], dict(first_pop_us=8, first_to_last_relief_us=1,
            relief_to_checkpoint_or_resume_us=31, after_checkpoint_us=7, waits_reaching_checkpoint=1))
        parts = progress["before_first_pop_us"]
        self.assertEqual((parts["due_late"], parts["image"], parts["unassigned"], sum(parts.values())), (2, 4, 2, 8))
        batches = args[0]
        pops = batches[0]["removals"]
        batches[:] = [dict(shutdown=False, removals=pops[:32]), dict(shutdown=False, removals=pops[32:])]
        brief = M["writer_progress"](*args, self.limits)["selected_writer_wait"]
        self.assertEqual(brief["same_drain_pops"], 31)
        self.assertIsNone(brief["checkpoint_pop"])
        self.assertEqual((brief["relief_to_checkpoint_or_resume_us"], brief["after_checkpoint_us"]), (38, 0))

    def test_tied_ticks_use_locked_ordinal_and_last_crossing(self):
        batches, spans, waits, _, totals = self.fixture()
        ticks = batches[0]["removals"]
        cursor = waits[0][2]
        for item in ticks[2:]:
            item["removed_us"] = "50"
        for count in (32, 33):
            cursor["resume_pops"] = str(count)
            row = M["writer_progress"](batches, spans, waits, 7, totals, self.limits)
            self.assertIsNone(row["selected_writer_wait"])
            self.assertEqual(row["longest_writer_wait"]["checkpoint_pop"], 33 if count == 33 else None)
            self.assertEqual(row["writer_progress_totals"]["after_checkpoint_us"], 0)
        # A refill can produce a second crossing before the same writer returns.
        cursor.update(relief_pop="3", relief_us="50")
        for i, item in enumerate(ticks[2:]):
            item["depth_before_pop"] = str(384 - i)
        totals["last_relief_to_resume_us"] = 0
        again = M["writer_progress"](batches, spans, waits, 625, totals, self.limits)["selected_writer_wait"]
        self.assertEqual((again["first_to_last_relief_us"], again["same_drain_pops"]), (39, 31))
        self.assertIsNone(again["checkpoint_pop"])

    def test_zero_waits_and_bad_ranges(self):
        empty = M["writer_progress"]([], [], [], 1, dict(waiting_pages=0, first_pop_us=0,
                                                       last_relief_to_resume_us=0, run_wait_us=0), self.limits)
        self.assertEqual(empty["writer_overruns"]["waiting_pages"], 0)
        self.assertIsNone(empty["longest_writer_wait"])
        self.assertEqual(sum(empty["writer_progress_totals"].values()), 0)
        for variant in ("depth", "pop", "ordinal", "timestamp", "scope", "totals"):
            args = self.fixture()
            batch = args[0][0]
            pops = batch["removals"]
            if variant == "depth":
                pops[1]["depth_before_pop"] = "383"
            elif variant == "pop":
                args[2][0][2]["resume_pops"] = "36"
            elif variant == "ordinal":
                pops[32]["pop_number"] = "32"
            elif variant == "timestamp":
                pops[32]["removed_us"] = "51"
            elif variant == "scope":
                batch["shutdown"] = True
            else:
                args[-1]["run_wait_us"] = 46
            with self.subTest(variant=variant), self.assertRaises(ValueError):
                M["writer_progress"](*args, self.limits)


class FirstPopLimits(unittest.TestCase):
    @staticmethod
    def example(step="notify_to_wake", source="fill"):
        # The first wait spends two units before a pop and five after.
        # Seven units count against the run cap before the next wait.
        first = dict(wait_crossings="0", wait_pops="0", resumed_us="17", relief_us="12")
        second = dict(wait_crossings="1", wait_pops="1", resumed_us="120", relief_us="115")
        waits = [(4, 10, first), (7, 100, second)]
        post = dict(kind=source, posted_us="92", notify_us="93")
        if source == "writer":
            post.update(wait_crossings="1", posted_us="100", notify_us="100")
        hand = dict(observed_at_wake=True, wake_us="109", first_post=post)
        request = dict(deadline_us="90", notice_handoff=hand, end_wake_us="109")
        claim = dict(current=False, writer_check=dict(wait_crossings="1", raised_us="100", checked_us="123",
                                                      crossings="2", file_ready=False))
        window = dict(after_turn="3", idle_entry_queue=dict(at_us="82", depth="12"),
                      start_us="109", wait_requests=[request], checks=[claim])
        context = dict(idle_after_turn=3, request_number=1, observed_at_wake=True, first_source=source)
        if step == "to_idle_window":
            context = dict(turn_number=3)
        steps = [(10, 12, "poll", "poll", {}), (100, 109, "unassigned", step, context),
                 (109, 110, "poll", "poll", {})]
        rows = [dict(writer_page=i, first_pop_us=pre, wait_to_resume_us=pre + gap + tail,
                     before_first_pop_us=parts, first_to_last_relief_us=gap,
                     relief_to_checkpoint_or_resume_us=tail, after_checkpoint_us=0)
                for i, pre, gap, tail, parts in [(4, 2, 0, 5, {"poll": 2}),
                                                 (7, 10, 5, 5, {"unassigned": 9, "poll": 1})]]
        return dict(idle_windows=[window]), waits, rows, steps

    def read(self, case, page=8, run=10, measure=None):
        trial, waits, rows, steps = case
        limits = dict(writer_wait_us=page, run_wait_us=run)
        progress = M["writer_limit_timeline"](waits, rows, steps, limits)
        return M["first_pop_limits"](trial, waits, progress, limits, measure)

    def test_compare_each_clock_with_individual_microseconds(self):
        case = self.example()
        for cap in range(29):
            out = self.read(case, cap, cap)
            for clock in ("page", "run"):
                expected = []
                for page, prior, pop, relief, stop in ((4, 0, 2, 2, 7), (7, 7, 10, 15, 20)):
                    ticks = [t for t in range(stop) if t + (prior if clock == "run" else 0) >= cap]
                    if ticks:
                        expected.append((page, ticks[0], sum(t < pop for t in ticks),
                                         sum(pop <= t < relief for t in ticks), sum(t >= relief for t in ticks)))
                self.assertEqual([(w["writer_page"], w["excess_from_wait_us"], w["before_pop_excess_us"],
                                   w["pop_to_relief_excess_us"], w["relief_to_resume_excess_us"])
                                  for w in out[clock]], expected)
                for row in out[clock]:
                    self.assertEqual(sum(p["duration_us"] for p in row["first_pop_slices"]), row["before_pop_excess_us"])

    def test_earlier_fill_and_later_stale_check(self):
        def observe(low, high, *, include_states):
            self.assertTrue(include_states)
            return dict(start=low, end=high)
        report = self.read(self.example(), measure=observe)
        for key, low in (("page", 108), ("run", 103)):
            row, = report[key]
            first, second = row["first_pop_slices"]
            self.assertEqual(first["first_pop_progress"], dict(start=low, end=109))
            self.assertEqual(second["first_pop_progress"], dict(start=109, end=110))
            self.assertEqual(first["request_timing"]["notify_from_wait_us"], -7)
            self.assertEqual(first["request_timing"]["first_source"], "fill")
            self.assertEqual(first["request_timing"]["wake_from_wait_us"], 9)
            self.assertEqual(row["writer_check_timing"]["checked_from_wait_us"], 23)
            self.assertFalse(row["writer_check_timing"]["current"])

    def test_entry_and_stop_only_offsets_preserve_negative_and_zero(self):
        case = self.example("to_idle_window")
        row, = self.read(case)["page"]
        phase = row["first_pop_slices"][0]
        self.assertIsNone(phase["first_pop_progress"])
        self.assertEqual(phase["idle_entry_timing"],
                         dict(sample_from_wait_us=-18, start_from_wait_us=9, depth=12))
        case[0]["idle_windows"][0].pop("idle_entry_queue")
        self.assertIsNone(self.read(case)["page"][0]["first_pop_slices"][0]["idle_entry_timing"]["depth"])
        stop = self.read(self.example("end_late_wake"))["run"][0]["first_pop_slices"][0]
        self.assertEqual(stop["request_timing"], dict(deadline_from_wait_us=-10, wake_from_wait_us=9))
        writer = self.read(self.example(source="writer"))["page"][0]["first_pop_slices"][0]
        self.assertEqual(writer["request_timing"]["notify_from_wait_us"], 0)

    def test_file_ready_does_not_revive_a_relieved_writer(self):
        case = self.example()
        claim = case[0]["idle_windows"][0]["checks"][0]
        claim["current"] = True
        claim["writer_check"]["file_ready"] = True
        for crossings, checked, live in (("2", "123", False), ("1", "109", True)):
            claim["writer_check"].update(crossings=crossings, checked_us=checked)
            report = self.read(case)
            for clock in ("page", "run"):
                with self.subTest(crossings=crossings, clock=clock):
                    self.assertIs(report[clock][0]["writer_check_timing"]["current"], live)

    def test_no_inference_from_a_late_or_unrelated_post(self):
        for change in ("observed", "generation", "wake", "post"):
            case = self.example(source="writer")
            hand = case[0]["idle_windows"][0]["wait_requests"][0]["notice_handoff"]
            if change == "observed":
                hand["observed_at_wake"] = False
            elif change == "generation":
                hand["first_post"]["wait_crossings"] = "0"
            elif change == "wake":
                hand["wake_us"] = "108"
            else:
                hand["first_post"]["notify_us"] = "109"
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read(case)

    def test_compare_empty_clocks_and_tails_across_runs(self):
        first = self.read(self.example())
        zero = self.read(self.example(), 20, 27)
        self.assertEqual(zero, dict(page=[], run=[]))
        summary = M["first_pop_summary"]
        self.assertIsNone(summary([]))
        arm = summary([dict(writer_first_pop=x) for x in (first, zero)])
        self.assertEqual((arm["run"]["over_limit_waits"], arm["run"]["waits_over_before_pop"]), (1, 1))
        self.assertEqual(arm["run"]["first_pop_steps_us"], dict(notify_to_wake=6, poll=1))
        self.assertEqual(arm["page"]["first_notify_sources_us"], dict(fill=1))
        self.assertEqual(arm["page"]["relief_to_resume_excess_us"], 5)
        self.assertEqual(summary([dict(writer_first_pop=zero)])["page"]["over_limit_waits"], 0)


class WriterLimitShutdown(unittest.TestCase):
    @staticmethod
    def trial(inserted=15, removed=16, normal=2):
        # Four events are queued at wait entry. The independent traversal
        # enters while the writer waits. Two further arrivals follow resume.
        ticks = [1, 2, 3, 10, inserted, 20, 22]
        pops = [dict(removed_us=str(removed), depth_before_pop=str(4 + (inserted <= removed)))]
        pops.extend(dict(removed_us="23", depth_before_pop=str(7 - i)) for i in range(1, normal))
        joined = dict(pops=str(normal), depth=str(7 - normal), at_us="30")
        t = dict(diagnostic_admissions=dict(inserted_us=list(map(str, ticks))),
                 shutdown_queue=dict(writer_joined=joined),
                 drain_batches=[dict(shutdown=False, removals=pops),
                                dict(shutdown=True, removals=[{} for _ in range(7 - normal)])])
        cursor = dict(wait_pops="0", wait_depth="4", resumed_us="20", resume_pops="1", resume_depth="4")
        return t, [(37, 10, cursor)]

    def read(self, *args, offset=5, limit=2, **kwargs):
        crossing = dict(writer_page=37, wait_offset_us=offset)
        t, waits = self.trial(*args, **kwargs)
        return M["writer_limit_shutdown"](t, waits, crossing, limit)

    def test_tied_arrival_and_strict_sides(self):
        for inserted, expected in ((14, (3, 0, 2)), (15, (2, 1, 2)), (16, (2, 0, 3))):
            row = self.read(inserted)
            self.assertEqual((row["survivors_at_limit"], row["survivors_unordered"],
                              row["survivors_after_limit"]), expected)
            self.assertEqual(row["survivors_after_resume"], 2)
            self.assertEqual(row["normal_pops_after_resume"], 1)
            self.assertEqual(row["first_survivor_minus_resume_us"], -17)
            self.assertEqual(row["first_excess_minus_limit_us"], inserted - 15)
            self.assertEqual(row["limit_to_resume_us"], 5)
        # The wait entry is a locked reading, even when the next push
        # has the same timestamp. The first four admissions already exist.
        self.assertEqual(self.read(10, offset=0)["admissions_at_limit"], dict(minimum=4, maximum=4))
        self.assertIsNone(M["writer_limit_shutdown"]({}, [], None, 0))

    def test_suffix_clipping_and_empty_shutdown(self):
        for normal, split in ((4, (0, 1, 2)), (5, (0, 0, 2)), (6, (0, 0, 1)), (7, (0, 0, 0))):
            row = self.read(normal=normal, limit=7 - normal)
            self.assertEqual((row["survivors_at_limit"], row["survivors_unordered"],
                              row["survivors_after_limit"]), split)
            self.assertIsNone(row["first_excess_minus_limit_us"])
            self.assertEqual(row["survivors_after_resume"], min(7 - normal, 2))
        self.assertIsNone(self.read(normal=7)["first_survivor_minus_resume_us"])
        self.assertEqual(self.read(normal=5)["first_survivor_minus_resume_us"], 0)

    def test_locked_pop_can_resolve_ambiguous_or_unclocked_admissions(self):
        crossing = dict(writer_page=37, wait_offset_us=5)
        for inserted, removed, bounds in ((14, 14, (5, 5)), (15, 16, (4, 5)), (19, 16, (4, 4))):
            t, waits = self.trial(inserted, removed)
            del t["diagnostic_admissions"]
            row = M["writer_limit_shutdown"](t, waits, crossing, 0)
            self.assertEqual(row["admissions_at_limit"], dict(minimum=bounds[0], maximum=bounds[1]))
            self.assertIsNone(row["first_survivor_minus_resume_us"])
            self.assertIsNone(row["first_excess_minus_limit_us"])
        t, waits = self.trial(15, 15)
        pop = t["drain_batches"][0]["removals"][0]
        pop["depth_before_pop"] = "4"
        self.assertEqual(M["writer_limit_shutdown"](t, waits, crossing, 0)["survivors_unordered"], 1)
        t, waits = self.trial(14, 17)
        del t["diagnostic_admissions"]
        t["drain_batches"][0]["removals"][0]["pop_lock"] = dict(lock_acquired_us="14")
        self.assertEqual(M["writer_limit_shutdown"](t, waits, crossing, 0)["survivors_at_limit"], 3)

    def test_impossible_crossing_and_cursors(self):
        for change in ("page", "offset", "pops", "suffix", "clock", "order", "count", "conflict"):
            t, waits = self.trial()
            c = dict(writer_page=37, wait_offset_us=5)
            if change == "page":
                c["writer_page"] = 38
            elif change == "offset":
                c["wait_offset_us"] = 10
            elif change == "pops":
                waits[0][2]["resume_pops"] = "3"
            elif change == "suffix":
                t["drain_batches"][-1]["removals"].pop()
            elif change == "clock":
                t["shutdown_queue"]["writer_joined"]["at_us"] = "19"
            elif change == "order":
                t["diagnostic_admissions"]["inserted_us"][0] = "3"
            elif change == "count":
                t["diagnostic_admissions"]["inserted_us"].pop()
            else:
                t["diagnostic_admissions"]["inserted_us"][4] = "13"
                t["drain_batches"][0]["removals"][0]["depth_before_pop"] = "4"
            with self.subTest(change=change), self.assertRaises(ValueError):
                M["writer_limit_shutdown"](t, waits, c, 2)

    def test_groups_keep_nonbreaches_and_missing_clocks_distinct(self):
        plain = dict(slot=1, exceeded=[], writer_limit_shutdown=None)
        self.assertIsNone(M["writer_limit_summary"]([plain])["survivor_totals"])
        both = dict(slot=4, exceeded=["run_wait_us", "shutdown_pops"], writer_limit_shutdown=self.read())
        timed = self.read(normal=7)
        only = dict(slot=6, exceeded=["run_wait_us"], writer_limit_shutdown=timed)
        shutdown = dict(slot=8, exceeded=["shutdown_pops"], writer_limit_shutdown=None)
        t, waits = self.trial()
        del t["diagnostic_admissions"]
        legacy = M["writer_limit_shutdown"](t, waits, dict(writer_page=37, wait_offset_us=5), 6)
        group = M["writer_limit_summary"]([plain, both, only, shutdown,
                                           dict(slot=9, exceeded=["run_wait_us"], writer_limit_shutdown=legacy)])
        self.assertEqual(group["writer_limit_groups"], dict(neither=[1], wait_only=[6, 9], shutdown_only=[8], both=[4]))
        self.assertEqual(group["unclocked_crossing_slots"], [9])
        self.assertEqual(group["survivor_totals"], dict(survivors_at_limit=4, survivors_unordered=2,
                                                        survivors_after_limit=4, survivors_after_resume=4))
        self.assertIsNone(M["writer_limit_summary"]([])["survivor_totals"])


class WriterLimits(unittest.TestCase):
    def test_two_limits_across_noncontiguous_waits(self):
        # Time between waits is never charged. Crossings at a boundary
        # belong to the following positive interval, even on another page.
        waits = [(1, 10, dict(resumed_us="18", wait_pops="0")), (2, 20, dict(resumed_us="20", wait_pops="1")),
                 (4, 80, dict(resumed_us="92", wait_pops="2"))]
        steps = [(8, 13, "live", "live", {}), (13, 15, "ti", "ti", {}),
                 (77, 81, "events", "through_unlock", dict(pop_number=2)),
                 (81, 89, "unassigned", "poll_to_turn", dict(turn_number=4, turn_kind="extra"))]
        rows = [dict(writer_page=page, first_pop_us=sum(parts.values()), before_first_pop_us=parts,
                     wait_to_resume_us=sum(parts.values()) + x + y + z, first_to_last_relief_us=x,
                     relief_to_checkpoint_or_resume_us=y, after_checkpoint_us=z)
                for page, parts, x, y, z in [(1, dict(live=3, ti=2), 1, 1, 1), (2, {}, 0, 0, 0),
                                             (4, dict(events=1, unassigned=8), 0, 3, 0)]]
        for cap in range(22):
            for limit in (0, 1, 3, 5, 6, 7, 8, 9, 12):
                result = M["writer_limit_timeline"](waits, rows, steps, dict(writer_wait_us=limit, run_wait_us=cap))
                timeline = result["writer_wait_timeline"]
                self.assertEqual([r["run_wait_before_us"] for r in timeline], [0, 8, 8])
                self.assertEqual(timeline[1]["wait_slices"], [])
                crossing = None
                for r, expected in zip(timeline, ([3, 2, 1, 1, 1], [], [1, 8, 3]), strict=True):
                    self.assertEqual([s["duration_us"] for s in r["wait_slices"]], expected)
                    over = None
                    for i, s in enumerate(r["wait_slices"], 1):
                        offset = sum(expected[:i-1])
                        self.assertEqual(s["wait_offset_us"], offset)
                        ticks = range(offset, offset + expected[i-1])
                        self.assertEqual(s["page_excess_us"], sum(t >= limit for t in ticks))
                        self.assertEqual(s["run_excess_us"], sum(t + r["run_wait_before_us"] >= cap for t in ticks))
                        if limit in ticks:
                            over = i
                        if cap - r["run_wait_before_us"] in ticks:
                            crossing = dict(writer_page=r["writer_page"], slice_number=i,
                                            wait_offset_us=cap - r["run_wait_before_us"])
                    self.assertEqual(r["page_crossing_slice"], over)
                self.assertEqual(result["run_wait_crossing"], crossing)

    def test_incomplete_or_overlapping_schedule(self):
        batches, spans, waits, page, totals = WriterProgress.fixture()
        steps = [(0, 5, "due_late", "timeout_wait", {}), (5, 7, "unassigned", "idle_control", {}),
                 (7, 13, "image", "image", {})]

        def replay(timeline):
            return M["writer_progress"](batches, spans, waits, page, totals, WriterProgress.limits, steps=timeline)

        self.assertEqual(replay(steps)["run_wait_crossing"], dict(writer_page=625, wait_offset_us=40, slice_number=6))
        for middle in ([], [(4, 7, "unassigned", "idle_control", {})], [(5, 7, "image", "image", {})],
                       [(5, 7, "unassigned", None, {})]):
            with self.assertRaises(ValueError):
                replay(steps[:1] + middle + steps[2:])

    def test_short_request_between_poll_and_admission(self):
        window = dict(after_turn="1", start_us="15", return_us="20", deadline_ms=None, wait_requests=[])
        turn = dict(begin_us="12", end_us="14", decisions=[dict(selected=None, at_us="13")])
        trial = dict(idle_windows=[window], analysis_turns=[turn], drain_batches=[])
        actions = [("writer_start", 1, 2), ("poll", 2, 3), ("short_request", 4, 8),
                   ("admit", 9, 11), ("poll", 20, 21)]
        waits = [(5, 3, dict(wait_pops="7"))]
        steps = M["writer_schedule"](trial, actions, waits)
        self.assertIn((4, 8, "short_request", "short_request", dict(turn_number=1, turn_kind="ordinary")), steps)
        self.assertEqual(sum(b - a for a, b, *_ in steps), 19)
        with self.assertRaises(ValueError):
            M["writer_schedule"](trial, actions[:3] + actions[4:], waits)

    def test_extra_poll_without_measurable_duration(self):
        actions = [("writer_start", 1, 2), ("poll", 2, 3), ("poll", 15, 15), ("poll", 260, 261)]
        window = dict(after_turn="1", start_us="10", return_us="260", deadline_ms="200", wait_requests=[])
        turns = [dict(begin_us=str(t), end_us=str(t + 3), decisions=[dict(selected=None, at_us=str(t + 2))])
                 for t in (5, 254)]
        trial = dict(idle_windows=[window], analysis_turns=turns, drain_batches=[])
        waits = [(5, 100, dict(wait_pops="7"))]
        steps = M["writer_schedule"](trial, actions, waits)
        self.assertIn((15, 254, "unassigned", "poll_to_turn", dict(turn_number=2, turn_kind="extra")), steps)
        self.assertIn((10, 15, "unassigned", "idle_control", dict(idle_after_turn=1, idle_part="before_extra")), steps)
        self.assertIn((257, 260, "unassigned", "idle_control", dict(idle_after_turn=1, idle_part="after_extra")), steps)
        with self.assertRaisesRegex(ValueError, "missing final poll"):
            M["writer_schedule"](trial, actions[:-1], waits)
        turns[1]["begin_us"] = "14"
        with self.assertRaises(ValueError):
            M["writer_schedule"](trial, actions, waits)

    def test_notification_before_and_after_wake(self):
        post = dict(kind="fill", posted_us="12", notify_us="14")
        hand = dict(wake_us="22", observed_at_wake=True, first_post=post)
        request = dict(entry_us="10", deadline_us="16", return_us="30", notice_handoff=hand, reason="notice")
        self.assertEqual(list(M["writer_condition"](request)), [
            (12, "before_post", "notice_before"), (14, "post_to_notify", "notice_before"),
            (16, "notify_to_wake", "notice_before"), (22, "notify_to_wake", "notice_late"),
            (30, "notice_relock", "notice_late")])
        hand["observed_at_wake"] = False
        post.update(posted_us="24", notify_us="26")
        self.assertEqual(list(M["writer_condition"](request)), [
            (16, "timeout_wait", "notice_before"), (22, "timeout_wait", "notice_late"),
            (30, "notice_relock", "notice_late")])
        del request["notice_handoff"]
        self.assertEqual(list(M["writer_condition"](request)), [
            (16, "notice_before", "notice_before"), (30, "notice_late", "notice_late")])

    def test_record_cost_boundaries_use_execution_order(self):
        cost = dict(record_stage_ends_us={"return": "21", "prepare": "19"},
                    prepare_ends_us=dict(watch_write="19", display_policy="18", classification="17",
                                         observation="12", identity="11"),
                    classification_ends_us=dict(event_category="14", maliciousness="16", category_lookup="13"))
        steps = list(M["record_steps"](dict(record_cost=cost)))
        self.assertEqual(steps[2:6], [(13, "record_category_lookup"), (14, "record_event_category"),
                                      (16, "record_maliciousness"), (17, "record_assessment_policy")])
        self.assertEqual(steps[-1], (21, "record_return"))
        del cost["classification_ends_us"]
        self.assertIn((17, "record_classification"), M["record_steps"](dict(record_cost=cost)))


def capture_fixture(depth=384):
    pages = []
    for i in range(1024):
        read = i if i < depth else 405 + 10 * (i - depth)
        pages.append(dict(read_source="ReadProcessMemory", read_start_us=str(read),
                          queued_us=str(read + (1 if i < depth else 2)),
                          dispatched_us=str(403 + 10 * i), close_end_us=str(404 + 10 * i)))
    status = dict(persistence_queue_peak=str(depth), capture_backpressure_waits="3",
                  capture_backpressure_us="100", capture_backpressure_relieved="2",
                  capture_backpressure_timeouts="1")
    return pages, status


class CaptureTiming(unittest.TestCase):
    def test_half_depth_uses_the_right_predecessor_and_keeps_ties(self):
        pages, status = capture_fixture(192)
        for i, prior in ((192, None), (193, 1), (384, 192), (1024, 832)):
            timing = M["capture_timing"](pages, status, 400, i, depth=192)
            self.assertEqual(timing["after_dispatch_distribution"]["samples"], 832)
            selected = timing["selected_capture"]
            self.assertEqual(selected and selected["prior_writer_page"], prior)
        with self.assertRaises(ValueError):
            M["capture_timing"](pages, status, 400, 193)
        with self.assertRaises(ValueError):
            M["capture_timing"](pages, dict(status, persistence_queue_peak="256"), 400, 257, depth=256)
        pages[192]["read_start_us"] = "400"
        self.assertEqual(M["capture_timing"](pages, status, 400, 193, depth=192)[
            "selected_capture"]["read_minus_dispatch_us"], -3)
        pages[192]["read_start_us"] = "399"
        with self.assertRaises(ValueError):
            M["capture_timing"](pages, status, 400, 193, depth=192)

    def test_preload_and_acquisition_are_separate(self):
        pages, status = capture_fixture()
        result = M["capture_timing"](pages, status, 400, 385)
        self.assertEqual(result["capture_wait_outcomes"], dict(below_limit=2, timed_out=1))
        self.assertEqual(result["capture_totals"], dict(capture_backpressure_waits=3, capture_backpressure_us=100,
            initial_queue_to_writer_us=16, writer_to_last_queued_us=6397, writer_to_last_close_us=10234,
            capture_read_to_queue_us=1280, capture_gap_us=5117, before_dispatch_us=3837, after_dispatch_us=1280,
            room_at_start_gaps=0, room_at_start_us=0))
        self.assertIsNone(result["longest_with_room"])
        self.assertEqual(result["after_dispatch_distribution"]["samples"], 640)
        self.assertEqual(result["selected_capture"], result["longest_after_dispatch"])
        self.assertEqual(result["selected_capture"], dict(capture_page=385, prior_writer_page=1,
            capture_gap_us=5, before_dispatch_us=3, after_dispatch_us=2, read_minus_dispatch_us=2))
        del status["capture_backpressure_relieved"], status["capture_backpressure_timeouts"]
        old = M["capture_timing"](pages, status, 400, 384)
        self.assertIsNone(old["capture_wait_outcomes"])
        self.assertIsNone(old["selected_capture"])
        self.assertEqual(old["capture_totals"], result["capture_totals"])

    def test_predecessor_dispatch_can_precede_or_follow_gap(self):
        for tick, before, after in ((406, 0, 8), (407, 0, 8), (415, 8, 0), (417, 8, 0)):
            pages, status = capture_fixture()
            pages[1].update(dispatched_us=str(tick), close_end_us=str(tick + 1))
            capture = M["capture_timing"](pages, status, 400, 386)
            row = capture["selected_capture"]
            self.assertEqual(capture["capture_totals"]["room_at_start_gaps"], int(tick < 407))
            self.assertEqual(capture["capture_totals"]["room_at_start_us"], 8 if tick < 407 else 0)
            self.assertEqual(capture["longest_with_room"], row if tick < 407 else None)
            self.assertEqual((row["before_dispatch_us"], row["after_dispatch_us"], row["read_minus_dispatch_us"]),
                             (before, after, 415 - tick))

    def test_reject_inconsistent_capture_population(self):
        for key, value in (("capture_backpressure_waits", "4"), ("capture_backpressure_relieved", None),
                           ("capture_backpressure_relieved", 2), ("capture_backpressure_timeouts", "0"),
                           ("capture_backpressure_us", "01"), ("persistence_queue_peak", "388")):
            pages, status = capture_fixture()
            if value is None:
                del status[key]
            else:
                status[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                M["capture_timing"](pages, status, 400, None)
        pages, status = capture_fixture()
        status.update(capture_backpressure_waits="643", capture_backpressure_relieved="642")
        with self.assertRaises(ValueError):
            M["capture_timing"](pages, status, 400, None)
        for idx, field, value in ((0, "dispatched_us", "399"), (383, "queued_us", "401"),
                                  (384, "read_start_us", "399"), (385, "queued_us", "411"),
                                  (600, "read_source", "retained"), (1023, "close_end_us", "6796")):
            pages, status = capture_fixture()
            pages[idx][field] = value
            with self.subTest(idx=idx, field=field), self.assertRaises(ValueError):
                M["capture_timing"](pages, status, 400, None)


def image_trial():
    def action(task, start, end):
        return dict(task=task, begin_us=str(start), end_us=str(end), after_drains="0")

    def preparation(wave, start):
        def delivery(offset):
            return dict(ticket=str(wave + 1), episode=str(wave + 6), queued_us=str(start + offset),
                        started_us=str(start + offset + 1), finished_us=str(start + offset + 2),
                        ready_us=str(start + offset + 2), taken_us=str(start + offset + 3))

        return dict(wave=str(wave), metadata=delivery(1), content=delivery(7))

    pages = [dict(writer_return_us=str(tick)) for tick in (30, 42, 93, 130) for _ in range(128)]
    pages.extend(dict(writer_return_us="150") for _ in range(512))
    images = [dict(family="image_reads", first_read_start_us=str(t)) for t in (15, 60, 88, 121)]
    calls = [action("bundle", 17, 19), action("writer_start", 20, 21),
             action("admit", 32, 34), action("poll", 42, 44), action("image", 58, 63), action("bundle", 63, 68),
             action("admit", 70, 72), action("image", 86, 90), action("bundle", 90, 98),
             action("admit", 100, 102), action("image", 120, 124), action("bundle", 124, 127)]
    wait = dict(reason="end", wake="timeout", entry_us="44", deadline_us="49", end_wake_us="51", return_us="55")
    waves = [preparation(i, start) for i, start in enumerate((0, 32, 70, 100))]
    return dict(jobs=pages + images, consumer_activities=calls, preparation_waves=waves,
                metadata_preparation={}, content_preparation={},
                idle_windows=[dict(wait_requests=[wait])], drain_batches=[])


def dispatch_trial():
    trial = image_trial()
    for kind in ("metadata", "content"):
        # One microsecond per wave. The initial request wins the tie.
        longest = dict(ticket="1", episode="6", queue_to_release_us="0", release_to_pick_us="1",
                       pick_to_start_us="0", waiters="0", sole_request=True, signalled=True)
        record = dict(schema="kn.preparation_dispatch.v1", clock_domain="collector_steady_us",
                      samples="4", invalid="0", sole_requests="4", signalled="4", with_waiters="3",
                      queue_to_release_us="0", release_to_pick_us="4", pick_to_start_us="0", longest=longest)
        trial[kind + "_preparation"] = dict(worker_dispatch=record, workers="2", running="0",
            normal=dict(attempts="4"), shutdown=dict(attempts="0"), admitted="4", queued="0",
            cancelled_queued="0", worker_signals=dict(after_submit="4"))
    return trial


class PreparationDispatch(unittest.TestCase):
    def test_absent_tied_and_scheduled(self):
        old = M["image_timings"](image_trial())
        self.assertIsNone(old["preparation_dispatch"])
        trial = dispatch_trial()
        timed = M["image_timings"](trial)
        self.assertEqual(timed["preparation_dispatch"]["metadata"]["longest_wave"], 0)
        self.assertEqual(timed["scheduled_reads"], old["scheduled_reads"])
        totals = M["image_totals"]([timed])["preparation_stages_us"]
        self.assertEqual(totals, {k + "_" + part + "_us": value for k in ("metadata", "content")
                                 for part, value in (("queue", 3), ("worker", 3),
                                                     ("publish", 0), ("ready_to_take", 3))})
        trial["preparation_waves"][2]["content"]["started_us"] = "79"
        dispatch = trial["content_preparation"]["worker_dispatch"]
        dispatch.update(release_to_pick_us="5")
        dispatch["longest"].update(ticket="3", episode="8", release_to_pick_us="2", waiters="2")
        timing = M["image_timings"](trial)
        self.assertEqual(timing["preparation_dispatch"]["content"]["longest_wave"], 2)
        stages = timing["scheduled_reads"][1]["preparation_stages_us"]
        self.assertEqual((stages["content_queue_us"], stages["content_worker_us"]), (2, 0))

    def test_contradictory_dispatch_refused(self):
        for scope, changes in (
                ("pool", dict(admitted="5")), ("pool", dict(worker_signals=dict(after_submit="3"))),
                ("record", dict(samples="04")), ("record", dict(invalid="1")),
                ("record", dict(sole_requests="3")), ("record", dict(with_waiters="4")),
                ("record", dict(clock_domain="ms")), ("record", dict(extra=0)),
                ("record", dict(release_to_pick_us="3")), ("record", dict(longest=None)),
                ("record", dict(queue_to_release_us=str(2**64))),
                ("row", dict(waiters="3")), ("row", dict(signalled=1)), ("row", dict(sole_request=False)),
                ("row", dict(episode="7")), ("row", dict(ticket="2", episode="7")),
                ("row", dict(release_to_pick_us="2")), ("row", dict(pick_to_start_us="1")),
                ("wave", dict(started_us="71")), ("wave", dict(finished_us="68"))):
            trial = dispatch_trial()
            pool = trial["metadata_preparation"]
            record = pool["worker_dispatch"]
            targets = dict(pool=pool, record=record, row=record["longest"],
                           wave=trial["preparation_waves"][2]["metadata"])
            targets[scope].update(changes)
            with self.subTest(scope=scope, changes=changes), self.assertRaises(ValueError):
                M["image_timings"](trial)
        trial = dispatch_trial()
        del trial["content_preparation"]["worker_dispatch"]
        with self.assertRaises(ValueError):
            M["image_timings"](trial)


class ImageTiming(unittest.TestCase):
    def test_page_before_inside_and_touching_previous_call(self):
        trial = image_trial()
        timing = M["image_timings"](trial)
        first, second, third = timing["scheduled_reads"]
        self.assertEqual([r["writer_page"] for r in timing["scheduled_reads"]], [128, 256, 384])
        self.assertEqual(first["writer_offsets_us"], dict(page=10, prior_begin=-3, prior_return=-1,
                                                         admit=12, first_read=40))
        self.assertEqual(first["prior_call_us"], 2)
        self.assertEqual(first["admission_intervals_us"]["prior_bundle_us"], 0)
        self.assertEqual(list(second["admission_intervals_us"].values()), [26, 2, 1, 3, 3, 2, 9])
        self.assertEqual((second["before_prior_call_us"], second["in_prior_call_us"]), (21, 5))
        parts = second["prior_consumer_us"]
        self.assertEqual({k: v for k, v in parts.items() if v}, dict(poll=2, end_before=5, end_late_wake=2,
                         end_relock=4, image=5, bundle=5, unassigned=3))
        self.assertEqual((third["prior_call_us"], third["before_prior_call_us"], third["in_prior_call_us"]), (8, 0, 5))
        self.assertEqual(timing["image_occupancy_us"],
                         dict(single_us=68, double_us=18, triple_us=0, union_us=86, repeated_us=18))
        trial["jobs"][383]["writer_return_us"] = "98"
        touching = M["image_timings"](trial)["scheduled_reads"][-1]
        self.assertEqual((touching["in_prior_call_us"], sum(touching["prior_consumer_us"].values())), (0, 0))

    def test_occupancy_and_milestones(self):
        occupancy = M["image_occupancy"]
        self.assertEqual(occupancy([(2, 4), (4, 8), (6, 6)]),
                         dict(single_us=6, double_us=0, triple_us=0, union_us=6, repeated_us=0))
        self.assertEqual(occupancy([(2, 9), (3, 7), (5, 11)]),
                         dict(single_us=3, double_us=4, triple_us=2, union_us=9, repeated_us=8))
        with self.assertRaises(ValueError):
            occupancy([(5, 3)])
        for change in ("overlap", "missing", "reversed", "wake", "wave"):
            trial = image_trial()
            if change == "overlap":
                trial["consumer_activities"][3]["end_us"] = "45"
            elif change == "missing":
                trial["consumer_activities"].pop()
            elif change == "reversed":
                trial["preparation_waves"][2]["content"]["queued_us"] = "71"
            elif change == "wake":
                trial["idle_windows"][0]["wait_requests"][0]["end_wake_us"] = "56"
            else:
                trial["preparation_waves"][2]["wave"] = "1"
            with self.subTest(change=change), self.assertRaises(ValueError):
                M["image_timings"](trial)

    def test_signed_differences_and_missing_leg(self):
        def sample(pair, side, page):
            trial = image_trial()
            trial["jobs"][383]["writer_return_us"] = str(page)
            return dict(pair=pair, side=side, outcome="observed", image_timing=M["image_timings"](trial))

        slots = [sample(1, "baseline", 94), sample(1, "candidate", 91),
                 sample(2, "candidate", 98), sample(2, "baseline", 93)]
        registered = [dict(pair=1, first="baseline"), dict(pair=2, first="candidate")]
        full = M["compare_images"](slots, registered)
        self.assertEqual([r["candidate_minus_baseline"]["page_to_read_us"] for r in full["image_pairs"]], [3, -5])
        self.assertEqual(full["by_first"]["candidate"]["image_deltas"]["page_after_start_us"]["total"], 5)
        self.assertEqual(full["overall"]["image_deltas"]["read_after_start_us"]["total"], 0)
        slots[0] = dict(pair=1, side="baseline", outcome="unreadable")
        with self.assertRaises(ValueError):
            M["compare_images"](slots, registered)
        partial = M["compare_images"](slots, registered[1:])
        self.assertEqual(partial["image_pairs"], full["image_pairs"][1:])
        self.assertEqual(partial["by_first"]["baseline"], dict(pairs=0, image_deltas={}))
        self.assertEqual(partial["planned_pairs"], 2)


class DiagnosticBudgets(unittest.TestCase):
    def batch(self, **changes):
        hand = dict(unlocked_us="1120", pop_return_us="1130", entry_check_us="1160")
        last = dict(pop_number="1", pop_check_us="900", removed_us="1050", pop_handoff=hand,
                    record_cost=dict(record_thread_cpu=dict(start_us="1140")),
                    record_begin_us="1170", record_end_us="1200")
        batch = dict(drain_start_us="100", prepared_us="200", first_check_us="900", budget_ms="1",
                     exit_check_us="1210", drain_end_us="1240", shutdown=False, exit_reason="budget",
                     removals=[last])
        batch.update(changes)
        return batch

    def trial(self):
        events = dict(decisions=[dict(selected="pipeline_events")])
        other = dict(decisions=[dict(selected=None)])
        final = dict(shutdown=True, removals=[dict(removed_us="4000"), dict(removed_us="4010")])
        return dict(drain_summary=dict(schema="kn.diagnostic_drain.v3"),
                    idle_windows=[dict(after_turn="1", deadline_ms="11"), dict(after_turn="3", deadline_ms="15")],
                    analysis_turns=[events, other, other, events],
                    drain_batches=[self.batch(), dict(shutdown=False, budget_ms="1", exit_reason="empty", removals=[]),
                                   final],
                    diagnostic_admissions=dict(inserted_us=["70", "1100", "1101"]),
                    shutdown_queue=dict(writer_joined=dict(pops="1")))

    def test_last_successful_decision_and_first_denial(self):
        batch = self.batch()
        for due, phase in ((1000, "to_removal"), (1050, "boundary"), (1100, "through_unlock"),
                           (1124, "pop_policy"), (1135, "to_cpu_query"), (1150, "cpu_query_to_check"),
                           (1165, "entry_policy"), (1180, "record"), (1205, "to_exit_check"), (1210, "boundary")):
            with self.subTest(due=due):
                e = M["budget_expiry"](batch, due, {1: 16})
                self.assertEqual(e["expiry_phase"], phase)
                self.assertEqual(e["budget_overrun_us"], 1210 - due)
                self.assertEqual(sum(e["overrun_parts_us"].values()), 1210 - due)
                self.assertEqual(e["unlocked_overrun_min_us"], min(max(0, 1120 - due), 16))
        self.assertEqual(M["budget_expiry"](batch, 1100, {1: 60})["unlocked_overrun_min_us"], 20)
        self.assertEqual(M["budget_expiry"](batch, 1100, {})["unlocked_overrun_min_us"], 0)
        del batch["removals"][0]["pop_handoff"]
        e = M["budget_expiry"](batch, 1100, None)
        self.assertIsNone(e["unlocked_overrun_min_us"])
        self.assertEqual(e["expiry_phase"], "before_record")
        self.assertEqual(e["overrun_parts_us"], dict(to_removal=0, before_record=70, record=30, to_exit_check=10))

    def test_attempt_partition_and_full_elapsed_time(self):
        batch = self.batch()
        batch["removals"][0]["pop_lock"] = dict(lock_request_us="925", lock_acquired_us="1000")
        for due, phase in ((910, "check_to_lock"), (925, "boundary"), (994, "lock_acquisition"),
                           (1000, "boundary"), (1049, "acquired_to_removal"), (1050, "boundary"),
                           (1150, "cpu_query_to_check")):
            result = M["budget_expiry"](batch, due, None)
            self.assertEqual(result["expiry_phase"], phase)
            self.assertNotIn("to_removal", result["overrun_parts_us"])
            self.assertEqual(sum(result["overrun_parts_us"].values()), 1210 - due)
            for key, a, b in (("check_to_lock", 900, 925), ("lock_acquisition", 925, 1000),
                              ("acquired_to_removal", 1000, 1050)):
                self.assertEqual(result["last_pop_lock"][key], dict(duration_us=b-a, end_from_expiry_us=b-due))
                self.assertEqual(result["overrun_parts_us"][key], max(0, b - max(a, due)))

    def test_peak_per_phase_including_shutdown(self):
        def row(n, a, b):
            return dict(pop_number=str(n), pop_check_us="1", removed_us="10",
                        pop_lock=dict(lock_request_us=str(a), lock_acquired_us=str(b)))

        data = dict(drain_batches=[dict(removals=[row(1, 4, 8), row(2, 4, 8)], shutdown=False),
                                   dict(removals=[row(3, 1, 6), row(4, 2, 3)], shutdown=True)])
        out = M["pop_lock_peaks"](data, None)
        self.assertEqual(out["check_to_lock"], dict(drain_number=1, pop_number=1, shutdown=False, duration_us=3))
        self.assertEqual(out["lock_acquisition"], dict(drain_number=2, pop_number=3, shutdown=True, duration_us=5))
        self.assertEqual(out["acquired_to_removal"], dict(drain_number=2, pop_number=4, shutdown=True, duration_us=7))

    def test_expiry_before_first_removal(self):
        batch = self.batch(prepared_us="1140", first_check_us="1210", removals=[])
        for due, phase in ((1100, "preparation"), (1140, "boundary"), (1150, "to_first_check")):
            e = M["budget_expiry"](batch, due, None)
            self.assertIsNone(e["last_pop_number"])
            self.assertEqual(e["expiry_phase"], phase)
            self.assertEqual(e["overrun_parts_us"], dict(preparation=max(0, 1140 - due),
                                                       to_first_check=1210 - max(1140, due)))

    def test_actual_removal_and_tied_admissions(self):
        for removed, depth, tied in ((1050, 0, 0), (1100, 1, 1), (1104, 1, 0)):
            data = self.trial()
            data["drain_batches"][0]["removals"][0]["removed_us"] = str(removed)
            rows = M["diagnostic_budgets"](data, 1, None, None)
            self.assertEqual([(r["turn_number"], r["drain_kind"]) for r in rows], [(1, "ordinary"), (4, "extra")])
            self.assertIsNone(rows[-1]["budget_expiry"])
            self.assertEqual(rows[0]["budget_expiry"]["queue_at_expiry"], dict(
                depth_before_tick=depth, insertions_on_tick=1, removals_on_tick=tied, survivors_before=0,
                survivors_on=1, survivors_after=1, first_excess_offset_us=1))
        del data["diagnostic_admissions"]
        data["drain_batches"][0].update(exit_reason="limit", removals=[{} for _ in range(512)])
        self.assertIsNone(M["diagnostic_budgets"](data, 2, None, None)[0]["budget_expiry"])

    def test_untimed_empty_and_pooled_slots(self):
        measured = self.trial()
        timed = M["diagnostic_budgets"](measured, 0, None, None)
        self.assertEqual(timed[0]["budget_expiry"]["queue_at_expiry"]["first_excess_offset_us"], 0)
        del measured["diagnostic_admissions"]
        missing = M["diagnostic_budgets"](measured, 2, None, None)
        self.assertIsNone(missing[0]["budget_expiry"]["queue_at_expiry"])
        measured["drain_summary"]["schema"] = "kn.diagnostic_drain.v2"
        self.assertIsNone(M["diagnostic_budgets"](measured, 2, None, None))
        summary = M["budget_summary"]([dict(slot=i, diagnostic_budgets=rows)
                                       for i, rows in enumerate((timed, missing, None), 1)])
        self.assertEqual(summary["unmeasured_budget_slots"], [3])
        self.assertEqual(summary["ordinary"]["depth_before_tick"]["samples"], 1)
        self.assertEqual(summary["ordinary"]["budget_overrun_us"]["total"], 220)
        self.assertEqual(summary["ordinary"]["expiry_phases"], dict(through_unlock=2))
        self.assertEqual(summary["extra"]["drains"], 2)
        self.assertEqual(summary["extra"]["budget_exits"], 0)
        self.assertIsNone(summary["extra"]["budget_overrun_us"]["p99"])

    def test_malformed_expiry_evidence(self):
        for batch in (self.batch(first_check_us="1100", removals=[]), self.batch(exit_check_us="1090"),
                      self.batch(exit_check_us="1199"), self.batch(drain_end_us="1200")):
            with self.assertRaises(ValueError):
                M["budget_expiry"](batch, 1100, None)
        with self.assertRaises(ValueError):
            M["budget_expiry"](self.batch(), 900, None)
        for key in ("analysis_turns", "drain_batches"):
            data = self.trial()
            data[key].pop()
            with self.assertRaises(ValueError):
                M["diagnostic_budgets"](data, 1, None, None)


class DiagnosticResidence(unittest.TestCase):
    @staticmethod
    def sample():
        def batch(*times, shutdown=False):
            return dict(shutdown=shutdown, removals=[dict(pop_number=str(i), removed_us=str(t)) for i, t in times])

        notice = dict(reason="notice", entry_us="2", deadline_us="4", return_us="6", wake="fill",
                      notice_handoff=dict(wake_us="5"))
        end = dict(reason="end", entry_us="6", deadline_us="9", return_us="10", end_wake_us="9", wake="timeout")
        skipped = dict(reason="notice", wake="expired")
        legacy = dict(reason="due", entry_us="12", deadline_us="14", return_us="14", wake="timeout")
        turns = [dict(decisions=[dict(selected=kind)]) for kind in
                 ("pipeline_events", "pipeline_events", "pipeline_events", "live_events")]
        return dict(diagnostic_admissions=dict(inserted_us="1 2 4 5 8 11 16 16".split()),
                    idle_windows=[dict(after_turn="1", deadline_ms="10", wait_requests=[notice, end]),
                                  dict(after_turn="3", deadline_ms="16", wait_requests=[skipped, legacy])],
                    analysis_turns=turns, drain_batches=[batch((1, 2)), batch((2, 6), (3, 6)),
                                                         batch((4, 11), (5, 11)),
                                                         batch((6, 15), (7, 16), (8, 16), shutdown=True)])

    def test_fifo_oracle_includes_final_drain_and_overlapping_events(self):
        rows = M["diagnostic_rows"](self.sample(), 4)
        self.assertEqual([r["diagnostic_age_us"] for r in rows], [1, 4, 2, 6, 3, 4, 0, 0])
        result = M["residence_summary"](rows)
        self.assertEqual([result[k]["diagnostic_age_us"]["samples"] for k in ("ordinary", "extra", "shutdown")],
                         [3, 2, 3])
        all_events = result["all_events"]
        self.assertEqual(all_events["diagnostic_wait_parts_us"],
                         dict(until_deadline=6, late_wake=2, relock=5, unknown_wake=2, outside=5))
        self.assertEqual(all_events["diagnostic_age_us"],
                         dict(samples=8, total=20, maximum=6, p50=2, p95=6, p99=6))
        self.assertEqual(all_events["oldest_diagnostic"]["admission_number"], 4)
        waits = all_events["oldest_diagnostic"]["diagnostic_waits"]
        self.assertEqual([(w["after_turn"], w["wait_request"], w["reason"]) for w in waits],
                         [(1, 1, "notice"), (1, 2, "end")])
        self.assertEqual([sum(w["diagnostic_wait_parts_us"].values()) for w in waits], [1, 4])
        self.assertEqual(waits[0]["diagnostic_wait_parts_us"]["relock"], 1)
        self.assertEqual(result["shutdown"]["oldest_diagnostic"]["diagnostic_waits"][0]["wait_request"], 2)
        # The arms can have different per-run populations. Pool events directly.
        combined = M["residence_summary"](rows + [rows[-1]] * 9)
        self.assertEqual(combined["all_events"]["diagnostic_age_us"]["p50"], 0)
        self.assertEqual(combined["all_events"]["oldest_diagnostic"]["slot"], 4)

    def test_zero_empty_and_unknown_are_distinct(self):
        trial = self.sample()
        rows = M["diagnostic_rows"](trial, 4)
        summary = M["residence_summary"](rows[-2:])
        self.assertEqual(summary["shutdown"]["diagnostic_age_us"]["maximum"], 0)
        self.assertEqual(summary["shutdown"]["oldest_diagnostic"]["admission_number"], 7)
        self.assertIsNone(summary["extra"]["diagnostic_age_us"]["maximum"])
        self.assertIsNone(summary["extra"]["oldest_diagnostic"])
        del trial["diagnostic_admissions"]
        self.assertIsNone(M["residence_summary"](M["diagnostic_rows"](trial, 4)))

    def test_publication_during_relock_keeps_the_earlier_wake(self):
        trial = self.sample()
        first = trial["idle_windows"][0]["wait_requests"][0]
        first["notice_handoff"].update(observed_at_wake=False,
                                       first_post=dict(kind="writer", posted_us="5", notify_us="6"))
        first["wake"] = "notice"
        old = M["residence_summary"](M["diagnostic_rows"](trial, 1))["extra"]["oldest_diagnostic"]
        request, = old["diagnostic_waits"]
        self.assertEqual(request["first_post_kind"], "writer")
        self.assertIs(request["observed_at_wake"], False)
        self.assertEqual(request["post_minus_deadline_us"], 1)
        self.assertEqual(request["notify_minus_deadline_us"], 2)
        self.assertEqual(request["wake_minus_deadline_us"], 1)
        self.assertEqual(request["return_minus_deadline_us"], 2)
        self.assertEqual(request["diagnostic_wait_parts_us"]["relock"], 1)

    def test_conflicting_ordinals_waits_and_clocks(self):
        for field, value in (("pop_number", "3"), ("removed_us", "0")):
            trial = self.sample()
            trial["drain_batches"][0]["removals"][0][field] = value
            with self.assertRaises(ValueError):
                M["diagnostic_rows"](trial, 1)
        for change in ("missing", "order", "overlap", "gate", "shutdown"):
            trial = self.sample()
            if change == "missing":
                trial["drain_batches"][-1]["removals"].pop()
            if change == "order":
                trial["diagnostic_admissions"]["inserted_us"][0] = "3"
            if change == "overlap":
                trial["idle_windows"][0]["wait_requests"][1]["entry_us"] = "5"
            if change == "gate":
                trial["idle_windows"][0]["wait_requests"][0]["notice_handoff"]["wake_us"] = "7"
            if change == "shutdown":
                trial["drain_batches"][2]["shutdown"] = True
            with self.subTest(change=change), self.assertRaises(ValueError):
                M["diagnostic_rows"](trial, 1)

    @staticmethod
    def measure(limit, wake="12", end=False):
        call = dict(reason="end" if end else "notice", deadline_us="10", return_us="14")
        if end:
            call["end_wake_us"] = wake
        elif wake is not None:
            call["notice_handoff"] = dict(wake_us=wake)
        t = dict(idle_windows=[dict(wait_requests=[{}, call])],
                 shutdown_queue=dict(writer_joined=dict(pops="1", depth="6")),
                 diagnostic_admissions=dict(inserted_us="5 7 10 10 12 14 15".split()))
        o = dict(refill_timing=dict(final_interval=dict(wait_request=2)), shutdown_origin_totals=dict(count=6))
        o["shutdown_excess"] = M["shutdown_excess"](t, o, limit)
        return M["shutdown_boundaries"](t, o, limit)

    def test_strict_reference_and_each_boundary_tie(self):
        for limit, expected in enumerate((7, 10, 10, 12, 14, 15, None)):
            result = self.measure(limit, end=bool(limit % 2))
            for key, tick, counts in (("deadline", 10, (1, 2, 3)), ("wake", 12, (3, 1, 2)),
                                      ("returned", 14, (4, 1, 1))):
                piece = result[key]
                self.assertEqual(tuple(piece[k] for k in ("survivors_before", "survivors_on", "survivors_after")),
                                 counts)
                self.assertEqual(piece["first_excess_offset_us"], None if expected is None else expected - tick)

    def test_early_wake_absent_sample_and_untimed_breach(self):
        early = self.measure(1, wake="9")
        self.assertEqual(early["wake"]["first_excess_offset_us"], 1)
        self.assertEqual(early["deadline"]["first_excess_offset_us"], 0)
        missing = self.measure(0, wake=None)
        self.assertIsNone(missing["wake"])
        self.assertIsNone(M["shutdown_boundaries"]({}, dict(refill_timing=dict(final_interval=None)), 0))
        self.assertIsNone(M["shutdown_boundaries"]({}, dict(refill_timing=None), 0))
        rows = [dict(exceeded=["shutdown_pops"] if exceeded else [],
                     shutdown_origin=dict(final_extra_turn=extra, shutdown_boundaries=boundary))
                for exceeded, extra, boundary in [(True, False, early), (True, False, missing),
                                                  (True, True, None), (False, False, self.measure(6))]]
        groups = M["shutdown_boundary_summary"](rows)
        self.assertEqual(groups["after_extra"]["returned"]["unknown"], 1)
        self.assertEqual(groups["without_extra"]["breaches"], 2)
        self.assertEqual(groups["without_extra"]["wake"], dict(before=0, on=0, after=1, unknown=1))
        self.assertEqual(groups["without_extra"]["deadline"], dict(before=1, on=1, after=0, unknown=0))


class Campaign(unittest.TestCase):
    def check_ranked_deadline(self, trial, item, limit):
        pages = [p for p in trial["jobs"] if p.get("family", M["PAGE"]) == M["PAGE"]]
        # The nearest rank for the 1,024-page fixture is 1,014, including ties.
        duration, ordinal = sorted((int(p["close_end_us"]) - int(p["read_start_us"]), i)
                                   for i, p in enumerate(pages, 1))[1013]
        page = pages[ordinal - 1]
        files = item["writer_files"]
        self.assertEqual((files["p99_read_to_close_us"], files["p99_writer_page"]), (duration, ordinal))
        late = files["p99_overrun"]
        if duration <= limit:
            self.assertIsNone(late)
            for service in files["journal_service"]:
                self.assertFalse(any(k.startswith("p99_late_") for k in service))
            return
        start = max(int(page["read_start_us"]) + limit, int(page["queued_us"]))
        end = int(page["dispatched_us"])

        def overlap(a, b):
            return max(0, min(end, int(b)) - max(start, int(a)))

        self.assertEqual(late["excess_us"], duration - limit)
        self.assertEqual(sum(late["waiting_us"].values()), max(0, end - start))
        self.assertEqual(sum(late["ranked_startup_us"].values()), overlap(0, trial["jobs"][0]["dispatched_us"]))
        self.assertEqual(late["waiting_us"]["flush"], sum(overlap(p["flush_start_us"], p["flush_end_us"]) for p in pages))
        self.assertEqual(late["waiting_us"]["pressure"], sum(
            overlap(r["first_wait_us"], r["consumer_wait"]["resumed_us"]) for p in pages
            if (r := p["reporting"])["consumer_wait"] is not None))
        peers = {int(j["segment_sequence"]): j for j in trial["jobs"] + trial["sweeps"] if j.get("journal_committed")}
        for row in files["journal_service"]:
            job = peers[row["segment_sequence"]]
            span = (("manifest_start_us", "manifest_end_us") if "manifest_start_us" in job
                    else ("dispatched_us", "writer_return_us"))
            self.assertEqual(sum(row["p99_late_service_us"].values()), overlap(*(job[k] for k in span)))
            detail = job.get("journal_steps")
            self.assertEqual("p99_late_journal_us" in row, detail is not None)
            if detail:
                self.assertEqual(sum(row["p99_late_journal_us"].values()), overlap(job["journal_start_us"], job["journal_return_us"]))
            if detail and "member_checks" in detail:
                opens = [m["read"] for m in detail["member_checks"] if m["read"]]
                self.assertEqual(row["p99_late_verification_us"]["file_open"],
                                 sum(overlap(r["open_start_us"], r["open_end_us"]) for r in opens))
            else:
                self.assertNotIn("p99_late_verification_us", row)

    def check_first_pop_limits(self, trial, item, caps):
        removed = [r for b in trial["drain_batches"] for r in b["removals"]]
        pops = [int(r["removed_us"]) for r in removed]
        probes = {p["wait_crossings"]: p for w in trial["idle_windows"] for c in w["checks"]
                  if (p := c.get("writer_check"))}
        reports = [p["reporting"] for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
        raw_states = trial.get("consumer_state_profile", {}).get("state_readings")
        prior = 0
        expected = {"page": [], "run": []}
        for i, r in enumerate(reports, 1):
            cursor = r["consumer_wait"]
            if cursor is None:
                continue
            start, end = int(r["first_wait_us"]), int(cursor["resumed_us"])
            first = pops[int(cursor["wait_pops"])]
            relief = pops[int(cursor["relief_pop"]) - 1]
            for name, due in (("page", start + caps["writer_wait_us"]),
                              ("run", start + caps["run_wait_us"] - prior)):
                if end <= due:
                    continue
                low = max(start, due)
                expected[name].append((i, max(0, first - low), max(0, relief - max(low, first)), end - max(low, relief)))
            prior += end - start
        for key, wanted in expected.items():
            rows = item["writer_first_pop"][key]
            actual = [(r["writer_page"], r["before_pop_excess_us"], r["pop_to_relief_excess_us"],
                       r["relief_to_resume_excess_us"]) for r in rows]
            self.assertEqual(actual, wanted)
            for row in rows:
                report = reports[row["writer_page"] - 1]
                origin = int(report["first_wait_us"])
                cursor = report["consumer_wait"]
                probe = probes.get(cursor["wait_crossings"])
                timing = row["writer_check_timing"]
                self.assertEqual(timing is None, probe is None)
                if probe:
                    seen = removed[int(cursor["wait_pops"]):int(probe["pops"])]
                    self.assertIs(timing["current"], all(int(p["depth_before_pop"]) != 384 for p in seen))
                offset = row["excess_from_wait_us"]
                for piece in row["first_pop_slices"]:
                    self.assertEqual(piece["wait_offset_us"], offset)
                    begin = origin + offset
                    offset += piece["duration_us"]
                    progress = piece["first_pop_progress"]
                    self.assertEqual(progress is not None, "diagnostic_admissions" in trial)
                    if progress:
                        self.assertEqual(progress["writer_overlaps"],
                                         [dict(writer_page=row["writer_page"], overlap_us=piece["duration_us"])])
                    if raw_states is not None and progress:
                        states = progress["state_observations"]["interior_state_samples"]
                        self.assertEqual([s["sample"] for s in states], [
                            i for i, r in enumerate(raw_states, 1)
                            if begin < int(r["start_us"]) and int(r["end_us"]) < origin + offset])
                self.assertEqual(offset, max(row["first_pop_us"], row["excess_from_wait_us"]))

    def check_writer_arrivals(self, trial, item):
        arrivals = item["writer_queue_arrivals"]
        if "diagnostic_admissions" not in trial:
            self.assertIsNone(arrivals)
            return
        profile = trial["diagnostic_admissions"]
        depths = list(map(int, profile["depth_before"]))
        ticks = list(map(int, profile["inserted_us"]))
        pages = [p["reporting"] for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
        pops = [(n, pop) for n, batch in enumerate(trial["drain_batches"], 1) for pop in batch["removals"]]
        timeline = item["writer_progress"]["writer_wait_timeline"]
        for row, wait in zip(arrivals, timeline, strict=True):
            self.assertEqual(row["writer_page"], wait["writer_page"])
            r = pages[wait["writer_page"] - 1]
            cursor = r["consumer_wait"]
            index = wait["first_pop_number"] - 1
            number, first = pops[index]
            prefix = index + int(cursor["wait_depth"])
            up = max(i for i in range(prefix) if depths[i] == 383)
            for key, pos in (("threshold_admission", up), ("last_admission", prefix - 1)):
                tag = row[key]
                self.assertEqual(tag["admission_number"], pos + 1)
                self.assertEqual(tag["before_wait_us"], int(r["first_wait_us"]) - ticks[pos])
                if tag["source"] == "page_result":
                    page = pages[tag["writer_page"] - 1]
                    self.assertLessEqual(int(page["push_start_us"]), ticks[pos])
                    self.assertLessEqual(ticks[pos], int(page["push_end_us"]))
                if tag["source"] == "traversal":
                    results = [trial["shutdown_queue"]["capture_result_sequence"]]
                    if "capture_request_profile" in trial:
                        results = [r["result_sequence"] for r in trial["capture_request_profile"]["requests"]]
                    self.assertIn(pops[pos][1]["record_cost"]["event_sequence"], results)
            later = int(cursor["relief_pop"]) - 1
            self.assertEqual((row["first_drain_number"], row["relief_drain_number"]), (number, pops[later][0]))
            self.assertEqual(row["first_to_last_relief_us"], int(cursor["relief_us"]) - int(first["removed_us"]))
            self.assertEqual(sum(row["wait_admissions"].values()),
                             int(cursor["resume_depth"]) + int(cursor["resume_pops"]) - prefix)
            self.assertEqual(row["pop_arrivals"] is not None, "pop_lock" in first)
            if row["pop_arrivals"] is not None:
                check, request = int(first["pop_check_us"]), int(first["pop_lock"]["lock_request_us"])
                # Directly count timestamps strictly inside this interval.
                self.assertEqual(sum(row["pop_arrivals"]["between_check_request"].values()),
                                 sum(check < t < request for t in ticks))

    def check_writer_timeline(self, trial, progress, caps):
        # Recompute both limit intersections directly from the raw wait
        # endpoints, including the first wait after an exact cumulative tie.
        pages = [p["reporting"] for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
        rows = [(i, w) for i, w in enumerate(pages, 1) if w["consumer_wait"]]
        pops = [int(r["removed_us"]) for b in trial["drain_batches"] for r in b["removals"]]
        prior = 0
        crossing = None
        for (i, w), row in zip(rows, progress["writer_wait_timeline"], strict=True):
            c = w["consumer_wait"]
            start, stop = int(w["first_wait_us"]), int(c["resumed_us"])
            first = int(c["wait_pops"])
            self.assertEqual((row["writer_page"], row["first_pop_number"], row["run_wait_before_us"]),
                             (i, first + 1, prior))
            self.assertEqual((row["wait_to_resume_us"], row["first_pop_us"]), (stop - start, pops[first] - start))
            page_cap, remaining = caps["writer_wait_us"], caps["run_wait_us"] - prior
            page_hit = None
            elapsed = 0
            for n, s in enumerate(row["wait_slices"], 1):
                self.assertEqual(s["wait_offset_us"], elapsed)
                self.assertGreater(s["duration_us"], 0)
                end = elapsed + s["duration_us"]
                self.assertEqual(s["page_excess_us"], max(elapsed, page_cap, end) - max(elapsed, page_cap))
                self.assertEqual(s["run_excess_us"], max(elapsed, remaining, end) - max(elapsed, remaining))
                if elapsed <= page_cap < end:
                    page_hit = n
                if elapsed <= remaining < end:
                    crossing = dict(writer_page=i, wait_offset_us=remaining, slice_number=n)
                if s["activity"] == "after_first_pop":
                    self.assertGreaterEqual(start + elapsed, pops[first])
                else:
                    self.assertLessEqual(start + end, pops[first])
                elapsed = end
            self.assertEqual((elapsed, row["page_crossing_slice"]), (stop - start, page_hit))
            prior += stop - start
        self.assertEqual(progress["run_wait_crossing"], crossing)

    def check_zero_wait_limit(self, trial, item):
        # The first positive wait crosses a zero limit at its locked
        # entry. Use FIFO membership directly, including tied readings.
        pages = [p["reporting"] for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
        row = item["writer_limit_shutdown"]
        for page, report in enumerate(pages, 1):
            cursor = report["consumer_wait"]
            if not cursor or int(cursor["resumed_us"]) == int(report["first_wait_us"]):
                continue
            entry = int(cursor["wait_pops"]) + int(cursor["wait_depth"])
            resumed = int(cursor["resume_pops"]) + int(cursor["resume_depth"])
            suffix = [int(p["pop_number"]) for b in trial["drain_batches"] if b["shutdown"] for p in b["removals"]]
            self.assertEqual((row["writer_page"], row["wait_offset_us"]), (page, 0))
            self.assertEqual(row["admissions_at_limit"], dict(minimum=entry, maximum=entry))
            self.assertEqual(row["survivors_at_limit"], sum(i <= entry for i in suffix))
            self.assertEqual(row["survivors_unordered"], 0)
            self.assertEqual(row["survivors_after_limit"], sum(i > entry for i in suffix))
            self.assertEqual(row["survivors_after_resume"], sum(i > resumed for i in suffix))
            self.assertEqual(row["timed"], "diagnostic_admissions" in trial)
            if row["timed"] and suffix:
                first = int(trial["diagnostic_admissions"]["inserted_us"][suffix[0] - 1])
                self.assertEqual(row["first_excess_minus_limit_us"], first - int(report["first_wait_us"]))
                self.assertEqual(row["first_survivor_minus_resume_us"], first - int(cursor["resumed_us"]))
            else:
                self.assertIsNone(row["first_excess_minus_limit_us"])
                self.assertIsNone(row["first_survivor_minus_resume_us"])
            return
        self.assertIsNone(row)

    def call(self, root, plan, snapshot, *args, code):
        proc = subprocess.run([sys.executable, "-I", "-B", str(TOOL), "--directory", str(root),
                               "--plan-sha256", plan, "--snapshot-sha256", snapshot, *args],
                              capture_output=True, timeout=120)
        self.assertEqual(proc.returncode, code, proc.stderr.decode(errors="replace"))
        if code == 1:
            self.assertFalse(proc.stdout)
        if proc.stdout:
            return json.loads(proc.stdout)

    def test_bad_arguments(self):
        with tempfile.TemporaryDirectory() as folder:
            for args in (("--page", "0"), ("--page", "1025"), ("--page", "2", "--page", "1")):
                self.assertIsNone(self.call(folder, "0" * 64, "0" * 64, *args, code=2))

    def check_late_queue(self, trial, item, limit):
        # Merge intersecting page intervals directly, keeping each gap.
        spans = []
        for job in trial["jobs"]:
            if job.get("family", M["PAGE"]) == M["PAGE"]:
                a = max(int(job["read_start_us"]) + limit, int(job["queued_us"]))
                b = int(job["dispatched_us"])
                if a < b:
                    spans.append((a, b))
        last = union = 0
        for a, b in sorted(spans):
            union += max(0, b - max(last, a))
            last = max(last, b)
        peak = max((sum(a <= t < b for a, b in spans) for t, _ in spans), default=0)
        report = item["late_queue"]
        totals = report["late_queue_totals"]
        exposure = sum(b - a for a, b in spans)
        self.assertEqual(report["peak_waiting_pages"], peak)
        self.assertEqual(totals["waiting_pages"], len(spans))
        self.assertEqual(totals["union_us"], union)
        self.assertEqual(totals["page_wait_us"], exposure)
        self.assertEqual(totals["repeated_us"], exposure - union)
        self.assertEqual(sum(totals[k + "_us"] for k in M["QUEUE"]), union)

    def check_prior_flushes(self, trial, item, limit, selected):
        pages = [j for j in trial["jobs"] if j.get("family", M["PAGE"]) == M["PAGE"]]
        for name in ("full_late_wait", "overdue_wait"):
            view = item["late_page_work"][name]
            windows = {}
            for i, job in enumerate(pages, 1):
                cutoff = int(job["read_start_us"]) + limit
                if int(job["close_end_us"]) > cutoff:
                    start = int(job["queued_us"])
                    if name == "overdue_wait":
                        start = max(start, cutoff)
                    windows[i] = (start, int(job["dispatched_us"]))
            # Direct pairwise clipping, independent of the prefix sums in the reader.
            expected, affected, focus = [], set(), []
            for i, job in enumerate(pages, 1):
                a, b = int(job["flush_start_us"]), int(job["flush_end_us"])
                hits = [(max(a, x), min(b, y), j) for j, (x, y) in windows.items()
                        if j > i and x < y and x < b and a < y and a < b]
                if not hits:
                    continue
                end = union = charged = 0
                for start, stop, j in sorted(hits):
                    union += max(0, stop - max(start, end))
                    end = max(end, stop)
                    affected.add(j)
                    charged += stop - start
                    if j == selected:
                        focus.append(dict(writer_page=i, flush_overlap_us=stop - start))
                expected.append(dict(slot=item["slot"], writer_page=i, duration_us=b - a,
                                     waiting_pages=len(hits), flush_union_us=union, queued_page_us=charged))
            self.assertEqual(view["prior_flushes"], expected)
            self.assertEqual(view["phase_page_counts"]["flush"], len(affected))
            self.assertEqual(view["selected_prior_flushes"], focus if selected in windows else None)
            self.assertEqual(view["prior_flush_count"], len(expected))
            self.assertEqual(view["flush_union_us"], sum(r["flush_union_us"] for r in expected))
            self.assertEqual(view["phase_page_wait_us"]["flush"], sum(r["queued_page_us"] for r in expected))
            for field, key in (("longest_prior_flushes", "duration_us"), ("largest_prior_waits", "queued_page_us")):
                self.assertEqual(view[field], sorted(expected, key=lambda r: r[key], reverse=True)[:2])

    def check_locks(self, trial, item):
        enabled = trial.get("pop_handoff_schema") == "kn.pop_handoff.v2"
        self.assertEqual("pop_lock_peaks" in item, enabled)
        if not enabled:
            return
        expected = {k: [] for k in ("check_to_lock", "lock_acquisition", "acquired_to_removal")}
        metrics = item["pop_handoff_metrics"]
        empty = []
        calls = item["diagnostic_budgets"]
        ticks = [int(x) for x in trial.get("diagnostic_admissions", {}).get("inserted_us", [])]
        for i, batch in enumerate(trial["drain_batches"], 1):
            if batch["exit_reason"] == "empty":
                lock = batch["empty_pop_lock"]
                empty.append((int(batch["exit_check_us"]), int(lock["lock_request_us"]), int(lock["lock_acquired_us"])))
            for row in batch["removals"]:
                lock = row["pop_lock"]
                marks = [int(row["pop_check_us"]), int(lock["lock_request_us"]),
                         int(lock["lock_acquired_us"]), int(row["removed_us"])]
                for key, a, b in zip(expected, marks[:-1], marks[1:], strict=True):
                    expected[key].append((b - a, int(row["pop_number"]), i, batch["shutdown"], a, b))
                    if batch["exit_reason"] == "budget" and row is batch["removals"][-1]:
                        due = int(batch["drain_start_us"]) + int(batch["budget_ms"]) * 1000
                        e = calls[i-1]["budget_expiry"]
                        part = e["last_pop_lock"][key]
                        self.assertEqual((part["duration_us"], part["end_from_expiry_us"]), (b - a, b - due))
                        self.assertEqual(e["overrun_parts_us"][key], max(0, b - max(a, due)))
                        if ticks:
                            self.assertEqual(part["writer_insertions"] + part.get("traversal_insertions", part["traversal_inserted"]),
                                             sum(a < t < b for t in ticks))
        for k, key in enumerate(("check_to_lock", "lock_acquisition")):
            stats = metrics["empty_lock_parts_us"][key]
            self.assertEqual((stats["samples"], stats["sum_us"]), (len(empty), sum(t[k+1] - t[k] for t in empty)))
        for key, rows in expected.items():
            duration, pop, drain, shutdown, a, b = max(rows, key=lambda r: r[0])
            peak = item["pop_lock_peaks"][key]
            self.assertEqual((peak["duration_us"], peak["pop_number"], peak["drain_number"], peak["shutdown"]),
                             (duration, pop, drain, shutdown))
            stats = metrics["pop_lock_parts_us"][key]
            self.assertEqual((stats["samples"], stats["sum_us"]), (len(rows), sum(r[0] for r in rows)))
            if ticks:
                self.assertEqual(peak["writer_insertions"] + peak.get("traversal_insertions", peak["traversal_inserted"]),
                                 sum(a < t < b for t in ticks))

    def check_budgets(self, trial, item, limit):
        calls = item["diagnostic_budgets"]
        if trial["drain_summary"]["schema"] != "kn.diagnostic_drain.v3":
            self.assertIsNone(calls)
            return
        batches = trial["drain_batches"]
        self.assertEqual(len(calls), len(batches) - 1)
        events = [int(r["removed_us"]) for b in batches for r in b["removals"]]
        admissions = trial.get("diagnostic_admissions")
        for i, (row, batch) in enumerate(zip(calls, batches[:-1], strict=True), 1):
            self.assertEqual((row["drain_number"], row["budget_ms"], row["exit_reason"], row["pops"]),
                             (i, int(batch["budget_ms"]), batch["exit_reason"], len(batch["removals"])))
            e = row["budget_expiry"]
            if batch["exit_reason"] != "budget":
                self.assertIsNone(e)
                continue
            due = int(batch["drain_start_us"]) + 1000 * int(batch["budget_ms"])
            end = int(batch["exit_check_us"])
            self.assertEqual(e["budget_overrun_us"], end - due)
            self.assertEqual(sum(e["overrun_parts_us"].values()), end - due)
            self.assertEqual(e["last_pop_number"], int(batch["removals"][-1]["pop_number"])
                             if batch["removals"] else None)
            if not admissions:
                self.assertIsNone(e["queue_at_expiry"])
                self.assertNotIn("overrun_progress", e)
                continue
            ticks = list(map(int, admissions["inserted_us"]))
            suffix = ticks[int(trial["shutdown_queue"]["writer_joined"]["pops"]):]
            self.assertEqual(e["queue_at_expiry"], dict(
                depth_before_tick=sum(a < due <= b for a, b in zip(ticks, events, strict=True)),
                insertions_on_tick=ticks.count(due), removals_on_tick=events.count(due),
                survivors_before=sum(a < due for a in suffix), survivors_on=suffix.count(due),
                survivors_after=sum(a > due for a in suffix),
                first_excess_offset_us=suffix[limit] - due if len(suffix) > limit else None))
            result = e["overrun_progress"]
            self.assertEqual(result["duration_us"], end - due)
            self.assertEqual(result["writer_insertions"] + result.get("traversal_insertions", result["traversal_inserted"]),
                             sum(due < a < end for a in ticks))
            self.assertEqual("state_observations" in result, "consumer_state_profile" in trial)
            if "consumer_state_profile" in trial:
                raw = trial["consumer_state_profile"]["state_readings"]
                phases = result["state_observations"]["observer_phases_us"]
                self.assertEqual(sum(phases.values()), end - due)
                self.assertEqual(phases.get("state_query", 0),
                                 sum(max(0, min(end, int(r["end_us"])) - max(due, int(r["start_us"]))) for r in raw))
                timed = trial["consumer_state_profile"]["schema"] == "kn.consumer_states.v2"
                self.assertEqual("observer_detail_us" in result["state_observations"], timed)
                if timed:
                    detail = result["state_observations"]["observer_detail_us"]
                    self.assertEqual(sum(detail.values()),
                                     sum(phases.get(k, 0) for k in ("state_query", "between_attempts", "after_last")))
                    self.assertEqual(detail["system_query"],
                                     sum(max(0, min(end, int(c["response_us"])) - max(due, int(c["request_us"])))
                                         for r in raw if (c := r["state_call"])))
                    self.assertEqual(detail["past_sampler_period"],
                                     sum(max(0, min(end, int(w["return_us"])) - max(due, int(w["start_us"]) + 5000))
                                         for r in raw if (w := r["sampler_wait"]) and not w["stopped"]))
                self.assertEqual([d["sample"] for d in result["state_observations"]["interior_state_samples"]],
                                 [i for i, r in enumerate(raw, 1) if due < int(r["start_us"])
                                  and int(r["end_us"]) < end])

    def check_residence(self, trial, item, limit):
        result = item["diagnostic_residence"]
        bounds = item["shutdown_origin"]["shutdown_boundaries"]
        if "diagnostic_admissions" not in trial:
            self.assertIsNone(result)
            self.assertIsNone(bounds)
            return
        ticks = list(map(int, trial["diagnostic_admissions"]["inserted_us"]))
        batches = trial["drain_batches"]
        seen = dict(ordinary=[], extra=[], shutdown=[], all_events=[])
        extra = {int(w["idle_entry_queue"]["after_drains"]) for w in trial["idle_windows"]
                 if w["deadline_ms"] is not None and any(d["selected"] == "pipeline_events"
                 for d in trial["analysis_turns"][int(w["after_turn"])]["decisions"])}
        for index, batch in enumerate(batches):
            kind = "shutdown" if batch["shutdown"] else "extra" if index in extra else "ordinary"
            for pop in batch["removals"]:
                number = int(pop["pop_number"])
                pair = (int(pop["removed_us"]) - ticks[number - 1], number)
                seen[kind].append(pair)
                seen["all_events"].append(pair)
        for kind, pairs in seen.items():
            observed = result[kind]
            ages = [age for age, _ in pairs]
            self.assertEqual(observed["diagnostic_age_us"], C["summary"](ages))
            self.assertEqual(sum(observed["diagnostic_wait_parts_us"].values()), sum(ages))
            if ages:
                peak = observed["oldest_diagnostic"]
                self.assertEqual(peak["slot"], item["slot"])
                self.assertEqual((peak["diagnostic_age_us"], peak["admission_number"]), pairs[ages.index(max(ages))])
            else:
                self.assertIsNone(observed["oldest_diagnostic"])
        final = item["shutdown_origin"]["refill_timing"]["final_interval"]
        self.assertEqual(bounds is None, final is None)
        if bounds is not None:
            stamps = [ticks[n - 1] for _, n in seen["shutdown"]]
            call = trial["idle_windows"][-1]["wait_requests"][final["wait_request"] - 1]
            wake = call.get("end_wake_us", call.get("notice_handoff", {}).get("wake_us"))
            for boundary, raw in (("deadline", call["deadline_us"]), ("wake", wake), ("returned", call["return_us"])):
                if raw is None:
                    self.assertIsNone(bounds[boundary])
                    continue
                t = int(raw)
                self.assertEqual(bounds[boundary],
                                 dict(survivors_before=sum(s < t for s in stamps), survivors_on=stamps.count(t),
                                      survivors_after=sum(s > t for s in stamps),
                                      first_excess_offset_us=stamps[limit] - t if len(stamps) > limit else None))

    def test_saved_and_missing(self):
        if SAVED is None:
            self.skipTest("supply a complete frozen series to exercise native replay")
        source, digest, snapshot = SAVED
        plan = M["PAIRED"]["validate_plan"](C["document"](source / C["PLAN"], digest))
        attempts = C["read_snapshot"](source, plan, digest, snapshot)
        # Use a private copy of the first block for limit and tamper tests.
        plan["attempts"] = 4
        for key in plan["idle_load_limits"]:
            plan["idle_load_limits"][key] = 2069 if key == "shutdown_pops" else 300_000_000
        with tempfile.TemporaryDirectory(prefix="kn-backlog-") as folder:
            root = Path(folder)
            pin = C["publish"](root / C["PLAN"], plan)
            waiting = set()
            recheck = plan["schema"] == M["PAIRED"]["RECHECK_PLAN"]
            exposed = []
            for i, attempt in enumerate(attempts[:4], 1):
                raw = C["raw_path"](source, i).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), attempt["receipt_sha256"])
                trial = json.loads(raw)["runs"][1]
                if recheck and i in (2, 3) and trial["preparation_waves"][2]["reference_recheck"]["cached_open"] is None:
                    exposed.append(i - 1)
                jobs = trial["jobs"]
                if any(j["reporting"]["consumer_wait"] for j in jobs if "reporting" in j):
                    waiting.add("baseline" if i in (1, 4) else "candidate")
                C["raw_path"](root, i).write_bytes(raw)
                C["publish"](C["outcome_path"](root, i), dict(attempt, plan_sha256=pin))
            saved = C["snapshot"](root, plan, pin)
            expect_complete = len(waiting) == 2
            acceptable = expect_complete and (not recheck or bool(exposed))
            result = self.call(root, pin, saved, "--page", "1024", code=0 if acceptable else 2)
            if recheck:
                self.assertEqual(result["recheck_deferred_pairs"], exposed)
                self.assertIs(result["recheck_exercised"], bool(exposed))
                for slot in result["page_backlog_slots"]:
                    self.assertEqual([w["wave"] for w in slot["reference_recheck"]], [1, 2, 3])
            self.assertEqual("fill_not_before_ms" in result, plan["schema"] == "kn.paired_idle_plan.v2")
            held = plan["schema"] == "kn.paired_idle_plan.v8"
            observer_cost = plan["schema"] == "kn.paired_idle_plan.v9"
            writing_depth = plan["schema"] == "kn.paired_idle_plan.v14"
            writing_window = plan["schema"] == "kn.paired_idle_plan.v15"
            runtime = plan["schema"] == "kn.paired_idle_plan.v16"
            activity = plan["schema"] == "kn.paired_idle_plan.v18"
            delivery = activity or plan["schema"] == "kn.paired_idle_plan.v17"
            both_writing = writing_depth or writing_window or runtime or delivery
            page_depth = writing_depth or plan["schema"] == "kn.paired_idle_plan.v10"
            writing = both_writing or plan["schema"] == "kn.paired_idle_plan.v13"
            arrival = writing or plan["schema"] == "kn.paired_idle_plan.v12"
            multiple = arrival or plan["schema"] == "kn.paired_idle_plan.v11"
            fixed_early = held or observer_cost or page_depth or multiple
            self.assertEqual("capture_request_count" in result, multiple)
            self.assertEqual("short_after_pages" in result, arrival and not writing)
            self.assertEqual("short_after_publications" in result, writing)
            self.assertEqual("worker_delivery_enabled" in result, delivery)
            if delivery:
                self.assertEqual(result["worker_delivery_enabled"], dict(baseline=activity, candidate=True))
            self.assertEqual("worker_activity_enabled" in result, activity)
            if activity:
                self.assertEqual(result["worker_activity_enabled"], dict(baseline=False, candidate=True))
            self.assertEqual("writer_runtime_enabled" in result, runtime)
            if runtime:
                self.assertEqual(result["writer_runtime_enabled"], dict(baseline=False, candidate=True))
            self.assertEqual("idle_window_ms" in result, writing_window)
            if writing_window:
                self.assertEqual(result["idle_window_ms"], dict(baseline=200, candidate=100))
            self.assertEqual("request_close_comparison" in result, arrival)
            self.assertEqual("overdue_request_comparison" in result, arrival)
            if arrival:
                comparison = result["request_close_comparison"]
                self.assertEqual(comparison["planned_pairs"], 2)
                self.assertEqual(sum(v["pairs"] for v in comparison["by_short_close"].values()), 2)
                self.assertEqual([p["first"] for p in comparison["request_close_pairs"]], ["baseline", "candidate"])
                for group in comparison["by_short_close"].values():
                    for role in ("short", "long"):
                        work = group[role]["final_queue_work"]
                        self.assertEqual(set(work), {"pages", "flush", "image_reads", "evidence_bundle", "manifest"})
                        self.assertTrue(all(stat["pairs"] == group["pairs"] for stat in work.values()))
            if writing:
                self.assertEqual(result["short_after_publications"], dict(baseline=128 if both_writing else 0, candidate=128))
            elif arrival:
                self.assertEqual(result["short_after_pages"], dict(baseline=0, candidate=384))
            if multiple:
                self.assertEqual(result["capture_request_count"],
                                 dict(baseline=2, candidate=2) if arrival else dict(baseline=1, candidate=4))
            self.assertEqual("capture_queue_limit" in result, page_depth)
            if page_depth:
                self.assertEqual(result["capture_queue_limit"], dict(baseline=384, candidate=192))
            timed_plan = held or plan["schema"] == "kn.paired_idle_plan.v7"
            sampled_early = timed_plan or plan["schema"] == "kn.paired_idle_plan.v6"
            self.assertEqual("observer_timing_required" in result, timed_plan)
            if timed_plan:
                self.assertIs(result["observer_timing_required"], True)
            self.assertEqual("observer_timing_required_by_side" in result, observer_cost)
            if observer_cost:
                self.assertEqual(result["observer_timing_required_by_side"], dict(baseline=False, candidate=True))
                for field in ("consumer_sampling_ms", "consumer_state_sampling_ms"):
                    self.assertEqual(result[field], dict(baseline=None, candidate=5))
            early = fixed_early or sampled_early or plan["schema"] == "kn.paired_idle_plan.v5"
            expected_depths = dict(baseline=128 if fixed_early else 256, candidate=128 if early else 256)
            self.assertEqual("diagnostic_fill_depth" in result, early)
            if early:
                self.assertEqual(result["diagnostic_fill_depth"], expected_depths)
            self.assertEqual("diagnostic_not_before_ms" in result, fixed_early)
            if fixed_early:
                self.assertEqual(result["diagnostic_not_before_ms"], dict(baseline=0, candidate=100 if held else 0))
            states = observer_cost or sampled_early or plan["schema"] == "kn.paired_idle_plan.v4"
            cycles = states or plan["schema"] == "kn.paired_idle_plan.v3"
            self.assertEqual("consumer_sampling_ms" in result, cycles)
            self.assertEqual("consumer_state_sampling_ms" in result, states)
            for row in result["page_backlog_slots"]:
                self.assertEqual("consumer_cycle_observations" in row,
                                 (states and not observer_cost) or cycles and row["side"] == "candidate")
                self.assertEqual("state_queries" in row.get("consumer_cycle_observations", {}),
                                 sampled_early or states and row["side"] == "candidate")
                if observer_cost:
                    self.assertEqual(row["dispatch_totals"] is not None, row["side"] == "candidate")
            self.assertEqual(result["complete"], expect_complete)
            self.assertEqual(result["verdict"], "within_limits" if acceptable else "inconclusive")
            for arm in result["page_backlog_arms"].values():
                self.assertEqual(arm["all_pages"]["pages"], 2048)
                self.assertEqual(arm["late_pages"]["pages"], 0)
                self.assertEqual(arm["writer_files"]["p99_deadlines"]["late_p99_slots"], [])
                self.assertEqual(arm["writer_files"]["p99_deadlines"]["excess_us"], 0)
                self.assertEqual(arm["page_to_read_us"]["samples"], 6)
                self.assertEqual(arm["image_timing_totals"]["page_to_read_us"], arm["page_to_read_us"]["total"])
            late = result["late_queue_comparison"]
            self.assertEqual([p["first"] for p in late["late_queue_pairs"]], ["baseline", "candidate"])
            self.assertTrue(all(not any(p["candidate_minus_baseline"].values()) for p in late["late_queue_pairs"]))
            self.assertEqual(result["image_comparison"]["overall"]["pairs"], 2)
            comparison = result["post_turn_comparison"]
            self.assertEqual([p["first"] for p in comparison["post_turn_pairs"]], ["baseline", "candidate"])
            for pair, a, b in zip(comparison["post_turn_pairs"], (0, 3), (1, 2), strict=True):
                parts = [result["page_backlog_slots"][i]["post_turn"]["post_turn_totals"] for i in (a, b)]
                self.assertEqual(pair["candidate_minus_baseline"], {k: parts[1][k] - v for k, v in parts[0].items()})
            origin = result["shutdown_origin_comparison"]
            self.assertEqual([pair["first"] for pair in origin["shutdown_origin_pairs"]], ["baseline", "candidate"])
            for pair, a, b in zip(origin["shutdown_origin_pairs"], (0, 3), (1, 2), strict=True):
                parts = [result["page_backlog_slots"][i]["shutdown_origin"]["shutdown_origin_totals"] for i in (a, b)]
                self.assertEqual(pair["candidate_minus_baseline"], {k: parts[1][k] - v for k, v in parts[0].items()})
            for side, arm in result["page_backlog_arms"].items():
                slots = [r for r in result["page_backlog_slots"] if r["side"] == side]
                measured = [s["writer_queue_arrivals"] for s in slots if s["writer_queue_arrivals"] is not None]
                arrivals = arm["writer_queue_arrivals"]
                self.assertEqual(arrivals is not None, bool(measured))
                if measured:
                    self.assertEqual(arrivals["measured_runs"], len(measured))
                    self.assertEqual(sum(arrivals["threshold_sources"].values()), sum(map(len, measured)))
                    self.assertEqual(arrivals["later_drain_waits"], sum(
                        r["first_drain_number"] != r["relief_drain_number"] for group in measured for r in group))
                measured = [s["analysis_wait_lag"] for s in slots if s["analysis_wait_lag"] is not None]
                lag = arm["analysis_wait_lag"]
                self.assertEqual(lag is not None, bool(measured))
                if measured:
                    self.assertEqual(lag["measured_runs"], len(measured))
                    self.assertEqual(sum(r["overlap_us"] for r in lag["late_writer_overlap"].values()),
                                     sum(w["duration_us"] for r in measured for w in r["late_writer_intervals"]))
                clocks = [r["shutdown_origin"]["refill_timing"] for r in slots if r["shutdown_origin"]["refill_timing"]]
                self.assertEqual(arm["late_queue"]["peak_waiting_pages"], 0)
                self.assertFalse(any(arm["late_queue"]["late_queue_totals"].values()))
                self.assertEqual(arm["post_turn"]["timed_runs"], len(clocks))
                progress = arm["consumer_progress"]
                fills = [f for slot in slots for f in slot.get("fill_observations", [])]
                self.assertEqual(progress["observed_fills"], len(fills))
                self.assertEqual(sum(progress["fill_deadline_counts"].values()), len(fills))
                self.assertEqual(sum(progress["unused_fill_deadlines"].values()),
                                 sum(r["service"] == "none" for r in fills))
                self.assertEqual(progress["post_unlock_progress"]["duration_us"],
                                 sum(s["unlock_bounds"]["post_unlock_min_us"] for s in slots if "unlock_bounds" in s))
                for label in ("post_unlock_progress", "fill_to_wake"):
                    part = progress[label]
                    self.assertEqual(sum(part[k] for k in ("increase", "unmeasured", "unchanged", "no_sampler")),
                                     part["intervals"])
                    self.assertLessEqual(part["writer_insertions_between_equal_reads"], part["writer_insertions"])
                thresholds = arm["post_turn"]["shutdown_crossings"]
                self.assertEqual(thresholds is None, not clocks)
                if clocks:
                    self.assertEqual(thresholds["phases"]["not_seen"], sum(c["measured_turns"] for c in clocks))
                    self.assertEqual(thresholds["above_before_deadline_us"] + thresholds["above_after_deadline_us"], 0)
                self.assertEqual(arm["post_turn"]["occupancy_totals"] is None, not clocks)
                if clocks:
                    self.assertEqual(sum(o["end_windows"] for o in arm["post_turn"]["occupancy_totals"].values()),
                                     sum(c["measured_turns"] for c in clocks))
                self.assertEqual(arm["shutdown_origin"]["timed_runs"], len(clocks))
                self.assertEqual(arm["shutdown_origin"]["refill_totals"] is None, not clocks)
                if clocks:
                    events = 2070 if arrival else 2072 if multiple and side == "candidate" else 2069
                    self.assertEqual(arm["shutdown_origin"]["refill_totals"]["insertions"], len(clocks) * events)
                if arrival:
                    self.assertEqual(arm["request_coverage"], dict(planned=4, completed=4, unobserved=0, refused=0))
                elif multiple:
                    total = 8 if side == "candidate" else 2
                    self.assertEqual(arm["request_coverage"], dict(planned=total, completed=total, unobserved=0))
            costs = result["page_cost_comparison"]
            self.assertEqual([pair["first"] for pair in costs["page_cost_pairs"]], ["baseline", "candidate"])
            for pair, a, b in zip(costs["page_cost_pairs"], (0, 3), (1, 2), strict=True):
                sums = [result["page_backlog_slots"][i]["page_cost"]["page_cost_totals"] for i in (a, b)]
                self.assertEqual(pair["candidate_minus_baseline"], {k: sums[1][k] - v for k, v in sums[0].items()})
            compared = result["capture_comparison"]
            self.assertEqual([pair["first"] for pair in compared["capture_pairs"]], ["baseline", "candidate"])
            for pair, a, b in zip(compared["capture_pairs"], (0, 3), (1, 2), strict=True):
                totals = [result["page_backlog_slots"][i]["capture_timing"]["capture_totals"] for i in (a, b)]
                self.assertEqual(pair["candidate_minus_baseline"], {k: totals[1][k] - v for k, v in totals[0].items()})
            progress = result["writer_progress_comparison"]
            self.assertEqual(progress["overall"]["pairs"], 2)
            for pair, a, b in zip(progress["writer_progress_pairs"], (0, 3), (1, 2), strict=True):
                sums = [result["page_backlog_slots"][i]["writer_progress"]["writer_progress_totals"] for i in (a, b)]
                self.assertEqual(pair["candidate_minus_baseline"], {k: sums[1][k] - v for k, v in sums[0].items()})
            self.assertEqual(result["idle_load_limits"], plan["idle_load_limits"])
            for item in result["page_backlog_slots"]:
                self.assertEqual(item["exceeded"], [])
                self.assertEqual(item["selected_page"]["writer_page"], 1024)
                timing = item["image_timing"]
                trial = json.loads(C["raw_path"](root, item["slot"]).read_bytes())["runs"][1]
                self.assertEqual("page_volume_space" in item, "page_volume_space" in trial)
                if "page_volume_space" in trial:
                    self.assertIn("page_volume_ranges", result["page_backlog_arms"][item["side"]])
                    for endpoint in ("before", "after"):
                        raw = trial["page_volume_space"][endpoint]
                        self.assertEqual(item["page_volume_space"][endpoint],
                                         {k: int(v) for k, v in raw.items()} if raw is not None else None)
                switches = trial.get("consumer_dispatch_profile")
                self.assertEqual(item["dispatch_totals"] is not None, switches is not None)
                window = item["shutdown_dispatch"]
                if switches is not None:
                    readings = switches["dispatch_readings"]
                    self.assertEqual(item["dispatch_totals"]["dispatch_attempts"], len(readings))
                    self.assertEqual(item["dispatch_totals"]["failed_dispatch_reads"],
                                     sum(r["win32_status"] != "0" for r in readings))
                    if window is not None:
                        request = trial["idle_windows"][-1]["wait_requests"][window["wait_request"] - 1]
                        hand = request.get("notice_handoff")
                        start = int(hand["first_post"]["notify_us"] if hand and hand["observed_at_wake"] else
                                    request["entry_us"])
                        stop = int(hand["wake_us"] if hand else request["end_wake_us"])
                        self.assertEqual(window["duration_us"], stop - start)
                        state_rows = trial["consumer_state_profile"]["state_readings"]
                        good = {i: int(row["context_switches"]) for i, row in enumerate(readings, 1)
                                if int(state_rows[i - 1]["start_us"]) > start and int(row["end_us"]) < stop and
                                state_rows[i - 1]["scheduler_state"] is not None and row["context_switches"] is not None}
                        expected = [(i, good[i + 1] - value) for i, value in good.items() if i + 1 in good]
                        pairs = window["state_observations"]["adjacent_dispatch_pairs"]
                        self.assertEqual([(p["first_sample"], p["switch_delta"]) for p in pairs], expected)
                files = item["writer_files"]
                self.check_ranked_deadline(trial, item, plan["idle_load_limits"]["read_to_close_us"])
                peers = [j for j in trial["jobs"] if j.get("family") == M["IMAGE"]] + trial["sweeps"]
                self.assertEqual(files["measured_journals"], sum("journal_steps" in p for p in peers))
                self.assertEqual(files["measured_verifications"],
                                 sum(p.get("journal_steps", {}).get("schema") == "kn.journal_steps.v2" for p in peers))
                self.assertEqual(len(files["journal_service"]), len(peers))
                journal_by_sequence = {int(j["segment_sequence"]): j for j in peers}
                for service in files["journal_service"]:
                    original = journal_by_sequence[service["segment_sequence"]]
                    self.assertEqual("journal_parts_us" in service, "journal_steps" in original)
                    detailed = original.get("journal_steps", {}).get("schema") == "kn.journal_steps.v2"
                    self.assertEqual("verification_parts_us" in service, detailed)
                    if detailed:
                        detail = original["journal_steps"]
                        reads = [m["read"] for m in detail["member_checks"] if m["read"] is not None]
                        parts = service["verification_parts_us"]
                        self.assertEqual(parts["file_open"], sum(int(r["open_end_us"]) - int(r["open_start_us"]) for r in reads))
                        self.assertEqual(parts["stream_and_hash"],
                                         sum(int(r["stream_end_us"]) - int(r["stream_start_us"]) for r in reads))
                        self.assertEqual(sum(parts.values()), int(detail["members_verified_us"]) - int(detail["commit_entry_us"]))
                        self.assertEqual(sum(service["p99_verification_overlap_us"].values()),
                                         service["p99_journal_overlap_us"]["through_member_checks"])
                    if "journal_steps" in original:
                        steps = original["journal_steps"]
                        for name in ("segment_flush", "chunk_flush"):
                            self.assertEqual(service["journal_parts_us"][name],
                                             int(steps[name + "_end_us"]) - int(steps[name + "_start_us"]))
                published = [j for j in trial["jobs"] if j.get("family", M["PAGE"]) == M["PAGE"]]
                exposed = files["flush_exposure"]
                for key in ("longest_flush", "largest_flush_exposure", "selected_flush"):
                    record = exposed[key]
                    p = published[record["writer_page"] - 1]
                    start, finish = int(p["flush_start_us"]), int(p["flush_end_us"])
                    times = [max(0, min(finish, int(j["dispatched_us"])) - max(start, int(j["queued_us"])))
                             for j in published]
                    self.assertEqual(record["duration_us"], finish - start)
                    self.assertEqual(record["queued_page_us"], sum(times))
                    self.assertEqual(record["waiting_through_flush"], sum(d == finish - start and d > 0 for d in times))
                    self.assertEqual(record["joined_during_flush"], sum(0 < d < finish - start for d in times))
                polls = iter(trial["consumer_activities"])
                next(row for row in polls if row["task"] == "writer_start")
                starts = [int(row["begin_us"]) for row in polls if row["task"] == "poll"]
                ordinary = [starts[int(w["after_turn"]) - 1] for w in trial["idle_windows"]] + [starts[-1]]
                self.assertEqual([r["gap_us"] for r in item["poll_gaps"]],
                                 [b - a for a, b in zip(ordinary, ordinary[1:])])
                for r in item["poll_gaps"]:
                    self.assertEqual(sum(r["poll_phases_us"].values()), r["gap_us"])
                    self.assertEqual(r["poll_excess_us"], max(0, r["gap_us"] - plan["idle_load_limits"]["poll_gap_us"]))
                    self.assertEqual(sum(v["duration_us"] for v in r["past_poll_limit"]), r["poll_excess_us"])
                lag = item["analysis_wait_lag"]
                self.assertEqual(lag is not None, "wait_handoff_schema" in trial)
                if lag:
                    for reason, row in lag["by_reason"].items():
                        calls = [r for w in trial["idle_windows"] for r in w["wait_requests"] if r["reason"] == reason]
                        late = [max(0, int(r["return_us"]) - int(r["deadline_us"])) for r in calls]
                        self.assertEqual((row["requests"], row["late_returns"], row["total_lag_us"], row["max_lag_us"]),
                                         (len(calls), sum(x > 0 for x in late), sum(late), max(late, default=0)))
                        self.assertEqual(sum(w["duration_us"] for w in lag["late_writer_intervals"]
                                             if w["reason"] == reason), item["writer_pressure_parts_us"][reason + "_late"])
                late_wakes = item["late_wake_queues"]
                if lag is None or "diagnostic_admissions" not in trial:
                    self.assertIsNone(late_wakes)
                else:
                    wanted = []
                    for wi, window in enumerate(trial["idle_windows"], 1):
                        for ri, request in enumerate(window["wait_requests"], 1):
                            if request["wake"] == "expired":
                                continue
                            gate = (request["end_wake_us"] if request["reason"] == "end"
                                    else request["notice_handoff"]["wake_us"])
                            lag_us = int(gate) - int(request["deadline_us"])
                            if lag_us > 0:
                                wanted.append((wi, ri, lag_us))
                    self.assertEqual(wanted, [(r["window"], r["request"], r["gate_lag_us"]) for r in late_wakes])
                    for r in late_wakes:
                        self.assertEqual(r["gate_lag_us"], sum(p["duration_us"] for p in r["phases"]
                                                              if p["from_deadline_us"] >= 0))
                        for p in r["phases"]:
                            self.assertEqual("consumer_state_profile" in trial, p["state_observations"] is not None)
                origin = item["shutdown_origin"]
                self.assertEqual(origin["refill_timing"] is not None, "diagnostic_admissions" in trial)
                self.assertIsNone(origin["shutdown_excess"])
                self.check_residence(trial, item, 2069)
                self.check_budgets(trial, item, 2069)
                self.check_writer_timeline(trial, item["writer_progress"], plan["idle_load_limits"])
                self.assertIsNone(item["writer_limit_shutdown"])
                self.check_writer_arrivals(trial, item)
                self.check_first_pop_limits(trial, item, plan["idle_load_limits"])
                post = item["post_turn"]
                windows = post["post_turn_windows"]
                self.assertEqual(len(windows), sum(any(c["reason"] == "end" and c["wake"] != "expired"
                                                       for c in w["wait_requests"]) for w in trial["idle_windows"]))
                for row in windows:
                    self.assertEqual(row["turn_occupancy"] is not None, "diagnostic_admissions" in trial)
                    self.assertEqual(row["final_idle_window"],
                                     row["after_turn"] == int(trial["idle_windows"][-1]["after_turn"]))
                    if row["turn_occupancy"]:
                        self.assertEqual(row["turn_occupancy"]["shutdown_crossing"]["crossing_phase"], "not_seen")
                parts = post["post_turn_totals"]
                self.assertEqual(sum(v for k, v in parts.items() if k.endswith("_us")),
                                 item["writer_progress"]["writer_progress_totals"]["first_pop_us"])
                self.assertEqual(parts["matched_pages"], len({r["writer_page"] for r in windows
                                                             if r["writer_page"] is not None}))
                q = trial["shutdown_queue"]
                events = 2070 if arrival else 2072 if multiple and item["side"] == "candidate" else 2069
                remaining = list(range(int(q["writer_joined"]["pops"]), events))
                self.assertEqual("request_fairness" in item, multiple)
                self.assertEqual("overdue_requests" in item, arrival)
                self.assertEqual("request_close" in item, arrival)
                if arrival:
                    gate = item["request_fairness"]["short_arrival"]
                    raw_pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
                    for role, source in zip(("long", "short"), trial["capture_request_profile"]["requests"], strict=True):
                        close = item["request_close"][role]
                        offset = (int(source["pages"]) - 1) * 4096
                        page_id = source["id"] + ":" + str(offset)
                        index = next(j for j, p in enumerate(raw_pages) if p["id"] == page_id)
                        self.assertEqual(close["writer_page"], index + 1)
                        last = raw_pages[index]
                        read, stop, queued, start, end = (int(last[key + "_us"]) for key in
                            ("read_start", "read_end", "queued", "dispatched", "close_end"))
                        self.assertEqual(close["last_page_stages_us"], dict(read=stop - read, to_queue=queued - stop,
                                                                          queue=start - queued, file=end - start))
                        self.assertEqual(close["until_last_close_us"], dict(lower=max(0, end - int(source["end_us"])),
                                                                            upper=end - int(source["begin_us"])))
                        self.assertEqual(close["until_last_read_us"], dict(lower=max(0, read - int(source["end_us"])),
                                                                           upper=read - int(source["begin_us"])))
                        waits = dict(queued_same=0, queued_other=0)
                        for p in raw_pages[:index]:
                            info = p["reporting"]
                            if info["consumer_wait"]:
                                key = "queued_same" if p["id"].split(":")[0] == source["id"] else "queued_other"
                                waits[key] += max(0, min(start, int(info["consumer_wait"]["resumed_us"])) -
                                                  max(queued, int(info["first_wait_us"])))
                        self.assertEqual({k: close["prior_wait_overlap_us"][k] for k in waits}, waits)
                        self.assertEqual(close["queue_without_pressure_us"], start - queued - sum(waits.values()))
                        for family, intervals in (
                            ("pages", [(p["dispatched_us"], p["writer_return_us"]) for p in raw_pages[:index]]),
                            ("flush", [(p["flush_start_us"], p["flush_end_us"]) for p in raw_pages[:index]]),
                            ("manifest", [(s["manifest_start_us"], s["manifest_end_us"]) for s in trial["sweeps"]]),
                        ):
                            times = [(int(x), int(y)) for x, y in intervals]
                            whole = [b - a for a, b in times if queued <= a < b <= start]
                            overlap = sum(max(0, min(b, start) - max(a, queued)) for a, b in times)
                            jobs = close["final_queue_work"][family]
                            self.assertEqual((jobs["complete_jobs"], jobs["complete_job_us"]), (len(whole), sum(whole)))
                            self.assertEqual(jobs["partial_job_us"], overlap - sum(whole))
                            self.assertEqual(jobs["job_overlap_us"], overlap)
                            if whole:
                                mean = jobs["mean_job_us"]
                                self.assertEqual(mean["numerator"] * len(whole), mean["denominator"] * sum(whole))
                            else:
                                self.assertIsNone(jobs["mean_job_us"])
                    traced = delivery and (activity or item["side"] == "candidate")
                    self.assertEqual("worker_activity_observations" in item, activity and item["side"] == "candidate")
                    if activity and item["side"] == "candidate":
                        for phase in ("metadata", "content"):
                            captured = trial["worker_activity_profile"][phase]
                            result_phase = item["worker_activity_observations"][phase]
                            self.assertEqual(result_phase["rounds"], len(captured["rounds"]))
                            self.assertEqual(result_phase["capacity_reached"], captured["capacity_reached"])
                    self.assertEqual("preparation_queue_us" in item, delivery)
                    self.assertEqual("worker_delivery_observations" in item, traced)
                    self.assertEqual("queue_worker_delivery" in item["writer_files"], traced)
                    if traced:
                        files = item["writer_files"]
                        queues = files["queue_worker_delivery"]
                        self.assertEqual(queues["after_deadline"] is None, files["p99_overrun"] is None)
                        first = int(trial["jobs"][0]["dispatched_us"])
                        for key, no in (("selected", 1024), ("p99", files["p99_writer_page"])):
                            page = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"][no - 1]
                            start = int(page["queued_us"])
                            parts = queues[key]["parts_us"]
                            self.assertEqual(queues[key]["before_first_dispatch_us"], max(0, first - start))
                            self.assertEqual(sum(sum(v.values()) for v in parts.values()) + queues[key]["other_us"],
                                             max(0, first - start))
                            for phase in ("metadata", "content"):
                                wave = trial["preparation_waves"][0][phase]
                                self.assertEqual(sum(parts[phase].values()),
                                                 max(0, int(wave["started_us"]) - max(int(wave["queued_us"]), start)))
                    self.assertEqual("queue_writer_runtime" in item["writer_files"], runtime and item["side"] == "candidate")
                    if runtime and item["side"] == "candidate":
                        files = item["writer_files"]
                        queues = files["queue_writer_runtime"]
                        self.assertEqual(queues["after_deadline"] is None, files["p99_overrun"] is None)
                        for key, no in (("selected", 1024), ("p99", files["p99_writer_page"])):
                            page = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"][no - 1]
                            self.assertEqual(queues[key]["queue_us"], int(page["dispatched_us"]) - int(page["queued_us"]))
                    self.assertEqual("writer_elapsed_us" in item, runtime)
                    self.assertEqual("writer_runtime_observations" in item, runtime and item["side"] == "candidate")
                    if runtime:
                        self.assertEqual(item["writer_elapsed_us"]["manifest_us"], sum(
                            int(s["manifest_end_us"]) - int(s["manifest_start_us"]) for s in trial["sweeps"]))
                    if writing_window:
                        activity = item["window_activity"]
                        self.assertEqual(activity["ordinary_turns"], len(trial["idle_windows"]))
                        self.assertEqual(activity["analysis_turns"], len(trial["analysis_turns"]))
                        self.assertEqual(activity["turn_overruns"], int(trial["idle_report"]["overruns"]))
                        self.assertEqual(activity["analysis_turn_us"], sum(
                            int(t["end_us"]) - int(t["begin_us"]) for t in trial["analysis_turns"]))
                        self.assertEqual(activity["pre_shutdown_removals"], sum(
                            len(batch["removals"]) for batch in trial["drain_batches"] if not batch["shutdown"]))
                        self.assertEqual(activity["producer_wait_us"], int(trial["status"]["capture_backpressure_us"]))
                    if both_writing or (writing and item["side"] == "candidate"):
                        for key in ("progress_before", "progress_after"):
                            self.assertGreaterEqual(gate[key]["completed_pages"], 128)
                            limit = 192 if writing_depth and item["side"] == "candidate" else 384
                            self.assertLessEqual(gate[key]["queued_pages"], limit)
                    else:
                        self.assertEqual(gate["read_pages"], 0 if not writing and item["side"] == "baseline" else 384)
                    self.assertEqual(gate["long_revisit_us"] is None, not writing and item["side"] == "baseline")
                if multiple:
                    pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
                    order = [int(p["id"].split(":")[0]) for p in pages]
                    if both_writing or (writing and item["side"] == "candidate"):
                        keys = [int(r["id"]) for r in trial["capture_request_profile"]["requests"]]
                        order = [keys.index(k) + 1 for k in order]
                    self.assertEqual(item["request_fairness"]["page_order"], order)
                # Assign each surviving ordinal to the first sample that contains it.
                for marker, key in [("before_idle", "carried_into_idle"),
                                    ("last_event_return", "through_extra_callback"),
                                    ("completion_poll", "through_completion_poll"),
                                    ("capture_joined", "through_capture_join"),
                                    ("writer_joined", "through_writer_join")]:
                    end = int(q[marker]["pops"]) + int(q[marker]["depth"])
                    self.assertEqual(origin["shutdown_origin_totals"][key], sum(i < end for i in remaining))
                    remaining = [i for i in remaining if i >= end]
                self.assertFalse(remaining)
                for kind in ("metadata", "content"):
                    ledger = trial[kind + "_preparation"].get("worker_dispatch")
                    waits = []
                    for i, wave in enumerate(trial["preparation_waves"]):
                        clocks = [int(wave[kind][key + "_us"]) for key in
                                  ("queued", "started", "finished", "ready", "taken")]
                        waits.append(clocks[1] - clocks[0])
                        if i:
                            costs = timing["scheduled_reads"][i - 1]["preparation_stages_us"]
                            self.assertEqual([costs[kind + "_" + key + "_us"] for key in
                                              ("queue", "worker", "publish", "ready_to_take")],
                                             [clocks[j + 1] - clocks[j] for j in range(4)])
                    if ledger is None:
                        self.assertIsNone(timing["preparation_dispatch"])
                    else:
                        self.assertEqual(timing["preparation_dispatch"][kind],
                                         dict(worker_dispatch=ledger, longest_wave=waits.index(max(waits))))
                capture = item["capture_timing"]
                pages = [j for j in trial["jobs"] if j.get("family", M["PAGE"]) == M["PAGE"]]
                cost = item["page_cost"]
                setup = [int(p["write_start_us"]) - int(p["dispatched_us"]) for p in pages]
                self.assertEqual(cost["first_setup_us"], C["summary"](setup[:1]))
                self.assertEqual(cost["later_setup_us"], C["summary"](setup[1:]))
                self.assertEqual(cost["page_flush_us"]["total"], item["writer_work_us"]["flush"])
                self.assertEqual(cost["page_cost_totals"]["excess_us"], 0)
                self.assertIsNone(item["selected_page"]["page_overrun"])
                depth = 192 if page_depth and item["side"] == "candidate" else 384
                self.assertEqual(capture["selected_capture"]["prior_writer_page"], 1024 - depth)
                self.assertEqual(capture["after_dispatch_distribution"]["samples"], 1024 - depth)
                self.assertEqual("page_depth_costs" in capture, page_depth)
                if page_depth:
                    costs = capture["page_depth_costs"]
                    self.assertEqual(costs["capture_queue_limit"], depth)
                    self.assertEqual(costs["first_read_to_last_close_us"],
                                     int(pages[-1]["close_end_us"]) - int(pages[0]["read_start_us"]))
                self.assertEqual(capture["capture_totals"]["after_dispatch_us"], sum(
                    max(0, int(pages[i]["read_start_us"]) - max(int(pages[i - 1]["queued_us"]),
                                                                int(pages[i - depth]["dispatched_us"])))
                    for i in range(depth, 1024)))
                self.assertEqual(capture["capture_wait_outcomes"] is None,
                                 "capture_backpressure_relieved" not in trial["status"])
                self.check_locks(trial, item)
                self.assertEqual("unlock_bounds" in item, "pop_handoff_schema" in trial and
                                 "diagnostic_admissions" in trial)
                self.assertEqual("fill_observations" in item, "wait_handoff_schema" in trial and
                                 "diagnostic_admissions" in trial)
                if "fill_observations" in item:
                    expected = [(i, w) for i, w in enumerate(trial["idle_windows"], 1) if w["queue_fill"]]
                    for (index, w), fill in zip(expected, item["fill_observations"], strict=True):
                        self.assertEqual(fill["window"], index)
                        trigger = expected_depths[item["side"]]
                        self.assertEqual(fill["admission_number"], int(w["idle_entry_queue"]["pops"]) + trigger)
                        i = fill["admission_number"] - 1
                        self.assertEqual(int(trial["diagnostic_admissions"]["depth_before"][i]), trigger - 1)
                        self.assertEqual(trial["diagnostic_admissions"]["inserted_us"][i], w["queue_fill"]["inserted_us"])
                        self.assertEqual(fill["service"] == "none", w["deadline_ms"] is None)
                        calls = [c for c in w["wait_requests"] if
                                 ((c.get("notice_handoff") or {}).get("first_post") or {}).get("kind") == "fill"]
                        notice = fill["fill_notification"]
                        self.assertEqual(notice is None, not calls)
                        if calls:
                            hand = calls[0]["notice_handoff"]
                            self.assertEqual(notice["fill_to_wake"] is not None, hand["observed_at_wake"])
                            if hand["observed_at_wake"]:
                                self.assertEqual(notice["fill_to_wake"]["duration_us"],
                                                 int(hand["wake_us"]) - int(hand["first_post"]["notify_us"]))
                if "unlock_bounds" in item:
                    admissions = trial["diagnostic_admissions"]
                    by_count = {}
                    for i, (stamp, prior) in enumerate(zip(admissions["inserted_us"], admissions["depth_before"])):
                        by_count.setdefault(i - int(prior), int(stamp))
                    rows = [r for b in trial["drain_batches"] for r in b["removals"]]
                    lower = [max(0, int(r["pop_handoff"]["unlocked_us"]) - by_count.get(i, 2**64))
                             for i, r in enumerate(rows, 1)]
                    self.assertEqual(item["unlock_bounds"]["post_unlock_min_us"], sum(lower))
                    self.assertEqual(item["unlock_bounds"]["positive_bounds"], sum(v > 0 for v in lower))
                    for interval, (i, delay) in zip(item["unlock_bounds"]["post_unlock_intervals"],
                                                    ((i, n) for i, n in enumerate(lower, 1) if n), strict=True):
                        span = interval["post_unlock_progress"]
                        self.assertEqual((interval["pop_number"], span["duration_us"]), (i, delay))
                        self.assertEqual(span["writer_insertions"] + span.get("traversal_insertions", span["traversal_inserted"]),
                                         sum(by_count[i] < int(tick) < by_count[i] + delay
                                             for tick in admissions["inserted_us"]))
                        self.assertEqual(span["cycle_interval"] is not None, "consumer_cycle_profile" in trial)
                        self.assertEqual("state_observations" in span, "consumer_state_profile" in trial)
                        if "state_observations" in span:
                            observed = span["state_observations"]
                            profile = trial["consumer_state_profile"]
                            lo, hi = by_count[i], by_count[i] + delay
                            self.assertEqual([s["sample"] for s in observed["interior_state_samples"]],
                                             [n for n, r in enumerate(profile["state_readings"], 1)
                                              if lo < int(r["start_us"]) and int(r["end_us"]) < hi])
                            self.assertEqual(sum(observed["observer_phases_us"].values()), delay)
                            self.assertEqual("observer_detail_us" in observed, profile["schema"] == "kn.consumer_states.v2")
                writer = item["writer_progress"]
                self.assertEqual("pop_handoff_metrics" in item, "pop_handoff_schema" in trial)
                if "pop_handoff_schema" in trial:
                    entries = item["pop_handoff_metrics"]["writer_handoffs"]
                    self.assertEqual([r["writer_page"] for r in entries],
                                     [i for i, p in enumerate(pages, 1) if p["reporting"]["consumer_wait"]])
                    self.assertEqual(sum(sum(r["previous_entry_us"].values()) + r["other_to_first_pop_us"]
                                         for r in entries), writer["writer_progress_totals"]["first_pop_us"])
                self.assertEqual(sum(writer["before_first_pop_us"].values()),
                                 writer["writer_progress_totals"]["first_pop_us"])
                self.assertEqual("short_request" in writer["before_first_pop_us"], writing)
                if writing:
                    action, = [a for a in trial["consumer_activities"] if a["task"] == "short_request"]
                    a, b = int(action["begin_us"]), int(action["end_us"])
                    bundles = [int(op["end_us"]) for op in trial["consumer_activities"] if op["task"] == "bundle"]
                    for wave, observation in enumerate(timing["scheduled_reads"]):
                        start = int(pages[observation["writer_page"] - 1]["writer_return_us"])
                        self.assertEqual(observation["prior_consumer_us"]["short_request"],
                                         max(0, min(b, bundles[wave]) - max(a, start)))
                    expected_us = sum(max(0, min(b, start + w["first_pop_us"]) - max(a, start))
                                      for w in writer["writer_wait_timeline"]
                                      for start in [int(pages[w["writer_page"] - 1]["reporting"]["first_wait_us"])])
                    self.assertEqual(writer["before_first_pop_us"]["short_request"], expected_us)
                self.assertEqual(writer["selected_writer_wait"] is None,
                                 pages[-1]["reporting"]["consumer_wait"] is None)
                self.assertEqual(capture["capture_totals"]["room_at_start_us"], sum(
                    int(pages[i]["read_start_us"]) - int(pages[i - 1]["queued_us"])
                    for i in range(depth + 1, 1024)
                    if int(pages[i - depth]["dispatched_us"]) < int(pages[i - 1]["queued_us"])))
                active = timing["image_occupancy_us"]
                self.assertEqual(active["union_us"] + active["repeated_us"],
                                 sum(row["page_to_read_us"] for row in timing["scheduled_reads"]))
                for row in timing["scheduled_reads"]:
                    self.assertEqual(row["admission_intervals_us"]["prior_bundle_us"],
                                     sum(row["prior_consumer_us"].values()))
                extra = {int(w["after_turn"]) for w in trial["idle_windows"] if w["deadline_ms"] is not None}
                expected = []
                drains = iter(trial["drain_batches"][:-1])
                for n, turn in enumerate(trial["analysis_turns"]):
                    for step in turn["decisions"]:
                        if step["selected"] != "pipeline_events":
                            continue
                        batch = next(drains)
                        if n in extra:
                            expected.append((n, int(step["events"]), int(batch["budget_ms"]), len(batch["removals"])))
                self.assertEqual([(r["after_turn"], r["selection_depth"], r["budget_ms"], r["pops"])
                                  for r in item["idle_diagnostic_drains"]], expected)
                self.assertIsNone(next(drains, None))
                by_pop = {int(r["pop_number"]): r["record_cost"] for b in trial["drain_batches"] for r in b["removals"]}
                for row in item["idle_diagnostic_drains"]:
                    record = row["terminal_record"]
                    self.assertEqual(sum(row["exit_to_decision_parts_us"].values()), row["exit_to_last_decision_us"])
                    self.assertEqual(record is None, not row["pops"])
                    if record:
                        schema = trial["drain_summary"]["normal"]["record_cost"]["schema"]
                        for key in ("watch_lock", "watch_copy"):
                            self.assertEqual(key in record["record_parts_us"], schema != "kn.record_cost.v4")
                        self.assertEqual(sum(record["record_parts_us"].values()), record["record_us"])
                        cost = by_pop[record["pop_number"]]
                        self.assertEqual("before_record_parts_us" in record, "pop_handoff_schema" in trial)
                        if "pop_handoff_schema" in trial:
                            self.assertEqual(sum(record["before_record_parts_us"].values()), record["before_record_us"])
                        self.assertEqual("classification_parts_us" in record, "classification_schema" in trial)
                        if "classification_schema" in trial:
                            outer, inner = cost["prepare_ends_us"], cost["classification_ends_us"]
                            ticks = list(map(int, [outer["observation"], inner["category_lookup"], inner["event_category"],
                                                   inner["maliciousness"], outer["classification"]]))
                            keys = ("category_lookup", "event_category", "maliciousness", "assessment_policy")
                            self.assertEqual(record["classification_parts_us"],
                                             {k: ticks[i + 1] - ticks[i] for i, k in enumerate(keys)})
                        self.assertEqual(sum(record[key] for key in ("before_record_us", "record_us", "after_record_us")),
                                         row["last_pop_to_exit_us"])
                        self.assertEqual(record["dispatch_status"] == "not_recorded", "last_record_dispatch" not in trial)
                windows = item["end_wait_drains"]
                self.assertEqual(item["writer_pressure_parts_us"]["end_before"], sum(w["before_us"] for w in windows))
                self.assertEqual(item["writer_pressure_parts_us"]["end_late"],
                                 sum(w["late_wake_us"] + w["relock_us"] for w in windows))
                self.assertEqual(set(item["crossing_to_sample_us"]), {"at_resume", "other"})
                for row in (item["longest_read_to_close"], item["selected_page"]):
                    self.assertEqual(row["page_queue_us"], sum(row["page_queue_parts_us"].values()))
            # On a separate copy, pin the limit to the shortest page
            # and expose all positive writer waits for interval replay.
            # Cover strict equality and an actual overrun through the CLI.
            with tempfile.TemporaryDirectory(prefix="kn-backlog-") as limited:
                copy = Path(limited)
                durations = []
                for i in range(1, 5):
                    raw = C["raw_path"](root, i).read_bytes()
                    C["raw_path"](copy, i).write_bytes(raw)
                    durations.append([int(j["close_end_us"]) - int(j["read_start_us"])
                                      for j in json.loads(raw)["runs"][1]["jobs"] if j.get("family", M["PAGE"]) == M["PAGE"]])
                bound = min(map(min, durations))
                tight = dict(plan, idle_load_limits=dict(plan["idle_load_limits"], read_to_close_us=bound,
                                                        shutdown_pops=0, writer_wait_us=0, run_wait_us=0))
                limited_pin = C["publish"](copy / C["PLAN"], tight)
                for i, attempt in enumerate(attempts[:4], 1):
                    C["publish"](C["outcome_path"](copy, i), dict(attempt, plan_sha256=limited_pin))
                snap = C["snapshot"](copy, tight, limited_pin)
                over = self.call(copy, limited_pin, snap, "--page", "384", code=2)
                self.assertEqual(over["verdict"], "exceeded")
                for side, arm in over["page_backlog_arms"].items():
                    summary = arm["writer_files"]["p99_deadlines"]
                    indices = [s["slot"] for s in over["page_backlog_slots"] if s["side"] == side]
                    groups = arm["writer_limit_shutdown"]["writer_limit_groups"]
                    self.assertEqual(sorted(i for slots in groups.values() for i in slots), indices)
                    for i in indices:
                        exceeded = over["page_backlog_slots"][i - 1]["exceeded"]
                        self.assertEqual(i in groups["both"] + groups["wait_only"], "run_wait_us" in exceeded)
                        self.assertEqual(i in groups["both"] + groups["shutdown_only"], "shutdown_pops" in exceeded)
                    expected = {i: sorted(durations[i - 1])[1013] - bound for i in indices}
                    self.assertEqual(summary["observed_runs"], len(indices))
                    self.assertEqual(summary["late_p99_slots"], [i for i in indices if expected[i] > 0])
                    self.assertEqual(summary["excess_us"], sum(expected.values()))
                for item, elapsed in zip(over["page_backlog_slots"], durations, strict=True):
                    total = item["page_cost"]["page_cost_totals"]
                    self.assertEqual(total["late_page_count"], sum(v > bound for v in elapsed))
                    self.assertEqual(total["excess_us"], sum(max(0, v - bound) for v in elapsed))
                    selected = item["selected_page"]["page_overrun"]
                    self.assertEqual(selected["excess_us"] if selected else 0, elapsed[383] - bound)
                    trial = json.loads(C["raw_path"](copy, item["slot"]).read_bytes())["runs"][1]
                    self.check_late_queue(trial, item, bound)
                    self.check_prior_flushes(trial, item, bound, 384)
                    self.check_first_pop_limits(trial, item, tight["idle_load_limits"])
                    self.check_ranked_deadline(trial, item, bound)
                    self.check_residence(trial, item, 0)
                    self.check_zero_wait_limit(trial, item)
                    if "diagnostic_admissions" in trial:
                        final = [r for b in trial["drain_batches"] if b["shutdown"] for r in b["removals"]]
                        origin = item["shutdown_origin"]
                        excess = origin["shutdown_excess"]
                        self.assertEqual(excess is not None, bool(final))
                        if final:
                            number = int(final[0]["pop_number"])
                            self.assertEqual(excess["surviving_admission"], number)
                            interval = origin["refill_timing"]["final_interval"]
                            delta = None
                            if interval:
                                tick = int(trial["diagnostic_admissions"]["inserted_us"][number - 1])
                                call = trial["idle_windows"][-1]["wait_requests"][interval["wait_request"] - 1]
                                delta = tick - int(call["deadline_us"])
                            self.assertEqual(excess["admitted_minus_deadline_us"], delta)
                        for window in item["post_turn"]["post_turn_windows"]:
                            state = window["turn_occupancy"]
                            self.assertEqual(state["shutdown_crossing"]["above_before_deadline_us"] > 0,
                                             state["queued_before_deadline"] > 0)
                if arrival:
                    slots = over["page_backlog_slots"]
                    values = [s["overdue_requests"]["overdue_request_totals"] for s in slots]
                    for s, t in zip(slots, values, strict=True):
                        prior = s["late_page_work"]["overdue_wait"]["prior_flushes"]
                        actual = s["overdue_requests"]["overdue_flushes"]
                        order = s["request_fairness"]["page_order"]
                        self.assertEqual(t["long_late_pages"] + t["short_late_pages"], s["late_pages"]["pages"])
                        self.assertEqual(t["long_only_us"] + t["short_only_us"] + t["both_us"],
                                         s["late_queue"]["late_queue_totals"]["union_us"])
                        groups = ("long_only", "short_only", "both")
                        for name in groups:
                            self.assertEqual(sum(t[f"{name}_{key}_us"] for key in M["QUEUE"]), t[name + "_us"])
                            self.assertEqual(t[f"{name}_flush_us"],
                                             t[f"short_flush_{name}_us"] + t[f"long_flush_{name}_us"])
                        for key in M["QUEUE"]:
                            self.assertEqual(sum(t[f"{name}_{key}_us"] for name in groups),
                                             s["late_queue"]["late_queue_totals"][key + "_us"])
                        for f, r in zip(actual, prior, strict=True):
                            self.assertEqual(f["writer_page"], r["writer_page"])
                            self.assertEqual(f["request"], ("long", "short")[order[f["writer_page"] - 1] - 1])
                            self.assertEqual(f["long_only_us"] + f["short_only_us"] + f["both_us"], r["flush_union_us"])
                    for side, arm in over["page_backlog_arms"].items():
                        series = [v for s, v in zip(slots, values, strict=True) if s["side"] == side]
                        self.assertEqual(arm["overdue_requests"], dict(observed_runs=2, overdue_request_totals={
                            k: sum(v[k] for v in series) for k in values[0]}))
                    pairs = over["overdue_request_comparison"]["overdue_request_pairs"]
                    for pair, a, b in zip(pairs, (0, 3), (1, 2), strict=True):
                        self.assertEqual(pair["candidate_minus_baseline"], {k: values[b][k] - v for k, v in values[a].items()})
                for pair, a, b in zip(over["late_queue_comparison"]["late_queue_pairs"], (0, 3), (1, 2), strict=True):
                    totals = [over["page_backlog_slots"][i]["late_queue"]["late_queue_totals"] for i in (a, b)]
                    self.assertEqual(pair["candidate_minus_baseline"], {k: totals[1][k] - v for k, v in totals[0].items()})

            # Private copies get fresh pins. Invalid admission clocks
            # are rejected by the paired reader. Extensions interpreted
            # only by the backlog reader must fail the entire comparison.
            def copy_with_change(other, mutate):
                self.assertEqual(C["publish"](other / C["PLAN"], plan), pin)
                changed_slot = False
                for i, attempt in enumerate(attempts[:4], 1):
                    raw = C["raw_path"](root, i).read_bytes()
                    doc = json.loads(raw)
                    if not changed_slot and mutate(doc["runs"][1]):
                        raw = json.dumps(doc, separators=(",", ":")).encode()
                        changed_slot = i
                    C["raw_path"](other, i).write_bytes(raw)
                    C["publish"](C["outcome_path"](other, i),
                                 dict(attempt, plan_sha256=pin, receipt_sha256=hashlib.sha256(raw).hexdigest()))
                self.assertTrue(changed_slot)
                return changed_slot, C["snapshot"](other, plan, pin)

            # A missing handoff trace in an ordinary pressure run is
            # unmeasured. It must not dilute the other run in that arm.
            def remove_handoffs(trial):
                if not trial.pop("wait_handoff_schema", None):
                    return False
                for window in trial["idle_windows"]:
                    for call in window["wait_requests"]:
                        call.pop("notice_handoff", None)
                return True

            ordinary_control = not states and not page_depth and not multiple and not recheck
            if ordinary_control and all(result["page_backlog_slots"][i]["analysis_wait_lag"] for i in (0, 3)):
                with tempfile.TemporaryDirectory(prefix="kn-backlog-") as second:
                    other = Path(second)
                    changed_slot, other_pin = copy_with_change(other, remove_handoffs)
                    self.assertEqual(changed_slot, 1)
                    mixed = self.call(other, pin, other_pin, code=0 if expect_complete else 2)
                    self.assertEqual(mixed["verdict"], result["verdict"])
                    self.assertIsNone(mixed["page_backlog_slots"][0]["analysis_wait_lag"])
                    arm = mixed["page_backlog_arms"]["baseline"]["analysis_wait_lag"]
                    self.assertEqual((arm["measured_runs"], arm["unmeasured_slots"]), (1, [1]))
                    self.assertEqual(arm["by_reason"], result["page_backlog_slots"][3]["analysis_wait_lag"]["by_reason"])

            # Only ordinary pressure controls allow legacy recordings without
            # admission clocks. Keep those observed but outside timed totals.
            if ordinary_control and all(result["page_backlog_slots"][i]["diagnostic_residence"] for i in (0, 3)):
                with tempfile.TemporaryDirectory(prefix="kn-backlog-") as second:
                    other = Path(second)
                    changed_slot, other_pin = copy_with_change(other, lambda t: t.pop("diagnostic_admissions", None))
                    self.assertEqual(changed_slot, 1)
                    mixed = self.call(other, pin, other_pin, code=0 if expect_complete else 2)
                    arm = mixed["page_backlog_arms"]["baseline"]
                    self.assertEqual((arm["observed"], arm["unclocked_slots"]), (2, [1]))
                    self.assertEqual(mixed["verdict"], result["verdict"])
                    self.assertEqual(arm["diagnostic_residence"], result["page_backlog_slots"][3]["diagnostic_residence"])
                    untimed = mixed["page_backlog_slots"][0]
                    self.assertIsNone(untimed["diagnostic_residence"])
                    self.assertIsNone(untimed["shutdown_origin"]["shutdown_boundaries"])
                    self.assertEqual(untimed["exceeded"], result["page_backlog_slots"][0]["exceeded"])

            def reject_copy(mutate, message=None):
                with tempfile.TemporaryDirectory(prefix="kn-backlog-") as second:
                    other = Path(second)
                    broken, other_pin = copy_with_change(other, mutate)
                    if message is None:
                        partial = self.call(other, pin, other_pin, code=2)
                        self.assertEqual(partial["verdict"], "inconclusive")
                        bad = partial["page_backlog_slots"][broken - 1]
                        self.assertEqual(bad["outcome"], "invalid")
                        self.assertNotIn("reference_recheck", bad)
                        self.assertNotIn("diagnostic_residence", bad)
                        self.assertNotIn("diagnostic_budgets", bad)
                        self.assertNotIn("pop_lock_peaks", bad)
                        self.assertNotIn("writer_first_pop", bad)
                        self.assertNotIn("writer_limit_shutdown", bad)
                        self.assertNotIn("shutdown_origin", bad)
                        self.assertNotIn("poll_gaps", bad)
                        self.assertNotIn("fill_observations", bad)
                        self.assertNotIn("unlock_bounds", bad)
                        arm = partial["page_backlog_arms"][bad["side"]]["consumer_progress"]
                        self.assertLessEqual(max(arm["fill_runs"], arm["unlock_runs"]), 1)
                        pairs = partial["shutdown_origin_comparison"]["shutdown_origin_pairs"]
                        self.assertEqual([p["pair"] for p in pairs], [2 if broken <= 2 else 1])
                        return
                    with self.assertRaisesRegex(ValueError, message):
                        M["analyze"](other, pin, other_pin)
                    self.call(other, pin, other_pin, code=1)

            if recheck:
                reject_copy(remove_handoffs)
                reject_copy(lambda t: t.pop("diagnostic_admissions", None))
                reject_copy(lambda t: t["preparation_waves"][2].pop("reference_recheck"))

            if any(item["writer_files"]["measured_journals"] for item in result["page_backlog_slots"][:4]):
                def remove_steps(trial):
                    return next((j.pop("journal_steps") for j in trial["jobs"] if "journal_steps" in j), False)

                reject_copy(remove_steps, "partial journal step coverage")

            if any(item["writer_files"]["measured_verifications"] for item in result["page_backlog_slots"][:4]):
                def downgrade_steps(trial):
                    for job in trial["sweeps"]:
                        detail = job.get("journal_steps", {})
                        if detail.get("schema") == "kn.journal_steps.v2":
                            detail["schema"] = "kn.journal_steps.v1"
                            for key in ("transaction_check_start_us", "transaction_check_end_us", "member_checks"):
                                del detail[key]
                            return True
                    return False

                reject_copy(downgrade_steps, "partial verification coverage")

                def late_open(trial):
                    for job in trial["sweeps"]:
                        detail = job.get("journal_steps", {})
                        if detail.get("schema") == "kn.journal_steps.v2":
                            detail["member_checks"][0]["read"]["open_end_us"] = str(int(detail["members_verified_us"]) + 1)
                            return True
                    return False

                reject_copy(late_open, "reversed verification clocks")

            if any(s["dispatch_totals"] is not None for s in result["page_backlog_slots"][:4]):
                def wrong_switches(trial):
                    if "consumer_dispatch_profile" not in trial:
                        return False
                    trial["consumer_dispatch_profile"]["dispatch_readings"].append({})
                    return True

                timed = any("observer_timing_us" in s.get("consumer_cycle_observations", {}).get("state_queries", {})
                            for s in result["page_backlog_slots"][:4])
                reject_copy(wrong_switches, None if sampled_early or timed else "dispatch and state populations differ")

            if timed_plan or observer_cost:
                def downgrade(trial):
                    if "consumer_state_profile" not in trial:
                        return False
                    profile = trial["consumer_state_profile"]
                    profile["schema"] = "kn.consumer_states.v1"
                    for row in profile["state_readings"]:
                        del row["state_call"], row["sampler_wait"]
                    return True

                reject_copy(downgrade)

            def misplaced(trial):
                if "consumer_state_profile" in trial:
                    return False
                trial["consumer_dispatch_profile"] = {}
                return True

            if page_depth or multiple:
                reject_copy(misplaced)
                marker = "capture_request_profile" if multiple else "capture_queue_limit"
                reject_copy(lambda t: t.pop(marker, None))
                if writing_depth:
                    reject_copy(lambda t: t.pop("capture_queue_limit", None))
                if activity:
                    reject_copy(lambda t: t.pop("worker_activity_profile", None) or False)
                if delivery:
                    reject_copy(lambda t: t.pop("worker_delivery_profile", None) or False)
                if runtime:
                    reject_copy(lambda t: t.pop("writer_runtime_profile", None) or False)
                if writing_window:
                    reject_copy(lambda t: t.pop("idle_window_ms", None))
                reject_copy(remove_handoffs)
                reject_copy(lambda t: t.pop("diagnostic_admissions", None))
            elif recheck:
                # The paired replay must already have excluded this slot.
                reject_copy(misplaced)
            elif observer_cost:
                reject_copy(misplaced)
                reject_copy(lambda t: t.pop("consumer_dispatch_profile", None))
            elif sampled_early:
                reject_copy(lambda t: t.pop("consumer_dispatch_profile", None))
            else:
                reject_copy(misplaced, "dispatch sampling outside the owned state trial")

            def missing_lock(trial):
                if trial.get("pop_handoff_schema") != "kn.pop_handoff.v2":
                    return False
                row = next(r for b in trial["drain_batches"] for r in b["removals"])
                del row["pop_lock"]
                return True

            if any("pop_lock_peaks" in item for item in result["page_backlog_slots"]):
                reject_copy(missing_lock)

            def wrong_admission(trial):
                if "diagnostic_admissions" not in trial:
                    return False
                trial["diagnostic_admissions"]["depth_before"][0] = "1"
                return True

            if any(item["shutdown_origin"]["refill_timing"] for item in result["page_backlog_slots"]):
                reject_copy(wrong_admission)

            def wrong_fill(trial):
                for window in trial["idle_windows"]:
                    for call in window["wait_requests"]:
                        post = (call.get("notice_handoff") or {}).get("first_post")
                        if post and post["kind"] == "fill":
                            post["posted_us"] = str(int(window["queue_fill"]["posted_us"]) + 1)
                            return True
                return False

            def wrong_budget(trial):
                if trial["drain_summary"]["schema"] != "kn.diagnostic_drain.v3":
                    return False
                for batch in trial["drain_batches"][:-1]:
                    if batch["exit_reason"] != "limit":
                        batch["exit_check_us"] = str(int(batch["drain_end_us"]) + 1)
                        return True
                return False

            if any(call["exit_reason"] != "limit" for row in result["page_backlog_slots"]
                   for call in row["diagnostic_budgets"] or []):
                reject_copy(wrong_budget)

            def wrong_profile(trial):
                if "consumer_cycle_profile" not in trial:
                    return False
                trial["consumer_cycle_profile"]["close_win32"] = "1"
                return True

            if any(arm["consumer_progress"]["first_fill_posts"] for arm in result["page_backlog_arms"].values()):
                reject_copy(wrong_fill)
            if cycles:
                reject_copy(wrong_profile)
            if states:
                reject_copy(lambda t: t.pop("diagnostic_admissions", None))
                reject_copy(lambda t: t.pop("consumer_state_profile", None))

            def wrong_ticket(trial):
                record = trial["content_preparation"].get("worker_dispatch")
                if record is None:
                    return False
                winner = record["longest"]
                winner["ticket"] = str(int(winner["ticket"]) % 4 + 1)
                with self.assertRaisesRegex(ValueError, "worker ledger does not match"):
                    M["preparation_stages"](trial)
                return True

            def partial_wait(trial):
                return trial["status"].pop("capture_backpressure_timeouts", None) is not None

            if any(item["image_timing"]["preparation_dispatch"] for item in result["page_backlog_slots"]):
                # This mutates the first baseline slot. In v18 both arms
                # validate delivery during paired replay, before backlog
                # analysis. The invalid slot must stay out of comparisons.
                reject_copy(wrong_ticket, None if activity else "worker ledger does not match")
            if any(item["capture_timing"]["capture_wait_outcomes"] for item in result["page_backlog_slots"]):
                # v10 requires both counters in paired replay. Other plans
                # leave the optional wait counters to the backlog reader.
                reject_copy(partial_wait, None if page_depth else "partial capture wait accounting")

            self.call(root, "1" * 64, saved, code=1)
            self.call(root, pin, "2" * 64, code=1)

            real = C["read_bytes"]
            reads = 0

            def changed(path, cap):
                nonlocal reads
                raw = real(path, cap)
                if path == C["raw_path"](root, 1):
                    reads += 1
                    if reads == 2:
                        return raw + b" "
                return raw
            # Both decodes must correspond to the hash-bound snapshot bytes.
            with patch.dict(C, read_bytes=changed), self.assertRaisesRegex(ValueError, "changed during replay"):
                M["analyze"](root, pin, saved)
            C["raw_path"](root, 1).write_bytes(b"{}")
            C["raw_path"](root, 4).unlink()
            failed = self.call(root, pin, saved, "--page", "1", code=2)
            self.assertEqual(failed["verdict"], "inconclusive")
            self.assertEqual([r["outcome"] for r in failed["page_backlog_slots"]],
                             ["digest_mismatch", "observed", "observed", "unreadable"])
            self.assertNotIn("selected_page", failed["page_backlog_slots"][0])
            base = failed["page_backlog_arms"]["baseline"]
            self.assertEqual(base["unobserved_slots"], [1, 4])
            self.assertFalse(any(base["writer_limit_shutdown"]["writer_limit_groups"].values()))
            self.assertIsNone(base["writer_limit_shutdown"]["survivor_totals"])
            self.assertNotIn("writer_limit_shutdown", failed["page_backlog_slots"][0])
            self.assertIsNone(base["diagnostic_residence"])
            self.assertEqual(base["unclocked_slots"], [])
            self.assertEqual(sum(group["breaches"] for group in base["shutdown_boundaries"].values()), 0)
            self.assertEqual(base["all_pages"]["pages"], 0)
            self.assertIsNone(base["all_pages"]["page_queue_us"]["maximum"])
            self.assertIsNone(base["post_turn"])
            self.assertIsNone(base["writer_files"])
            self.assertNotIn("writer_files", failed["page_backlog_slots"][0])
            self.assertNotIn("post_turn", failed["page_backlog_slots"][0])
            self.assertEqual(failed["post_turn_comparison"]["overall"], dict(pairs=0, post_turn_deltas={}))
            self.assertIsNone(base["shutdown_origin"])
            self.assertNotIn("shutdown_origin", failed["page_backlog_slots"][0])
            self.assertNotIn("diagnostic_budgets", failed["page_backlog_slots"][0])
            self.assertEqual(base["diagnostic_budgets"], M["budget_summary"]([]))
            self.assertEqual(failed["shutdown_origin_comparison"]["overall"], dict(pairs=0, shutdown_origin_deltas={}))
            self.assertIsNone(base["late_queue"])
            self.assertNotIn("late_queue", failed["page_backlog_slots"][0])
            self.assertIsNone(base["late_page_work"])
            self.assertNotIn("late_page_work", failed["page_backlog_slots"][0])
            self.assertEqual(failed["late_queue_comparison"]["overall"], dict(pairs=0, late_queue_deltas={}))
            self.assertIsNone(base["page_cost"])
            self.assertNotIn("page_cost", failed["page_backlog_slots"][0])
            self.assertEqual(failed["page_cost_comparison"]["overall"], dict(pairs=0, page_cost_deltas={}))
            self.assertIsNone(base["writer_work_us"])
            self.assertIsNone(base["writer_pressure_parts_us"])
            self.assertIsNone(base["crossing_to_sample_us"])
            self.assertIsNone(base["image_timing_totals"])
            self.assertIsNone(base["page_to_read_us"]["p99"])
            self.assertNotIn("image_timing", failed["page_backlog_slots"][0])
            self.assertNotIn("capture_timing", failed["page_backlog_slots"][0])
            self.assertNotIn("writer_progress", failed["page_backlog_slots"][0])
            self.assertNotIn("writer_queue_arrivals", failed["page_backlog_slots"][0])
            self.assertNotIn("writer_first_pop", failed["page_backlog_slots"][0])
            self.assertNotIn("request_close", failed["page_backlog_slots"][0])
            self.assertNotIn("overdue_requests", failed["page_backlog_slots"][0])
            if arrival:
                self.assertIsNone(base["overdue_requests"])
                self.assertEqual(failed["overdue_request_comparison"]["overall"], dict(pairs=0, overdue_request_deltas={}))
            if arrival:
                self.assertFalse(failed["request_close_comparison"]["request_close_pairs"])
                self.assertTrue(all(group["pairs"] == 0 for group in
                                    failed["request_close_comparison"]["by_short_close"].values()))
            self.assertIsNone(base["writer_first_pop"])
            self.assertIsNone(base["writer_queue_arrivals"])
            self.assertEqual(failed["page_backlog_arms"]["baseline"]["consumer_progress"], M["progress_summary"]([]))
            self.assertEqual(failed["writer_progress_comparison"]["overall"], dict(pairs=0, writer_progress_deltas={}))
            self.assertEqual(failed["capture_comparison"]["overall"], dict(pairs=0, capture_deltas={}))
            self.assertEqual(failed["image_comparison"]["overall"], dict(pairs=0, image_deltas={}))
            self.assertNotIn("end_wait_drains", failed["page_backlog_slots"][0])
            self.assertNotIn("crossing_to_sample_us", failed["page_backlog_slots"][0])
            self.assertNotIn("exceeded", failed["page_backlog_slots"][0])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--snapshot-sha256")
    args = parser.parse_args()
    if any(vars(args).values()):
        if not all(vars(args).values()):
            parser.error("specify the directory and both digests together")
        SAVED = args.directory, args.plan_sha256, args.snapshot_sha256
    unittest.main(argv=[sys.argv[0]], verbosity=2)
