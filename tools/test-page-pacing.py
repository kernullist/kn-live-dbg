"""Controls for the owned page pacing comparison, including release and read boundaries."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest


TOOL = Path(__file__).resolve().with_name("analyze-page-pacing.py")
M = runpy.run_path(str(TOOL))
C = M["C"]
SAVED = FEEDBACK = START = WINDOW = DEPTH = LAUNCH = HOLD = CEILINGS = ORDINARY = RESTORATION = None


class PacingTests(unittest.TestCase):
    def setUp(self):
        self.pages = [dict(queued_us="10", read_start_us="10") for _ in range(1024)]
        self.rows = [dict(start_us="10", finish_us="10", pops_before="1856", pops_after="1856")
                     for _ in range(832)]

    def replay(self, paced=True):
        return M["permits"](self.pages, self.rows, [10, 10, 10], [0, 193, 194, 1856], paced)

    def test_first_and_last_permits_exactly_at_threshold(self):
        self.rows[0].update(pops_before="193", pops_after="194")
        report = self.replay()
        self.assertEqual(report["paced_waits"], 1)
        self.assertEqual(report["paced_wait_us"], 0)
        self.assertEqual(report["last_permit_pops"], 1856)
        self.assertEqual(report["permit_checks"], 832)

    def test_cannot_borrow_one_removal(self):
        self.rows[0].update(pops_before="193", pops_after="193")
        with self.assertRaises((ValueError, AssertionError)):
            self.replay()
        self.assertEqual(self.replay(False)["paced_waits"], 0)

    def test_permit_cannot_advance_under_lock(self):
        self.rows[0].update(pops_before="194")
        for paced in (False, True):
            with self.subTest(paced=paced), self.assertRaises((ValueError, AssertionError)):
                self.replay(paced)

    def test_release_must_be_observable(self):
        self.pages[191]["queued_us"] = "7"
        self.rows[0].update(start_us="8", finish_us="9")
        with self.assertRaises((ValueError, AssertionError)):
            self.replay()
        self.rows[0].update(pops_before="0", finish_us="10")
        self.assertEqual(self.replay()["longest_paced_wait_us"], 2)
        self.rows[1].update(pops_before="194", pops_after="194")
        with self.assertRaises((ValueError, AssertionError)):
            self.replay()

    def test_exact_drains_and_clock_brackets(self):
        calls = [("events", 8, 10), ("events", 15, 20), ("poll", 30, 31)]
        trial = dict(drain_batches=[dict(removals=[0] * i) for i in (0, 1999, 71)],
                     analysis_turns=[dict(end_us="22", decisions=[dict(selected="pipeline_events")] * 2)])
        release = dict(pops="1999", at_us="22")
        self.assertEqual(M["releases"](trial, [release], calls), ([22], [0, 1999]))
        for bad in ([], [release, release], [dict(release, at_us="19")], [dict(release, at_us="23")],
                    [dict(release, pops="1998")]):
            with self.assertRaises((ValueError, AssertionError)):
                M["releases"](trial, bad, calls)

    def test_pair_direction_bounds_and_absent_wait(self):
        def row(paced):
            maxima = dict(M["LIMITS"], writer_wait_us=None, shutdown_pops=97 if paced else 150)
            times = dict(page_close_p99_us=90, capture_backpressure_us=1, paced_wait_us=20 if paced else 0,
                         first_read_to_last_close_us=300)
            bounds = dict(lower=7, upper=9) if paced else dict(lower=8, upper=10)
            return dict(mode=M["PACED" if paced else "FREE"], pressure_maxima=maxima, page_pacing=times,
                        request_close_bounds_us=dict(long=bounds, short=bounds))
        rows = list(map(row, (False, True, True, False)))
        order = [(0, 1), (2, 3), (4, 5), (6, 7)]
        pairs = M["compare"](rows, order)
        self.assertEqual([v["paced_recording"] for v in pairs], [2, 3])
        for pair in pairs:
            self.assertEqual(pair["pacing_delta"]["shutdown_pops"], -53)
            self.assertEqual(pair["pacing_delta"]["paced_wait_us"], 20)
            self.assertIsNone(pair["pacing_delta"]["writer_wait_us"])
            self.assertEqual(pair["request_close_delta_us"]["short"], dict(lower=-3, upper=1))
        for group, spans in ((rows, order[::-1]), (rows, [(0, 2)] + order[1:]), (rows[:2], order[:2]),
                             (rows[1:] + rows[:1], order), (rows * 9, [(i, i) for i in range(36)])):
            with self.assertRaises((ValueError, AssertionError)):
                M["compare"](group, spans)


class FlushFeedbackTests(unittest.TestCase):
    def test_rolling_limits_and_eviction(self):
        costs = [0] * 32 + [2_000_000] + [12_500] * 32 + [12_501]
        costs.extend([0] * (1024 - len(costs)))
        expected = [112] * 32 + [16] * 32 + [80, 79]
        pages, posts = [], []
        at = 1
        for i, cost in enumerate(costs):
            start = at
            at += cost
            pages.append(dict(flush_start_us=str(start), flush_end_us=str(at), close_end_us=str(at),
                              reporting=dict(hash_start_us=str(at))))
            total = sum(costs[max(0, i - 31):i + 1])
            bound = expected[i] if i < len(expected) else min(112, 32_000_000 // max(1, total))
            posts.append(dict(flush_post_us=str(at), ahead_limit=str(bound)))
        _, limits, _ = M["flush_feedback"](pages, posts, True)
        self.assertEqual(limits[1:67], expected)
        for field, value in (("ahead_limit", "80"), ("flush_post_us", str(at - 1)), ("extra", "0")):
            bad = list(posts)
            bad[65] = dict(bad[65], **{field: value})
            with self.subTest(field=field), self.assertRaises((ValueError, AssertionError)):
                M["flush_feedback"](pages, bad, True)

    def replay(self, active, left, right, before=1856, first_limit=96, final_limit=96):
        pages = [dict(queued_us="10", read_start_us="10") for _ in range(1024)]
        records = [dict(start_us="10", finish_us="10", pops_before="1856", pops_after="1856",
                        closed_before=str(i), closed_after=str(i)) for i in range(192, 1024)]
        records[0].update(closed_before=str(left), closed_after=str(right), pops_before=str(before))
        caps = [112] * 1025
        caps[left], caps[right] = first_limit, final_limit
        feedback = ([10] * 1024, caps, active)
        return M["permits"](pages, records, [10, 10], [0, 193, 1856], True, feedback)

    def test_limit_only_wait_and_fixed_control(self):
        fixed = self.replay(False, 90, 90)
        self.assertEqual((fixed["paced_waits"], fixed["over_limit_at_grant"]), (0, 1))
        paced = self.replay(True, 90, 97)
        self.assertEqual((paced["paced_waits"], paced["over_limit_at_grant"]), (1, 0))
        self.assertEqual(paced["both_limits_at_entry"], 0)
        self.assertEqual(self.replay(True, 90, 97, before=193)["both_limits_at_entry"], 1)
        self.assertEqual(self.replay(True, 97, 97)["paced_waits"], 0)

    def test_must_recheck_tighter_limit_after_waiting_for_drain(self):
        with self.assertRaises((ValueError, AssertionError)):
            self.replay(True, 90, 176, before=193, first_limit=112, final_limit=16)
        row = self.replay(True, 90, 177, before=193, first_limit=112, final_limit=16)
        self.assertEqual(row["paced_waits"], 1)
        self.assertEqual(row["over_limit_at_entry"], 0)

    def test_reject_impossible_counts_even_on_ties(self):
        for args in ((True, 90, 96), (False, 90, 91), (True, 97, 98), (True, 193, 193), (True, 100, 99)):
            with self.subTest(args=args), self.assertRaises((ValueError, AssertionError)):
                self.replay(*args)

    def test_clip_earlier_flushes_and_count_strictly_late_pages(self):
        pages = [dict(flush_start_us="2", flush_end_us="7"), dict(flush_start_us="9", flush_end_us="13"),
                 dict(queued_us="4", dispatched_us="12")]
        costs = M["close_costs"](pages, [2_000_000, 2_000_001, 2_000_002])
        self.assertEqual((costs["slowest_page"], costs["preceding_flush_us"]), (3, 6))
        self.assertEqual((costs["late_initial_pages"], costs["late_permitted_pages"]), (2, 0))


class InitialFillTests(unittest.TestCase):
    def test_equal_page_ranges_across_fills(self):
        pages = [dict(read_start_us=str(i), close_end_us=str(i + 10), queued_us="1", dispatched_us="2",
                      flush_start_us="1", flush_end_us="1") for i in range(1024)]
        times = [2_000_000] * 1024
        times[127], times[128], times[191], times[192] = 2_000_001, 2_000_003, 2_000_002, 2_000_004
        for fill in (192, 128):
            row = M["start_costs"](pages, times, fill)
            self.assertEqual(row["startup_fill_pages"], fill)
            self.assertEqual(row["first_128_elapsed_us"], 137)
            self.assertEqual([row[k] for k in M["START_TIMES"][:3]], [2_000_001, 2_000_003, 2_000_004])
            self.assertEqual([row[k] for k in M["START_LATE"]], [1, 2, 1])
            cost = M["close_costs"](pages, times, fill)
            self.assertEqual((cost["late_initial_pages"], cost["late_permitted_pages"]),
                             (3, 1) if fill == 192 else (1, 3))

    def test_first_reduced_permit_needs_both_credits(self):
        pages = [dict(queued_us="9", read_start_us="10") for _ in range(1024)]
        records = [dict(start_us="10", finish_us="10", pops_before="1856", pops_after="1856",
                        closed_before=str(n - 112), closed_after=str(n - 112)) for n in range(129, 1025)]
        records[0].update(pops_before="65", pops_after="66", closed_before="16")
        args = (pages, records, [10] * 3, [0, 65, 66, 1856], True, ([10] * 1024, [112] * 1025, True))
        row = M["permits"](*args, initial=128)
        self.assertEqual((row["permit_checks"], row["paced_waits"], row["both_limits_at_entry"]), (896, 1, 1))
        for key, value in (("pops_after", "65"), ("closed_after", "16")):
            old = records[0][key]
            records[0][key] = value
            with self.subTest(key=key), self.assertRaises((ValueError, AssertionError)):
                M["permits"](*args, initial=128)
            records[0][key] = old
        with self.assertRaises((ValueError, AssertionError)):
            M["permits"](*args)


class WindowTests(unittest.TestCase):
    def test_warmup_floor_and_expiration(self):
        ahead = M["ahead"]
        self.assertEqual(ahead([100_000] + [0] * 6, 8), 112)
        self.assertEqual(ahead([100_000] + [0] * 7, 8), 80)
        self.assertEqual(ahead([100_001] + [0] * 7, 8), 79)
        self.assertEqual(ahead([100_001] + [0] * 8, 8), 112)
        self.assertEqual(ahead([0] * 31 + [2_000_000], 8), 16)
        self.assertEqual(ahead([0] * 31 + [2_000_000] + [0] * 8, 32), 16)

    def test_short_limit_never_relaxes_the_long_one(self):
        pages, updates = [], []
        for i in range(1, 1025):
            tick = str(i * 2_000_000)
            start = str((i - 1) * 2_000_000) if i == 31 else tick
            pages.append(dict(flush_start_us=start, flush_end_us=tick, close_end_us=tick,
                              reporting=dict(hash_start_us=tick)))
            updates.append(dict(flush_post_us=tick, recent_ahead_limit="16" if 31 <= i <= 38 else "112",
                                ahead_limit="16" if 31 <= i <= 62 else "112"))
        _, limits, _ = M["flush_feedback"](pages, updates, True, window_mode=M["DUAL"])
        self.assertEqual(limits[30:64], [112] + [16] * 32 + [112])
        updates[38]["ahead_limit"] = "112"
        with self.assertRaises((AssertionError, ValueError)):
            M["flush_feedback"](pages, updates, True, window_mode=M["DUAL"])

    def test_only_one_constraint_at_entry(self):
        pages = [dict(flush_start_us="0", flush_end_us="0") for _ in range(1024)]
        pages[17]["flush_end_us"] = "100000"
        row = dict(start_us="10", finish_us="25", pops_before="66", closed_before="18", closed_after="26")
        profile = dict(read_permits=[row])
        stats = M["window_costs"](pages, profile, M["DUAL"])
        self.assertEqual(stats, dict(recent_tighter_updates=8, recent_only_blocks=1,
                                     recent_only_wait_us=15, recent_excess_at_grant=0))
        row["pops_before"] = "65"
        self.assertEqual(M["window_costs"](pages, profile, M["DUAL"])["recent_only_blocks"], 0)
        row.update(closed_after="18", pops_before="66")
        stats = M["window_costs"](pages, profile, M["MEAN32"])
        self.assertEqual((stats["recent_only_blocks"], stats["recent_excess_at_grant"]), (0, 1))


class NativeWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not WINDOW:
            raise unittest.SkipTest("supply four --window recordings for the flush window comparison")
        if len(WINDOW) != 4:
            raise ValueError("expected four window recordings")
        path, digest = WINDOW[1]
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        C["check"](C["sha"](raw) == C["pin"](digest), "wrong dual window input")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_window_cli(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for item in WINDOW:
            args.extend(["--input", *item])
        result = json.loads(subprocess.run(args, capture_output=True, check=True, timeout=240).stdout)
        self.assertEqual(result["schema"], "kn.page_pacing.v4")
        rows = result["pacing_recordings"]
        self.assertEqual([x["receipt_sha256"] for x in rows], [x[1] for x in WINDOW])
        self.assertEqual([x["page_pacing"]["permit_checks"] for x in rows], [896] * 4)
        self.assertEqual([x["page_pacing"]["startup_fill_pages"] for x in rows], [128] * 4)
        status = self.data["runs"][1]["status"]
        self.assertEqual(rows[1]["mixed_page_peak"], status["page_delay_peak_json"])
        self.assertEqual(rows[1]["mixed_wait_peak"], status["analysis_wait_peak_json"])
        for pair, (a, b) in zip(result["pacing_pairs"], [(1, 2), (4, 3)], strict=True):
            self.assertEqual((pair["mean32_recording"], pair["dual_recording"]), (a, b))
            left, right = (rows[i - 1]["page_pacing"] for i in (a, b))
            self.assertEqual(left["recent_only_blocks"], 0)
            self.assertEqual(right["recent_excess_at_grant"], 0)
            for field in ("paced_wait_us", "page_close_p99_us", *M["START_TIMES"], *M["START_LATE"]):
                self.assertEqual(pair["pacing_delta"][field], right[field] - left[field])

    def test_reject_misreported_window_and_snapshot(self):
        for case in ("wrong_rule", "mode", "legacy", "missing", "wrong_limit", "wrong_short", "bool",
                     "wrong_group", "peak", "hidden", "wrong_clock", "cut", "premature", "extra"):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            profile = trial["page_pacing"]
            update = profile["flush_updates"][31]
            if case == "wrong_rule":
                profile["flush_policy"] = "mean32"
            elif case == "mode":
                data["mode"] = M["MEAN32"]
            elif case == "legacy":
                data.update(mode=M["START_128"], schema="kn.page_pacing_test.v3")
            elif case == "missing":
                update.pop("recent_ahead_limit")
            elif case == "wrong_limit":
                update["ahead_limit"] = "0"
            elif case == "wrong_short":
                update["recent_ahead_limit"] = "0"
            elif case == "bool":
                update["recent_ahead_limit"] = True
            elif case == "wrong_group":
                data["runs"][3]["status"]["page_delay_peak_json"]["normal"]["page_attempts"] = "-1"
            elif case == "peak":
                trial["status"]["page_delay_peak_json"]["normal"]["slowest_read"] = None
            elif case == "hidden":
                trial["jobs"][0]["recent_ahead_limit"] = "112"
            elif case == "wrong_clock":
                trial["status"]["analysis_wait_peak_json"]["clock_domain"] = "other"
            elif case == "cut":
                profile["flush_updates"].pop()
            elif case == "premature":
                profile["read_permits"][0]["closed_after"] = "16"
            else:
                trial["recent_excess_at_grant"] = 0
            with self.subTest(case=case), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


class LaunchTests(unittest.TestCase):
    @staticmethod
    def setup_trace(writer_first):
        def act(name, start, end):
            return dict(task=name, begin_us=str(start), end_us=str(end))
        def page(queued, start, close, end):
            return dict(queued_us=str(queued), dispatched_us=str(start), close_end_us=str(close), writer_return_us=str(end))
        if writer_first:
            calls = [act("writer_start", 4, 5), act("image", 6, 15), act("bundle", 15, 17)]
            pages = [page(1, 4, 6, 7), page(2, 8, 11, 12), page(3, 14, 15, 18)]
        else:
            calls = [act("image", 4, 15), act("bundle", 15, 17), act("writer_start", 17, 18)]
            pages = [page(1, 18, 19, 20), page(2, 20, 21, 22), page(3, 22, 23, 24)]
        trial = dict(consumer_activities=[act("poll", 2, 3), *calls, act("poll", 18, 19)],
                     capture_request_profile=dict(requests=[{}, dict(begin_us="150")]),
                     jobs=[dict(family="image_reads", id="2", queued_us="14"),
                           dict(family="evidence_bundle", queued_us="16", writer_return_us="30")],
                     sweeps=[dict(trigger_read_set_id="2", manifest_end_us="35")])
        return trial, pages

    def test_clipped_page_service_and_strict_close_order(self):
        trial, pages = self.setup_trace(True)
        result = M["launch_costs"](trial, pages, 3, "writer_first")
        self.assertEqual(result, dict(launch_order="writer_first", fill_to_writer_us=1, last_fill_to_close_us=12,
                         first_image_call_us=9, page_service_during_image_us=6, closes_during_image=1,
                         fill_to_manifest_us=32, fill_to_bundle_us=27, fill_to_short_us=147, fill_to_first_poll_us=15))
        # Launch order alone cannot prove that the writer ran during the image.
        _, late = self.setup_trace(False)
        self.assertEqual(M["launch_costs"](trial, late, 3, "writer_first")["page_service_during_image_us"], 0)
        old, pages = self.setup_trace(False)
        self.assertEqual(M["launch_costs"](old, pages, 3, "image_first")["closes_during_image"], 0)

    def test_wrong_sequence_and_reversed_barriers(self):
        for case in ("mode", "trigger", "poll", "clock", "bundle", "permit"):
            trial, pages = self.setup_trace(True)
            if case == "trigger":
                trial["sweeps"][0]["trigger_read_set_id"] = "3"
            elif case == "poll":
                trial["consumer_activities"][0]["task"] = "sleep"
            elif case == "clock":
                trial["consumer_activities"][1]["end_us"] = "7"
            elif case == "bundle":
                trial["jobs"][1]["queued_us"] = "13"
            elif case == "permit":
                pages[-1]["queued_us"] = "4"
            with self.subTest(case=case), self.assertRaises((AssertionError, ValueError)):
                M["launch_costs"](trial, pages, 3, "image_first" if case == "mode" else "writer_first")


class OrdinaryLimitTests(unittest.TestCase):
    def test_post_close_intervals_are_clipped_independently(self):
        def page(name, start, finish):
            return dict(id=name + ":0", read_start_us="1", close_end_us=str(finish),
                        flush_start_us=str(start), flush_end_us=str(finish))

        pages = [page("long", 3, 5), page("short", 8, 10), page("long", 12, 16)]
        permits = [dict(start_us="4", finish_us="10"), dict(start_us="10", finish_us="15")]
        result = M["after_short_costs"](pages, permits, "short", 6, 10)
        self.assertEqual(result, dict(before_short_submit_us=5, after_short_close_us=6,
                                      pages_after_short_close=1, after_short_permit_us=5, after_short_flush_us=4))
        self.assertEqual(M["after_short_costs"](pages, [dict(start_us="8", finish_us="12")],
                                                "short", 6, 10)["after_short_permit_us"], 2)
        self.assertEqual(M["after_short_costs"](pages[:2], permits[:1], "short", 6, 10)["after_short_close_us"], 0)
        with self.assertRaisesRegex(ValueError, "wrong short close"):
            M["after_short_costs"](pages, permits, "short", 6, 11)

    def test_only_the_fixed_ceiling_at_entry(self):
        pages = [dict(id="long:0") for _ in range(134)]
        pages[129]["id"] = "short:0"
        limits = [112] * 135
        limits[99] = 32
        limits[100] = 33
        records = []
        # At 129 and 130 both drain and flush rules permit reading.
        # At 131 the cap is exactly met, 132 hits the flush rule too,
        # 133 ties the flush limit and 134 still lacks a removal.
        for n, closed in enumerate((96, 97, 99, 99, 100, 101), 129):
            records.append(dict(closed_before=str(closed), pops_before=str(2 * (n - 96) - int(n == 134)),
                                start_us="10", finish_us=str(10 + n - 128)))
        result = M["ceiling_entries"](pages, records, limits, 32, "short")
        self.assertEqual(result, dict(ceiling_only_permits=3, ceiling_only_wait_us=8,
                                      short_ceiling_only_permits=1, short_ceiling_only_wait_us=2))
        self.assertEqual(M["ceiling_entries"](pages, records, limits, 112, "short"), dict.fromkeys(result, 0))


class RestoreTests(unittest.TestCase):
    def test_boundary_follows_the_last_offset_of_the_right_request(self):
        trial = dict(capture_request_profile=dict(requests=[{}, dict(id="7")]))
        pages = [dict(id=f"3:{i * 4096}") for i in range(130)]
        pages.extend(dict(id=f"7:{i * 4096}") for i in range(64))
        pages.insert(193, dict(id="9:258048"))
        pages.append(dict(id="3:532480"))
        profile = dict(restore_after_close="195", restored_read_ceiling="112")
        self.assertEqual(M["restoration"](trial, pages, profile), 195)
        with self.assertRaisesRegex(ValueError, "wrong restoration boundary"):
            M["restoration"](trial, pages, dict(profile, restore_after_close="194"))
        pages[194]["id"] = pages[192]["id"]
        with self.assertRaisesRegex(ValueError, "incomplete short"):
            M["restoration"](trial, pages, profile)

    def test_crossing_permit_uses_posted_closes_even_on_equal_ticks(self):
        pages = [dict(queued_us="10", read_start_us="10") for _ in range(1024)]
        rows = [dict(start_us="10", finish_us="10", pops_before="1856", pops_after="1856",
                     closed_before=x, closed_after="991", granted_ceiling="112") for x in ("990", "991")]
        limits = [32] * 991 + [112] * 34

        def replay():
            return M["permits"](pages, rows, [10], [0, 1856], True, ([10] * 1024, limits, True),
                                initial=1022, restore=991)

        self.assertEqual(replay()["max_pages_ahead"], 33)
        rows[0]["granted_ceiling"] = "32"
        with self.assertRaisesRegex(ValueError, "wrong grant ceiling"):
            replay()
        rows[0]["granted_ceiling"] = "112"
        limits[991] = 32
        with self.assertRaisesRegex(ValueError, "exceeds current flush limit"):
            replay()
        rows[0]["closed_after"] = "990"
        with self.assertRaisesRegex(ValueError, "wrong grant ceiling"):
            replay()

    def test_peak_grant_and_later_tightening_use_different_ceilings(self):
        delay = runpy.run_path(str(TOOL.with_name("analyze-pipeline-delays.py")))
        posts = [dict(ahead_limit="112", flush_post_us=str(n)) for n in range(1, 300)]
        profile = dict(restore_after_close="256", flush_updates=posts,
                       read_permits=[dict(closed_after="255", finish_us="255")] * 162)

        def observe(n):
            return delay["permit_at_peak"](dict(page_pacing=profile), M["RESTORE"], dict(page_attempt=str(n)))

        posts[256]["ahead_limit"] = "16"
        grant = observe(287)
        self.assertEqual(grant["ahead_limit"], 32)
        self.assertEqual(grant["first_tighter_update"]["published_closes"], 257)
        profile["read_permits"][-1] = dict(closed_after="256", finish_us="256")
        self.assertEqual(observe(290)["ahead_limit"], 112)
        self.assertEqual(observe(290)["first_tighter_update"]["ahead_limit"], 16)

    def test_cycle_positions_and_order(self):
        modes = [M["LIMIT112"], M["LIMIT32"], M["RESTORE"]]
        order = list(M["RESTORE_CYCLE"])
        self.assertEqual(len(order), 18)
        triples = [order[i:i + 3] for i in range(0, 18, 3)]
        self.assertEqual(len(set(map(tuple, triples))), 6)
        self.assertTrue(all(sorted(group) == sorted(modes) for group in triples))
        for column in zip(*triples):
            self.assertEqual([column.count(m) for m in modes], [2, 2, 2])
        spans = [(i * 2, i * 2 + 1) for i in range(18)]
        rows = [dict(mode=m) for m in order]
        with self.assertRaisesRegex(ValueError, "complete restoration cycles"):
            M["compare_restoration"](rows[:15], spans[:15])
        with self.assertRaisesRegex(ValueError, "out of order"):
            M["compare_restoration"](rows, [spans[1], *spans[1:]])
        with self.assertRaisesRegex(ValueError, "wrong restoration order"):
            M["compare_restoration"](rows[3:] + rows[:3], spans)


class NativeRestoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not RESTORATION:
            raise unittest.SkipTest("supply 18 --restoration recordings in the documented order")
        if len(RESTORATION) != 18:
            raise ValueError("expected one restoration cycle")
        path, digest = RESTORATION[2]
        cls.raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        C["check"](C["sha"](cls.raw) == C["pin"](digest), "wrong restoration digest")

    def test_restoration_report(self):
        args = [item for pair in RESTORATION for item in ("--input", *pair)]
        cmd = [sys.executable, "-I", "-B", str(TOOL), "--compare-restoration", *args]
        comparison = json.loads(subprocess.run(cmd, check=True, capture_output=True, timeout=420).stdout)
        rows = comparison["pacing_recordings"]
        self.assertEqual(comparison["schema"], "kn.page_pacing.v10")
        self.assertEqual([row["mode"] for row in rows], list(M["RESTORE_CYCLE"]))
        self.assertEqual(len(comparison["pacing_pairs"]), 12)
        for i, pair in enumerate(comparison["pacing_pairs"]):
            b, r = pair["fixed_recording_index"] - 1, pair["restored_recording"] - 1
            self.assertEqual((b // 3, r // 3, pair["restore_block"]), (i // 2, i // 2, i // 2 + 1))
            self.assertEqual(rows[b]["mode"], M["LIMIT32"] if i % 2 else M["LIMIT112"])
            self.assertEqual(rows[r]["mode"], M["RESTORE"])
            p = rows[r]["page_pacing"]
            self.assertEqual(p["restore_after_close"] + p["pages_after_short_close"], 1024)
            self.assertLessEqual(p["restore_crossings"], 1)
            self.assertLessEqual(p["restored_over_32"], p["restored_permits"])
            for k in ("after_short_close_us", "first_read_to_last_close_us", "ceiling_only_permits"):
                self.assertEqual(pair["pacing_delta"][k], p[k] - rows[b]["page_pacing"][k])

    def test_forged_cutover_in_both_readers(self):
        delay = runpy.run_path(str(TOOL.with_name("analyze-pipeline-delays.py")))
        report, _ = M["analyze"](self.raw, set())
        other, _ = delay["verify"](self.raw, set(), page_closure=True)
        self.assertEqual(report["pressure_maxima"], other["pressure_maxima"])
        for case in ("early", "late", "cap", "before", "after", "derived", "missing", "old", "fixed"):
            data = json.loads(self.raw)
            p = data["runs"][1]["page_pacing"]
            if case in ("early", "late"):
                p["restore_after_close"] = str(int(p["restore_after_close"]) + (1 if case == "late" else -1))
            elif case == "cap":
                p["restored_read_ceiling"] = "32"
            elif case == "before":
                p["read_permits"][0]["granted_ceiling"] = "112"
            elif case == "after":
                p["read_permits"][-1]["granted_ceiling"] = "32"
            elif case == "derived":
                data["runs"][0]["status"]["restored_permits"] = "1"
            elif case == "missing":
                p["read_permits"][0].pop("granted_ceiling")
            elif case == "old":
                data["schema"] = "kn.page_pacing_test.v8"
            else:
                data.update(mode=M["LIMIT32"], schema="kn.page_pacing_test.v8")
            raw = C["encoded"](data)
            with self.subTest(pacing=case), self.assertRaises(ValueError):
                M["analyze"](raw, set())
            with self.subTest(delay=case), self.assertRaises(ValueError):
                delay["verify"](raw, set(), page_closure=True)


class NativeOrdinaryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not ORDINARY:
            raise unittest.SkipTest("supply four --ordinary recordings in 112/32/32/112 order")
        if len(ORDINARY) != 4:
            raise ValueError("expected one ordinary ceiling block")
        cls.saved = []
        for path, digest in ORDINARY:
            raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
            C["check"](C["sha"](raw) == C["pin"](digest), "bad ordinary ceiling digest")
            cls.saved.append(raw)

    def test_limits_with_no_injected_waits(self):
        args = [item for pair in ORDINARY for item in ("--input", *pair)]

        def read(tool, *flags):
            p = subprocess.run([sys.executable, "-I", "-B", str(tool), *flags, *args],
                               capture_output=True, timeout=240, check=True)
            return json.loads(p.stdout)

        pacing = read(TOOL)
        delay = read(TOOL.with_name("analyze-pipeline-delays.py"), "--page-closure")
        self.assertEqual(pacing["schema"], "kn.page_pacing.v9")
        self.assertEqual(delay["schema"], "kn.pipeline_delay_report.v5")
        rows = pacing["pacing_recordings"]
        for cap, row, other in zip((112, 32, 32, 112), rows, delay["delay_recordings"], strict=True):
            p = row["page_pacing"]
            self.assertEqual((p["read_ahead_ceiling"], p["injected_writer_waits"]), (cap, 0))
            self.assertEqual((p["startup_fill_pages"], p["permit_checks"], p["launch_order"]), (128, 896, "writer_first"))
            self.assertLessEqual(p["max_pages_ahead"], cap)
            self.assertLessEqual(p["short_ceiling_only_permits"], p["ceiling_only_permits"])
            self.assertLessEqual(p["ceiling_only_wait_us"], p["paced_wait_us"])
            self.assertNotIn("held_writer_us", p)
            self.assertEqual(p["before_short_submit_us"] + row["request_close_bounds_us"]["short"]["upper"] +
                             p["after_short_close_us"], p["first_read_to_last_close_us"])
            for k in ("after_short_permit_us", "after_short_flush_us"):
                self.assertLessEqual(p[k], p["after_short_close_us"])
            if cap == 112:
                self.assertFalse(any(p[key] for key in M["ENTRY_COSTS"]))
            for k in ("receipt_sha256", "pressure_maxima", "exceeded"):
                self.assertEqual(row[k], other[k])
            if other["peak_permit"] is not None:
                self.assertLessEqual(other["peak_permit"]["ahead_limit"], cap)
            for k in ("overdue_pages", "overdue_wall_us", "peak_overdue_pages"):
                self.assertEqual(p[k], other["page_closure"]["mixed"]["late_closure"][k])
            self.assertEqual(p["short_submit_to_first_us"] + p["short_read_span_us"] + p["short_read_tail_us"],
                             row["request_close_bounds_us"]["short"]["upper"])
        for pair, a, b in zip(pacing["pacing_pairs"], (1, 4), (2, 3), strict=True):
            self.assertEqual((pair["limit_112_recording"], pair["limit_32_recording"]), (a, b))
            for k in (*M["ENTRY_COSTS"], *M["REQUEST_SPLIT"], "fill_to_first_image_read_us", "slowest_queue_us", "overdue_wall_us"):
                self.assertEqual(pair["pacing_delta"][k], rows[b - 1]["page_pacing"][k] - rows[a - 1]["page_pacing"][k])

    def test_wrong_mode_wait_or_identity(self):
        for case in ("ceiling", "wait", "mode", "held", "version", "control", "derived", "future", "missing"):
            data = json.loads(self.saved[1].decode("utf-8-sig"))
            profile = data["runs"][1]["page_pacing"]
            if case == "ceiling":
                profile["read_ahead_ceiling"] = "112"
            elif case == "wait":
                profile["injected_writer_waits"] = "1"
            elif case == "mode":
                data["mode"] = M["HOLD16"]
            elif case == "held":
                profile["writer_holds"] = []
            elif case == "version":
                data["schema"] = "kn.page_pacing_test.v7"
            elif case == "control":
                data["runs"][0]["status"]["injected_writer_waits"] = "0"
            elif case == "derived":
                data["runs"][1]["status"]["ceiling_only_wait_us"] = "1"
            elif case == "future":
                data["runs"][0] = json.loads(self.saved[2].decode("utf-8-sig"))["runs"][0]
            else:
                profile.pop("injected_writer_waits")
            with self.subTest(case=case), self.assertRaises(ValueError):
                M["analyze"](C["encoded"](data), set())
        with self.assertRaisesRegex(ValueError, "expected a writer hold recording"):
            M["analyze"](self.saved[1], set(), ceilings=True)
        known = set()
        M["R"]["register_page_times"](json.loads(self.saved[1].decode("utf-8-sig"))["runs"][0], known)
        with self.assertRaisesRegex(ValueError, "reused"):
            M["analyze"](self.saved[1], known)


class CeilingTests(unittest.TestCase):
    def setUp(self):
        self.order = (16, 32, 112, 48, 32, 48, 16, 112, 48, 112, 32, 16, 112, 16, 48, 32)
        self.spans = [(i * 10, i * 10 + 9) for i in range(16)]
        self.rows = []
        for i, cap in enumerate(self.order):
            values = dict.fromkeys((*M["START_TIMES"], *M["START_LATE"], *M["DEPTH_TIMES"], *M["DEPTH_LATE"],
                                    *M["LAUNCH_FIELDS"], *M["HOLD_TIMES"], *M["CEILING_TIMES"],
                                    "page_close_p99_us", "capture_backpressure_us", "paced_wait_us",
                                    "first_read_to_last_close_us", "max_pages_ahead", "slowest_queue_us"), i)
            maxima = dict.fromkeys(M["LIMITS"], i)
            maxima["writer_wait_us"] = None if i == 0 else i
            bounds = dict(short=dict(lower=100 - i, upper=101 - i), long=dict(lower=i, upper=i))
            self.rows.append(dict(mode=f"pressure-short-writing-hold-{cap}", page_pacing=values,
                                  pressure_maxima=maxima, request_close_bounds_us=bounds))

    def test_every_pair_uses_its_own_block_and_ceiling_order(self):
        pairs = M["compare_ceilings"](self.rows, self.spans)
        self.assertEqual(len(pairs), 24)
        seen = set()
        for p in pairs:
            a, b = p["lower_ceiling_recording"] - 1, p["higher_ceiling_recording"] - 1
            self.assertEqual(a // 4, b // 4)
            self.assertEqual(p["ceiling_block"], a // 4 + 1)
            self.assertLess(self.order[a], self.order[b])
            seen.add((a, b))
            delta = p["pacing_delta"]
            self.assertEqual(delta["fill_to_first_image_read_us"], b - a)
            self.assertEqual(delta["writer_wait_us"], b - a if a else None)
            self.assertEqual(delta["producer_wait_us"], 2 * (b - a))
            self.assertEqual(p["request_close_delta_us"]["short"], dict(lower=a - b - 1, upper=a - b + 1))
        self.assertEqual(len(seen), 24)

    def test_reject_wrong_rotation_family_or_boundary(self):
        for case in ("short", "rotation", "repeated", "mixed", "overlap", "unknown"):
            rows, spans = deepcopy(self.rows), self.spans[:]
            if case == "short":
                rows, spans = rows[:12], spans[:12]
            elif case == "rotation":
                rows[0], rows[1] = rows[1], rows[0]
            elif case == "repeated":
                rows[4:8] = rows[:4]
            elif case == "mixed":
                rows[-1]["mode"] = M["DEPTH_16"]
            elif case == "overlap":
                spans[4] = (spans[3][1], spans[4][1])
            else:
                rows[1]["mode"] = "pressure-short-writing-hold-31"
            with self.subTest(case=case), self.assertRaises(ValueError):
                M["compare_ceilings"](rows, spans)
        with self.assertRaises(ValueError):
            M["compare"](self.rows, self.spans)


class NativeCeilingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not CEILINGS:
            raise unittest.SkipTest("supply one complete cycle of 16 --ceilings recordings")
        if len(CEILINGS) != 16:
            raise ValueError("expected one 16-run cycle")

    def test_native_cycle_and_first_image(self):
        inputs = [item for pair in CEILINGS for item in ("--input", *pair)]
        result = subprocess.run([sys.executable, "-I", "-B", str(TOOL), "--compare-ceilings", *inputs],
                                capture_output=True, timeout=360, check=True)
        report = json.loads(result.stdout)
        self.assertEqual(report["schema"], "kn.page_pacing.v8")
        self.assertEqual(len(report["pacing_pairs"]), 24)
        for row, (path, digest) in zip(report["pacing_recordings"], CEILINGS, strict=True):
            raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
            self.assertEqual(C["sha"](raw), C["pin"](digest))
            trial = json.loads(raw.decode("utf-8-sig"))["runs"][1]
            p = row["page_pacing"]
            self.assertEqual(p["held_read_ceiling"], int(row["mode"].split("-")[-1]))
            self.assertLessEqual(p["max_pages_ahead"], p["held_read_ceiling"])
            pages = [j for j in trial["jobs"] if j["schema"] == "kn.page_io.v1"]
            image = next(j for j in trial["jobs"] if j.get("family") == "image_reads")
            self.assertEqual(p["fill_to_first_image_read_us"],
                             int(image["first_read_start_us"]) - int(pages[127]["queued_us"]))
            self.assertEqual(p["held_overdue_us"] + p["unheld_overdue_us"], p["overdue_wall_us"])

    def test_ceiling_and_control_identity(self):
        path, digest = CEILINGS[1]
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        self.assertEqual(C["sha"](raw), C["pin"](digest))
        data = json.loads(raw.decode("utf-8-sig"))
        known = set()
        M["R"]["register_page_times"](data["runs"][0], known)
        with self.assertRaisesRegex(ValueError, "reused"):
            M["analyze"](raw, known, ceilings=True)
        for case in ("wrong_cap", "derived", "late_control", "early_read"):
            other = deepcopy(data)
            control, run = other["runs"][:2]
            if case == "wrong_cap":
                run["page_pacing"]["held_read_ceiling"] = "48"
            elif case == "derived":
                run["status"]["fill_to_first_image_read_us"] = "0"
            elif case == "late_control":
                control["consumer_activities"][-1]["end_us"] = run["consumer_activities"][0]["begin_us"]
            else:
                image = next(j for j in run["jobs"] if j.get("family") == "image_reads")
                call = next(a for a in run["consumer_activities"] if a["task"] == "image")
                image["first_read_start_us"] = str(int(call["begin_us"]) - 1)
            with self.subTest(case=case):
                if case in ("late_control", "early_read"):
                    # Shared activity checks run before the comparison.
                    # Also exercise the interval checks in isolation.
                    activity, interval = (("caller activity stays between completed calls", "overlapping ceiling trials")
                                          if case == "late_control" else
                                          ("image reads within the submitting scan", "first image read outside its call"))
                    with self.assertRaisesRegex(AssertionError, activity):
                        M["analyze"](C["encoded"](other), set(), ceilings=True)
                    pages = [j for j in run["jobs"] if j["schema"] == "kn.page_io.v1"]
                    with self.assertRaisesRegex(ValueError, interval):
                        M["ceiling_measurements"](other["runs"], pages, {}, set())
                else:
                    message = "wrong hold population" if case == "wrong_cap" else "misplaced pacing fields"
                    with self.assertRaisesRegex(ValueError, message):
                        M["analyze"](C["encoded"](other), set(), ceilings=True)

    def test_valid_page_control_from_a_later_recording_is_rejected(self):
        def recording(index):
            path, digest = CEILINGS[index]
            raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
            self.assertEqual(C["sha"](raw), C["pin"](digest))
            return json.loads(raw.decode("utf-8-sig"))

        earlier = recording(1)
        earlier["runs"][0] = recording(2)["runs"][0]
        with self.assertRaisesRegex(ValueError, "overlapping ceiling trials"):
            M["analyze"](C["encoded"](earlier), set(), ceilings=True)


class NativeHoldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HOLD:
            raise unittest.SkipTest("supply four --hold recordings in 112/16/16/112 order")
        if len(HOLD) != 4:
            raise ValueError("expected four writer hold recordings")
        cls.samples = []
        for path, digest in HOLD:
            raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
            C["check"](C["sha"](raw) == C["pin"](digest), "bad writer hold digest")
            cls.samples.append(json.loads(raw.decode("utf-8-sig")))

    def test_pacing_and_closure_agree(self):
        inputs = [item for pair in HOLD for item in ("--input", *pair)]

        def report(tool, *flags):
            proc = subprocess.run([sys.executable, "-I", "-B", str(tool), *flags, *inputs],
                                  capture_output=True, timeout=180, check=True)
            return json.loads(proc.stdout)

        result = report(TOOL)
        delay = report(TOOL.with_name("analyze-pipeline-delays.py"), "--page-closure")
        self.assertEqual(result["schema"], "kn.page_pacing.v7")
        self.assertEqual(delay["schema"], "kn.pipeline_delay_report.v5")
        rows = result["pacing_recordings"]
        for record, other, cap in zip(rows, delay["delay_recordings"], (112, 16, 16, 112), strict=True):
            p = record["page_pacing"]
            self.assertEqual((p["startup_fill_pages"], p["launch_order"]), (128, "writer_first"))
            self.assertEqual((p["held_read_ceiling"], p["permit_checks"]), (cap, 896))
            self.assertLessEqual(p["max_pages_ahead"], cap)
            self.assertGreaterEqual(p["held_writer_us"], 3200000)
            parts = p["short_submit_to_first_us"], p["short_read_span_us"], p["short_read_tail_us"]
            holds = p["held_before_short_read_us"], p["held_in_short_span_us"], p["held_in_short_tail_us"]
            self.assertEqual(sum(parts), record["request_close_bounds_us"]["short"]["upper"])
            self.assertTrue(all(0 <= held <= cost for held, cost in zip(holds, parts, strict=True)))
            self.assertLessEqual(sum(holds), p["held_writer_us"])
            self.assertEqual(record["receipt_sha256"], other["receipt_sha256"])
            self.assertEqual(record["pressure_maxima"], other["pressure_maxima"])
            closure = other["page_closure"]["mixed"]
            for key in ("overdue_pages", "peak_overdue_pages", "overdue_wall_us"):
                self.assertEqual(p[key], closure["late_closure"][key])
            self.assertLessEqual(p["held_overdue_us"], sum(closure["late_closure"]["outside_page_flush"].values()))
            self.assertLessEqual(p["held_at_peak_us"], sum(closure["slowest_close"]["outside_page_flush"].values()))
            if other["peak_permit"] is not None:
                self.assertLessEqual(other["peak_permit"]["ahead_limit"], cap)
        for pair, i, j in zip(result["pacing_pairs"], (1, 4), (2, 3), strict=True):
            self.assertEqual((pair["hold_112_recording"], pair["hold_16_recording"]), (i, j))
            for k in M["HOLD_TIMES"]:
                change = rows[j - 1]["page_pacing"][k] - rows[i - 1]["page_pacing"][k]
                self.assertEqual(pair["pacing_delta"][k], change)

    def test_hold_schedule_and_mode_are_bound_to_the_trial(self):
        for case in ("schema", "cap", "wrong", "order", "missing", "early", "short", "late", "moved",
                     "control", "derived", "span", "noncanonical", "version", "relabel", "grant"):
            data = deepcopy(self.samples[0])
            run = data["runs"][1]
            profile = run["page_pacing"]
            holds = profile["writer_holds"]
            first = holds[0]
            if case == "schema":
                data["schema"] = "kn.page_pacing_test.v6"
            elif case == "cap":
                profile["held_read_ceiling"] = "16"
            elif case == "wrong":
                first["held_after_page"] = "161"
            elif case == "order":
                holds.reverse()
            elif case == "missing":
                holds.pop()
            elif case == "early":
                pages = [p for p in run["jobs"] if p["schema"] == "kn.page_io.v1"]
                first["hold_begin_us"] = str(int(pages[159]["close_end_us"]) - 1)
            elif case == "short":
                first["hold_return_us"] = str(int(first["hold_begin_us"]) + 399999)
            elif case == "late":
                first["hold_return_us"] = str(int(profile["flush_updates"][159]["flush_post_us"]) + 1)
            elif case == "moved":
                holds[0] = None
                data["runs"][0]["status"]["copy"] = first
            elif case == "control":
                data["runs"][2]["status"]["writer_holds"] = []
            elif case == "derived":
                run["jobs"][0]["held_overdue_us"] = 0
            elif case == "span":
                run["jobs"][1]["held_in_short_span_us"] = 0
            elif case == "noncanonical":
                first["hold_begin_us"] = "0" + first["hold_begin_us"]
            elif case == "version":
                data.update(mode="pressure-short-writing-writer-first-128", schema="kn.page_pacing_test.v6")
            elif case == "relabel":
                profile["launch_order"] = "image_first"
            else:
                data = deepcopy(self.samples[1])
                data["runs"][1]["page_pacing"]["read_permits"][0]["closed_after"] = "112"
            with self.subTest(case=case), self.assertRaises((ValueError, AssertionError, LookupError, TypeError)):
                M["analyze"](C["encoded"](data), set())


class NativeLaunchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not LAUNCH:
            raise unittest.SkipTest("supply four --launch recordings at each depth")
        if len(LAUNCH) != 8:
            raise ValueError("expected launch blocks at 128 then 16")
        cls.data = []
        for path, pin in LAUNCH:
            raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
            if C["sha"](raw) != C["pin"](pin):
                raise ValueError("wrong launch digest")
            cls.data.append(json.loads(raw.decode("utf-8-sig")))

    def test_launch_order_at_each_depth(self):
        for i, depth in ((0, 128), (4, 16)):
            args = [sys.executable, "-I", "-B", str(TOOL)]
            for item in LAUNCH[i:i + 4]:
                args.extend(["--input", *item])
            result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
            self.assertEqual(result["schema"], "kn.page_pacing.v6")
            rows, pairs = result["pacing_recordings"], result["pacing_pairs"]
            self.assertEqual([x["image_first_recording"] for x in pairs], [1, 4])
            self.assertEqual([x["writer_first_recording"] for x in pairs], [2, 3])
            for j, rec in enumerate(rows):
                p = rec["page_pacing"]
                self.assertEqual(p["startup_fill_pages"], depth)
                self.assertEqual(p["launch_order"], "image_first" if j in (0, 3) else "writer_first")
                self.assertLessEqual(p["page_service_during_image_us"], p["first_image_call_us"])
                self.assertEqual(rec["mixed_resume"], self.data[i+j]["runs"][1]["status"]["analysis_resume_json"])
            for x, y, pair in [(0, 1, pairs[0]), (3, 2, pairs[1])]:
                for k in M["LAUNCH_FIELDS"]:
                    self.assertEqual(pair["pacing_delta"][k], rows[y]["page_pacing"][k] - rows[x]["page_pacing"][k])

    def test_reject_undeclared_writer_first_and_missing_evidence(self):
        for case in ("false_order", "label", "drop", "hidden", "version", "trigger", "bundle", "status", "legacy"):
            data = deepcopy(self.data[1])
            t = data["runs"][1]
            if case == "false_order":
                data["mode"] = self.data[0]["mode"]
                t["page_pacing"]["launch_order"] = "image_first"
            elif case == "label":
                t["page_pacing"]["launch_order"] = False
            elif case == "drop":
                t["page_pacing"].pop("launch_order")
            elif case == "hidden":
                data["runs"][0]["status"]["fill_to_writer_us"] = 0
            elif case == "version":
                data["schema"] = "kn.page_pacing_test.v5"
            elif case == "trigger":
                t["sweeps"][0]["trigger_read_set_id"] = "100000"
            elif case == "bundle":
                next(x for x in t["jobs"] if x.get("family") == "evidence_bundle")["file_published"] = False
            elif case == "status":
                t["status"]["analysis_resume_json"]["pending_wait_ordinal"] = "3"
            else:
                data.update(schema="kn.page_pacing_test.v5", mode=M["DEPTH_128"])
                t["page_pacing"].pop("launch_order")
            with self.subTest(case=case), self.assertRaises((AssertionError, ValueError)):
                M["analyze"](C["encoded"](data), set())


class DepthTests(unittest.TestCase):
    def test_page_97_is_first_to_require_an_event_release(self):
        pages = [dict(queued_us="1", read_start_us="1") for _ in range(1024)]
        grants = [dict(start_us="1", finish_us="1", pops_before="0", pops_after="0") for _ in range(1008)]
        for n, g in enumerate(grants, 17):
            if n >= 97:
                g.update(pops_before="2" if n == 97 else "1856", pops_after="2" if n == 97 else "1856")
        def replay():
            return M["permits"](pages, grants, [1, 1], [0, 2, 1856], True, initial=16)
        self.assertEqual(replay()["paced_waits"], 0)
        grants[80]["pops_before"] = "0"
        self.assertEqual(replay()["paced_waits"], 1)
        grants[80]["pops_after"] = "0"
        with self.assertRaises((ValueError, AssertionError)):
            replay()

    def test_slowest_page_uses_the_selected_depth(self):
        reader = runpy.run_path(str(TOOL.with_name("analyze-pipeline-delays.py")))
        for mode, depth in ((M["DEPTH_16"], 16), (M["DEPTH_128"], 128)):
            closed = max(0, depth + 1 - 112)
            updates = [dict(ahead_limit="112", flush_post_us="1") for _ in range(closed)]
            grants = [dict(finish_us="2", closed_after=str(closed)), dict(finish_us="3", closed_after=str(closed + 1))]
            updates.append(dict(ahead_limit="112", flush_post_us="2"))
            trial = dict(page_pacing=dict(read_permits=grants, flush_updates=updates))
            def permit(n):
                return reader["permit_at_peak"](trial, mode, dict(page_attempt=str(n)))
            self.assertIsNone(permit(depth))
            self.assertEqual(permit(depth + 1), dict(permit_finish_us=2, published_closes=closed,
                             ahead_limit=112, pages_ahead_at_grant=depth + 1 - closed, first_tighter_update=None))
            self.assertEqual(permit(depth + 2)["permit_finish_us"], 3)

    def test_depth_segments_and_physical_space(self):
        trial = dict(consumer_activities=[dict(task="writer_start", begin_us="3")],
                     capture_request_profile=dict(requests=[{}, dict(begin_us="17")]))
        pages = [{} for _ in range(1024)]
        pages[127]["writer_return_us"] = "10"
        times = [0] * 1024
        times[30:32] = [2_000_000, 2_000_001]
        times[127:129] = [2_000_002, 2_000_003]
        grants = [dict(start_us="3", closed_before=str(i)) for i in range(1008)]
        def replay():
            return M["depth_costs"](trial, pages, times, grants)
        result = replay()
        self.assertEqual([result[k] for k in M["DEPTH_LATE"]], [0, 2, 1])
        self.assertEqual([result[k] for k in M["DEPTH_TIMES"]], [2_000_000, 2_000_002, 2_000_003, 7, 7])
        for obj, key, bad in [(grants[0], "start_us", "2"), (grants[1], "closed_before", "0"),
                              (pages[127], "writer_return_us", "18")]:
            old = obj[key]
            obj[key] = bad
            with self.subTest(key=key), self.assertRaises((ValueError, AssertionError)):
                replay()
            obj[key] = old


class NativeDepthTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not DEPTH:
            raise unittest.SkipTest("supply four --depth recordings for the queue depth comparison")
        if len(DEPTH) != 4:
            raise ValueError("expected four depth recordings")
        path, digest = DEPTH[1]
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](digest):
            raise ValueError("wrong depth digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_depth_block_and_delay_reader(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for item in DEPTH:
            args.extend(["--input", *item])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.page_pacing.v5")
        rows, pairs = result["pacing_recordings"], result["pacing_pairs"]
        self.assertEqual([p["depth_16_recording"] for p in pairs], [2, 3])
        self.assertEqual([p["depth_128_recording"] for p in pairs], [1, 4])
        for r, depth in zip(rows, (128, 16, 16, 128), strict=True):
            q = r["page_pacing"]
            self.assertEqual((q["startup_fill_pages"], q["permit_checks"]), (depth, 1024 - depth))
            self.assertEqual(q["recent_excess_at_grant"], 0)
            self.assertEqual(sum(q[k] for k in M["DEPTH_LATE"]), q["late_initial_pages"] + q["late_permitted_pages"])
            self.assertTrue(r["resume_verified"])
        for i, j, pair in [(0, 1, pairs[0]), (3, 2, pairs[1])]:
            for k in (*M["DEPTH_TIMES"], *M["DEPTH_LATE"]):
                self.assertEqual(pair["pacing_delta"][k], rows[j]["page_pacing"][k] - rows[i]["page_pacing"][k])
        reader = TOOL.with_name("analyze-pipeline-delays.py")
        args = [sys.executable, "-I", "-B", str(reader), "--progress", "--input", *DEPTH[1]]
        delay = json.loads(subprocess.run(args, capture_output=True, timeout=120, check=True).stdout)
        z = delay["delay_recordings"][0]
        self.assertTrue(z["resume_verified"] and z["status_verified"])
        self.assertEqual(z["mixed_resume"], rows[1]["mixed_resume"])
        ordinal = int(z["mixed_page_peak"]["normal"]["slowest_read"]["page_attempt"])
        if ordinal > 16:
            grant = self.data["runs"][1]["page_pacing"]["read_permits"][ordinal - 17]
            self.assertEqual(z["peak_permit"]["permit_finish_us"], int(grant["finish_us"]))
        else:
            self.assertIsNone(z["peak_permit"])

    def test_reject_wrong_depth_timing_and_controls(self):
        for bad in ("family", "depth", "control", "early", "policy", "profile", "permit", "nested", "drop", "swap"):
            data = deepcopy(self.data)
            t = data["runs"][1]
            q = t["page_pacing"]
            if bad == "family":
                data["schema"] = "kn.page_pacing_test.v4"
            elif bad == "depth":
                t["capture_queue_limit"] = "128"
            elif bad == "control":
                data["runs"][0]["status"]["analysis_resume_json"]["requests"] = "1"
            elif bad == "early":
                t["capture_request_profile"]["short_submission"]["before"]["completed_pages"] = "127"
            elif bad == "policy":
                q["flush_policy"] = "mean32"
            elif bad == "profile":
                t["status"]["persistence_queue_peak"] = "15"
            elif bad == "permit":
                q["read_permits"][80]["pops_after"] = "1"
            elif bad == "nested":
                t["jobs"][0]["after_128_late"] = 0
            elif bad == "drop":
                q["read_permits"].pop(0)
            else:
                data["mode"] = M["DEPTH_128"]
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


class NativeStartTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not START:
            raise unittest.SkipTest("supply four --start recordings for the initial fill comparison")
        if len(START) != 4:
            raise ValueError("expected four start recordings")
        path, digest = START[1]
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](digest):
            raise ValueError("wrong reduced fill digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_start_cli(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for item in START:
            args.extend(["--input", *item])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.page_pacing.v3")
        rows = [r["page_pacing"] for r in result["pacing_recordings"]]
        self.assertEqual([r["startup_fill_pages"] for r in rows], [192, 128, 128, 192])
        self.assertEqual([r["permit_checks"] for r in rows], [832, 896, 896, 832])
        self.assertEqual([r["over_limit_at_grant"] for r in rows], [0] * 4)
        for pair, (a, b) in zip(result["pacing_pairs"], [(1, 2), (4, 3)], strict=True):
            self.assertEqual((pair["start_192_recording"], pair["start_128_recording"]), (a, b))
            for key in (*M["START_TIMES"], *M["START_LATE"]):
                self.assertEqual(pair["pacing_delta"][key], rows[b - 1][key] - rows[a - 1][key])

    def test_reject_wrong_fill_or_family(self):
        for case in ("peak", "marker", "control", "missing", "excess", "downgrade", "mode", "policy", "hidden"):
            top = deepcopy(self.data)
            t = top["runs"][1]
            q = t["page_pacing"]
            if case == "peak":
                t["status"]["persistence_queue_peak"] = "192"
            elif case == "marker":
                t["capture_queue_limit"] = "192"
            elif case == "control":
                top["runs"][0]["capture_queue_limit"] = "128"
            elif case == "missing":
                del q["read_permits"][:64]
            elif case == "excess":
                q["read_permits"].append(q["read_permits"][-1])
            elif case == "downgrade":
                top.update(schema="kn.page_pacing_test.v2", mode=M["ADAPTIVE"])
            elif case == "mode":
                top["mode"] = M["START_192"]
            elif case == "policy":
                q["flush_policy"] = "fixed"
            else:
                t["jobs"][0]["startup_fill_pages"] = "128"
            with self.subTest(case=case), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](top), set())

    def test_reduced_depth_stays_out_of_ordinary_campaigns(self):
        ordinary = dict(deepcopy(self.data), schema="kn.idle_load_test.v11")
        ordinary["runs"][1].pop("page_pacing")
        for mode in (M["START_128"], "pressure-short-writing-192", "pressure-short-writing"):
            with self.subTest(mode=mode), self.assertRaises((ValueError, AssertionError)):
                M["A"]["analyze"](dict(ordinary, mode=mode))


class NativeFeedbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not FEEDBACK:
            raise unittest.SkipTest("supply four --feedback recordings for a flush comparison")
        if len(FEEDBACK) != 4:
            raise ValueError("expected four feedback recordings")
        path, digest = FEEDBACK[1]
        raw = C["read_bytes"](Path(path), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](digest):
            raise ValueError("wrong adaptive digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_feedback_cli(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for item in FEEDBACK:
            args.extend(["--input", *item])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.page_pacing.v2")
        self.assertEqual([p["adaptive_recording"] for p in result["pacing_pairs"]], [2, 3])
        for pair in result["pacing_pairs"]:
            delta = pair["pacing_delta"]
            self.assertEqual(delta["producer_wait_us"], delta["paced_wait_us"] + delta["capture_backpressure_us"])
        for i, item in enumerate(result["pacing_recordings"]):
            info = item["page_pacing"]
            self.assertEqual(info["permit_checks"], 832)
            if i in (1, 2):
                self.assertEqual(info["over_limit_at_grant"], 0)
            self.assertLessEqual(info["preceding_flush_us"], info["slowest_queue_us"])

    def test_reject_false_feedback(self):
        for bad in ("policy", "mode", "downgrade", "missing", "post", "limit", "read", "late", "hidden"):
            data = deepcopy(self.data)
            t = data["runs"][1]
            q = t["page_pacing"]
            if bad == "policy":
                q["flush_policy"] = "fixed"
            elif bad == "mode":
                data["mode"] = M["FIXED"]
            elif bad == "downgrade":
                data.update(mode=M["PACED"], schema="kn.page_pacing_test.v1")
            elif bad == "missing":
                q["flush_updates"].pop()
            elif bad == "post":
                q["flush_updates"][0]["flush_post_us"] = "0"
            elif bad == "limit":
                q["flush_updates"][0]["ahead_limit"] = "16"
            elif bad == "read":
                q["read_permits"][0]["closed_before"] = "193"
            elif bad == "late":
                q["read_permits"][-1]["closed_after"] = "0"
            else:
                data["runs"][0]["flush_policy"] = "adaptive"
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


class NativeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not SAVED:
            raise unittest.SkipTest("supply four --input recordings for the native comparison")
        if len(SAVED) != 4:
            raise ValueError("expected four recordings")
        file, digest = SAVED[1]
        raw = C["read_bytes"](Path(file), C["MAX_BYTES"])
        if C["sha"](raw) != C["pin"](digest):
            raise ValueError("wrong native digest")
        cls.data = json.loads(raw.decode("utf-8-sig"))

    def test_native_comparison(self):
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for group in SAVED:
            args.extend(["--input", *group])
        result = json.loads(subprocess.run(args, capture_output=True, timeout=180, check=True).stdout)
        self.assertEqual(result["schema"], "kn.page_pacing.v1")
        self.assertEqual(len(result["pacing_pairs"]), 2)
        self.assertEqual(len(result["pacing_recordings"]), 4)
        for r, lead in zip(result["pacing_recordings"], (0, 96, 96, 0)):
            self.assertEqual(r["page_pacing"]["page_lead"], lead)
            if lead:
                self.assertLessEqual(r["pressure_maxima"]["shutdown_pops"], 214)
                self.assertGreaterEqual(r["page_pacing"]["last_permit_pops"], 1856)
            else:
                self.assertEqual(r["page_pacing"]["paced_waits"], 0)

    def test_reject_mixed_controls_and_false_readings(self):
        for bad in ("mode", "lead", "nested", "sampler", "missing", "extra", "control", "cursor",
                    "drain", "time", "depth", "window", "schema"):
            data = deepcopy(self.data)
            trial = data["runs"][1]
            profile = trial["page_pacing"]
            if bad == "mode":
                data["mode"] = M["FREE"]
            elif bad == "lead":
                profile["page_lead"] = 96
            elif bad == "nested":
                trial["jobs"][1]["page_lead"] = "96"
            elif bad == "sampler":
                trial["consumer_priority"] = {}
            elif bad == "missing":
                profile["read_permits"].pop()
            elif bad == "extra":
                profile["read_permits"].append({})
            elif bad == "control":
                data["runs"][0]["page_pacing"] = trial.pop("page_pacing")
            elif bad == "cursor":
                profile["read_permits"][-1]["pops_after"] = "1855"
            elif bad == "drain":
                profile["drain_releases"][0]["at_us"] = "0"
            elif bad == "time":
                profile["read_permits"][0]["start_us"] = "0"
            elif bad == "depth":
                trial["capture_queue_limit"] = "384"
            elif bad == "window":
                trial["idle_window_ms"] = "100"
            else:
                data["schema"] = "kn.idle_load_test.v11"
            with self.subTest(bad=bad), self.assertRaises((ValueError, AssertionError)):
                M["analyze"](C["encoded"](data), set())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--feedback", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--start", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--window", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--depth", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--launch", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--hold", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--ceilings", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--restoration", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    parser.add_argument("--ordinary", action="append", nargs=2, metavar=("RECORDING", "SHA256"))
    options = parser.parse_args()
    RESTORATION = options.restoration
    ORDINARY = options.ordinary
    CEILINGS = options.ceilings
    HOLD = options.hold
    WINDOW, DEPTH, LAUNCH = options.window, options.depth, options.launch
    SAVED, FEEDBACK, START = options.input, options.feedback, options.start
    unittest.main(argv=[sys.argv[0]], verbosity=2)
