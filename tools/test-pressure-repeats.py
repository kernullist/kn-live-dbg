"""Exercise repeated pressure comparisons and the CLI on two private frozen series."""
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


TOOL = Path(__file__).resolve().with_name("analyze-pressure-repeats.py")
M = runpy.run_path(str(TOOL))
P, C = M["P"], M["C"]
SAVED = None


def group(values, start=1):
    rows = []
    for slot, value in enumerate(values, start):
        row = dict(slot=slot, side=P["side_at"](slot), outcome="missing" if value is None else "observed")
        if value is not None:
            row.update(read_to_close_p99_us=value, run_wait_us=value * 2, shutdown_pops=20,
                       p99_phase_us=dict(dict.fromkeys(M["PHASES"], 0), queue=value),
                       p99_queue_parts_us=dict(dict.fromkeys(M["B"]["QUEUE"], 0), flush=value))
        rows.append(row)
    return rows


def series(rows):
    pairs, blocks = M["compare_slots"](rows)
    return dict(repeat_slots=rows, repeat_pairs=pairs, abba_blocks=blocks)


class Components(unittest.TestCase):
    def pages(self):
        rows = []
        for i in range(1024):
            elapsed = i + 100
            ticks = (0, 11, 14, elapsed - 24, elapsed - 21, elapsed - 17, elapsed - 12, elapsed - 5, elapsed)
            rows.append(dict(schema="kn.page_io.v1", **dict(zip(M["CLOCKS"], map(str, ticks), strict=True))))
        return rows

    def test_exact_rank_uses_one_page_and_original_ordinal_on_ties(self):
        pages = self.pages()
        pages.reverse()
        pages[11] = pages[10].copy()
        data = dict(jobs=[dict(schema="other"), *pages])
        ranked = M["ranked_page"](data, 1113)
        self.assertEqual((ranked["writer_page"], ranked["tied_pages"]), (12, 2))
        self.assertEqual(ranked["p99_phase_us"], dict(read=11, admission=3, queue=1075, prepare=3, write=4,
                                                     to_flush=5, flush=7, close=5))
        with self.assertRaises(ValueError):
            M["ranked_page"](data, 1112)

    def test_missing_page_and_inverted_clock_outside_tail(self):
        pages = self.pages()
        with self.assertRaises(ValueError):
            M["ranked_page"](dict(jobs=pages[:-1]), 1113)
        pages[0]["queued_us"] = "10"
        with self.assertRaises(ValueError):
            M["ranked_page"](dict(jobs=pages), 1113)

    def test_order_and_range_are_distinct(self):
        a = series(group([10, 14, 17, 18]))
        b = series(group([10, 14, 17, 11, 14, 7, 8, 16]))
        self.assertEqual([row["pair"] for row in b["repeat_pairs"]], [1, 2, 3, 4])
        self.assertEqual([r["p99_phase_delta_us"]["queue"] for r in a["repeat_pairs"]], [4, -1])
        result = M["summarize"]([a, b])
        key = "read_to_close_p99_us"
        self.assertEqual(result["within_arm_span"][key], dict(median_span=dict(baseline=2, candidate=3),
                         candidate_ranges=dict(lower=1, overlap=1, higher=1)))
        all_pairs = result["by_pair_order"]["all"]
        self.assertEqual(all_pairs["signed_changes"][key], dict(lower=3, equal=0, higher=3, median_delta=1.5))
        self.assertEqual(all_pairs["p99_phase_delta_sum_us"]["queue"], -2)
        self.assertEqual(all_pairs["p99_queue_delta_sum_us"]["flush"], -2)
        self.assertEqual(result["by_pair_order"]["baseline"]["signed_changes"]["run_wait_us"]["median_delta"], 8)
        self.assertEqual(result["by_pair_order"]["candidate"]["signed_changes"][key]["median_delta"], -1)

    def test_middle_request_deltas_keep_order_and_empty_groups(self):
        for values in ([4, 1, 9, 7], [4, 1, None, 7], [None] * 4):
            rows = group(values)
            for r, v in zip(rows, values, strict=True):
                if v is not None:
                    r.update(recheck_poll_lookup_us=v, recheck_poll_compare_us=10,
                             recheck_poll_elapsed_us=v + 10)
            pairs, blocks = M["compare_slots"](rows, recheck=True)
            data = dict(repeat_slots=rows, repeat_pairs=pairs, abba_blocks=blocks, recheck_exercised=bool(pairs))
            result = M["summarize"]([data])
            by_order = result["by_pair_order"]
            key = "recheck_poll_elapsed_us"
            self.assertEqual(by_order["baseline"]["signed_changes"][key]["median_delta"], -3 if pairs else None)
            self.assertEqual(by_order["candidate"]["signed_changes"][key]["median_delta"], 2 if blocks else None)
            self.assertEqual(result["within_arm_span"][key]["median_span"]["candidate"], 8 if blocks else None)
            self.assertEqual(set(P["RECHECK_METRICS"]) - by_order["all"]["signed_changes"].keys(), set())

    def test_touching_ranges_overlap_even_when_one_pair_improves(self):
        counts = M["summarize"]([series(group([6, 6, 5, 9]))])
        self.assertEqual(counts["within_arm_span"]["read_to_close_p99_us"]["candidate_ranges"]["overlap"], 1)
        self.assertEqual(counts["by_pair_order"]["all"]["signed_changes"]["shutdown_pops"]["equal"], 2)

    def test_missing_slots_cannot_form_new_pairs_or_quartets(self):
        rows = group([8, None, 10, 15, 2, 5, 7, None])
        other = group([None, 2, 4, None])
        result = M["summarize"]([series(rows), series(other)])
        self.assertEqual((result["planned_pairs"], result["intact_blocks"]), (6, 0))
        self.assertEqual(result["by_pair_order"]["all"]["pairs"], 2)
        self.assertEqual([p["pair"] for p in series(rows)["repeat_pairs"]], [2, 3])
        self.assertIsNone(result["within_arm_span"]["shutdown_pops"]["median_span"]["candidate"])
        empty = M["summarize"]([series(other)])["by_pair_order"]["all"]
        self.assertIsNone(empty["p99_phase_delta_sum_us"])
        self.assertIsNone(empty["signed_changes"]["shutdown_pops"]["median_delta"])

    def test_wrong_slot_side_and_inconsistent_components(self):
        for name, value in (("side", "candidate"), ("slot", 2), ("read_to_close_p99_us", 100)):
            rows = group([1, 2, 3, 4])
            rows[0][name] = value
            with self.subTest(name=name), self.assertRaises(ValueError):
                series(rows)

    def test_digest_rechecked_before_selecting_page(self):
        with tempfile.TemporaryDirectory(prefix="kn-repeats-") as tmp:
            root = Path(tmp)
            C["raw_path"](root, 1).write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "receipt changed"):
                M["read_trial"](root, dict(slot=1), C["sha"](b"recorded"), set(), 10)

    def test_page_times_ignore_unrelated_control_and_annotations(self):
        pages = self.pages()
        trial = dict(jobs=pages)
        known = set()
        M["register_page_times"](trial, known)
        records = [dict(reversed(list(p.items()))) for p in pages]
        decorated = dict(jobs=[dict(schema="other"), *records], annotation="changed")
        with self.assertRaisesRegex(ValueError, "page times reused"):
            M["register_page_times"](decorated, known)
        changed = [dict(p) for p in pages]
        changed[-1]["dispatched_us"] = str(int(changed[-1]["dispatched_us"]) + 1)
        M["register_page_times"](dict(jobs=changed), known)
        self.assertEqual(len(known), 2)
        with self.assertRaisesRegex(ValueError, "incomplete page"):
            M["register_page_times"](dict(jobs=pages[:-1]), known)

    def test_queue_must_conserve_the_selected_page_change(self):
        rows = group([6, 6, 5, 9])
        rows[1]["p99_queue_parts_us"]["write"] = 1
        with self.assertRaisesRegex(ValueError, "queue deltas"):
            series(rows)


def cli(inputs, code, development=(), *, register=False, roster=None):
    args = [sys.executable, "-I", "-B", str(TOOL)]
    for root, *pins in inputs:
        args.extend(["--register-series" if register else "--series", str(root), *pins])
    if roster is not None:
        args.extend(["--roster-sha256", roster])
    for root, plan, snap in development:
        args.extend(["--development-series", str(root), plan, snap])
    call = subprocess.run(args, capture_output=True, timeout=240)
    if call.returncode != code:
        raise AssertionError((call.returncode, code, call.stderr[:250]))
    if code == 1:
        if call.stdout or b"pressure repeat analysis failed" not in call.stderr:
            raise AssertionError("unexpected rejection")
        return None
    if call.stderr:
        raise AssertionError(call.stderr[:250])
    return json.loads(call.stdout)


class FrozenInputs(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="kn-repeats-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.limits = {key: 2069 if key == "shutdown_pops" else 300_000_000 for key in P["METRICS"]}

    def pending(self, name, attempts=4, **overrides):
        pins = dict(baseline="a" * 64, candidate="b" * 64)
        plan = dict(schema=P["BUILD_PLAN"], campaign_id=name * 32, pressure_builds=pins, controller=P["controller"](),
                    command=C["COMMAND"], receipt_schema="kn.idle_load_test.v11", timeout_seconds=C["TIMEOUT"],
                    pair_order="ABBA", attempts=attempts, idle_load_limits=self.limits)
        plan.update(overrides)
        root = self.root / name
        root.mkdir()
        pin = C["publish"](root / C["PLAN"], plan)
        return root, pin

    def freeze(self, pending):
        root, pin = pending
        plan = C["document"](root / C["PLAN"], pin)
        return root, pin, C["snapshot"](root, plan, pin)

    def empty(self, name, attempts=4, **overrides):
        return self.freeze(self.pending(name, attempts, **overrides))

    def test_roster_preserves_missing_series_and_rejects_omissions(self):
        plans = [self.pending(k) for k in "123"]
        registration = cli(plans, 0, register=True)
        pin = registration["pressure_roster_sha256"]
        body = dict(schema="kn.pressure_roster.v1",
                    reader_sha256=hashlib.sha256(TOOL.read_bytes()).hexdigest(),
                    backlog_reader_sha256=hashlib.sha256(M["BACKLOG"].read_bytes()).hexdigest(),
                    evaluation_plans=sorted(digest for _, digest in plans), development_snapshots=[], planned=12)
        self.assertEqual(registration["pressure_roster"], body)
        self.assertEqual(pin, hashlib.sha256((json.dumps(body, separators=(",", ":")) + "\n").encode()).hexdigest())
        self.assertEqual(cli(plans[::-1], 0, register=True), registration)
        frozen = [self.freeze(p) for p in plans]
        ordinary = cli(frozen, 2)
        verified = cli(frozen, 2, roster=pin)
        self.assertEqual(verified.pop("pressure_roster_sha256"), pin)
        self.assertEqual(verified, ordinary)
        self.assertEqual(verified["repeat_summary"]["planned_pairs"], 6)
        self.assertEqual([len(s["repeat_slots"]) for s in verified["repeat_series"]], [4, 4, 4])
        self.assertEqual(verified["verdict"], "inconclusive")
        # Any two plans form a valid unregistered comparison. They do
        # not cover a registered population of three.
        self.assertEqual(cli(frozen[:2], 2)["repeat_summary"]["planned_pairs"], 4)
        extra = self.empty("4")
        for changed in (frozen[:2], [*frozen[:2], extra], [*frozen, extra]):
            cli(changed, 1, roster=pin)
        cli(frozen, 1, roster="0" * 64)
        cli(plans, 1, register=True)

    def test_registration_requires_unstarted_compatible_plans(self):
        first, second = self.pending("1"), self.pending("2")
        for other in (first, self.pending("3", 8), self.pending("4", idle_load_limits=dict(self.limits, run_wait_us=1)),
                      (second[0], "0" * 64)):
            with self.assertRaises(ValueError):
                M["register"]([first, other])
        for filename in ("started.kncampaign", "slot-01.raw.kncampaign", "slot-04.kncampaign", C["SNAPSHOT"]):
            path = first[0] / filename
            path.write_bytes(b"present")
            with self.subTest(filename=filename), self.assertRaisesRegex(ValueError, "already started"):
                M["register"]([first, second])
            self.assertEqual(path.read_bytes(), b"present")
            path.unlink()

    def test_registration_rechecks_evidence_after_development_replay(self):
        plans = [self.pending(k) for k in "12"]
        dev = self.empty("3")
        def starts_during_check(entry, page_times):
            (plans[1][0] / "started.kncampaign").write_bytes(b"started")
        with patch.dict(M["register"].__globals__, screen_development=starts_during_check):
            with self.assertRaisesRegex(ValueError, "already started"):
                M["register"](plans, [dev])

    def test_registration_output_cannot_append_to_inputs(self):
        plans = [self.pending(k) for k in "12"]
        args = [sys.executable, "-I", "-B", str(TOOL)]
        for root, digest in plans:
            args.extend(["--register-series", str(root), digest])
        path = plans[0][0] / C["PLAN"]
        original = path.read_bytes()
        with path.open("ab") as sink:
            rejected = subprocess.run(args, stdout=sink, stderr=subprocess.PIPE, timeout=60)
        self.assertEqual((rejected.returncode, rejected.stderr), (1, b""))
        self.assertEqual(path.read_bytes(), original)

    def test_registered_recheck_without_recordings_keeps_unknowns(self):
        schema = P["RECHECK_PLAN"]
        options = dict(schema=schema, pressure_builds=dict.fromkeys(P["SIDES"], "a" * 64),
                       command=P["commands"](schema), receipt_schema=P["RECHECK_RECEIPT"])
        pending = [self.pending(k, **options) for k in "12"]
        roster = M["register"](pending)["pressure_roster_sha256"]
        result = M["analyze"]([self.freeze(p) for p in pending], roster_sha256=roster)
        self.assertEqual(result["verdict"], "inconclusive")
        for entry in result["repeat_series"]:
            self.assertFalse(entry["complete"])
            self.assertFalse(entry["recheck_exercised"])
            self.assertEqual(entry["recheck_deferred_pairs"], [])
        for key in P["RECHECK_METRICS"]:
            metric = result["repeat_summary"]["by_pair_order"]["all"]["signed_changes"][key]
            self.assertEqual(metric, dict(lower=0, equal=0, higher=0, median_delta=None))

    def test_complete_series_without_observed_deferral_stays_inconclusive(self):
        inputs = [self.empty("1"), self.empty("2")]
        readers = M["analyze"].__globals__
        for first, expected in (("within_limits", "inconclusive"), ("exceeded", "exceeded")):
            fixtures = iter(dict(complete=True, verdict=v, repeat_slots=group([1, 2, 3, 4]),
                                 repeat_pairs=[], abba_blocks=[]) for v in (first, "inconclusive"))
            with patch.dict(readers, read_series=lambda *args: next(fixtures)):
                result = M["analyze"](inputs)
            self.assertTrue(result["complete"])
            self.assertEqual(result["verdict"], expected)

    def test_empty_series_preserve_unknowns(self):
        result = cli([self.empty("1"), self.empty("2")], 2)
        self.assertFalse(result["complete"])
        self.assertEqual(result["verdict"], "inconclusive")
        self.assertEqual(result["repeat_summary"]["planned_pairs"], 4)
        self.assertEqual(result["repeat_summary"]["by_pair_order"]["all"]["pairs"], 0)
        for s in result["repeat_series"]:
            self.assertEqual([r["outcome"] for r in s["repeat_slots"]], ["missing"] * 4)
            self.assertEqual(set(s["unmeasured_metrics"]["candidate"]), set(self.limits))

    def test_refuse_incompatible_plans_and_wrong_pins(self):
        first, second = self.empty("1"), self.empty("2")
        root, pin, snap = second
        others = [first, (root, "0" * 64, snap), (root, pin, first[2]), self.empty("3", 8),
                  self.empty("4", idle_load_limits=dict(self.limits, run_wait_us=100)),
                  self.empty("5", pressure_builds=dict(baseline="b" * 64, candidate="a" * 64))]
        for other in others:
            with self.assertRaises(ValueError):
                M["analyze"]([first, other])
        cli([first, first], 1)
        with self.assertRaises(ValueError):
            M["analyze"]([second])

    def test_reader_changed_after_replay(self):
        inputs = [self.empty("1"), self.empty("2")]
        readers = M["analyze"].__globals__
        with patch.dict(readers, BACKLOG_PIN="0" * 64), self.assertRaisesRegex(ValueError, "reader changed"):
            M["analyze"](inputs)

    def test_development_roster_must_be_pinned_and_accounted_for(self):
        inputs = [self.empty("1"), self.empty("2")]
        root, pin, snap = self.empty("3")
        for dev in (inputs[0], (root, "0" * 64, snap), (root, pin, "1" * 64), (root, pin, snap)):
            with self.subTest(digest=dev[1]), self.assertRaises(ValueError):
                M["analyze"](inputs, development=[dev])
        cli(inputs, 1, development=[(root, pin, snap)])

    def test_roster_binds_both_roles_and_development_snapshot(self):
        if SAVED is None:
            self.skipTest("supply two frozen series for native replay")
        source, digest, snap = SAVED[0]
        plan = P["validate_plan"](C["document"](Path(source) / C["PLAN"], digest))
        attempts = C["read_snapshot"](Path(source), plan, digest, snap)
        settings = {k: v for k, v in plan.items() if k not in ("campaign_id", "attempts")}

        def record(pending, slot, failure="failed"):
            root, pin = pending
            raw = C["raw_path"](Path(source), slot).read_bytes()
            self.assertEqual(C["sha"](raw), attempts[slot - 1]["receipt_sha256"])
            C["raw_path"](root, 1).write_bytes(raw)
            for n in range(1, 5):
                row = dict(schema="kn.idle_load_attempt.v1", plan_sha256=pin, slot=n,
                           outcome="recorded" if n == 1 else failure,
                           receipt_sha256=C["sha"](raw) if n == 1 else None)
                C["publish"](C["outcome_path"](root, n), row)
            return self.freeze(pending)

        first, second, old = [self.pending(k, **settings) for k in "123"]
        dev = record(old, 1)
        registration = cli([first, second], 0, [dev], register=True)
        pin = registration["pressure_roster_sha256"]
        self.assertEqual(registration["pressure_roster"]["development_snapshots"], [[dev[1], dev[2]]])
        a, b = record(first, 4), self.freeze(second)
        actual = cli([a, b], 2, [dev], roster=pin)
        self.assertEqual(actual.pop("pressure_roster_sha256"), pin)
        self.assertEqual(actual, cli([a, b], 2, [dev]))
        cli([a, b], 1, roster=pin)
        # A and the development series both replay individually and
        # have identical settings. Swapping them must still fail.
        cli([dev, b], 2, [a])
        cli([dev, b], 1, [a], roster=pin)
        root = self.root / "copy"
        root.mkdir()
        (root / C["PLAN"]).write_bytes((old[0] / C["PLAN"]).read_bytes())
        other = record((root, old[1]), 1, failure="timed_out")
        self.assertEqual(other[1], dev[1])
        self.assertNotEqual(other[2], dev[2])
        cli([a, b], 1, [other], roster=pin)

    def test_development_recordings_do_not_enter_the_comparison(self):
        if SAVED is None:
            self.skipTest("supply two frozen series for native replay")
        source, digest, snapshot = SAVED[0]
        plan = P["validate_plan"](C["document"](Path(source) / C["PLAN"], digest))
        attempts = C["read_snapshot"](Path(source), plan, digest, snapshot)
        def one_slot(name, index, *, development=False):
            # Slots 1 and 4 are both baseline. Use distinct IDs even
            # when a mixed recording is copied to another directory.
            root = self.root / name
            root.mkdir()
            case = dict(plan, attempts=4, campaign_id=name * 32)
            if development:
                case["idle_load_limits"] = dict(self.limits, read_to_close_us=0)
            pin = C["publish"](root / C["PLAN"], case)
            raw = C["raw_path"](Path(source), index).read_bytes()
            self.assertEqual(C["sha"](raw), attempts[index - 1]["receipt_sha256"])
            if development:
                raw = b" " + raw
            C["raw_path"](root, 1).write_bytes(raw)
            for n in range(1, 5):
                attempt = dict(schema="kn.idle_load_attempt.v1", slot=n, plan_sha256=pin,
                               outcome="recorded" if n == 1 else "failed",
                               receipt_sha256=C["sha"](raw) if n == 1 else None)
                C["publish"](C["outcome_path"](root, n), attempt)
            return root, pin, C["snapshot"](root, case, pin)

        dev = one_slot("3", 1, development=True)
        first = one_slot("1", 4)
        second = self.empty("2", **{k: v for k, v in plan.items() if k not in ("attempts", "campaign_id")})
        empty = cli([first, second], 2)
        self.assertNotIn("development_screen", empty)
        screened = cli([first, second], 2, [dev])
        self.assertEqual(screened.pop("development_screen"), [
            dict(plan_sha256=dev[1], snapshot_sha256=dev[2], planned=4, excluded_recordings=1,
                 unrecorded_attempts=[dict(slot=i, outcome="failed") for i in (2, 3, 4)])])
        self.assertEqual(screened, empty)
        cli([first, one_slot("4", 1)], 1, [dev])
        cli([first, second], 1, [dev, dev])
        C["raw_path"](dev[0], 1).write_bytes(b"changed")
        cli([first, second], 1, [dev])

    def test_replay_two_real_blocks(self):
        if SAVED is None:
            self.skipTest("supply two frozen series for native replay")
        inputs, data = [], []
        for idx, (directory, digest, snapshot) in enumerate(SAVED):
            source = Path(directory)
            plan = P["validate_plan"](C["document"](source / C["PLAN"], digest))
            attempts = C["read_snapshot"](source, plan, digest, snapshot)
            block = []
            for i, entry in enumerate(attempts[:4], 1):
                raw = C["raw_path"](source, i).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["receipt_sha256"])
                block.append(raw)
            data.append(block)
            root = self.root / str(idx)
            root.mkdir()
            inputs.append((root, plan, attempts[:4]))

        def copies(tight=False):
            params = []
            for (root, plan, attempts), block in zip(inputs, data, strict=True):
                limits = dict(self.limits, read_to_close_us=0) if tight else self.limits
                reduced = dict(plan, attempts=4, idle_load_limits=limits)
                for path in (root / C["PLAN"], root / C["SNAPSHOT"]):
                    path.unlink(missing_ok=True)
                pin = C["publish"](root / C["PLAN"], reduced)
                for i, (attempt, raw) in enumerate(zip(attempts, block, strict=True), 1):
                    C["outcome_path"](root, i).unlink(missing_ok=True)
                    C["raw_path"](root, i).write_bytes(raw)
                    C["publish"](C["outcome_path"](root, i), dict(attempt, plan_sha256=pin, receipt_sha256=C["sha"](raw)))
                params.append((root, pin, C["snapshot"](root, reduced, pin)))
            return params

        # Verify the per-run rank independently by sorting longest first.
        expected = []
        recheck = inputs[0][1]["schema"] == P["RECHECK_PLAN"]
        exposed = []
        full = True
        for block in data:
            if recheck:
                exposed.append([])
            values, waited = [], set()
            for i, raw in enumerate(block, 1):
                mixed = json.loads(raw)["runs"][1]
                if recheck and i in (2, 3) and mixed["preparation_waves"][2]["reference_recheck"]["cached_open"] is None:
                    exposed[-1].append(i - 1)
                pages = [p for p in mixed["jobs"] if p["schema"] == "kn.page_io.v1"]
                if any(p["reporting"]["consumer_wait"] for p in pages):
                    waited.add(P["side_at"](i))
                elapsed = [(int(p["close_end_us"]) - int(p["read_start_us"]), j) for j, p in enumerate(pages, 1)]
                values.append(sorted(elapsed, reverse=True)[10])
            expected.append(values)
            full &= len(waited) == 2
        acceptable = full and all(exposed)
        report = cli(copies(), 0 if acceptable else 2)
        self.assertEqual(report["idle_load_limits"], self.limits)
        tight_counts = []
        self.assertEqual(report["verdict"], "within_limits" if acceptable else "inconclusive")
        if recheck:
            self.assertEqual([s["recheck_deferred_pairs"] for s in report["repeat_series"]], exposed)
        self.assertEqual(report["complete"], full)
        self.assertEqual(report["repeat_summary"]["intact_blocks"], 2)
        self.assertEqual(report["reader_sha256"], hashlib.sha256(TOOL.read_bytes()).hexdigest())
        self.assertEqual(report["backlog_reader_sha256"], hashlib.sha256(M["BACKLOG"].read_bytes()).hexdigest())
        for s, values, block in zip(report["repeat_series"], expected, data, strict=True):
            self.assertEqual([(r["read_to_close_p99_us"], r["writer_page"]) for r in s["repeat_slots"]], values)
            for row, raw in zip(s["repeat_slots"], block, strict=True):
                self.assertEqual(sum(row["p99_queue_parts_us"].values()), row["p99_phase_us"]["queue"])
                if recheck:
                    wave = json.loads(raw)["runs"][1]["preparation_waves"][2]
                    lookup = wave["reference_recheck"]
                    self.assertEqual(row["recheck_poll_lookup_us"],
                                     int(lookup["lookup_end_us"]) - int(lookup["lookup_begin_us"]))
                    self.assertEqual(row["recheck_poll_compare_us"],
                                     int(wave["compare_end_us"]) - int(wave["compare_start_us"]))
                    self.assertEqual(row["recheck_poll_elapsed_us"],
                                     int(wave["compare_end_us"]) - int(wave["metadata_apply"]["apply_end_us"]))
                writing_depth = inputs[0][1]["schema"] == "kn.paired_idle_plan.v14"
                writing_window = inputs[0][1]["schema"] == "kn.paired_idle_plan.v15"
                runtime = inputs[0][1]["schema"] == "kn.paired_idle_plan.v16"
                activity = inputs[0][1]["schema"] == "kn.paired_idle_plan.v18"
                delivery = activity or inputs[0][1]["schema"] == "kn.paired_idle_plan.v17"
                both_writing = writing_depth or writing_window or runtime or delivery
                depth = writing_depth or inputs[0][1]["schema"] == "kn.paired_idle_plan.v10"
                writing = both_writing or inputs[0][1]["schema"] == "kn.paired_idle_plan.v13"
                arrival = writing or inputs[0][1]["schema"] == "kn.paired_idle_plan.v12"
                multiple = arrival or inputs[0][1]["schema"] == "kn.paired_idle_plan.v11"
                self.assertEqual("request_fairness" in row, multiple)
                self.assertEqual("overdue_request_totals" in row, arrival)
                self.assertEqual("short_after_pages" in s, arrival and not writing)
                self.assertEqual("short_after_publications" in s, writing)
                self.assertEqual("worker_delivery_enabled" in s, delivery)
                self.assertEqual("preparation_queue_us" in row, delivery)
                self.assertEqual("worker_delivery_observations" in row, delivery and (activity or row["side"] == "candidate"))
                self.assertEqual("worker_activity_observations" in row, activity and row["side"] == "candidate")
                if delivery:
                    self.assertEqual(s["worker_delivery_enabled"], dict(baseline=activity, candidate=True))
                self.assertEqual("worker_activity_enabled" in s, activity)
                if activity:
                    self.assertEqual(s["worker_activity_enabled"], dict(baseline=False, candidate=True))
                if delivery:
                    waves = json.loads(raw)["runs"][1]["preparation_waves"]
                    for phase in ("metadata", "content"):
                        costs = [int(w[phase]["started_us"]) - int(w[phase]["queued_us"]) for w in waves]
                        self.assertEqual(row["preparation_queue_us"][f"initial_{phase}_queue_us"], costs[0])
                        self.assertEqual(row["preparation_queue_us"][f"later_{phase}_queue_us"], sum(costs[1:]))
                self.assertEqual("writer_runtime_enabled" in s, runtime)
                self.assertEqual("writer_elapsed_us" in row, runtime)
                self.assertEqual("writer_runtime_observations" in row, runtime and row["side"] == "candidate")
                if runtime:
                    self.assertEqual(s["writer_runtime_enabled"], dict(baseline=False, candidate=True))
                    pages = [j for j in json.loads(raw)["runs"][1]["jobs"] if j["schema"] == "kn.page_io.v1"]
                    self.assertEqual(row["writer_elapsed_us"]["flush_us"],
                                     sum(int(p["flush_end_us"]) - int(p["flush_start_us"]) for p in pages))
                self.assertEqual("idle_window_ms" in s, writing_window)
                if writing_window:
                    self.assertEqual(s["idle_window_ms"], dict(baseline=200, candidate=100))
                    mixed = json.loads(raw)["runs"][1]
                    activity = row["window_activity"]
                    self.assertEqual(activity["analysis_turns"], len(mixed["analysis_turns"]))
                    self.assertEqual(activity["ordinary_turns"], len(mixed["idle_windows"]))
                    self.assertEqual(activity["extra_turns"], sum(w["deadline_ms"] is not None for w in mixed["idle_windows"]))
                self.assertEqual("capture_queue_limit" in s, writing_depth)
                if writing_depth:
                    self.assertEqual(s["capture_queue_limit"], dict(baseline=384, candidate=192))
                if multiple:
                    n = 2 if arrival else 1 if row["side"] == "baseline" else 4
                    self.assertEqual(s["capture_request_count"][row["side"]], n)
                    expected_coverage = dict(planned=2 * n, completed=2 * n, unobserved=0)
                    if arrival:
                        expected_coverage["refused"] = 0
                        gate = row["request_fairness"]["short_arrival"]
                        if writing:
                            self.assertEqual(s["short_after_publications"],
                                             dict(baseline=128 if both_writing else 0, candidate=128))
                            if both_writing or row["side"] == "candidate":
                                self.assertGreaterEqual(gate["progress_before"]["completed_pages"], 128)
                            else:
                                self.assertEqual(gate["read_pages"], 384)
                        else:
                            self.assertEqual(s["short_after_pages"], dict(baseline=0, candidate=384))
                            self.assertEqual(gate["read_pages"], s["short_after_pages"][row["side"]])
                    self.assertEqual(s["request_coverage"][row["side"]], expected_coverage)
                    pages = [p for p in json.loads(raw)["runs"][1]["jobs"] if p["schema"] == "kn.page_io.v1"]
                    order = [int(p["id"].split(":")[0]) for p in pages]
                    if both_writing or (writing and row["side"] == "candidate"):
                        keys = [int(r["id"]) for r in json.loads(raw)["runs"][1]["capture_request_profile"]["requests"]]
                        self.assertEqual([r["capture_id"] for r in row["request_fairness"]["requests"]], keys)
                        order = [keys.index(k) + 1 for k in order]
                    self.assertEqual(row["request_fairness"]["page_order"], order)
                    if arrival:
                        # copies() substitutes the fixture limits before freezing each block.
                        limit = self.limits["read_to_close_us"]
                        waits = row["overdue_request_totals"]
                        for group in ("both", "long_only", "short_only"):
                            self.assertEqual(waits[group + "_us"],
                                             sum(waits[f"{group}_{key}_us"] for key in M["B"]["QUEUE"]))
                        for key, role in enumerate(("long", "short"), 1):
                            late = sum(o == key and int(p["close_end_us"]) - int(p["read_start_us"]) > limit
                                       for p, o in zip(pages, order, strict=True))
                            self.assertEqual(row["overdue_request_totals"][role + "_late_pages"], late)
                        tight_counts.append([sum(o == key and int(p["close_end_us"]) > int(p["read_start_us"])
                                                 for p, o in zip(pages, order, strict=True)) for key in (1, 2)])
                self.assertEqual("page_depth_costs" in row, depth)
                if depth:
                    trial = json.loads(raw)["runs"][1]
                    pages = [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
                    costs = row["page_depth_costs"]
                    self.assertEqual(costs["capture_queue_limit"], 384 if row["side"] == "baseline" else 192)
                    self.assertEqual(costs["capture_backpressure_us"], int(trial["status"]["capture_backpressure_us"]))
                    self.assertEqual(costs["first_read_to_last_close_us"],
                                     int(pages[-1]["close_end_us"]) - int(pages[0]["read_start_us"]))
        tight = copies(tight=True)
        failed = cli(tight, 2)
        self.assertEqual(failed["verdict"], "exceeded")
        self.assertEqual(failed["idle_load_limits"], dict(self.limits, read_to_close_us=0))
        if tight_counts:
            observed = [r["overdue_request_totals"] for s in failed["repeat_series"] for r in s["repeat_slots"]]
            self.assertEqual([[r["long_late_pages"], r["short_late_pages"]] for r in observed], tight_counts)
        C["raw_path"](inputs[0][0], 2).write_bytes(b"changed")
        incomplete = cli(tight, 2)
        self.assertEqual(incomplete["verdict"], "exceeded")
        self.assertFalse(incomplete["complete"])
        self.assertEqual(incomplete["repeat_series"][0]["repeat_slots"][1]["outcome"], "digest_mismatch")
        self.assertEqual(incomplete["repeat_summary"]["by_pair_order"]["all"]["pairs"], 3)
        self.assertEqual(incomplete["repeat_summary"]["intact_blocks"], 1)
        original = data[1][0]
        data[1][0] = b" " + data[0][0]
        cli(copies(), 1)
        changed = json.loads(data[0][0])
        changed["runs"][1]["page_volume_space"] = dict(
            schema="kn.page_volume_space.v1", before=None, after=dict(caller_available_bytes="0", volume_free_bytes="1"))
        data[1][0] = C["encoded"](changed)
        cli(copies(), 1)
        data[1][0] = original
        data[0][3] = data[0][0]
        cli(copies(), 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--series", action="append", nargs=3, metavar=("DIRECTORY", "PLAN_SHA256", "SNAPSHOT_SHA256"))
    args = parser.parse_args()
    if args.series is not None and len(args.series) != 2:
        parser.error("provide exactly two --series groups for native replay")
    SAVED = args.series
    unittest.main(argv=[sys.argv[0]], verbosity=2)
