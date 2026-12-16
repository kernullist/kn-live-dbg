"""Check foreground service during staged admission of owned module candidates."""
import argparse
from contextlib import ExitStack
import copy
import json
from pathlib import Path
import runpy
import tempfile
import threading
import unittest
from unittest.mock import patch

import owned_module_benchmark as package
import owned_module_campaign as campaign


TOOLS = Path(__file__).resolve().parent
COMMON = runpy.run_path(str(TOOLS / "test-owned-module-campaign.py"))
RUNNER, EVALUATE, cli, freeze, replay = (COMMON[k] for k in ("RUNNER", "EVALUATE", "cli", "freeze", "replay"))
WORKER = COMMON["WIN"]
CONCURRENT, BLOCKING = "concurrent", "blocking"


class PipelineTests(unittest.TestCase):
    def create(self, directory, flag="--pipeline-rounds"):
        return [TOOLS / "owned_module_campaign.py", "create", "--directory", directory, "--core-exe", self.core,
                "--attempts", 8, flag, 16, "--cadence-ms", 25, "--max-gap-ms", 1000]

    def test_schedule_and_unadmitted_slots(self):
        for count, width, pace in ((4, 16, 50), (40, 16, 50), (8, 17, 50), (8, 64, 25), (8, 32, 126)):
            with self.assertRaises(ValueError):
                campaign.pipeline_block(count, width, pace)
        full = campaign.pipeline_block(32, 48, 125)
        self.assertTrue(all(package.validate_pipeline(s) == 256 for s in full))
        self.assertEqual({(s["burst"], s["image_mib"], s["entry_order"][0], s["first_workload"])
                          for s in full[:16]}, {(b, m, e, w) for b in (12, 24) for m in (4, 32)
                                               for e in (BLOCKING, CONCURRENT) for w in ("fixed", "changing")})
        with tempfile.TemporaryDirectory(prefix="kn-pipeline-plan-") as tmp:
            directory = Path(tmp) / "run"
            create = self.create(directory)
            for extra in (["--entry-rounds", 32], ["--image-rounds", 16], ["--paired-costs"], ["--startup-study"],
                          ["--burst-rounds", 16], ["--pipeline-rounds=16"], ["--pipeline-r=16"], ["--cadence-ms=50"]):
                cli([*create, *extra], 2)
                self.assertFalse(directory.exists())
            pin = json.loads(cli(create))["plan_sha256"]
            path, digest = freeze(directory, pin, "empty")
            plan = json.loads(path.read_bytes())["plan"]
            self.assertEqual(plan["timeout_ms"], 180000 + (2*95+256)*25)
            result = json.loads(replay(path, digest, pin))
            self.assertEqual(result["counts"]["unadmitted"], 8)
            self.assertTrue(all(r["withheld"] == "no_verified_package"
                                for r in result["pipeline_campaign"]["comparisons"]))
            for k, value in (("entry_order", [BLOCKING, CONCURRENT]), ("burst", 24), ("pipeline_rounds", 32),
                             ("steady_rounds", 80.0), ("max_preparation_censuses", 257), ("image_mib", 32)):
                changed = copy.deepcopy(plan)
                changed["pipeline_schedule"][0][k] = value
                with self.assertRaises(ValueError):
                    campaign.validate_plan(changed, campaign.content_pin(changed))
            cli([RUNNER, "--campaign", directory, "--core-exe", self.core, "--plan-sha256", pin, "--slot", 1,
                 "--study-pipeline", 16, 12, 4, CONCURRENT, "fixed", directory], 2)
            self.assertFalse(campaign.current_snapshot(directory, pin)["attempts"][0]["admitted"])

    def test_partial_launch_foreground_and_assignment_failure(self):
        population = WORKER["Population"]
        launch, attach, require = population.launch, population.attach, WORKER["require"]
        for failure in ("launch", "foreground", "assignment", "limit"):
            peers = []
            started = threading.Event()
            release = threading.Event()

            def track(owner, role, member):
                pending = launch(owner, role, member)
                peers.append(pending[1])
                if len(peers) == 2:
                    started.set()
                    if failure == "launch":
                        raise RuntimeError("launch")
                    if failure in ("foreground", "limit"):
                        self.assertTrue(release.wait(10))
                return pending

            def assign(owner, key):
                attach(owner, key)
                raise RuntimeError("assignment")

            def observe(done):
                self.assertTrue(started.wait(10))
                if failure in ("foreground", "limit"):
                    if failure == "foreground":
                        release.set()
                        raise RuntimeError("foreground")
                    return True
                self.assertTrue(done.wait(10))
                return False

            def checked(ok, message):
                if not ok and message == "preparation census limit reached":
                    release.set()
                require(ok, message)

            with self.subTest(failure=failure), WORKER["owned_job"]() as job:
                error = AssertionError if failure == "limit" else RuntimeError
                with self.assertRaisesRegex(error, failure), ExitStack() as stack:
                    capture = WORKER["BenchmarkCapture"](stack, self.core)
                    capture.begin("changing")
                    owner = population(stack, job, capture)
                    stack.enter_context(patch.object(population, "launch", track))
                    stack.enter_context(patch.object(population, "attach", assign))
                    with patch.dict(WORKER["prepare_group"].__globals__, require=checked):
                        WORKER["prepare_group"](owner, CONCURRENT, 4, 1, observe)
                self.assertGreaterEqual(len(peers), 2)
                self.assertTrue(all(p.closed and p.proc.returncode is not None and not p.reader.is_alive() for p in peers))
                if failure != "assignment":
                    self.assertFalse(owner.rows)
                    self.assertEqual([e["kind"] for e in capture.worlds[-1]["events"]], ["pressure"])
                self.assertEqual(WORKER["job_usage"](job, confirmed_exit=True).basic.active, 0)

    def overlap_fixture(self):
        # The only successful dispatch during launch spans ticks 31..40.
        # Keep image work during both launches and both first visits.
        from owned_module_pipeline import Pipeline
        reader = Pipeline.__new__(Pipeline)
        reader.mib, reader.hz, reader.size = 4, 1000, 1
        reader.order = [CONCURRENT, BLOCKING]
        reader.requests = [("image_begin", (1, 10)), ("inventory", (13, 17)), ("dispatch", (31, 40)),
                           ("inventory", (56, 60)), ("dispatch", (62, 68)), ("dispatch", (71, 79)),
                           ("inventory", (122, 128)), ("dispatch", (130, 140)), ("dispatch", (145, 155)),
                           ("image_end", (180, 190))]
        slices = [[2, 5], [20, 28], [41, 48], [62, 78], [100, 115], [130, 139], [145, 153], [157, 160]]
        closing = dict(kind="image_end", sweep_passes=4, sweep_slices=slices,
                       requested_qpc=181, observed_stop_qpc=186, joined_qpc=189)
        reader.sweep = {"image_begin": (0, ((1, 10), dict(kind="image_begin", active=True))),
                        "image_end": (9, ((180, 190), closing))}
        reader.arrivals = {CONCURRENT: dict(ready=[(18, 52)], attach=[(53, 54)]),
                           BLOCKING: dict(ready=[(90, 120)], attach=[(120, 121)])}
        reader.markers = [(11, 2), (80, 7), (83, 7), (88, 7), (156, 10), (158, 10)]
        reader.handoffs = {CONCURRENT: (52, 4), BLOCKING: (120, 7)}
        members = [dict(role="initial", hits=[(4, 40), (7, 79), (10, 155)]),
                   dict(role=CONCURRENT, hits=[(6, 68)], first_qualified_reply=6),
                   dict(role=BLOCKING, hits=[(9, 140)], first_qualified_reply=9)]
        return reader, members, slices

    def test_launch_and_image_progress_without_simultaneous_service(self):
        reader, members, slices = self.overlap_fixture()
        gap = reader.overlap(members)
        self.assertTrue(gap["overlap_verified"])
        self.assertTrue(gap["pipeline_overlap"][BLOCKING]["verified"])
        self.assertFalse(gap["pipeline_verified"])
        slices[2] = [34, 39]
        self.assertTrue(reader.overlap(members)["pipeline_verified"])
        members[0]["hits"].pop(0)
        self.assertFalse(reader.overlap(members)["pipeline_verified"])

    def test_admission_registration_and_bounds(self):
        for count, width, pace in ((4, 16, 50), (40, 16, 50), (8, 17, 50), (8, 64, 25), (8, 32, 126)):
            with self.assertRaises(ValueError):
                campaign.admission_block(count, width, pace)
        full = campaign.admission_block(32, 48, 125)
        self.assertEqual(len({(s["burst"], s["image_mib"], s["entry_order"][0], s["first_workload"])
                              for s in full[:16]}), 16)
        self.assertEqual(full[:16], full[16:])
        self.assertTrue(all(package.validate_admission(s) == 256 for s in full))
        package.validate_batches(full[0], dict(whole=[128], incremental=[0, 1, 128]))
        for offsets in ([0, 1], [1, 1, 128], [False, 1, 128], [0, 1, 129], [2, 1, 3]):
            with self.assertRaises(ValueError):
                package.validate_batches(full[0], dict(whole=[128], incremental=offsets))
        with tempfile.TemporaryDirectory(prefix="kn-admission-plan-") as tmp:
            directory = Path(tmp) / "runs"
            create = self.create(directory, "--admission-rounds")
            for extra in (["--pipeline-rounds", 16], ["--image-rounds", 16], ["--paired-costs"], ["--startup-study"],
                          ["--admission-rounds=16"], ["--admission-r=16"], ["--cadence-ms=25"]):
                cli([*create, *extra], 2)
                self.assertFalse(directory.exists())
            pin = json.loads(cli(create))["plan_sha256"]
            path, digest = freeze(directory, pin, "empty")
            plan = json.loads(path.read_bytes())["plan"]
            self.assertEqual(plan["schema"], "kn.owned_module_plan.v11")
            self.assertEqual(plan["timeout_ms"], 180000 + (2*95+256)*25)
            result = json.loads(replay(path, digest, pin))
            self.assertEqual(result["counts"]["unadmitted"], 8)
            for field, value in (("admission_batch_size", 3), ("admission_rounds", 32), ("max_preparation_censuses", 255),
                                 ("entry_order", ["whole", "incremental"]), ("first_workload", "changing")):
                changed = copy.deepcopy(plan)
                changed["admission_schedule"][0][field] = value
                with self.assertRaises(ValueError):
                    campaign.validate_plan(changed, campaign.content_pin(changed))

    def test_first_success_must_overlap_a_later_launch(self):
        reader, _, slices = self.overlap_fixture()
        reader.order = ["incremental", "whole"]
        reader.size = 2
        reader.arrivals = {
            "incremental": dict(ready=[(11, 12), (18, 52)], attach=[(12, 13), (53, 54)]),
            "whole": dict(ready=[(90, 97), (98, 120)], attach=[(120, 121), (121, 122)])}
        # Both modes show a successful original dispatch during launch.
        # The early newcomer's successful visit spans ticks 42..49.
        reader.requests.insert(3, ("dispatch", (42, 49)))
        reader.requests[7:7] = [("inventory", (92, 97)), ("dispatch", (104, 112))]
        reader.sweep["image_end"] = (12, reader.sweep["image_end"][1])
        reader.markers = [(11, 2), (80, 8), (83, 8), (88, 8), (156, 13), (158, 13)]
        reader.handoffs = {"incremental": (52, 5), "whole": (120, 10)}
        members = [dict(role="initial", hits=[(4, 40), (8, 79), (10, 112), (13, 155)]),
                   dict(role="incremental", hits=[(5, 49)], first_qualified_reply=5),
                   dict(role="incremental", hits=[(7, 68)], first_qualified_reply=7),
                   dict(role="whole", hits=[(12, 140)], first_qualified_reply=12),
                   dict(role="whole", hits=[], first_qualified_reply=None)]
        slices[2] = [34, 39]
        gap = reader.overlap(members)
        self.assertTrue(gap["pipeline_overlap"]["whole"]["verified"])
        self.assertGreater(gap["pipeline_overlap"]["incremental"]["first_success"]["overlapping_ticks"], 0)
        self.assertFalse(gap["pipeline_verified"])
        slices[2] = [34, 48]
        self.assertTrue(reader.overlap(members)["pipeline_verified"])

    def test_live_admission_groups_and_replay(self):
        with tempfile.TemporaryDirectory(prefix="kn-admission-live-") as tmp:
            root = Path(tmp)
            directory = root / "runs"
            pin = json.loads(cli(self.create(directory, "--admission-rounds")))["plan_sha256"]
            for number in (1, 2):
                raw = cli([RUNNER, "--campaign", directory, "--core-exe", self.core, "--plan-sha256", pin, "--slot", number])
                end = json.loads(raw)["ended"]
                self.assertEqual((end["job"]["active"], end["forced_cleanup"], end["error_code"]), (0, False, None))
            path, digest = freeze(directory, pin, "pair")
            report = json.loads(replay(path, digest, pin))
            self.assertEqual((report["counts"]["passed"], report["counts"]["unadmitted"]), (2, 6))
            study = report["admission_campaign"]
            self.assertEqual(study["direction"], "incremental_minus_whole")
            for index, count in enumerate((12, 24)):
                row = report["attempts"][index]
                fixed, changing = row["workloads"]
                self.assertEqual(fixed["censuses"], 96)
                self.assertTrue(all(not x["admission_batches"] for x in fixed["phase_measurements"]["entries"].values()))
                phases = changing["phase_measurements"]
                entries = phases["entries"]
                self.assertEqual(changing["censuses"], 96 + sum(x["preparation_censuses"] for x in entries.values()))
                for mode, item in entries.items():
                    size = 4 if mode == "incremental" else count
                    batches = item["admission_batches"]
                    self.assertEqual(len(batches), count // size)
                    self.assertEqual(item["batch_count"], len(batches))
                    self.assertEqual(item["full_census_reply"], batches[-1]["admission_reply"])
                    self.assertEqual(item["marker_to_first_batch_ms"], batches[0]["marker_to_admission_ms"])
                    self.assertEqual(item["first_before_full"], sum(w["first_reply"] < item["full_census_reply"]
                                                                     for w in item["entry_waits"]))
                    previous = 0
                    for group in batches:
                        reply = group["admission_reply"]
                        self.assertGreater(reply, previous)
                        previous = reply
                        self.assertEqual(sum(w["admission_reply"] == reply for w in item["entry_waits"]), size)
                    for p in item["initial_crossings"]:
                        self.assertEqual(p["pressure"]["selected"]+p["pressure"]["not_selected"],
                                         16+item["preparation_censuses"])
                        self.assertEqual(p["resident"]["selected"]+p["resident"]["not_selected"], 16)
                comp = study["comparisons"][index]
                self.assertEqual(entries["whole"]["first_before_full"], 0)
                if comp["withheld"] is None:
                    self.assertGreater(entries["incremental"]["first_before_full"], 0)
                    deltas = comp["by_workload"]["changing"]["newcomer_rank_deltas"]
                    for field, ranks in deltas.items():
                        for rank, value in ranks.items():
                            a, b = (entries[m]["entry_timings"][field][rank] for m in ("incremental", "whole"))
                            self.assertEqual(value, a-b)
                else:
                    self.assertIn(comp["withheld"], ("no_verified_overlap", "order_or_overlap"))
                    self.assertIsNone(comp["by_workload"])
            row = report["attempts"][0]
            archive = campaign.package_path(directory, row["ticket"])
            self.reject_batch_corruptions(root, archive, row["ended"]["package_sha256"])

    def reject_batch_corruptions(self, root, archive, digest):
        manifest, parts = package.read_bundle(archive, digest, json.loads)
        truth = json.loads(parts["truth.json"])
        events = truth["worlds"][1]["events"]
        first, second, third = [i for i, e in enumerate(events)
                                if e["kind"] == "handoff" and e["mode"] == "incremental"]

        def reject(data, meta=manifest):
            path = root / "invalid.knbench"
            pin = package.write_bundle(path, meta, data)
            cli([EVALUATE, "--owned-module-run", path, "--sha256", pin], 2)
            path.unlink()

        for change in (lambda e: e.pop(second),
                       lambda e: e[second].update(preparation_censuses=e[first]["preparation_censuses"]),
                       lambda e: e[second+1].update(begin_qpc=e[first+4]["begin_qpc"]),
                       lambda e: e[second+4].update(confirmed=e[second]["at"]+1),
                       lambda e: e[second+5].update(key=e[first+1]["child"], parent=e[first+1]["parent"]),
                       lambda e: e[second+1].update(child=e[first+1]["child"], parent=e[first+1]["parent"]),
                       lambda e: e[third+1].update(role="whole")):
            changed = copy.deepcopy(truth)
            change(changed["worlds"][1]["events"])
            reject({**parts, "truth.json": package.encoded(changed)})
        for field, value in (("admission_batch_size", 12), ("admission_rounds", 17)):
            reject(parts, dict(manifest, admission_schedule={**manifest["admission_schedule"], field: value}))
        shifted = [v+1 for v in manifest["batch_censuses"]["incremental"]]
        for offsets in ([0, 0, 1], [0, 1, True], [0, 1], [0, 1, 257], shifted):
            reject(parts, dict(manifest, batch_censuses={**manifest["batch_censuses"], "incremental": offsets}))

    def test_partial_group_stays_in_campaign(self):
        self.failure_receipt(batched=False)

    def test_cancel_between_batches_joins_the_launcher(self):
        population = WORKER["Population"]
        launch = population.launch
        held, resume = threading.Event(), threading.Event()
        peers, launchers = [], set()

        def track(source, role, member):
            launchers.add(threading.current_thread())
            pending = launch(source, role, member)
            peers.append(pending[1])
            if len(peers) == 5:
                held.set()
                self.assertTrue(resume.wait(10))
            return pending

        def observe(done=None):
            self.assertTrue(held.wait(10))
            if done is not None:
                self.assertTrue(done.is_set())
                return False
            self.assertEqual(len(owner.live()), 4)
            self.assertTrue(all(p.proc.poll() is None for p in peers))
            resume.set()
            raise KeyboardInterrupt

        with WORKER["owned_job"]() as job, ExitStack() as stack:
            capture = WORKER["BenchmarkCapture"](stack, self.core)
            capture.begin("changing")
            owner = population(stack, job, capture)
            with patch.object(population, "launch", track), self.assertRaises(KeyboardInterrupt):
                WORKER["prepare_group"](owner, "incremental", 12, 256, observe, 4)
            self.assertEqual(len(launchers), 1)
            self.assertFalse(next(iter(launchers)).is_alive())
            self.assertGreaterEqual(len(peers), 5)
            self.assertTrue(all(p.closed and p.proc.returncode == 0 and not p.reader.is_alive() for p in peers))
            self.assertEqual(WORKER["job_usage"](job, confirmed_exit=True).basic.active, 0)
            self.assertFalse(capture.batch_censuses)

    def test_failure_after_four_verified_admissions(self):
        self.failure_receipt(batched=True)

    def test_limit_after_partial_admission(self):
        self.failure_receipt(batched=True, exhaust=True)

    def failure_receipt(self, batched, exhaust=False):
        # Register a controller that fails two confirmations into the
        # selected group. All children remain in the supervisor job.
        with tempfile.TemporaryDirectory(prefix="kn-pipeline-fault-") as tmp:
            root = Path(tmp)
            directory = root / "runs"
            runner = root / RUNNER.name
            for name in ("owned_module_campaign.py", "owned_module_benchmark.py"):
                (root / name).write_bytes((TOOLS / name).read_bytes())
            marker = "                    pending.start(mode, member=False)"
            source = RUNNER.read_text(encoding="utf-8")
            self.assertEqual(source.count(marker), 1)
            fault = """
                    if len(pending.rows) == 2:
                        capture.partial = tuple(pending.children.values())
                        raise RuntimeError('partial launch')"""
            # Failure gets no supervisor grace period. Check the actual
            # peers before that supervisor can observe worker exit.
            boundary = "        if ticket is None:"
            self.assertEqual(source.count(boundary), 1)
            verify = """        require(str(exc) == 'partial launch' and len(capture.partial) == 2 and
                all(p.closed and p.proc.returncode == 0 and not p.reader.is_alive() for p in capture.partial),
                'child survived launcher failure')
"""
            if batched:
                # Require a real first census before failing the next
                # launch, independent of which thread runs faster.
                gate = "    cancel = threading.Event()"
                receipt = "                    require(observe(), 'missing batch admission census')"
                self.assertEqual((source.count(gate), source.count(receipt)), (1, 1))
                source = source.replace(gate, gate+"\n    observed_batch = threading.Event()")
                source = source.replace(receipt, receipt+"\n                    observed_batch.set()")
                fault = """
                    if i == 5:
                        require(observed_batch.wait(30), 'no partial census')
                        admitted = [k for k in population.live() if population.rows[k]['role'] == mode]
                        require(len(admitted) == 4 and all(population.rows[k]['admission'] is not None
                                                          for k in admitted), 'missing actual admissions')
                        capture.partial = tuple(population.children[k] for k in admitted) + tuple(pending.children.values())
                        raise RuntimeError('partial launch')"""
                verify = verify.replace("len(capture.partial) == 2", "len(capture.partial) == 6")
                if exhaust:
                    # Hold the second batch until the foreground reaches
                    # its registered limit and cancels the launcher.
                    fault = fault.replace("raise RuntimeError('partial launch')",
                                          "require(cancel.wait(60), 'no foreground cancellation')")
                    verify = verify.replace("str(exc) == 'partial launch'", """str(exc) == 'preparation census limit reached' and
                sum(e['kind'] == 'inventory' for e in capture.worlds[-1]['events']) == 16+16+256""")
            source = source.replace(marker, marker + fault).replace(boundary, verify + boundary)
            runner.write_text(source, encoding="utf-8")
            create = self.create(directory, "--admission-rounds" if batched else "--pipeline-rounds")
            create[0] = root / create[0].name
            pin = json.loads(cli(create))["plan_sha256"]
            args = [runner, "--campaign", directory, "--core-exe", self.core, "--plan-sha256", pin, "--slot", 3]
            end = json.loads(cli(args, 1))["ended"]
            self.assertEqual((end["outcome"], end["worker_exit"]), ("worker_error", 3))
            self.assertEqual((end["worker_failure"]["phase"], end["worker_failure"]["domain"]),
                             ("changing", "assertion" if exhaust else "runtime"))
            diagnostic = source.splitlines()[end["worker_failure"]["workload_controller_line"]-1]
            self.assertIn("preparation census limit reached" if exhaust else "raise RuntimeError('partial launch')", diagnostic)
            self.assertEqual((end["job"]["active"], end["accounting_error"], end["error_code"]), (0, None, None))
            self.assertFalse(campaign.passed(end))
            self.assertFalse(list(directory.glob("*.knbench")))
            path, digest = freeze(directory, pin, "partial")
            report = json.loads(replay(path, digest, pin))
            self.assertEqual(report["counts"]["planned"], 8)
            self.assertEqual(report["counts"]["verified_packages"], 0)
            self.assertEqual(report["outcomes"]["worker_error"], 1)
            self.assertEqual(report["attempts"][2]["ended"], end)
            self.assertEqual(report["counts"]["passed"], 0)
            study = report["admission_campaign" if batched else "pipeline_campaign"]
            self.assertEqual(study["comparisons"][2]["withheld"], "no_verified_package")

    def test_real_arrivals_replay_and_negative_controls(self):
        with tempfile.TemporaryDirectory(prefix="kn-pipeline-live-") as tmp:
            root = Path(tmp)
            directory = root / "runs"
            pin = json.loads(cli(self.create(directory)))["plan_sha256"]
            for number in (1, 2):
                raw = cli([RUNNER, "--campaign", directory, "--core-exe", self.core, "--plan-sha256", pin, "--slot", number])
                end = json.loads(raw)["ended"]
                self.assertEqual((end["job"]["active"], end["forced_cleanup"], end["error_code"]), (0, False, None))
            path, digest = freeze(directory, pin, "partial")
            snapshot = json.loads(path.read_bytes())
            report = json.loads(replay(path, digest, pin))
            self.assertEqual(report["counts"]["passed"], 2)
            self.assertEqual(report["counts"]["unadmitted"], 6)
            for i in range(2):
                row = report["attempts"][i]
                self.check_wave(row, report["pipeline_campaign"]["comparisons"][i], (12, 24)[i])
            slot = snapshot["attempts"][0]
            archive = campaign.package_path(directory, slot["ticket"])
            package_pin = slot["ended"]["package_sha256"]
            self.check_corruptions(root, archive, package_pin)
            self.check_missing_progress(root, archive, package_pin, snapshot, pin)
            tied = copy.deepcopy(snapshot)
            tied["attempts"][0]["ended"]["tick_ms"] = snapshot["attempts"][1]["admitted"]["tick_ms"]
            other = directory / "uncertain.knruns"
            other.write_bytes(package.encoded(tied))
            uncertain = json.loads(replay(other, package.sha(other.read_bytes()), pin))["pipeline_campaign"]
            for i in (0, 1):
                self.assertEqual(uncertain["comparisons"][i]["withheld"], "order_or_overlap")
                self.assertFalse(uncertain["conditions"][i]["observation_intervals"]["initial_max_gap_deltas"])
            archive.unlink()
            missing = json.loads(replay(path, digest, pin))
            self.assertEqual(missing["pipeline_campaign"]["comparisons"][0]["withheld"], "no_verified_package")
            self.assertEqual(missing["counts"]["verified_packages"], 1)

    def check_wave(self, row, comparison, burst):
        verified = True
        for w, size in zip(row["workloads"], (0, burst)):
            extra = w["phase_measurements"]["entries"][CONCURRENT]["preparation_censuses"]
            self.assertEqual(w["censuses"], 96+extra)
            self.assertTrue(0 <= extra <= (256 if size else 0))
            phases = w["phase_measurements"]
            work = phases["image_work"]
            self.assertTrue(work["active"])
            verified &= work["pipeline_verified"]
            overlap = work["pipeline_overlap"]
            for mode, periods in overlap.items():
                self.assertEqual(periods["launch"]["requests"], size)
                self.assertEqual(periods["first_success"]["requests"], size)
                if size and work["pipeline_verified"]:
                    self.assertGreater(periods["launch"]["slice_completions"], 0)
                    self.assertGreater(periods["first_success"]["overlapping_ticks"], 0)
                    if mode == CONCURRENT:
                        self.assertGreater(periods["launch_dispatch_intersections"]["overlapping_ticks"], 0)
            entries = phases["entries"]
            self.assertEqual(set(entries), {CONCURRENT, BLOCKING})
            initial = {r["truth_event"] for r in w["cases"] if r["observation_window"]["role"] == "initial"}
            for mode, item in entries.items():
                count = extra if mode == CONCURRENT else 0
                self.assertEqual(item["preparation_censuses"], count)
                self.assertEqual(item["pressure"]["censuses"], 16+count)
                self.assertEqual(item["handoff_to_admission_ms"] + item["preparation_ms"], item["marker_to_admission_ms"])
                self.assertEqual(sum(p["pressure"]["successes"]-p["resident"]["successes"]
                                     for p in item["initial_crossings"]), overlap[mode]["preparation_success"]["requests"])
                self.assertEqual(item["entry_timings"]["generations"], size)
                self.assertEqual(sum(item["added_tiers"].values()), size)
                self.assertEqual({p["truth_event"] for p in item["initial_crossings"]}, initial)
                self.assertEqual(item["pressure"]["added"]["generations"], size)
                for added in item["entry_waits"]:
                    self.assertEqual(added["admission_reply"], item["first_census_reply"])
                    self.assertEqual(added["ready_to_first_ms"], added["ready_to_admission_ms"] + added["admission_to_first_ms"])
                for p in item["initial_crossings"]:
                    self.assertEqual(p["pressure"]["selected"] + p["pressure"]["not_selected"], 16+count)
                    self.assertEqual(p["resident"]["selected"]+p["resident"]["not_selected"], 16)
                    self.assertEqual(p["resident"]["selected"], p["resident"]["successes"])
                    self.assertLessEqual(p["resident"]["longest_unobserved_ms"], p["pressure"]["longest_unobserved_ms"])
                    self.assertEqual(p["recovery"]["selected"] + p["recovery"]["not_selected"], 16)
        if verified:
            self.assertIsNone(comparison["withheld"])
            for x, y, delta in zip(entries[CONCURRENT]["initial_crossings"], entries[BLOCKING]["initial_crossings"],
                                   comparison["by_workload"]["changing"]["original_deltas"]):
                self.assertEqual(x["truth_event"], y["truth_event"])
                for label in ("pressure", "baseline", "resident", "recovery"):
                    self.assertEqual(delta[label+"_peak_ms"],
                                     x[label]["longest_unobserved_ms"] - y[label]["longest_unobserved_ms"])
        else:
            self.assertEqual(comparison["withheld"], "no_verified_overlap")
            self.assertIsNone(comparison["by_workload"])

    def check_missing_progress(self, root, archive, digest, snapshot, pin):
        # Retain the handshake and the original comparisons after the
        # arrivals. Native requests alone cannot prove concurrent startup.
        manifest, parts = package.read_bundle(archive, digest, json.loads)
        truth = json.loads(parts["truth.json"])
        events = truth["worlds"][1]["events"]
        last = max(e["end_qpc"] for e in events if e.get("role") == CONCURRENT)
        rows = [json.loads(line) for line in parts["changing.jsonl"].splitlines()]
        stop = next(r["payload"] for r in rows if r["payload"]["kind"] == "image_end")
        slices = stop["sweep_slices"]
        kept = slices[:1] + [s for s in slices if s[0] > last]
        if len(kept) % 2:
            kept.pop()
        self.assertTrue(kept)
        stop.update(sweep_passes=len(kept)//2, sweep_slices=kept)
        updated = copy.deepcopy(snapshot)
        updated["attempts"][0]["ended"]["package_sha256"] = package.write_bundle(
            root / archive.name, manifest, {**parts, "changing.jsonl": b"".join(map(package.encoded, rows))})
        path = root / "no-startup.knruns"
        path.write_bytes(package.encoded(updated))
        report = json.loads(replay(path, package.sha(path.read_bytes()), pin))
        self.assertEqual(report["counts"]["verified_packages"], 1)
        work = report["attempts"][0]["workloads"][1]["phase_measurements"]["image_work"]
        self.assertEqual(work["pipeline_overlap"][CONCURRENT]["launch"]["slice_completions"], 0)
        self.assertFalse(work["pipeline_verified"])
        self.assertEqual(report["pipeline_campaign"]["comparisons"][0]["withheld"], "no_verified_overlap")
        self.assertFalse(report["pipeline_campaign"]["conditions"][0]["observation_intervals"]["initial_max_gap_deltas"])

    def check_corruptions(self, root, archive, digest):
        manifest, parts = package.read_bundle(archive, digest, json.loads)
        truth = json.loads(parts["truth.json"])
        events = truth["worlds"][1]["events"]
        ready = next(i for i, e in enumerate(events) if e.get("role") == CONCURRENT)
        other = next(i for i, e in enumerate(events) if e.get("role") == BLOCKING)
        assign = next(i for i, e in enumerate(events) if e["kind"] == "attach")
        recovered = next(i for i, e in enumerate(events) if e["kind"] == "recovered")

        def reject(data, meta=manifest):
            path = root / "invalid.knbench"
            digest = package.write_bundle(path, meta, data)
            cli([EVALUATE, "--owned-module-run", path, "--sha256", digest], 2)
            path.unlink()

        handoff = ready - 1
        self.assertEqual(events[handoff]["kind"], "handoff")
        for change in (lambda e: e[handoff].update(mode=BLOCKING),
                       lambda e: e[handoff].update(end_qpc=e[ready]["begin_qpc"]-1),
                       lambda e: e[handoff].update(preparation_censuses=False),
                       lambda e: e[ready].update(confirmed=e[handoff]["at"]+1),
                       lambda e: e[ready+1].update(begin_qpc=e[ready]["begin_qpc"]),
                       lambda e: e[ready].pop("begin_qpc"),
                       lambda e: e[ready].update(end_qpc=e[ready]["begin_qpc"]-1),
                       lambda e: e[ready].update(role=BLOCKING),
                       lambda e: e[ready].update(member=True),
                       lambda e: e[other].update(begin_qpc=e[ready]["end_qpc"]),
                       lambda e: e[assign].update(parent=e[other]["child"]),
                       lambda e: e[assign].update(begin_qpc=0),
                       lambda e: e[assign].update(end_qpc=True),
                       lambda e: e[assign].update(end_qpc=e[other]["begin_qpc"]),
                       lambda e: e.pop(recovered),
                       lambda e: e[recovered]["samples"][-1]["pids"].pop()):
            altered = copy.deepcopy(truth)
            change(altered["worlds"][1]["events"])
            reject({**parts, "truth.json": package.encoded(altered)})
        for count in (False, 257, manifest["preparation_censuses"]+1):
            reject(parts, dict(manifest, preparation_censuses=count))
        for key, value in (("burst", 24), ("image_mib", 32), ("entry_order", [BLOCKING, CONCURRENT]),
                           ("first_workload", "changing")):
            reject(parts, dict(manifest, pipeline_schedule={**manifest["pipeline_schedule"], key: value}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", required=True, type=Path)
    PipelineTests.core = parser.parse_args().core_exe.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
