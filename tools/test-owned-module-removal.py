"""Exercise removal of owned process groups and replay the primary records."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

import owned_module_benchmark as package
import owned_module_campaign as campaign
from owned_module_removal import Removal, compare_removal


TOOLS = Path(__file__).resolve().parent
COMMON = runpy.run_path(str(TOOLS / "test-owned-module-campaign.py"))
RUNNER, EVALUATE, cli, freeze, replay = (COMMON[k] for k in ("RUNNER", "EVALUATE", "cli", "freeze", "replay"))
BATCH, SERIAL = "batch_exit", "serial_exit"


class RemovalTests(unittest.TestCase):
    def create(self, directory, controller=TOOLS):
        return [controller / "owned_module_campaign.py", "create", "--directory", directory, "--core-exe", self.core,
                "--attempts", 8, "--removal-rounds", 16, "--cadence-ms", 25, "--max-gap-ms", 1000]

    def test_preregistered_order_and_limits(self):
        for count, width, pace in ((4, 16, 50), (40, 16, 50), (8, 17, 50), (8, 64, 25), (8, 32, 126)):
            with self.assertRaises(ValueError):
                campaign.removal_block(count, width, pace)
        full = campaign.removal_block(32, 48, 125)
        self.assertTrue(all(package.validate_removal(s) == 256 for s in full))
        for block in (full[:16], full[16:]):
            self.assertEqual({(s["burst"], s["image_mib"], s["entry_order"][0], s["first_workload"]) for s in block},
                             {(b, m, e, w) for b in (12, 24) for m in (4, 32)
                              for e in (BATCH, SERIAL) for w in ("fixed", "changing")})
        package.validate_batches(full[0], {BATCH: [0, 1, 128], SERIAL: [2, 3, 128]})
        for offsets in ([0, 1], [0, 1, True], [1, 1, 2], [0, 1, 129]):
            with self.assertRaises(ValueError):
                package.validate_batches(full[0], {BATCH: offsets, SERIAL: [2, 3, 128]})
        with tempfile.TemporaryDirectory(prefix="kn-removal-plan-") as tmp:
            directory = Path(tmp) / "runs"
            for extra in (["--admission-rounds", 32], ["--paired-costs"], ["--startup-study"],
                          ["--removal-rounds=32"], ["--removal-r=16"], ["--cadence-ms=50"]):
                cli([*self.create(directory), *extra], 2)
                self.assertFalse(directory.exists())
            pin = json.loads(cli(self.create(directory)))["plan_sha256"]
            path, digest = freeze(directory, pin, "empty")
            plan = json.loads(path.read_bytes())["plan"]
            self.assertEqual(plan["schema"], "kn.owned_module_plan.v12")
            self.assertEqual(plan["timeout_ms"], 180000 + (2*95 + 256)*25)
            result = json.loads(replay(path, digest, pin))
            self.assertEqual(result["counts"]["unadmitted"], 8)
            self.assertTrue(all(r["withheld"] == "no_verified_package"
                                for r in result["removal_campaign"]["comparisons"]))
            plan["removal_schedule"][6]["entry_order"].reverse()
            with self.assertRaises(ValueError):
                campaign.validate_plan(plan, campaign.content_pin(plan))

    def test_early_ack_independent_of_later_requests(self):
        # Acknowledgement at 10 precedes a different child's request at
        # 19 and the foreground wait at 21. The request is still at 9.
        reader = Removal.__new__(Removal)
        key = (20, "10")
        reader.stops = {key: (2, dict(request=9))}
        reader.confirmations = {}
        reader.hz, reader.last_qpc = 1000, 19
        event = dict(kind="exit", key=list(key), request=9, ack=10, wait_start=21, received=22,
                     confirmed=24, code=0, begin_qpc=20, end_qpc=25)
        self.assertEqual(reader.confirm_exit(event, 19, 6, key), 24)
        with self.assertRaises(ValueError):
            reader.confirm_exit(event, 24, 7, key)

    def test_live_requests_and_replay(self):
        with tempfile.TemporaryDirectory(prefix="kn-removal-live-") as tmp:
            root = Path(tmp)
            directory = root / "runs"
            pin = json.loads(cli(self.create(directory)))["plan_sha256"]
            for number in (1, 2):
                raw = cli([RUNNER, "--campaign", directory, "--core-exe", self.core, "--plan-sha256", pin, "--slot", number])
                end = json.loads(raw)["ended"]
                self.assertEqual((end["job"]["active"], end["forced_cleanup"], end["error_code"]), (0, False, None))
            path, digest = freeze(directory, pin, "pair")
            snapshot = json.loads(path.read_bytes())
            report = json.loads(replay(path, digest, pin))
            self.assertEqual((report["counts"]["passed"], report["counts"]["unadmitted"]), (2, 6))
            study = report["removal_campaign"]
            self.assertEqual(study["direction"], "batch_exit_minus_serial_exit")
            for i, n in enumerate((12, 24)):
                row = report["attempts"][i]
                comparison = study["comparisons"][i]
                fixed, changing = row["workloads"]
                for entry in fixed["phase_measurements"]["entries"].values():
                    self.assertFalse(entry["removal"]["exit_witnesses"])
                    self.assertIsNone(entry["removal"]["drain_to_last_confirmation_ms"])
                archive = campaign.package_path(directory, row["ticket"])
                meta, parts = package.read_bundle(archive, row["ended"]["package_sha256"], json.loads)
                truth = json.loads(parts["truth.json"])
                events = truth["worlds"][1]["events"]
                entries = changing["phase_measurements"]["entries"]
                for mode in (BATCH, SERIAL):
                    item = entries[mode]
                    self.assertEqual([b["generations"] for b in item["admission_batches"]], [4]*(n//4))
                    start = item["drain_event"]-1
                    end = item["recovered_event"]-1
                    removal = item["removal"]
                    group = events[start+1:end]
                    self.assertEqual([e["kind"] for e in group], ["stop_request"]*n + ["exit"]*n
                                     if mode == BATCH else ["stop_request", "exit"]*n)
                    starts, stops = ([e for e in group if e["kind"] == k] for k in ("stop_request", "exit"))
                    self.assertEqual([e["key"] for e in starts], [e["key"] for e in stops])
                    self.assertEqual(len(removal["exit_witnesses"]), n)
                    self.assertEqual(removal["drain_to_last_ack_ms"], max(e["ack"] for e in stops)-events[start]["at"])
                    self.assertEqual(removal["drain_to_last_confirmation_ms"], stops[-1]["confirmed"]-events[start]["at"])
                    self.assertEqual(removal["confirmation_to_roster_ms"], events[end]["at"]-stops[-1]["confirmed"])
                    busy = sum(e["sent"]-e["request"] for e in starts) + sum(e["confirmed"]-e["wait_start"] for e in stops)
                    self.assertEqual(removal["elapsed_parts"]["roster_change_ms"], busy)
                    self.assertEqual(sum(removal["elapsed_parts"].values()), events[end]["at"]-events[start]["at"])
                    for pair in item["initial_crossings"]:
                        gap = pair["drain_crossing"]
                        if gap["crossing_ms"] is not None:
                            self.assertEqual(gap["crossing_ms"], gap["previous_to_drain_ms"] +
                                             removal["duration_ms"] + gap["marker_to_first_ms"])
                if comparison["withheld"] is None:
                    delta = comparison["by_workload"]["changing"]
                    self.assertEqual(delta["removal_ms"], entries[BATCH]["removal"]["duration_ms"] -
                                     entries[SERIAL]["removal"]["duration_ms"])
                    self.assertTrue(all(item["removal"]["removal_overlap"]["overlapping_ticks"] for item in entries.values()))
                    self.assertEqual(len(delta["original_deltas"]), 12)
                else:
                    self.assertIn(comparison["withheld"], ("no_verified_overlap", "order_or_overlap"))
                    self.assertIsNone(comparison["by_workload"])
                # A missing adjacent successful visit cannot become a zero gap.
                original = entries[BATCH]["initial_crossings"][0]
                original["drain_crossing"]["crossing_ms"] = None
                delta = compare_removal(changing)
                self.assertIsNone(next(d for d in delta["original_deltas"]
                                       if d["truth_event"] == original["truth_event"])["drain_crossing_ms"])
                if i == 0:
                    self.reject_corruptions(root, meta, parts, truth, entries[BATCH]["drain_event"])
                    self.no_removal_overlap(root, meta, parts, archive, snapshot, pin, entries[BATCH], events)

    def reject_corruptions(self, root, manifest, parts, truth, first):
        # First changing slot sends 12 requests, then confirms all 12.
        exit_at, recovery = first+12, first+24
        for change in (lambda e: e.pop(first), lambda e: e.pop(exit_at),
                       lambda e: e.insert(first+1, e.pop(exit_at)),
                       lambda e: e[first+1].update(key=e[first]["key"]),
                       lambda e: e[exit_at].update(key=e[first+1]["key"]),
                       lambda e: e[exit_at].update(request=e[first]["request"]+1),
                       lambda e: e[exit_at].update(ack=e[first]["request"]-1),
                       lambda e: e[exit_at].update(received=e[exit_at]["confirmed"]+1),
                       lambda e: e[exit_at].update(begin_qpc=e[exit_at-1]["end_qpc"]-1),
                       lambda e: e[exit_at].update(code=1),
                       lambda e: e[recovery].update(end_qpc=0),
                       lambda e: e[recovery]["samples"][-1]["pids"].pop(),
                       lambda e: e[recovery].update(start=e[recovery-1]["confirmed"]-1)):
            changed = copy.deepcopy(truth)
            change(changed["worlds"][1]["events"])
            path = root / "wrong.knbench"
            pin = package.write_bundle(path, manifest, {**parts, "truth.json": package.encoded(changed)})
            cli([EVALUATE, "--owned-module-run", path, "--sha256", pin], 2)
            path.unlink()

    def no_removal_overlap(self, root, meta, parts, archive, snapshot, pin, entry, events):
        # Retain the handshake and launch observations. Remove comparison
        # slices covering one removal and keep the exact pass-size relation.
        a = events[entry["drain_event"]-1]["begin_qpc"]
        b = events[entry["recovered_event"]-1]["end_qpc"]
        rows = [json.loads(line) for line in parts["changing.jsonl"].splitlines()]
        stop = next(r["payload"] for r in rows if r["payload"]["kind"] == "image_end")
        kept = [s for s in stop["sweep_slices"] if s[1] <= a or b <= s[0]]
        if len(kept) % 2:
            kept.pop()
        self.assertTrue(kept)
        stop.update(sweep_passes=len(kept)//2, sweep_slices=kept)
        edited = copy.deepcopy(snapshot)
        edited["attempts"][0]["ended"]["package_sha256"] = package.write_bundle(
            root / archive.name, meta, {**parts, "changing.jsonl": b"".join(map(package.encoded, rows))})
        path = root / "no-overlap.knruns"
        path.write_bytes(package.encoded(edited))
        result = json.loads(replay(path, package.sha(path.read_bytes()), pin))
        self.assertEqual(result["counts"]["verified_packages"], 1)
        phases = result["attempts"][0]["workloads"][1]["phase_measurements"]
        self.assertFalse(phases["image_work"]["pipeline_verified"])
        self.assertEqual(phases["entries"][BATCH]["removal"]["removal_overlap"]["overlapping_ticks"], 0)
        self.assertEqual(result["removal_campaign"]["comparisons"][0]["withheld"], "no_verified_overlap")

    def test_partial_eof_and_confirmation_failures(self):
        for stage in ("request", "confirm"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory(prefix="kn-removal-failure-") as tmp:
                root = Path(tmp)
                directory = root / "runs"
                runner = root / RUNNER.name
                for name in ("owned_module_campaign.py", "owned_module_benchmark.py"):
                    (root / name).write_bytes((TOOLS / name).read_bytes())
                source = RUNNER.read_text(encoding="utf-8")
                marker = "        population.request_exit(key, measured=True)" if stage == "request" else (
                    "        for key in rotating:\n            population.confirm_exit(key, measured=True)")
                indent = "        " if stage == "request" else "            "
                self.assertEqual(source.count(marker), 1)
                fault = ["if key == rotating[1]:", "    capture.partial = [population.children[k] for k in rotating]",
                         "    require(False, 'controlled removal interruption')"]
                source = source.replace(marker, marker+"\n"+"\n".join(indent+line for line in fault))
                boundary = "        if ticket is None:"
                verify = """        require(len(capture.partial) == 12 and
                all(p.closed and not p.reader.is_alive() and p.proc.returncode == 0 for p in capture.partial),
                'incomplete cleanup after removal failure')
"""
                self.assertEqual(source.count(boundary), 1)
                source = source.replace(boundary, verify+boundary)
                runner.write_text(source, encoding="utf-8")
                pin = json.loads(cli(self.create(directory, root)))["plan_sha256"]
                end = json.loads(cli([runner, "--campaign", directory, "--core-exe", self.core,
                                      "--plan-sha256", pin, "--slot", 1], 1))["ended"]
                self.assertEqual((end["outcome"], end["worker_exit"], end["job"]["active"]), ("worker_error", 3, 0))
                self.assertFalse(list(directory.glob("*.knbench")))
                failure = end["worker_failure"]
                self.assertEqual((failure["schema"], failure["phase"], failure["domain"]),
                                 ("kn.owned_module_worker_failure.v2", "changing", "assertion"))
                self.assertEqual(source.splitlines()[failure["workload_controller_line"]-1].strip(), fault[-1].strip())
                self.assertNotIn("controlled removal", json.dumps(failure))
                path, digest = freeze(directory, pin, "partial")
                report = json.loads(replay(path, digest, pin))
                self.assertEqual((report["counts"]["planned"], report["counts"]["passed"]), (8, 0))
                self.assertEqual(report["attempts"][0]["ended"], end)
                self.assertEqual(report["removal_campaign"]["comparisons"][0]["withheld"], "no_verified_package")
                snapshot = json.loads(path.read_bytes())
                diagnostic = snapshot["attempts"][0]["ended"]["worker_failure"]
                for value in (0, True, "path", 2**32):
                    diagnostic["workload_controller_line"] = value
                    path.write_bytes(package.encoded(snapshot))
                    replay(path, package.sha(path.read_bytes()), pin, 2)
                diagnostic.pop("workload_controller_line")
                diagnostic["schema"] = "kn.owned_module_worker_failure.v1"
                path.write_bytes(package.encoded(snapshot))
                legacy = json.loads(replay(path, package.sha(path.read_bytes()), pin))
                self.assertEqual(legacy["outcomes"]["worker_error"], 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", required=True, type=Path)
    RemovalTests.core = parser.parse_args().core_exe.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
