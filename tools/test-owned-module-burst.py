"""Exercise registered arrival bursts and simultaneous owned image comparisons."""
import argparse
import copy
import json
from pathlib import Path
import runpy
import tempfile
import unittest

import owned_module_benchmark as package
import owned_module_campaign as campaign
from owned_module_burst import OFF, ON


TOOLS = Path(__file__).resolve().parent
COMMON = runpy.run_path(str(TOOLS / "test-owned-module-campaign.py"))
RUNNER, EVALUATE, cli, freeze, replay = (COMMON[k] for k in ("RUNNER", "EVALUATE", "cli", "freeze", "replay"))


class BurstTests(unittest.TestCase):
    def test_balanced_registration(self):
        for count, width, pace in ((4, 16, 50), (40, 16, 50), (8, 17, 50), (8, 80, 25), (8, 32, 126)):
            with self.assertRaises(ValueError):
                campaign.burst_block(count, width, pace)
        full = campaign.burst_block(32, 64, 125)
        self.assertTrue(all(package.validate_burst(s) == 336 for s in full))
        expected = [(12, 4, ON, "fixed"), (24, 32, OFF, "fixed"),
                    (12, 32, ON, "changing"), (24, 4, OFF, "changing"),
                    (24, 4, ON, "fixed"), (12, 32, OFF, "fixed"),
                    (24, 32, ON, "changing"), (12, 4, OFF, "changing")]
        self.assertEqual([(s["burst"], s["image_mib"], s["entry_order"][0], s["first_workload"])
                          for s in full[:8]], expected)
        for a, b in zip(full, full[8:]):
            self.assertNotEqual(a["first_workload"], b["first_workload"])
            self.assertEqual(a, dict(b, first_workload=a["first_workload"]))

    def test_burst_cli_and_missing_attempts(self):
        with tempfile.TemporaryDirectory(prefix="kn-burst-plan-") as tmp:
            directory = Path(tmp) / "run"
            create = self.create(directory)
            for extra in (["--entry-rounds", 32], ["--image-rounds", 16], ["--paired-costs"], ["--startup-study"],
                          ["--recovery-rounds", 32], ["--burst-rounds=16"], ["--burst-r=16"], ["--cadence-ms=50"]):
                cli([*create, *extra], 2)
                self.assertFalse(directory.exists())
            pin = json.loads(cli(create))["plan_sha256"]
            path, digest = freeze(directory, pin, "empty")
            plan = json.loads(path.read_bytes())["plan"]
            self.assertEqual(plan["timeout_ms"], 180000 + 2*95*25)
            result = json.loads(replay(path, digest, pin))
            self.assertEqual(result["counts"]["unadmitted"], 8)
            self.assertTrue(all(r["withheld"] == "no_verified_package" for r in result["burst_campaign"]["comparisons"]))
            for k, value in (("entry_order", [OFF, ON]), ("burst", 24), ("burst_rounds", 32),
                             ("steady_rounds", 80.0), ("first_workload", "changing"), ("image_mib", 32)):
                changed = copy.deepcopy(plan)
                changed["burst_schedule"][0][k] = value
                with self.assertRaises(ValueError):
                    campaign.validate_plan(changed, campaign.content_pin(changed))
            cli([RUNNER, "--campaign", directory, "--core-exe", self.core, "--plan-sha256", pin, "--slot", 1,
                 "--study-burst", 16, 12, 4, ON, "fixed", directory], 2)
            self.assertFalse(campaign.current_snapshot(directory, pin)["attempts"][0]["admitted"])

    def create(self, directory):
        return [TOOLS / "owned_module_campaign.py", "create", "--directory", directory, "--core-exe", self.core,
                "--attempts", 8, "--burst-rounds", 16, "--cadence-ms", 25, "--max-gap-ms", 1000]

    def test_real_arrivals_replay_and_negative_controls(self):
        with tempfile.TemporaryDirectory(prefix="kn-burst-live-") as tmp:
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
                self.check_wave(row, report["burst_campaign"]["comparisons"][i], (12, 24)[i])
            slot = snapshot["attempts"][0]
            archive = campaign.package_path(directory, slot["ticket"])
            package_pin = slot["ended"]["package_sha256"]
            self.check_corruptions(root, archive, package_pin)
            self.check_missing_progress(root, archive, package_pin, snapshot, pin)
            tied = copy.deepcopy(snapshot)
            tied["attempts"][0]["ended"]["tick_ms"] = snapshot["attempts"][1]["admitted"]["tick_ms"]
            other = directory / "uncertain.knruns"
            other.write_bytes(package.encoded(tied))
            uncertain = json.loads(replay(other, package.sha(other.read_bytes()), pin))["burst_campaign"]
            for i in (0, 1):
                self.assertEqual(uncertain["comparisons"][i]["withheld"], "order_or_overlap")
                self.assertFalse(uncertain["conditions"][i]["observation_intervals"]["initial_max_gap_deltas"])
            archive.unlink()
            missing = json.loads(replay(path, digest, pin))
            self.assertEqual(missing["burst_campaign"]["comparisons"][0]["withheld"], "no_verified_package")
            self.assertEqual(missing["counts"]["verified_packages"], 1)

    def check_wave(self, row, comparison, burst):
        verified = True
        for w, size in zip(row["workloads"], (0, burst)):
            self.assertEqual(w["censuses"], 96)
            phases = w["phase_measurements"]
            work = phases["image_work"]
            self.assertTrue(work["active"])
            verified &= work["burst_verified"]
            overlap = work["burst_overlap"]
            self.assertEqual(overlap["first_success"]["requests"], size)
            self.assertEqual(overlap["launch"]["requests"], size)
            self.assertEqual(overlap["assignment"]["requests"], size)
            self.assertEqual(work["native_overlap"]["dispatch"]["requests"],
                             overlap["original"]["requests"] + overlap["incoming"]["requests"])
            if size and work["burst_verified"]:
                self.assertGreater(overlap["launch"]["slice_completions"], 0)
                self.assertGreater(overlap["first_success"]["overlapping_ticks"], 0)
            entries = phases["entries"]
            self.assertEqual(set(entries), {ON, OFF})
            initial = {r["truth_event"] for r in w["cases"] if r["observation_window"]["role"] == "initial"}
            for item in entries.values():
                self.assertEqual(item["entry_timings"]["generations"], size)
                self.assertEqual(sum(item["added_tiers"].values()), size)
                self.assertEqual({p["truth_event"] for p in item["initial_crossings"]}, initial)
                self.assertEqual(item["pressure"]["added"]["generations"], size)
                for added in item["entry_waits"]:
                    self.assertEqual(added["admission_reply"], item["first_census_reply"])
                    self.assertEqual(added["ready_to_first_ms"], added["ready_to_admission_ms"] + added["admission_to_first_ms"])
                for p in item["initial_crossings"]:
                    self.assertEqual(p["pressure"]["selected"] + p["pressure"]["not_selected"], 16)
                    self.assertEqual(p["pressure"]["selected"], p["resident"]["successes"])
                    self.assertLessEqual(p["resident"]["longest_unobserved_ms"], p["pressure"]["longest_unobserved_ms"])
                    self.assertEqual(p["recovery"]["selected"] + p["recovery"]["not_selected"], 16)
        if verified:
            self.assertIsNone(comparison["withheld"])
            for x, y, delta in zip(entries[ON]["initial_crossings"], entries[OFF]["initial_crossings"],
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
        last = max(e["end_qpc"] for e in events if e.get("role") == ON)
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
        self.assertEqual(work["burst_overlap"]["launch"]["slice_completions"], 0)
        self.assertFalse(work["burst_verified"])
        self.assertEqual(report["burst_campaign"]["comparisons"][0]["withheld"], "no_verified_overlap")
        self.assertFalse(report["burst_campaign"]["conditions"][0]["observation_intervals"]["initial_max_gap_deltas"])

    def check_corruptions(self, root, archive, digest):
        manifest, parts = package.read_bundle(archive, digest, json.loads)
        truth = json.loads(parts["truth.json"])
        events = truth["worlds"][1]["events"]
        ready = next(i for i, e in enumerate(events) if e.get("role") == ON)
        other = next(i for i, e in enumerate(events) if e.get("role") == OFF)
        assign = next(i for i, e in enumerate(events) if e["kind"] == "attach")
        recovered = next(i for i, e in enumerate(events) if e["kind"] == "recovered")

        def reject(data, meta=manifest):
            path = root / "invalid.knbench"
            digest = package.write_bundle(path, meta, data)
            cli([EVALUATE, "--owned-module-run", path, "--sha256", digest], 2)
            path.unlink()

        for change in (lambda e: e[ready].pop("begin_qpc"),
                       lambda e: e[ready].update(end_qpc=e[ready]["begin_qpc"]-1),
                       lambda e: e[ready].update(role=OFF),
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
        for key, value in (("burst", 24), ("image_mib", 32), ("entry_order", [OFF, ON]),
                           ("first_workload", "changing")):
            reject(parts, dict(manifest, burst_schedule={**manifest["burst_schedule"], key: value}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", required=True, type=Path)
    BurstTests.core = parser.parse_args().core_exe.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
