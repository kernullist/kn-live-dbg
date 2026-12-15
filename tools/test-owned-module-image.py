"""Exercise supervised image sweeps, concurrent timings and independent negative controls."""
import argparse
from contextlib import ExitStack
import copy
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import owned_module_benchmark as package
import owned_module_campaign as campaign
from owned_module_image import intersect, stop_crossing, sweep_report


TOOLS = Path(__file__).resolve().parent
COMMON = runpy.run_path(str(TOOLS / "test-owned-module-campaign.py"))
WIN, RUNNER, EVALUATE = (COMMON[k] for k in ("WIN", "RUNNER", "EVALUATE"))
cli, freeze, replay = (COMMON[k] for k in ("cli", "freeze", "replay"))


class ImageTests(unittest.TestCase):
    def test_fixture_cleanup_waits_for_last_lease(self):
        remove = WIN["remove_sweep_fixture"]
        with tempfile.TemporaryDirectory(prefix="kn-sweep-release-") as tmp, ExitStack() as held:
            path = Path(tmp) / "fixture.dat"
            path.write_bytes(b"owned")
            held.enter_context(WIN["leased_file"](path))
            with patch.object(WIN["time"], "monotonic", side_effect=[0, 6]), self.assertRaises(OSError) as error:
                remove(path)
            self.assertEqual(error.exception.winerror, 32)
            self.assertTrue(path.exists())
            with patch.object(WIN["time"], "sleep", side_effect=lambda _: held.close()) as retry:
                remove(path)
            retry.assert_called_once()
            self.assertFalse(path.exists())
            remove(path)

    def test_abrupt_owner_and_normal_exit_have_separate_contracts(self):
        for mode in ("--owner-loss-child", "--child"):
            with subprocess.Popen([sys.executable, "-B", str(RUNNER), mode], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                self.assertEqual(json.loads(child.stdout.readline())["payload"]["kind"], "ready")
                if mode == "--owner-loss-child":
                    child.stdout.close()
                child.stdin.close()
                self.assertEqual(child.wait(timeout=10), 0)
                if mode == "--child":
                    self.assertEqual(json.loads(child.stdout.readline())["payload"]["kind"], "exit")
                self.assertFalse(child.stderr.read())

    def test_missing_and_equal_tick_crossings(self):
        stop = dict(start=10, end=14)
        gap = stop_crossing(dict(hits=[(3, 1), (7, 10), (9, 14), (12, 99)]), 8, stop)
        self.assertEqual(gap, dict(before_reply=7, after_reply=9, last_to_stop_ms=0, response_to_next_ms=0,
                                   stop_crossing_ms=4))
        for hits in ([], [(3, 1)], [(9, 14)]):
            self.assertIsNone(stop_crossing(dict(hits=hits), 8, stop)["stop_crossing_ms"])

    def test_interval_intersections_and_stop_race(self):
        slices = [[10, 20], [25, 45]]
        result = intersect([(2, 11), (17, 27), (44, 54)], slices)
        self.assertEqual(result, dict(requests=3, native_ticks=29, intersecting_requests=1,
                                      overlapping_ticks=3, slice_completions=1))
        opening = ((9, 21), dict(kind="image_begin", active=True))
        closing = ((60, 66), dict(kind="image_end", requested_qpc=61, joined_qpc=65,
                                  observed_stop_qpc=64, sweep_passes=1, sweep_slices=slices))
        # The final slice may finish before the worker notices the stop request.
        trial = sweep_report(True, 4, 100, opening, closing, [("inventory", (22, 50))])
        self.assertTrue(trial["overlap_verified"])
        self.assertEqual(trial["verified_bytes"], 4 * 1024**2)
        for span in ((23, 26), (46, 58)):
            trial = sweep_report(True, 4, 100, opening, closing, [("inventory", span)])
            self.assertFalse(trial["overlap_verified"])
        for key, value in (("observed_stop_qpc", 59), ("observed_stop_qpc", 67),
                           ("sweep_slices", [[10, 20], [19, 45]]), ("sweep_passes", True)):
            with self.assertRaises(ValueError):
                sweep_report(True, 4, 100, opening, (closing[0], dict(closing[1], **{key: value})),
                             [("inventory", (22, 50))])

    def test_native_fixture_and_early_disconnect(self):
        with tempfile.TemporaryDirectory(prefix="kn-sweep-test-") as tmp, ExitStack() as stack:
            job = stack.enter_context(WIN["owned_job"]())
            path = Path(tmp) / "data.bin"

            def run(data, request):
                path.write_bytes(data)
                with WIN["leased_file"](path) as (stream, _), ExitStack() as handles:
                    inherited = [job, msvcrt.get_osfhandle(stream.fileno())]
                    for handle in inherited:
                        os.set_handle_inheritable(handle, True)
                        handles.callback(os.set_handle_inheritable, handle, False)
                    info = subprocess.STARTUPINFO(lpAttributeList={"handle_list": inherited})
                    return subprocess.run([self.core, "--owned-user-module-workload", *map(str, inherited)],
                                          input=request, capture_output=True, timeout=30, startupinfo=info, close_fds=True)

            image = package.image_fixture(4)
            for data in (image[:512], b"xx"+image[2:], image[:-1]+b"x"):
                bad = run(data, b"timed image_on\n")
                self.assertEqual((bad.returncode, bad.stdout), (1, b""))
            for tail in (b"", b"timed image_on\n", b"finish\n"):
                short = run(image, b"timed image_on\n"+tail)
                self.assertNotEqual(short.returncode, 0)
                self.assertEqual([json.loads(line)["payload"]["kind"] for line in short.stdout.splitlines()],
                                 ["ready", "image_begin"])
            control = run(image, b"timed image_on\ntimed image_end\nfinish\n")
            self.assertEqual(control.returncode, 0)
            payloads = [json.loads(line)["payload"] for line in control.stdout.splitlines()]
            self.assertEqual(payloads[0]["sweep_fixture_sha256"], hashlib.sha256(image).hexdigest())
            self.assertGreaterEqual(payloads[2]["sweep_passes"], 1)
            self.assertEqual(len(payloads[2]["sweep_slices"]), 2*payloads[2]["sweep_passes"])
            self.assertEqual(payloads[-1]["kind"], "finish")

    def test_registered_image_study(self):
        with tempfile.TemporaryDirectory(prefix="kn-sweep-plan-") as tmp:
            root = Path(tmp)
            d = root / "cohort"
            create = [TOOLS / "owned_module_campaign.py", "create", "--directory", d, "--core-exe", self.core,
                      "--attempts", 4, "--image-rounds", 16, "--cadence-ms", 25]
            for flags in (["--startup-study"], ["--entry-rounds", 32], ["--steady-rounds", 32], ["--paired-costs"],
                          ["--recovery-rounds", 32], ["--image-rounds=32"], ["--image-r=16"]):
                cli([*create, *flags], 2)
                self.assertFalse(d.exists())
            for count, width, spacing in ((3, 16, 50), (4, 15, 50), (4, 80, 25), (4, 32, 126)):
                with self.assertRaises(ValueError):
                    campaign.image_block(count, width, spacing)
            self.assertEqual(package.validate_image(campaign.image_block(32, 64, 125)[-1]), 208)
            pin = json.loads(cli([*create, "--max-gap-ms", 1000]))["plan_sha256"]
            empty, empty_pin = freeze(d, pin, "empty")
            plan = json.loads(empty.read_bytes())["plan"]
            self.assertEqual(plan["timeout_ms"], 180000+2*63*25)
            self.assertEqual([(s["image_mib"], s["position"], s["first_workload"]) for s in plan["image_schedule"]],
                             [(4, "early", "fixed"), (32, "late", "fixed"), (4, "late", "changing"),
                              (32, "early", "changing")])
            blank = json.loads(replay(empty, empty_pin, pin))["image_campaign"]
            self.assertTrue(all(r["withheld"] == "no_verified_package" for r in blank["comparisons"]))
            for k, v in (("image_mib", 32), ("image_rounds", 32), ("position", "late"), ("steady_rounds", 48.0)):
                changed = copy.deepcopy(plan)
                changed["image_schedule"][0][k] = v
                with self.assertRaises(ValueError):
                    campaign.validate_plan(changed, campaign.content_pin(changed))
            runner = [RUNNER, "--campaign", d, "--core-exe", self.core, "--plan-sha256", pin]
            cli([*runner, "--slot", 1, "--study-image", 16, 4, "early", "fixed", d], 2)
            for slot in (1, 2, 3):
                end = json.loads(cli([*runner, "--slot", slot]))["ended"]
                self.assertEqual((end["job"]["active"], end["forced_cleanup"]), (0, False))
            snapshot, snap_pin = freeze(d, pin, "measured")
            result = json.loads(replay(snapshot, snap_pin, pin))
            self.assertEqual(result["schema"], "kn.owned_module_campaign_evaluation.v7")
            self.assertEqual(result["counts"]["verified_packages"], 3)
            for i, row in enumerate(result["attempts"][:3]):
                raw = campaign.package_path(d, row["ticket"])
                digest = row["ended"]["package_sha256"]
                run = json.loads(cli([EVALUATE, "--owned-module-run", raw, "--sha256", digest]))
                self.assertEqual(run["image_schedule"], plan["image_schedule"][i])
                self.assertEqual([w["workload"] for w in run["scopes"]], ["fixed", "changing"])
                for j, scope in enumerate(run["scopes"]):
                    phases = scope["phase_measurements"]
                    self.assertEqual(phases, row["workloads"][j]["phase_measurements"])
                    load = phases["image_work"]
                    self.assertEqual(load["active"], bool(j))
                    self.assertEqual(load["verified_bytes"], load["sweep_passes"]*load["image_mib"]*1024**2)
                    self.assertEqual(load["sweep_passes"] > 0, bool(j))
                    self.assertEqual(load["native_overlap"]["inventory"]["requests"], 16)
                    self.assertEqual(load["native_overlap"]["dispatch"]["requests"], phases["pressure"]["initial"]["attempts"])
                    self.assertEqual(len(phases["original_trajectories"]), 12)
                    for p in phases["original_trajectories"]:
                        if p["stop_crossing_ms"] is not None:
                            self.assertEqual(p["stop_crossing_ms"], p["last_to_stop_ms"] +
                                             phases["stop_request_ms"] + p["response_to_next_ms"])
                    for label in ("quiet", "pressure", "recovery"):
                        group = phases[label]["initial"]
                        self.assertEqual(group["generations"], 12)
                        self.assertEqual(group["attempts"], sum(p[label]["selected"] for p in phases["original_trajectories"]))
                comp = result["image_campaign"]["comparisons"][i]
                if load["overlap_verified"]:
                    self.assertIsNone(comp["withheld"])
                    increased = sum(p["pressure"]["longest_unobserved_ms"] > p["quiet"]["longest_unobserved_ms"]
                                    for p in phases["original_trajectories"])
                    self.assertEqual(comp["by_workload"]["changing"]["pressure_minus_quiet"]["generations_worse"], increased)
                else:
                    self.assertEqual(comp["withheld"], "no_verified_overlap")
            self.check_mutations(root, raw, digest)
            self.check_unconfirmed_overlap(root, raw, digest, snapshot, pin)
            tie = json.loads(snapshot.read_bytes())
            tie["attempts"][0]["ended"]["tick_ms"] = tie["attempts"][1]["admitted"]["tick_ms"]
            other = d / "overlap.knruns"
            other.write_bytes(package.encoded(tie))
            overlap = json.loads(replay(other, package.sha(other.read_bytes()), pin))["image_campaign"]
            for i in (0, 1):
                self.assertEqual(overlap["comparisons"][i]["withheld"], "order_or_overlap")
                self.assertFalse(overlap["conditions"][i]["observation_intervals"]["initial_max_gap_deltas"])
            raw.unlink()
            missing = json.loads(replay(snapshot, snap_pin, pin))["image_campaign"]
            self.assertEqual(missing["comparisons"][2]["withheld"], "no_verified_package")
            self.assertEqual(missing["conditions"][2]["verified"], 0)

    def check_unconfirmed_overlap(self, root, raw, digest, snapshot, pin):
        # A completed pass and two valid handshakes alone cannot establish
        # progress during the module requests. Put the second slice at drain.
        manifest, parts = package.read_bundle(raw, digest, json.loads)
        self.assertEqual(manifest["image_schedule"]["image_mib"], 4)
        rows = [json.loads(line) for line in parts["changing.jsonl"].splitlines()]
        end = next(v["payload"] for v in rows if v["payload"]["kind"] == "image_end")
        last = end["observed_stop_qpc"]
        end.update(sweep_passes=1, sweep_slices=[end["sweep_slices"][0], [last-2, last-1]])
        timeline = json.loads(snapshot.read_bytes())
        slot = timeline["attempts"][2]
        slot["ended"]["package_sha256"] = package.write_bundle(root / raw.name, manifest,
            {**parts, "changing.jsonl": b"".join(package.encoded(v) for v in rows)})
        path = root / "no-progress.knruns"
        path.write_bytes(package.encoded(timeline))
        report = json.loads(replay(path, package.sha(path.read_bytes()), pin))
        self.assertEqual(report["counts"]["verified_packages"], 1)
        self.assertEqual(report["image_campaign"]["comparisons"][2]["withheld"], "no_verified_overlap")
        self.assertFalse(report["image_campaign"]["conditions"][2]["observation_intervals"]["initial_max_gap_deltas"])

    def check_mutations(self, root, raw, digest):
        manifest, parts = package.read_bundle(raw, digest, json.loads)
        truth = json.loads(parts["truth.json"])
        self.assertEqual(truth["worlds"][0]["name"], "changing")
        rows = [json.loads(x) for x in parts["changing.jsonl"].splitlines()]
        start, end = [i for i, r in enumerate(rows) if r["payload"]["kind"] in ("image_begin", "image_end")]

        def reject(blobs, meta=manifest):
            path = root / "changed.knbench"
            pin = package.write_bundle(path, meta, blobs)
            cli([EVALUATE, "--owned-module-run", path, "--sha256", pin], 2)
            path.unlink()

        for change in (lambda r: r[0]["payload"].update(sweep_file_id="unrelated"),
                       lambda r: r[0]["payload"].update(sweep_fixture_sha256="a"*64),
                       lambda r: r[start]["payload"].update(active=False),
                       lambda r: r[start+1]["qpc"].update(process=r[start+1]["payload"]["members"][0]),
                       lambda r: r[end]["payload"]["sweep_slices"].pop(),
                       lambda r: r[end]["payload"]["sweep_slices"][0].__setitem__(0, 0),
                       lambda r: r[end]["payload"]["sweep_slices"][1].__setitem__(0, 0),
                       lambda r: r[end]["payload"].update(sweep_passes=0),
                       lambda r: r[end]["payload"].update(observed_stop_qpc=0),
                       lambda r: r[end]["payload"].update(joined_qpc=1),
                       lambda r: r[end]["qpc"].update(begin="1"),
                       lambda r: r[end]["qpc"].update(hz="2")):
            patched = copy.deepcopy(rows)
            change(patched)
            reject({**parts, "changing.jsonl": b"".join(package.encoded(v) for v in patched)})
        for kind in ("image_begin", "image_end", "cooldown"):
            edited = copy.deepcopy(truth)
            events = edited["worlds"][0]["events"]
            index = next(i for i, e in enumerate(events) if e["kind"] == kind)
            del events[index]
            reject({**parts, "truth.json": package.encoded(edited)})
        for key, value in (("position", "early"), ("image_mib", 32), ("image_rounds", 32), ("first_workload", "fixed")):
            reject(parts, dict(manifest, image_schedule={**manifest["image_schedule"], key: value}))
        reject(parts, dict(manifest, sweep_fixture_sha256="0"*64))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-exe", required=True, type=Path)
    ImageTests.core = parser.parse_args().core_exe.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
