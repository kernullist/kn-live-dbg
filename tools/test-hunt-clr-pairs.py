"""Check CLR scheduling, real baseline and reader processes and post-exit paired replay."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
import hunt_clr_pairs as pairs

SINGLE = runpy.run_path(str(HERE / "test-hunt-clr-workload.py"))
CLI, run, pin, save = (SINGLE[k] for k in ("CLI", "run", "pin", "save"))


class ScheduleTests(unittest.TestCase):
    def test_alternating_and_bounded(self):
        self.assertEqual(pairs.order(2), [(1, "baseline"), (1, "observe"), (2, "observe"), (2, "baseline")])
        self.assertEqual(len(pairs.order(8)), 16)
        for n in (True, 0, 1, 3, 9, 10):
            with self.assertRaises(ValueError):
                pairs.order(n)

    def test_rational_deadlines(self):
        self.assertEqual(pairs.deadlines(3, 1001, 3, 1000),
                         [(166, 333), (500, 667), (834, 1001), (1167, 1334), (1501, 1668), (1835, 2002)])
        self.assertEqual(pairs.deadlines(3, 60000, 127, 10_000_000)[-1][1], 1_200_000_000)

    def test_deadline_is_exclusive(self):
        self.assertEqual(pairs.slot_outcome(14, 19, 20), "completed")
        self.assertEqual(pairs.slot_outcome(14, 20, 20), "late_response")
        self.assertEqual(pairs.slot_outcome(20, 21, 20), "late_dispatch")

    def test_native_bracket_skew(self):
        source = dict(rounds=[dict(qpc_window=dict(end=["9", "10"])), dict(qpc_window=dict(begin=["21", "23"]))])
        self.assertTrue(pairs.native_gap(source, 1, 12, 19))
        for gap, lo, hi in ((1, 11, 18), (1, 13, 20), (2, 12, 19)):
            self.assertFalse(pairs.native_gap(source, gap, lo, hi))
        source["rounds"][0]["qpc_window"]["end"][1] = "0"
        self.assertFalse(pairs.native_gap(source, 1, 12, 19))

    def test_same_serial_subtraction_and_missing_pair(self):
        def arm(i, role, values):
            return dict(pair=i, arm=role, eligible=True,
                        clr_timed_requests=[dict.fromkeys(pairs.METRICS, t) | dict(serial=n) for n, t in enumerate(values, 2)])
        arms = [arm(i, role, [1, 100, 4] if role == "baseline" else [4, 2, 10]) for i, role in pairs.order(2)]
        args = dict(schema=pairs.LEGACY.plan, pairs=2, rounds=2, per_gap=3)
        data = pairs.summarize(args, arms, "a", "b")
        self.assertTrue(data["complete"])
        for pair in data["pairs"]:
            self.assertEqual([d["request_ns"] for d in pair["clr_request_deltas"]], [3, -98, 6])
            self.assertEqual(pair["clr_pair_metrics"]["request_ns"]["delta"], dict(p50=3, p95=6, maximum=6))
        arms[-1]["eligible"] = False
        partial = pairs.summarize(args, arms, "a", "b")
        self.assertEqual((partial["matched_clr_comparisons"], partial["registered_clr_comparisons"]), (3, 6))
        self.assertFalse(partial["complete"])
        self.assertIsNone(partial["pairs"][1]["clr_request_deltas"])
        arms[0]["clr_timed_requests"].reverse()
        with self.assertRaises(ValueError):
            pairs.summarize(args, arms, "a", "b")


def read(path):
    return json.loads(path.read_bytes())


def check_batch(exe, folder, digest, report, *, timed):
    # A roster with just CLR has no game or Defender study, even for fully matched CLR pairs.
    entries = ["--clr-pairs", folder, digest, exe]
    plain = run([*SINGLE["BATCH"], *entries], 1)
    costs = run([*SINGLE["BATCH"], "--reader-costs", *entries], 1)
    assert plain["schema"] == "kn.hunt_workload_coverage.v2" and costs["schema"] == "kn.hunt_workload_costs.v2"
    row, = costs["workload_studies"]
    counters = row.pop("reader_costs")
    costs["schema"] = plain["schema"]
    assert costs == plain
    assert row["workload_status"] == ("complete" if report["complete"] else "incomplete")
    metrics = row["workload_metrics"]
    assert row["workload_replay_sha256"] == hashlib.sha256(
        (json.dumps(report, separators=(",", ":")) + "\n").encode()).hexdigest()
    assert metrics["registered_requests"] == sum(a["registered_requests"] for a in report["arms"])
    assert metrics["clr_control_requests"] == 8
    assert metrics["scheduled_clr_requests"] == 2 * report["registered_clr_comparisons"]
    assert metrics["matched_clr_comparisons"] == report["matched_clr_comparisons"]
    assert (metrics["clr_worker_states"] is not None) == timed
    assert [p["clr_pair_metrics"] for p in metrics["clr_pair_summaries"]] == [p["clr_pair_metrics"] for p in report["pairs"]]
    observed = [a for a in report["arms"] if a["arm"] == "observe"]
    eligible = [a for a in observed if a["eligible"]]
    assert counters["registered_reader_slots"] == counters["published_reader_slots"] == len(observed) == 2
    assert counters["eligible_reader_slots"] == len(eligible)
    assert [s["terminal_counters"] for s in counters["reader_slots"]] == [a["clr_reader_cost"] for a in observed]
    assert counters["recorded_scans"] == sum(a["image_rounds"] for a in observed)
    assert metrics["eligible_observation"]["exposure_100ns"] == sum(int(a["observed_process_100ns"]) for a in eligible)
    assert metrics["matched_clr_observation"]["hunts"] == report["matched_pairs"]


def reused_single(exe, folder, digest, single):
    # An observed arm is also a valid individual study. Count its native hunt and trace only once.
    single.mkdir()
    plan = read(folder / "plan.json")
    observed = folder / "01-observe"
    arm = read(observed / "arm.json")
    for name in ("HuntClrWorkload.cs", "KnArithmetic.exe"):
        shutil.copyfile(folder / name, single / name)
    for name in ("source.etl", "hunt.json", "receipt.json"):
        shutil.copyfile(observed / name, single / name)
    cfg = {k: plan[k] for k in ("rounds", "pause_ms", "per_gap", "qpc_frequency",
                                "reader_sha256", "worker_sha256", "workload_source_sha256")}
    cfg.update({k: arm[k] for k in ("run", "pid", "created", "etl_sha256", "hunt_sha256", "receipt_sha256",
                                    "requests", "reader_bounds", "stop_loss", "clr_reader")})
    cfg.update(schema="kn.hunt_clr_workload.v2", provider_requested=True)
    single_pin = save(single / "study.json", cfg)
    one = ["--clr", single, single_pin, exe]
    pairs_entry = ["--clr-pairs", folder, digest, exe]
    batch = SINGLE["BATCH"]
    good = run([*batch, *one], 1)
    assert good["workload_studies"][0]["workload_status"] == "complete"
    run([*batch, *one, *pairs_entry], 2, "Workload coverage failed")
    run([*batch, "--reader-costs", *pairs_entry, *one], 2, "Workload coverage failed")


def interrupted(exe, folder, *, timed=False):
    # Stop the parent during the first baseline. A registered plan alone must never look like a study.
    handles = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    kernel, live = handles["kernel"], handles["TEST"]["live_child_of"]
    command = [*CLI, "capture-pairs", "--exe", exe, "--directory", folder, "--rounds", "2", "--pause-ms", "30000"]
    if timed:
        command.append("--worker-timing")
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as parent:
        worker = None
        try:
            deadline = time.monotonic() + 25
            while not worker and time.monotonic() < deadline:
                worker = live(parent.pid, folder / "KnArithmetic.exe")
                if not worker:
                    time.sleep(.02)
            assert worker and kernel.WaitForSingleObject(worker, 0) == 258
            assert (folder / "plan.json").exists() and (folder / "01-baseline").is_dir()
            parent.kill()
            parent.wait(10)
            assert kernel.WaitForSingleObject(worker, 5000) == 0
            assert not (folder / "study.json").exists()
        finally:
            if parent.poll() is None:
                parent.kill()
            if worker:
                kernel.CloseHandle(worker)


def exercise(exe, root):
    original, copy = root / "paired lives", root / "replay"
    args = [*CLI, "capture-pairs", "--exe", exe, "--directory", original, "--rounds", "2",
            "--per-gap", "4", "--pause-ms", "2200"]
    run([*args, "--pairs", "3"], 2, "even number")
    assert not original.exists()
    result = run([*args, "--pairs", "2"], 0)
    assert result["schema"] == "kn.hunt_clr_pairs_capture.v1" and result["registered_clr_comparisons"] == 8
    good = result["study_sha256"]
    assert good == pin(original / "study.json") and result["registered_requests"] == 24
    plan = read(original / "plan.json")
    assert len(set(plan["clr_pair_runs"])) == 4
    study = read(original / "study.json")
    assert study["plan_sha256"] == pin(original / "plan.json")
    rows = []
    for i, (pair, role) in enumerate(pairs.order(2)):
        path = original / f"{pair:02}-{role}"
        assert pin(path / "arm.json") == study["arms"][i]
        row = read(path / "arm.json")
        assert row["run"] == plan["clr_pair_runs"][i] and (role, pair) == (row["arm"], row["pair"])
        for member in ("hunt.json", "receipt.json"):
            assert (path / member).exists() == (role == "observe")
        assert ("clr_reader" in row) == (role == "observe")
        rows.append(row)

    def replay(directory, digest, rc=0, why=None, *, dispatch=False):
        mode = ["--dispatch-timing"] if dispatch else []
        return run([*CLI, "replay-pairs", "--exe", exe, "--directory", directory, "--sha256", digest, *mode], rc, why)

    # Preserve the per-run diagnosis when live timing misses a slot.
    first_replay = subprocess.run([*CLI, "replay-pairs", "--directory", original, "--exe", exe, "--sha256", good],
                                  capture_output=True, timeout=55)
    assert first_replay.returncode in (0, 1) and not first_replay.stderr, first_replay.stderr
    report = json.loads(first_replay.stdout)
    diagnostics = [(a["pair"], a["arm"], a["states"], a["missed_clr_slots"], a["outside_clr_gaps"],
                    [(r["serial"], r["dispatch_lag_ns"], r["request_ns"]) for r in a["clr_timed_requests"]])
                   for a in report["arms"] if not a["eligible"]]
    assert first_replay.returncode == 0 and report["complete"] and report["matched_pairs"] == 2, diagnostics
    assert report["matched_clr_comparisons"] == report["registered_clr_comparisons"] == 8
    hz = int(plan["qpc_frequency"])
    for raw, arm in zip(rows, report["arms"]):
        assert arm["states"] == {"paired": 6} and arm["controls"] == ["paired"] * 2
        assert arm["eligible"] and ("clr_reader_cost" in arm) == (raw["arm"] == "observe")
        assert len(arm["clr_timed_requests"]) == 4
        for i, timing in enumerate(arm["clr_timed_requests"]):
            call = raw["requests"][i+1]
            assert timing["serial"] == i + 2 and timing["clr_slot_outcome"] == "completed"
            assert timing["between_scans"] is (True if raw["arm"] == "observe" else None)
            lo, hi = int(call["begin_qpc"]), int(call["end_qpc"])
            target = int(raw["clr_epoch_qpc"]) + ((i*550 + 275) * hz // 1000)
            assert timing["dispatch_lag_ns"] == (lo - target) * 10**9 // hz
            assert timing["request_ns"] == (hi - lo) * 10**9 // hz
            assert 0 < timing["declaration_ns"] <= timing["request_ns"]
    for i, pair in enumerate(report["pairs"]):
        base, observed = (report["arms"][j]["clr_timed_requests"] for j in ((0, 1) if not i else (3, 2)))
        for n, delta in enumerate(pair["clr_request_deltas"]):
            for k in ("request_ns", "dispatch_lag_ns", "declaration_ns"):
                assert delta[k] == observed[n][k] - base[n][k]

    shutil.copytree(original, copy)
    assert replay(copy, good) == report
    check_batch(exe, copy, good, report, timed=False)
    expanded = replay(copy, good, dispatch=True)
    assert expanded["schema"] == "kn.hunt_clr_dispatch.v1"
    expanded["schema"] = "kn.hunt_clr_pairs_replay.v1"
    for arm in expanded["arms"]:
        summary = arm.pop("clr_dispatch_timing")
        assert summary["qpc_frequency"] == str(hz) and not summary["missed_cutoff_positions"]
        assert summary["peak_pending_dispatches"] <= 1
        assert summary["dispatch_wait_union_ticks"] == summary["dispatch_wait_sum_ticks"]
        assert summary["pending_inside_request_ticks"] == 0
        assert [row["serial"] for row in summary["clr_dispatch_waits"]] == [2, 3, 4, 5]
    assert expanded == report
    replay(copy, "0"*64, 2, "digest")
    replay(copy, "0"*64, 2, "digest", dispatch=True)
    first = copy / "01-baseline"
    manifest = copy / "study.json"

    def replace(row):
        changed = deepcopy(study)
        changed["arms"][0] = save(first / "arm.json", row)
        return save(manifest, changed)

    lost = replace(dict(rows[0], stop_loss=[0, 1, 0]))
    partial = replay(copy, lost, 1)
    assert not partial["complete"] and partial["matched_pairs"] == 1
    assert partial["matched_clr_comparisons"] == 4 and partial["registered_clr_comparisons"] == 8
    assert partial["pairs"][0]["clr_pair_metrics"] is None
    assert partial["pairs"][1] == report["pairs"][1]
    assert partial["arms"][0]["states"] == {"trace_coverage_incomplete": 6}
    check_batch(exe, copy, lost, partial, timed=False)
    moved = deepcopy(rows[0])
    moved["requests"][1]["end_qpc"] = str(int(moved["clr_epoch_qpc"]) + hz * 550 // 1000)
    moved_pin = replace(moved)
    late = replay(copy, moved_pin, 1)
    assert late["arms"][0]["missed_clr_slots"] == [2] and late["matched_pairs"] == 1
    assert late["arms"][0]["clr_timed_requests"][0]["clr_slot_outcome"] == "late_response"
    tied = replay(copy, moved_pin, 1, dispatch=True)
    first_wait = tied["arms"][0]["clr_dispatch_timing"]["clr_dispatch_waits"][0]
    assert first_wait["missed_at_cutoff"] == dict(position="request_boundary", serials=[2], declaration_phase=None)
    # The caller can still see a controller overlap when loss invalidates the declaration pair.
    moved["requests"][1]["end_qpc"] = str(int(moved["requests"][1]["end_qpc"]) + 30)
    moved["stop_loss"][0] = 1
    lost = replay(copy, replace(moved), 1, dispatch=True)
    first_wait = lost["arms"][0]["clr_dispatch_timing"]["clr_dispatch_waits"][0]
    assert first_wait["missed_at_cutoff"] == dict(position="within_request", serials=[2], declaration_phase="unconfirmed")
    assert not lost["complete"] and lost["pairs"][0]["clr_request_deltas"] is None
    replay(copy, replace(dict(rows[0], arm="observe")), 2, "pair order")
    replay(copy, replace(dict(rows[0], clr_reader=None)), 2, "fields")
    replay(copy, replace(dict(rows[0], clr_epoch_qpc="1")), 2, "controls contradict")
    replay(copy, replace(dict(rows[0], etl_sha256=rows[1]["etl_sha256"])), 2, "digest")
    early = deepcopy(rows[0])
    early["requests"][1]["begin_qpc"] = str(int(early["clr_epoch_qpc"]) + hz * 275 // 1000 - 1)
    replay(copy, replace(early), 2, "precedes scheduled dispatch")
    replace(rows[0])
    reused = deepcopy(rows[2])
    reused["clr_reader"]["launch"] = rows[1]["clr_reader"]["launch"]
    reused["clr_reader"]["process"] = rows[1]["clr_reader"]["process"]
    changed = read(manifest)
    other = copy / "02-observe" / "arm.json"
    changed["arms"][2] = save(other, reused)
    replay(copy, save(manifest, changed), 2, "reused CLR run evidence")
    shutil.copyfile(original / "02-observe" / "arm.json", other)
    replacement = replace(rows[0])
    (first / "hunt.json").write_bytes(b"")
    replay(copy, replacement, 2, "reader artifact")
    replay(copy, save(manifest, dict(study, arms=study["arms"][:-1])), 2, "incomplete CLR pair list")
    for f in ("plan.json", "01-baseline/arm.json", "02-observe/source.etl", "02-observe/receipt.json"):
        member = original / f
        before = pin(member)
        with member.open("ab") as alias:
            out = subprocess.run([*CLI, "replay-pairs", "--exe", exe, "--directory", original, "--sha256", good],
                                 stdout=alias, stderr=subprocess.PIPE, timeout=15)
        assert out.returncode == 2 and not out.stderr and pin(member) == before
    assert replay(original, good) == report
    interrupted(exe, root / "killed")


def exercise_worker(exe, root):
    directory = root / "timed workers"
    args = [*CLI, "capture-pairs", "--worker-timing", "--exe", exe, "--directory", directory,
            "--pairs", "2", "--rounds", "2", "--per-gap", "2", "--pause-ms", "2400"]
    ticket = run(args, 0)
    assert ticket["schema"] == "kn.hunt_clr_pairs_capture.v2" and ticket["registered_requests"] == 16
    manifest = directory / "study.json"
    study = read(manifest)
    plan = read(directory / "plan.json")
    assert study["schema"] == "kn.hunt_clr_pairs.v2" and plan["schema"] == "kn.hunt_clr_pairs_plan.v2"
    assert ticket["study_sha256"] == pin(manifest) and study["plan_sha256"] == pin(directory / "plan.json")

    def replay(folder, digest, rc=0, why=None, *, dispatch=False):
        mode = ["--dispatch-timing"] if dispatch else []
        return run([*CLI, "replay-pairs", "--exe", exe, "--directory", folder, "--sha256", digest, *mode], rc, why)

    report = replay(directory, ticket["study_sha256"])
    assert report["schema"] == "kn.hunt_clr_pairs_replay.v2" and report["complete"]
    check_batch(exe, directory, ticket["study_sha256"], report, timed=True)
    reused_single(exe, directory, ticket["study_sha256"], root / "one observed arm")
    assert report["matched_clr_comparisons"] == report["registered_clr_comparisons"] == 4
    detail = replay(directory, ticket["study_sha256"], dispatch=True)
    assert detail["schema"] == "kn.hunt_clr_dispatch.v2"
    detail["schema"] = report["schema"]
    freq = int(plan["qpc_frequency"])
    for arm in detail["arms"]:
        entry = read(directory / "{:02}-{}".format(arm["pair"], arm["arm"]) / "arm.json")
        assert entry["schema"] == "kn.hunt_clr_pairs_arm.v2"
        clock, timing = entry["clr_worker_clock"], arm["clr_worker_timing"]
        assert clock["qpc_frequency"] == timing["qpc_frequency"] == str(freq)
        assert len(timing["samples"]) == len(clock["samples"]) == len(entry["requests"]) == 4
        for i, (call, stamp, sample) in enumerate(zip(entry["requests"], clock["samples"], timing["samples"])):
            assert stamp["serial"] == sample["serial"] == call["serial"] == i + 1
            assert sample["worker_state"] == "confirmed"
            before, after = int(call["begin_qpc"]), int(call["end_qpc"])
            a, b = int(stamp["worker_received_qpc"]), int(stamp["worker_ready_qpc"])
            assert before < a < b < after
            assert (sample["to_worker_ticks"], sample["worker_interval_ticks"],
                    sample["to_controller_ticks"]) == (a - before, b - a, after - b)
            if 0 < i < 3:
                trial = arm["clr_timed_requests"][i - 1]
                interval = b - a - sample["receive_to_jit_ticks"] - sample["load_to_ready_ticks"]
                assert interval > 0 and interval * 10**9 // freq == trial["declaration_ns"]
                for key in pairs.WORKER_METRICS:
                    assert sample[key + "_ticks"] * 10**9 // freq == trial[key + "_ns"]
        waits = arm.pop("clr_dispatch_timing")["clr_dispatch_waits"]
        assert all(r["prior_at_target"]["worker_phase"] is None for r in waits)
    assert detail == report
    for pair in report["pairs"]:
        base, obs = sorted((a for a in report["arms"] if a["pair"] == pair["pair"]), key=lambda a: a["arm"])
        for i, delta in enumerate(pair["clr_request_deltas"]):
            for key in ("to_worker_ns", "worker_interval_ns", "to_controller_ns", "receive_to_jit_ns", "load_to_ready_ns"):
                assert delta[key] == obs["clr_timed_requests"][i][key] - base["clr_timed_requests"][i][key]
                assert key in pair["clr_pair_metrics"]

    copy = root / "timing conflicts"
    shutil.copytree(directory, copy)
    first = copy / "01-baseline" / "arm.json"
    original = read(first)
    original_clock = original["clr_worker_clock"]

    def replace(row):
        changed = deepcopy(study)
        changed["arms"][0] = save(first, row)
        return save(copy / "study.json", changed)

    mixed = save(copy / "study.json", dict(study, schema="kn.hunt_clr_pairs.v1"))
    replay(copy, mixed, 2, "mixed paired study")
    replay(copy, replace(dict(original, schema="kn.hunt_clr_pairs_arm.v1")), 2, "pair order")
    missing = deepcopy(original)
    del missing["clr_worker_clock"]
    replay(copy, replace(missing), 2, "fields")
    stamps = original_clock["samples"]
    for broken in (dict(original_clock, qpc_frequency=str(freq + 1)), dict(original_clock, samples=stamps[1:]),
                   dict(original_clock, samples=stamps[::-1])):
        replay(copy, replace(dict(original, clr_worker_clock=broken)), 2, "worker")
    conflict = deepcopy(original)
    # The result cannot have been ready as soon as the first control arrived.
    sample = conflict["clr_worker_clock"]["samples"][0]
    sample["worker_ready_qpc"] = sample["worker_received_qpc"]
    replay(copy, replace(conflict), 2, "outside worker interval", dispatch=True)
    uncertain = deepcopy(original)
    uncertain["clr_worker_clock"]["samples"][-1]["worker_ready_qpc"] = original["requests"][-1]["end_qpc"]
    changed = replace(uncertain)
    partial = replay(copy, changed, 1)
    check_batch(exe, copy, changed, partial, timed=True)
    assert partial["arms"][0]["clr_worker_timing"]["samples"][-1]["worker_state"] == "request_boundary"
    assert partial["arms"][0]["states"] == {"paired": 4} and partial["pairs"][0]["clr_pair_metrics"] is None
    assert partial["matched_clr_comparisons"] == 2 and partial["registered_clr_comparisons"] == 4
    lost = replay(copy, replace(dict(original, stop_loss=[1, 0, 0])), 1, dispatch=True)
    affected = lost["arms"][0]
    assert lost["matched_pairs"] == 1 and lost["pairs"][1] == report["pairs"][1]
    assert all(s["worker_state"] == "unconfirmed" for s in affected["clr_worker_timing"]["samples"])
    assert all(t["worker_interval_ns"] > 0 and t["load_to_ready_ns"] is None for t in affected["clr_timed_requests"])
    shutil.copyfile(directory / "01-baseline" / "arm.json", first)
    shutil.copyfile(manifest, copy / "study.json")
    assert replay(copy, ticket["study_sha256"]) == report
    interrupted(exe, root / "killed timed worker", timed=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    checks = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ScheduleTests))
    if not checks.wasSuccessful():
        raise SystemExit(1)
    with tempfile.TemporaryDirectory() as tmp:
        exercise(args.exe.resolve(), Path(tmp))
        exercise_worker(args.exe.resolve(), Path(tmp))
    print("Passed paired CLR capture, replay, loss, timing, worker clocks, batch coverage, collision and interruption controls.")
