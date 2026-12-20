"""Exercise paired CLR checkpoints through the Windows CLIs, including real job termination."""
import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
SINGLE = runpy.run_path(str(HERE / "test-hunt-clr-workload.py"))
CLI, BATCH, run, pin, save = (SINGLE[k] for k in ("CLI", "BATCH", "run", "pin", "save"))


def read(path):
    return json.loads(path.read_bytes())


def command(exe, folder, log, pause):
    return [*CLI, "capture-pairs", "--directory", folder, "--exe", exe, "--checkpoint-log", log,
            "--pairs", "2", "--rounds", "2", "--pause-ms", str(pause), "--per-gap", "1"]


def replay(exe, folder, digest, index, *extra):
    return [*CLI, "replay-pairs", "--exe", exe, "--directory", folder, "--sha256", digest,
            "--checkpoint", str(index), *extra]


def batch(exe, folder, digest, index):
    return ["--clr-checkpoint", folder, digest, exe, str(index)]


def receipts(folder, log, last):
    plan = read(folder / "plan.json")
    lines = log.read_bytes().splitlines(keepends=True)
    assert len(lines) == last + 1
    entries, arms = [], []
    for i, line in enumerate(lines):
        file = folder / f"checkpoint-{i:03}.json"
        expected = dict(schema="kn.hunt_clr_checkpoint_receipt.v1", clr_checkpoint_index=i,
                        plan_sha256=pin(folder / "plan.json"), clr_checkpoint_sha256=pin(file))
        assert line.endswith(b"\n") and json.loads(line) == expected
        record = read(file)
        assert record["schema"] == "kn.hunt_clr_checkpoint.v1" and record["plan_sha256"] == expected["plan_sha256"]
        if i % 2:
            worker = record["clr_ready_worker"]
            assert worker["run"] == plan["clr_pair_runs"][i // 2]
            assert worker["pid"] > 4 and int(worker["created"]) > 0
        else:
            assert record["clr_ready_worker"] is None
            if i:
                name = ("01-baseline", "01-observe", "02-observe", "02-baseline")[i // 2 - 1]
                path = folder / name / "arm.json"
                arm = read(path)
                assert worker == {k: arm[k] for k in ("run", "pid", "created")}
                arms.append(pin(path))
        assert record["arms"] == arms
        entries.append(expected["clr_checkpoint_sha256"])
    return entries


def terminate_during_observation(exe, folder, log):
    helpers = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    kernel, live = helpers["kernel"], helpers["TEST"]["live_child_of"]
    with subprocess.Popen(command(exe, folder, log, 5000), stdout=subprocess.PIPE, stderr=subprocess.PIPE) as parent:
        worker = reader = None
        try:
            deadline = time.monotonic() + 45
            # Wait for both handles plus the external receipt. A directory alone is insufficient.
            while time.monotonic() < deadline and parent.poll() is None:
                if log.exists() and log.read_bytes().count(b"\n") == 6:
                    worker = worker or live(parent.pid, folder / "KnArithmetic.exe")
                    reader = reader or live(parent.pid, exe)
                    if worker and reader:
                        break
                time.sleep(.025)
            assert worker and reader
            ready = read(folder / "checkpoint-005.json")["clr_ready_worker"]
            assert ready["pid"] == kernel.GetProcessId(worker)
            assert all(kernel.WaitForSingleObject(h, 0) == 258 for h in (worker, reader))
            parent.kill()
            parent.wait(10)
            assert all(kernel.WaitForSingleObject(h, 10000) == 0 for h in (worker, reader))
            assert not (folder / "study.json").exists() and not (folder / "checkpoint-006.json").exists()
        finally:
            if parent.poll() is None:
                parent.kill()
            for h in (worker, reader):
                if h:
                    kernel.CloseHandle(h)


def interrupted(exe, root):
    folder, log = root / "stopped", root / "stopped.jsonl"
    terminate_during_observation(exe, folder, log)
    pins = receipts(folder, log, 5)
    current = run(replay(exe, folder, pins[5], 5, "--dispatch-timing"), 1)
    assert current["schema"] == "kn.hunt_clr_checkpoint_dispatch.v1" and not current["complete"]
    assert current["sealed_clr_arms"] == 2 and current["sealed_clr_requests"] == current["unsealed_clr_requests"] == 6
    assert [a["clr_arm_state"] for a in current["arms"]] == ["sealed", "sealed", "worker_ready", "not_started"]
    assert current["matched_clr_comparisons"] == 1 and current["registered_clr_comparisons"] == 2
    assert [("clr_dispatch_timing" in a) for a in current["arms"]] == [True, True, False, False]
    assert current["pairs"][1]["clr_pair_metrics"] is None
    report = run([*BATCH, "--reader-costs", *batch(exe, folder, pins[5], 5)], 1)
    assert report["schema"] == "kn.hunt_workload_costs.v3"
    row, = report["workload_studies"]
    assert row["workload_status"] == "incomplete"
    metrics, costs = row["workload_metrics"], row["reader_costs"]
    assert metrics["registered_requests"] == 12 and metrics["request_states"] == {"paired": 6}
    assert metrics["clr_worker_states"] is None and metrics["eligible_observation"]["hunts"] == 1
    assert costs["registered_reader_slots"] == 2 and costs["published_reader_slots"] == 1
    assert costs["reader_slots"][1]["terminal_counters"] is None and costs["recorded_scans"] == 2
    run([*BATCH, *batch(exe, folder, pins[0], 0), *batch(exe, folder, pins[5], 5)], 2, "Workload coverage failed")
    assert not (folder / "study.json").exists()


def completed(exe, root):
    folder, log = root / "clocked", root / "clocked receipts.jsonl"
    args = command(exe, folder, log, 3000)
    ticket = run([*args, "--worker-timing"], 0)
    pins = receipts(folder, log, 8)
    final_pin = pin(folder / "study.json")
    assert final_pin == ticket["study_sha256"] and final_pin not in pins
    final = run([*CLI, "replay-pairs", "--exe", exe, "--directory", folder, "--sha256", final_pin], 0)
    states = ("sealed", "worker_ready", "not_started")
    for i, digest in enumerate(pins):
        seen = run(replay(exe, folder, digest, i), 1)
        assert seen["schema"] == "kn.hunt_clr_checkpoint_replay.v1" and not seen["complete"]
        assert seen["clr_checkpoint_sha256"] == digest and seen["clr_checkpoint_index"] == i
        assert seen["sealed_clr_arms"] == i // 2 and seen["sealed_clr_requests"] == 3 * (i // 2)
        assert seen["sealed_clr_requests"] + seen["unsealed_clr_requests"] == 12
        assert seen["matched_pairs"] == i // 4 and seen["registered_pairs"] == 2
        for j, arm in enumerate(seen["arms"]):
            assert arm["clr_arm_state"] == states[0 if 2*j+2 <= i else 1 if 2*j+1 == i else 2]
            if j < i // 2:
                assert arm == dict(final["arms"][j], clr_arm_state="sealed")
            else:
                assert not arm["eligible"] and "clr_worker_timing" not in arm and "clr_timed_requests" not in arm
        assert seen["pairs"][:i // 4] == final["pairs"][:i // 4]
    for i, published in ((0, 0), (6, 2), (8, 2)):
        report = run([*BATCH, "--reader-costs", *batch(exe, folder, pins[i], i)], 1)
        row, = report["workload_studies"]
        costs, metrics = row["reader_costs"], row["workload_metrics"]
        assert row["workload_status"] == "incomplete" and metrics["matched_pairs"] == i // 4
        assert metrics["sealed_clr_arms"] == i // 2 and costs["published_reader_slots"] == published
        assert costs["eligible_reader_slots"] == costs["all_reader_costs"]["terminal_processes"] == published
        if not i:
            assert metrics["clr_worker_states"] == metrics["request_states"] == metrics["clr_slot_outcomes"] == {}
            assert metrics["published_observation"] is None and metrics["investigations_per_eligible_hour"] is None
            assert costs["scan_window_sum_100ns"] is None and costs["longest_matched_gap"] is None
    run([*BATCH, *batch(exe, folder, pins[8], 8), "--clr-pairs", folder, final_pin, exe], 2, "Workload coverage failed")
    negative = root / "mutations"
    shutil.copytree(folder, negative)
    active = negative / "checkpoint-005.json"
    original = read(active)
    ready = original["clr_ready_worker"]
    for wrong, reason in ((None, "fields in CLR ready worker"), (dict(ready, pid=True), "unsigned integer"),
                          (dict(ready, run="f" * 32), "unexpected CLR ready worker")):
        bad = save(active, dict(original, clr_ready_worker=wrong))
        run(replay(exe, negative, bad, 5), 2, reason)
    bad = save(active, dict(original, arms=original["arms"][:1]))
    run(replay(exe, negative, bad, 5), 2, "sealed prefix")
    shutil.copyfile(folder / active.name, active)
    run(replay(exe, negative, final_pin, 8), 2, "digest")
    run(replay(exe, negative, pins[3], 4), 2, "digest")
    run(replay(exe, negative, pins[8], 33), 2, "unsigned integer")
    # Damage a later arm and the final manifest. Only checkpoints that include the arm depend on it.
    prefix = replay(exe, negative, pins[5], 5)
    prior = run(prefix, 1)
    (negative / "study.json").write_bytes(b"{}")
    (negative / "02-observe" / "source.etl").write_bytes(b"altered")
    assert run(prefix, 1) == prior
    run(replay(exe, negative, pins[6], 6), 2, "digest")
    alias = root / "output"
    os.link(active, alias)
    for sink, argv in (("stdout", [*prefix, "--help"]), ("stderr", [*BATCH, "--clr-checkpoint=" + str(negative)])):
        with alias.open("ab") as stream:
            proc = subprocess.run(argv, timeout=30, **{sink: stream})
        assert proc.returncode == 2 and pin(active) == pins[5]
    refused = root / "refused"
    before = pin(log)
    run(command(exe, refused, log, 500), 2, "failed")
    assert not refused.exists() and pin(log) == before
    run(command(exe, refused, refused / "log", 500), 2, "external")
    assert not refused.exists()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        interrupted(args.exe.resolve(), Path(tmp))
        completed(args.exe.resolve(), Path(tmp))
    print("Passed CLR checkpoint capture, active job teardown, sealed replay, workload accounting and conflict controls.")
