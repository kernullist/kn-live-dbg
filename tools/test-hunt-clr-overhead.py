"""Independent raw checks for the Windows paired CLR progress comparison."""
import argparse
from collections import defaultdict
import json
from math import ceil
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE / "test-hunt-clr-checkpoints.py"))
CLI, BATCH, command, replay, run, pin, save, read = (T[k] for k in ("CLI", "BATCH", "command", "replay", "run", "pin", "save", "read"))


def verify_samples(metric, samples):
    assert metric["samples"] == len(samples)
    for key, values in (("plain", [x for x, _ in samples]), ("logged", [y for _, y in samples]),
                        ("delta", [y - x for x, y in samples])):
        if not values:
            assert metric[key] is None
            continue
        ordered = sorted(values)
        expected = {f"p{p}": ordered[ceil(len(values) * p / 100) - 1] for p in (50, 95, 99)}
        assert metric[key] == dict(expected, maximum=max(values))


def raw_arm(folder, plan, arm):
    number, role = arm["pair"], arm["arm"]
    path = folder / f"{number:02}-{role}"
    row = read(path / "arm.json")
    hz, epoch = int(plan["qpc_frequency"]), int(row["clr_epoch_qpc"])
    observed = role == "observe"
    enabled = number in (2, 3, 6, 7)
    windows = row["clr_recording_windows"]
    log = path / "progress.jsonl"
    assert log.exists() == enabled
    assert windows["clr_progress_sha256"] == (pin(log) if enabled else None)
    calls = row["requests"]
    durations = [(int(b) - int(a)) * 10**9 // hz for a, b in windows["spans"]]
    exit_time = durations.pop(-2) if observed else None
    assert len(durations) == len(calls) and min(durations) >= 0
    assert arm["clr_recording_cost"] == dict(clr_progress_enabled=enabled,
                                             clr_reply_branch_ns=durations, clr_exit_branch_ns=exit_time)
    result = dict(control_branch_ns=[durations[0], durations[-1]], scheduled_branch_ns=durations[1:-1],
                  request_ns=[], dispatch_lag_ns=[])
    if observed:
        reader = row["clr_reader"]
        proc = reader["process"]
        lo, hi = map(int, reader["qpc"])
        result.update(exit_branch_ns=[exit_time], cpu_100ns=[int(proc["kernel_100ns"]) + int(proc["user_100ns"])],
                      reader_elapsed_ns=[(hi - lo) * 10**9 // hz])
        peak = proc["peak_working_set_bytes"]
        result["peak_working_set_bytes"] = [None if peak is None else int(peak)]
        for key in "read_operations write_operations other_operations read_bytes written_bytes other_bytes".split():
            result[key] = [None if proc["io"] is None else int(proc["io"][key])]
    missed = []
    gap = hz * plan["pause_ms"]
    for i, call in enumerate(calls[1:-1], 1):
        start, end = int(call["begin_qpc"]), int(call["end_qpc"])
        due = epoch + ((2 * i - 1) * gap) // (2000 * plan["per_gap"])
        cutoff = epoch + i * gap // (1000 * plan["per_gap"])
        if end >= cutoff:
            missed.append(i + 1)
        result["request_ns"].append((end - start) * 10**9 // hz)
        result["dispatch_lag_ns"].append((start - due) * 10**9 // hz)
    assert arm["missed_clr_slots"] == missed
    return result


def check_results(folder, report):
    plan = read(folder / "plan.json")
    assert plan["schema"] == "kn.hunt_clr_overhead_plan.v1"
    assert plan["clr_progress_recording"] == report["clr_progress_recording"]
    comparisons = [(1, 3), (4, 2)] if plan["pairs"] == 4 else [(1, 3), (4, 2), (5, 7), (8, 6)]
    assert plan["clr_progress_recording"]["logged_pairs"] == sorted(b for _, b in comparisons)
    n = (plan["rounds"] - 1) * plan["per_gap"]
    assert set(report["clr_progress_comparison"]) == {"baseline", "observe"}
    for role, data in report["clr_progress_comparison"].items():
        arms = {a["pair"]: a for a in report["arms"] if a["arm"] == role}
        assert sorted(arms) == list(range(1, plan["pairs"] + 1))
        raw = {k: raw_arm(folder, plan, a) for k, a in arms.items() if a.get("clr_arm_state", "sealed") == "sealed"}
        assert data["registered_serials"] == n * len(comparisons)
        samples, matches = defaultdict(list), []
        for plain, logged in comparisons:
            complete = plain in raw and logged in raw
            qualified = complete and arms[plain]["eligible"] and arms[logged]["eligible"]
            matches.append(dict(plain_pair=plain, logged_pair=logged, sealed=complete, eligible=qualified))
            if not complete:
                continue
            for key, left in raw[plain].items():
                right = raw[logged][key]
                assert len(left) == len(right)
                values = [(a, b) for a, b in zip(left, right) if a is not None and b is not None]
                samples[key].extend(values)
                if qualified and key in ("request_ns", "dispatch_lag_ns"):
                    samples["eligible_" + key].extend(values)
            if qualified:
                samples["eligible_declaration_ns"].extend((x["declaration_ns"], y["declaration_ns"]) for x, y in
                    zip(arms[plain]["clr_timed_requests"], arms[logged]["clr_timed_requests"]))
        assert data["clr_recording_matches"] == matches
        assert data["sealed_serials"] == n * sum(m["sealed"] for m in matches)
        assert data["eligible_serials"] == n * sum(m["eligible"] for m in matches)
        for column, name in enumerate(("plain", "logged")):
            group = [arms[p[column]] for p in comparisons if p[column] in raw]
            assert data[name] == dict(sealed_runs=len(group), eligible_runs=sum(a["eligible"] for a in group),
                                      missed_slots=sum(len(a["missed_clr_slots"]) for a in group),
                                      outside_scan_gaps=sum(len(a["outside_clr_gaps"] or []) for a in group))
        assert data["clr_recording_metrics"].keys() == samples.keys()
        for key, values in samples.items():
            verify_samples(data["clr_recording_metrics"][key], values)


def conflicts(exe, folder, pins, final):
    path = folder / "plan.json"
    original = path.read_bytes()
    first = folder / "checkpoint-001.json"
    before = first.read_bytes()
    for wrong in ([1, 4], [2, 2], [2, 3.0]):
        changed = json.loads(original)
        changed["clr_progress_recording"]["logged_pairs"] = wrong
        plan_pin = save(path, changed)
        digest = save(first, dict(json.loads(before), plan_sha256=plan_pin))
        run(replay(exe, folder, digest, 1), 2, "CLR recording schedule")
    path.write_bytes(original)
    first.write_bytes(before)
    # The first two runs did not record progress. A later progress file cannot change that assignment.
    arm = folder / "02-observe"
    log = arm / "progress.jsonl"
    alien = folder / "01-baseline" / "progress.jsonl"
    alien.write_bytes(log.read_bytes())
    run(replay(exe, folder, pins[2], 2), 2, "progress file in unlogged")
    alien.unlink()

    row_path = arm / "arm.json"
    snap = folder / "checkpoint-006.json"
    raw, snapshot, lines = row_path.read_bytes(), snap.read_bytes(), log.read_bytes()
    log.write_bytes(lines + b" ")
    run(replay(exe, folder, pins[6], 6), 2, "size or digest")
    log.write_bytes(lines)
    for failure in ("replaced reply", "missing exit", "early", "late", "reversed", "close"):
        row = json.loads(raw)
        windows = row["clr_recording_windows"]
        spans = windows["spans"]
        if failure == "replaced reply":
            records = lines.splitlines(keepends=True)
            records[0] = records[1]
            log.write_bytes(b"".join(records))
            windows["clr_progress_sha256"] = pin(log)
        elif failure == "missing exit":
            spans.pop(-2)
        elif failure == "early":
            spans[0][0] = row["requests"][0]["begin_qpc"]
        elif failure == "late":
            spans[-2][1] = row["requests"][-1]["end_qpc"]
        elif failure == "reversed":
            spans[1][1] = str(int(spans[1][0]) - 1)
        else:
            windows["closed_qpc"] = str(1 << 63)
        altered = json.loads(snapshot)
        altered["arms"][2] = save(row_path, row)
        bad = save(snap, altered)
        reason = "progress differs" if failure == "replaced reply" else "CLR recording"
        run(replay(exe, folder, bad, 6), 2, reason)
        log.write_bytes(lines)
    row_path.write_bytes(raw)
    snap.write_bytes(snapshot)
    assert pin(snap) == pins[6]
    # An old checkpoint never depends on the final logged arm.
    prefix = replay(exe, folder, pins[10], 10)
    old = run(prefix, 1)
    other = folder / "03-observe" / "progress.jsonl"
    original = other.read_bytes()
    other.unlink()
    assert run(prefix, 1) == old
    run(final, 2, "failed")
    other.write_bytes(original)


def exercise(exe, root):
    folder, log, journal = root / "study", root / "checks", root / "receipts"
    args = command(exe, folder, log, 1800)
    args[args.index("--per-gap") + 1] = "2"
    args.extend(["--compare-progress", "--worker-timing"])
    run(args, 2, "requires --progress-log")
    args.extend(["--progress-log", journal])
    for count in ("2", "6"):
        args[args.index("--pairs") + 1] = count
        run(args, 2, "4 or 8 CLR pairs")
    assert not any(path.exists() for path in (folder, log, journal))
    args[args.index("--pairs") + 1] = "4"
    ticket = run(args, 0)
    assert ticket["registered_pairs"] == 4 and ticket["registered_requests"] == 32
    assert ticket["clr_progress_recording"] == dict(logged_pairs=[2, 3], native_witness=False, worker_timing=True)
    pins = [json.loads(line)["clr_checkpoint_sha256"] for line in log.read_bytes().splitlines()]
    assert pins == [pin(folder / f"checkpoint-{n:03}.json") for n in range(17)]
    notes = [json.loads(line) for line in journal.read_bytes().splitlines()]
    assert len(notes) == 18 and {row["clr_checkpoint_sha256"] for row in notes} == {pins[n] for n in (5, 7, 9, 11)}
    final = [*CLI, "replay-pairs", "--exe", exe, "--directory", folder, "--sha256", ticket["study_sha256"]]
    proc = subprocess.run(final, capture_output=True, timeout=90)
    assert proc.returncode in (0, 1) and not proc.stderr
    report = json.loads(proc.stdout)
    assert report["complete"] == (proc.returncode == 0)
    check_results(folder, report)
    for i in (0, 2, 6, 10, 16):
        view = run(replay(exe, folder, pins[i], i, "--dispatch-timing"), 1)
        check_results(folder, view)
    assert view["clr_progress_comparison"] == report["clr_progress_comparison"]
    progress = ["--progress", "1", notes[0]["clr_progress_sha256"]]
    recovered = run(replay(exe, folder, pins[5], 5, *progress), 1)
    assert recovered["clr_arm_progress"]["clr_acknowledged_requests"] == 1
    assert recovered["clr_checkpoint_replay"]["sealed_clr_arms"] == 2
    run(replay(exe, folder, pins[1], 1, *progress), 2, "not registered")
    batch = run([*BATCH, "--reader-costs", "--clr-pairs", folder, ticket["study_sha256"], exe], 1)
    row, = batch["workload_studies"]
    assert row["workload_status"] == ("complete" if report["complete"] else "incomplete")
    assert row["workload_metrics"]["clr_progress_comparison"] == report["clr_progress_comparison"]
    assert row["workload_settings"]["clr_progress_recording"] == ticket["clr_progress_recording"]
    assert [r["clr_progress_enabled"] for r in row["workload_metrics"]["clr_run_coverage"]] == [False] * 2 + [True] * 4 + [False] * 2
    conflicts(exe, folder, pins, final)
    assert run(final, proc.returncode) == report
    print("Verified 8 runs and 18 durable records, 5 checkpoint comparisons, open progress and batch coverage.")
    print("Rejected mixed schedules, altered ledgers, unlogged evidence, absent exits, timing and close conflicts.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as scratch:
        exercise(args.exe.resolve(), Path(scratch))
