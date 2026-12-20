"""Exercise real .NET Framework declarations, hunt QPC windows and replay after the owned processes exit."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time
import uuid

HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", HERE / "measure-hunt-clr-workload.py"]
BATCH = [*CLI[:-1], HERE / "replay-hunt-workloads.py"]


def run(argv, expected, message=None):
    proc = subprocess.run(argv, capture_output=True, timeout=55)
    assert proc.returncode == expected, (proc.returncode, proc.stderr, proc.stdout[:300])
    if message is not None:
        assert not proc.stdout and message.encode() in proc.stderr, proc.stderr
        return None
    assert not proc.stderr, proc.stderr
    return json.loads(proc.stdout)


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    return pin(path)


def interrupted(exe, directory):
    handles = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    kernel, live = handles["kernel"], handles["TEST"]["live_child_of"]
    command = [*CLI, "capture", "--exe", exe, "--directory", directory, "--rounds", "2", "--pause-ms", "30000"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as parent:
        worker = reader = None
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline and not (worker and reader):
                worker = worker or live(parent.pid, directory / "KnArithmetic.exe")
                reader = reader or live(parent.pid, exe)
                if not (worker and reader):
                    time.sleep(.02)
            assert worker and reader and all(kernel.WaitForSingleObject(h, 0) == 258 for h in (worker, reader))
            parent.kill()
            parent.wait(10)
            assert all(kernel.WaitForSingleObject(h, 5000) == 0 for h in (worker, reader))
            assert not (directory / "study.json").exists()
        finally:
            if parent.poll() is None:
                parent.kill()
            for h in (worker, reader):
                if h:
                    kernel.CloseHandle(h)


def image_alias(positive, tmp):
    runner = runpy.run_path(str(CLI[-1]))
    files = runner["WindowsFiles"]()
    original, alias, copy = positive / "KnArithmetic.exe", tmp / "other name.exe", tmp / "identical copy.exe"
    os.link(original, alias)
    shutil.copyfile(original, copy)
    with runner["child"]([alias, tmp / "alias.etl", uuid.uuid4().hex, "jit"]) as actor:
        assert actor.stdout.readline().strip() == b"ready"
        with files.hold(original) as opened, files.hold(copy) as wrong:
            runner["check_running_image"](files, actor, opened)
            try:
                runner["check_running_image"](files, actor, wrong)
            except ValueError as error:
                assert "differs from the pinned file" in str(error)
            else:
                raise AssertionError("independent copy was accepted as the running image")
        actor.stdin.write(b"stop\n")
        out, err = actor.communicate(timeout=10)
        assert actor.returncode == 0 and out.strip() == b"stopped 0 0 0" and not err


def check_costs(cfg, report, exe, folder, digest, complete):
    assert cfg["schema"] == "kn.hunt_clr_workload.v2"
    assert report["schema"] == "kn.hunt_clr_workload_replay.v2"
    row = cfg["clr_reader"]
    proc = row["process"]
    assert row["launch"] == [proc["pid"], proc["created_100ns"]] and proc["pid"] != cfg["pid"]
    assert int(proc["exited_100ns"]) and row["exit_code"] == 0
    begin, end = map(int, row["qpc"])
    assert 0 < begin < end
    expected = {key: int(proc[key]) for key in ("user_100ns", "kernel_100ns")}
    expected["cpu_100ns"] = sum(expected.values())
    expected["reader_elapsed_ns"] = (end - begin) * 10**9 // int(cfg["qpc_frequency"])
    assert expected["reader_elapsed_ns"] >= 3_600_000_000
    peak = proc["peak_working_set_bytes"]
    expected["peak_working_set_bytes"] = int(peak) if peak else None
    for key in ("read_operations", "write_operations", "other_operations", "read_bytes", "written_bytes", "other_bytes"):
        expected[key] = int(proc["io"][key]) if proc["io"] else None
    assert report["clr_reader_cost"] == expected
    coverage = run([*BATCH, "--reader-costs", "--clr", folder, digest, exe], 1)
    study, = coverage["workload_studies"]
    assert study["workload_status"] == ("complete" if complete else "incomplete")
    costs = study["reader_costs"]
    slot, = costs["reader_slots"]
    assert slot["terminal_state"] == "exited" and slot["terminal_exit_code"] == 0
    assert slot["terminal_counters"] == expected and slot["eligible"] is None
    assert costs["all_reader_costs"]["terminal_processes"] == 1 and costs["eligible_reader_costs"] is None
    for key, value in expected.items():
        name = "maximum" if key == "peak_working_set_bytes" else "total"
        assert costs["all_reader_costs"]["reader_metrics"][key] == {"samples": int(value is not None), name: value}


def exercise(exe, tmp):
    def record(folder, *extra):
        args = ["--exe", exe, "--directory", folder]
        result = run([*CLI, "capture", *args, "--rounds", "3", "--pause-ms", "1800", "--per-gap", "3", *extra], 0)
        assert result["registered_requests"] == 8 and result["study_sha256"] == pin(folder / "study.json")
        return result["study_sha256"]

    def read(folder, sha, rc, why=None):
        return run([*CLI, "replay", "--exe", exe, "--directory", folder, "--sha256", sha], rc, why)

    positive, negative, edited = (tmp / name for name in ("positive scope", "provider disabled", "copied after exit"))
    good = record(positive)
    cfg = json.loads((positive / "study.json").read_bytes())
    report = read(positive, good, 0)
    check_costs(cfg, report, exe, positive, good, True)
    assert report["complete"] and report["trace_read_complete"] and report["native_qpc_available"]
    assert report["states"] == {"paired": 8} and (report["paired_before"], report["paired_inside"], report["paired_after"]) == (1, 6, 1)
    assert report["image_rounds"] == 3 and report["image_path_investigations"] == 0 and int(report["observed_process_100ns"]) >= 36000000
    assert all(r["possible_scan_rounds"] == [] for r in report["requests"])
    evidence = [r["declaration"] for r in report["requests"]]
    assert all(int(d["method_start"], 16) > 0 and d["method_size"] and d["method_flags"] & 9 == 9 for d in evidence)
    assert len({d["load_record"] for d in evidence}) == len({d["jit_start_record"] for d in evidence}) == 8

    bad = record(negative, "--no-clr-events")
    missing = read(negative, bad, 1)
    assert missing["states"] == {"provider_not_requested": 8} and not missing["complete"] and not missing["paired_inside"]
    assert all(r["declaration"] is None and r["possible_scan_rounds"] is None for r in missing["requests"])
    claimed = json.loads((negative / "study.json").read_bytes())
    check_costs(claimed, missing, exe, negative, bad, False)
    claimed["provider_requested"] = True
    assert read(negative, save(negative / "study.json", claimed), 1)["states"] == {"declaration_missing": 8}

    shutil.copytree(positive, edited)
    assert read(edited, good, 0) == report
    read(edited, "0"*64, 2, "digest")
    manifest = edited / "study.json"
    # A legacy registration must stay replayable with no synthetic counters.
    legacy = dict(cfg, schema="kn.hunt_clr_workload.v1")
    legacy.pop("clr_reader")
    old = save(manifest, legacy)
    original_report = dict(report, schema="kn.hunt_clr_workload_replay.v1", study_sha256=old)
    original_report.pop("clr_reader_cost")
    assert read(edited, old, 0) == original_report
    original_costs = run([*BATCH, "--reader-costs", "--clr", edited, old, exe], 1)["workload_studies"][0]["reader_costs"]
    assert original_costs["all_reader_costs"]["terminal_processes"] == 0
    assert original_costs["reader_slots"][0]["terminal_counters"] is None
    read(edited, save(manifest, dict(legacy, schema=cfg["schema"])), 2, "fields in CLR study")
    read(edited, save(manifest, dict(cfg, schema=legacy["schema"])), 2, "fields in CLR study")
    read(edited, save(manifest, dict(cfg, schema="kn.hunt_clr_workload.v3")), 2, "study identity")

    changed = deepcopy(cfg)
    proc = changed["clr_reader"]["process"]
    proc.update(io=None, peak_working_set_bytes=None, user_100ns="0", kernel_100ns="0")
    partial = save(manifest, changed)
    check_costs(changed, read(edited, partial, 0), exe, edited, partial, True)
    changed["clr_reader"]["launch"][1] = "1"
    stale = save(manifest, changed)
    read(edited, stale, 2, "reader generation")
    for flag in ([], ["--reader-costs"]):
        row, = run([*BATCH, *flag, "--clr", edited, stale, exe], 1)["workload_studies"]
        assert row["workload_status"] == "rejected" and "reader_costs" not in row
    changed = deepcopy(cfg)
    changed["clr_reader"]["launch"][0] = changed["clr_reader"]["process"]["pid"] = cfg["pid"]
    read(edited, save(manifest, changed), 2, "reader generation")
    for key, value, why in (("exit_code", 1, "reader exit"), ("exit_code", False, "unsigned integer"),
                            ("qpc", ["1"], "QPC bounds"), ("qpc", ["3", "2"], "QPC bounds"),
                            ("qpc", ["1", str(1 << 63)], "QPC bounds")):
        changed = deepcopy(cfg)
        changed["clr_reader"][key] = value
        read(edited, save(manifest, changed), 2, why)
    for key, value, why in (("exited_100ns", "0", "terminal process time"), ("io", {}, "I/O counters"),
                            ("user_100ns", str(1 << 64), "unsigned integer"), ("kernel_100ns", 0, "decimal integer")):
        changed = deepcopy(cfg)
        changed["clr_reader"]["process"][key] = value
        read(edited, save(manifest, changed), 2, why)
    changed = deepcopy(cfg)
    changed["clr_reader"]["qpc"][0] = cfg["requests"][0]["begin_qpc"]
    read(edited, save(manifest, changed), 2, "requests contradict")
    changed = deepcopy(cfg)
    changed["clr_reader"]["qpc"][1] = cfg["requests"][-2]["end_qpc"]
    read(edited, save(manifest, changed), 2, "native scan outside")
    changed = deepcopy(cfg)
    changed["reader_bounds"][0] = cfg["requests"][0]["begin_100ns"]
    read(edited, save(manifest, changed), 2, "requests contradict")
    # An otherwise independent run cannot contribute this same reader generation again.
    reused = json.loads((negative / "study.json").read_bytes())
    reused["clr_reader"]["launch"] = cfg["clr_reader"]["launch"]
    reused["clr_reader"]["process"] = cfg["clr_reader"]["process"]
    duplicate = save(negative / "study.json", reused)
    pair = ["--clr", positive, good, exe, "--clr", negative, duplicate, exe]
    assert [s["workload_status"] for s in run([*BATCH, *pair], 1)["workload_studies"]] == ["complete", "incomplete"]
    run([*BATCH, "--reader-costs", *pair], 2, "Workload coverage failed")

    changed = deepcopy(cfg)
    changed["qpc_frequency"] = str(int(cfg["qpc_frequency"]) + 1)
    read(edited, save(manifest, changed), 2, "frequencies differ")
    changed = deepcopy(cfg)
    changed["created"] = str(int(cfg["created"]) + 1)
    read(edited, save(manifest, changed), 2, "generation")
    changed = deepcopy(cfg)
    changed["requests"][2]["sum"] += 1
    read(edited, save(manifest, changed), 2, "arithmetic response")
    # A controller-clock-only join attributes this request to the first image scan.
    hunt_path, receipt_path = edited / "hunt.json", edited / "receipt.json"
    original = json.loads(hunt_path.read_bytes())
    first = original["rounds"][0]
    middle = (int(first["before_fence_100ns"]) + int(first["observation_window"]["begin_100ns"])) // 2
    changed = deepcopy(cfg)
    changed["requests"][1].update(begin_100ns=str(middle), end_100ns=str(middle))
    crossed = read(edited, save(manifest, changed), 1)
    assert crossed["requests"][1]["state"] == "clock_scope_conflict" and crossed["requests"][1]["possible_scan_rounds"] == []
    assert crossed["paired_inside"] == 5 and not crossed["complete"]
    # A Windows QPC tick at an interval endpoint cannot establish strict order.
    changed = deepcopy(cfg)
    changed["requests"][1]["begin_qpc"] = evidence[1]["jit_start_qpc"]
    assert read(edited, save(manifest, changed), 1)["requests"][1]["state"] == "qpc_order_unconfirmed"
    changed = deepcopy(cfg)
    changed["stop_loss"][0] = 1
    assert read(edited, save(manifest, changed), 1)["states"] == {"trace_coverage_incomplete": 8}

    def replace_hunt(hunt):
        record = deepcopy(cfg)
        record["pause_ms"] = hunt["pause_ms"]
        receipt = json.loads((positive / "receipt.json").read_bytes())
        record["hunt_sha256"] = receipt["source_sha256"] = save(hunt_path, hunt)
        receipt["publication"]["source_sha256"] = record["hunt_sha256"]
        record["receipt_sha256"] = save(receipt_path, receipt)
        return save(manifest, record)

    # A constructed longer first scan covers one real ETL pair. A reader that
    # returns an empty list for every scan intersection would pass the live controls.
    hunt = deepcopy(original)
    hunt["pause_ms"] = 100
    second_call = cfg["requests"][1]
    hunt["rounds"][0]["before_fence_100ns"] = second_call["end_100ns"]
    right = int(second_call["end_qpc"]) + 3
    hunt["rounds"][0]["qpc_window"]["end"] = [str(right), str(right + 1)]
    inside = read(edited, replace_hunt(hunt), 0)
    assert inside["requests"][1]["possible_scan_rounds"] == [1]
    assert all(row["possible_scan_rounds"] == [] for row in inside["requests"] if row["serial"] != 2)
    hunt = deepcopy(original)
    hunt["rounds"][0]["qpc_window"]["end"] = hunt["qpc_clock"]["begin"]
    read(edited, replace_hunt(hunt), 2, "reversed native QPC")
    hunt = deepcopy(original)
    hunt["qpc_clock"]["begin"][0] = "0"
    unavailable = read(edited, replace_hunt(hunt), 1)
    assert not unavailable["native_qpc_available"] and unavailable["states"] == {"native_qpc_unavailable": 8}
    hunt = deepcopy(original)
    hunt["boot_id"] = "0"*32 if hunt["boot_id"] != "0"*32 else "1"*32
    read(edited, replace_hunt(hunt), 2, "ETL workload generation")

    for name in ("hunt.json", "receipt.json"):
        shutil.copyfile(positive / name, edited / name)
    shutil.copyfile(negative / "source.etl", edited / "source.etl")
    changed = dict(cfg, etl_sha256=pin(edited / "source.etl"))
    read(edited, save(manifest, changed), 2, "ETL workload generation")
    with (positive / "study.json").open("ab") as same:
        blocked = subprocess.run([*CLI, "replay", "--directory", positive, "--sha256", good, "--exe", exe],
                                 stdout=same, stderr=subprocess.PIPE, timeout=15)
        assert blocked.returncode == 2 and not blocked.stderr
    assert pin(positive / "study.json") == good
    assert read(positive, good, 0) == report
    image_alias(positive, tmp)
    interrupted(exe, tmp / "interrupted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        exercise(args.exe.resolve(), Path(folder))
    print("Passed private CLR JIT event, native QPC boundary, missing-provider and post-exit replay controls.")
