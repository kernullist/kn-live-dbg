"""Check paired game cost using real timedemos, native samples and deliberately incomplete runs."""
import argparse
from contextlib import ExitStack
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
import zipfile

HERE = Path(__file__).resolve().parent
CLI = [sys.executable, "-I", "-B", HERE / "measure-hunt-game-cost.py"]


def run(args, rc=0, error=None):
    proc = subprocess.run([*CLI, *args], capture_output=True, timeout=180)
    assert proc.returncode == rc, (proc.returncode, proc.stderr, proc.stdout[:400])
    if rc == 2:
        assert not proc.stdout and (not error or error.encode() in proc.stderr), proc.stderr
        return
    assert not proc.stderr, proc.stderr
    return json.loads(proc.stdout)


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, obj):
    path.write_text(json.dumps(obj), encoding="utf-8")
    return pin(path)


def interrupted(exe, assets, folder):
    helpers = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    win, live = helpers["kernel"], helpers["TEST"]["live_child_of"]
    args = [*CLI, "capture", "--exe", exe, "--assets", assets, "--directory", folder, "--pairs", "1",
            "--rounds", "2", "--pause-ms", "30000", "--timeout-ms", "90000"]
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as parent:
        game = reader = None
        try:
            until = time.monotonic() + 80
            while parent.poll() is None and time.monotonic() < until:
                # Find the overlapping pair. A preceding idle arm may already have exited.
                reader = live(parent.pid, exe)
                if reader:
                    engine, = folder.glob("*/crispy-doom.exe")
                    game = live(parent.pid, engine)
                    break
                time.sleep(.025)
            assert game and reader and all(win.WaitForSingleObject(h, 0) == 258 for h in (game, reader))
            parent.kill()
            parent.wait(10)
            assert all(win.WaitForSingleObject(h, 5000) == 0 for h in (game, reader))
            assert json.loads((folder / "plan.json").read_bytes())["pairs"] == 1 and not (folder / "study.json").exists()
        finally:
            if parent.poll() is None:
                parent.kill()
            for h in (game, reader):
                if h:
                    win.CloseHandle(h)


def exercise(exe, assets, tmp):
    api = runpy.run_path(str(CLI[-1]))
    capture = ["capture", "--exe", exe, "--assets", assets]
    positive, negative = tmp / "original pairs", tmp / "deadline"
    args = [*capture, "--directory", positive, "--pairs", "2"]
    cfg = run(args)
    expected = cfg["study_sha256"]
    read = ["replay", "--directory", positive, "--sha256", expected]
    report = run(read)
    assert pin(positive / "study.json") == expected and pin(positive / "plan.json") == cfg["plan_sha256"]
    assert report["registered_pairs"] == report["matched_pairs"] == report["qualified_observed_arms"] == 2
    assert report["complete"] and report["completed_games"] == 4 and report["registered_gametics_per_arm"] == 5444
    assert report["hunt_totals"]["rounds"] == 6 and report["hunt_totals"]["exposure_100ns"] >= 2000000
    assert report["hunt_totals"]["investigations"] == report["hunt_totals"]["finding_rows"] == 0
    assert report["incidents_per_observed_process_hour"]["value"] == 0 and report["published_hunts"] == 2
    assert report["arms"][0]["arm"] == report["arms"][3]["arm"] != report["arms"][2]["arm"]
    lengths = []
    for result in report["arms"]:
        path = positive / f"{result['pair']:02}-{result['arm']}"
        line, = [x for x in (path / "game.stdout.log").read_bytes().splitlines() if x.startswith(b"saving config in ")]
        lengths.append(len(line))
        terminal, = [s for s in (path / "game.stderr.log").read_bytes().splitlines() if s.startswith(b"timed ")]
        parts = terminal.split()
        assert int(parts[1]) == result["engine"]["gametics"] == 5444 and int(parts[4]) == result["engine"]["realtics"]
        assert result["game_cost"]["read_bytes"] > 0 and result["game_cost"]["peak_working_set_bytes"] > 0
        if result["arm"] == "observe":
            assert result["reader_cost"]["written_bytes"] > 0 and result["hunt"]["finished_during_rendered_demo"]
    assert len(set(lengths)) == 1, "config path length affects the game's I/O counter"
    for pair in report["pairs"]:
        arms = {a["arm"]: a for a in report["arms"] if a["pair"] == pair["pair"]}
        for name in pair["observed_minus_baseline"]:
            source = "engine" if name == "realtics" else "game_cost"
            assert pair["observed_minus_baseline"][name] == arms["observe"][source][name] - arms["idle"][source][name]
    run(args, 2)
    run([*read[:-1], "0"*64], 2, "digest")
    with (positive / "01-observe" / "game.stderr.log").open("ab") as alias:
        aliased = subprocess.run([*CLI, *read], stdout=alias, stderr=subprocess.PIPE, timeout=10)
        assert aliased.returncode == 2 and not aliased.stderr

    # Produce an actual engine error with the same exit status used for a complete timedemo.
    with tempfile.TemporaryDirectory(dir=tmp) as fresh, ExitStack() as stack:
        engine = Path(fresh)
        api["extract_game"](assets, engine, api["WindowsFiles"](), stack)
        failure = subprocess.run([engine / "crispy-doom.exe", "-iwad", engine / "absent.wad", "-nogui"], cwd=engine,
                                 capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
    assert failure.returncode & 0xffffffff == 0xffffffff and b"absent.wad" in failure.stderr

    # Rehash edited copies so the adjudication, not just the outer SHA, has to reject each claim.
    altered = tmp / "retained copy"
    shutil.copytree(positive, altered)
    study_path, arm_path = altered / "study.json", altered / "01-observe" / "arm.json"
    study = json.loads(study_path.read_bytes())
    index = study["arms"].index(pin(arm_path))
    original = json.loads(arm_path.read_bytes())

    def edit(row, rc, error=None):
        changed = deepcopy(study)
        changed["arms"][index] = save(arm_path, row)
        return run(["replay", "--directory", altered, "--sha256", save(study_path, changed)], rc, error)

    row = deepcopy(original)
    row["game"]["created_100ns"] = str(int(row["game"]["created_100ns"]) + 1)
    edit(row, 2, "registered game")
    row = deepcopy(original)
    row["reader"]["qpc"][0] = row["reader"]["qpc"][1]
    edit(row, 2, "post-reader witness")
    row = deepcopy(original)
    row["after_reader"]["bytes"] = (arm_path.parent / "game.stderr.log").stat().st_size
    missed = edit(row, 1)
    assert missed["matched_pairs"] == 1 and missed["completed_games"] == 4 and missed["hunt_totals"]["rounds"] == 3
    assert missed["published_hunts"] == 2 and missed["qualified_observed_arms"] == 1
    row = deepcopy(original)
    row["game"]["io"] = None
    unavailable = edit(row, 0)
    assert unavailable["delta_summary"]["read_bytes"]["pairs"] == 1 and unavailable["delta_summary"]["realtics"]["pairs"] == 2
    raw = arm_path.parent / "game.stderr.log"
    captured = raw.read_bytes()
    prefix, timed = captured.split(b"timed ")
    for bad in (failure.stderr, b"timed " + timed.replace(b"5444 gametics", b"5443 gametics"),
                b"timed " + timed.replace(b" fps)", b"1 fps)")):
        raw.write_bytes(prefix + bad)
        row = deepcopy(original)
        row["logs"]["game.stderr.log"] = pin(raw)
        failed = edit(row, 1)
        assert failed["matched_pairs"] == 1 and failed["completed_games"] == 3 and failed["pairs"][0]["observed_minus_baseline"] is None
    raw.write_bytes(captured)
    hunt = arm_path.parent / "hunt.json"
    hunt.write_bytes((altered / "02-observe" / "hunt.json").read_bytes())
    edit(original, 2, "digest")
    row = deepcopy(original)
    row["logs"]["hunt.json"] = pin(hunt)
    edit(row, 2, "capture")
    assert run(read) == report

    with zipfile.ZipFile(assets / api["GAME"]) as package:
        wad = package.read("freedoom-0.13.0/freedoom2.wad")
        demo = (positive / "demo.lmp").read_bytes()
        assert wad.count(demo) == 1 and (len(demo) - 14) == 5444 * 2 * 4 and demo[13:-1:4].count(0x80) == 0
    short = run([*capture, "--directory", negative, "--pairs", "1", "--timeout-ms", "50"])
    expired = run(["replay", "--directory", negative, "--sha256", short["study_sha256"]], 1)
    assert expired["registered_pairs"] == 1 and not expired["matched_pairs"] and expired["hunt_totals"]["rounds"] is None
    assert expired["incidents_per_observed_process_hour"] is None
    assert all(a["state"] == "timed_out" and not a["qualified"] and a["engine"] is None for a in expired["arms"])
    assert all(v == {"pairs": 0, "median": None} for v in expired["delta_summary"].values())

    late = tmp / "game exit during observation"
    delayed = run([*capture, "--directory", late, "--pairs", "1", "--rounds", "2", "--pause-ms", "15000", "--timeout-ms", "90000"])
    gap = run(["replay", "--directory", late, "--sha256", delayed["study_sha256"]], 1)
    assert gap["completed_games"] == 2 and gap["published_hunts"] == 1 and not gap["matched_pairs"]
    partial, = [arm for arm in gap["arms"] if arm["arm"] == "observe"]
    assert partial["reader_exit_code"] == 1 and partial["hunt"]["rounds"] == 1
    assert not partial["hunt"]["complete"] and not partial["hunt"]["finished_during_rendered_demo"]
    assert gap["incidents_per_observed_process_hour"] is None
    bad_assets = tmp / "unverified assets"
    bad_assets.mkdir()
    (bad_assets / api["ENGINE"]).write_bytes(b"incorrect package")
    run(["capture", "--exe", exe, "--assets", bad_assets, "--directory", tmp / "invalid"], 2, "package")
    assert not (tmp / "invalid" / "plan.json").exists()
    interrupted(exe, assets, tmp / "interrupted")
    return dict(os_build=report["os_build"], completed_games=report["completed_games"], registered_pairs=report["registered_pairs"],
                matched_pairs=report["matched_pairs"], **report["hunt_totals"], median_delta=report["delta_summary"]["realtics"]["median"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--assets", type=Path, required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as folder:
        result = exercise(args.exe.resolve(), args.assets.resolve(), Path(folder))
    print("Verified paired Freedoom timedemos, original hunts, errors, deadlines and job cleanup.", json.dumps(result))
