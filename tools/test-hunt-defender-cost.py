"""Exercise actual Defender custom scans and the offline rejection of incomplete or cross-scan evidence."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import runpy
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch
from xml.etree import ElementTree as ET

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles
from hunt_defender_cost import COUNTERS, NS, benign_archive, engine_delta, event, scan_source, service_read_progress, verify_archive

CLI = [sys.executable, "-I", "-B", HERE / "measure-hunt-defender-cost.py"]


def scan_diagnostics(directory, report):
    details = []
    for row in report["arms"]:
        folder = directory / f"{row['pair']:02}-{row['arm'][0]}"
        arm = json.loads((folder/"arm.json").read_bytes())
        entry = {key: row[key] for key in ("arm", "scan_state", "within_deadline", "stable_service", "scan_inside_client", "reader_exit_code")}
        entry["duration_100ns"] = row["metrics"]["scan_elapsed_100ns"]
        entry["start_signal"] = row.get("start_signal")
        marks = arm.get("reader_marks")
        if marks and row["scan_state"] == "completed":
            entry["notice_delay_100ns"] = int(marks[0][1]) - event((folder/"start.xml").read_bytes())["clock"]
            entry["remaining_100ns"] = event((folder/"finish.xml").read_bytes())["clock"] - int(marks[1][1])
        if row["hunt"] is not None:
            native = json.loads((folder/"hunt.json").read_bytes())
            target, = native["targets"]
            entry.update({key: target[key] for key in ("opening", "closing", "open_win32_error", "observed_rounds")})
            entry["failure"] = native["capture_failure"]
            entry["image_statuses"] = [batch["targets"][0]["image_status"] for batch in native["rounds"]]
            entry["inside_scan"] = row["hunt"]["inside_provider_scan"]
        details.append(entry)
    return details


def run(args, code=0, message=None):
    proc = subprocess.run([*CLI, *args], capture_output=True, timeout=360)
    if args[0] == "replay" and code == 0 and proc.returncode == 1:
        raise AssertionError(scan_diagnostics(Path(args[args.index("--directory")+1]), json.loads(proc.stdout)))
    assert proc.returncode == code, (proc.returncode, proc.stderr, proc.stdout[:450])
    if code == 2:
        assert not proc.stdout and (message is None or message.encode() in proc.stderr), proc.stderr
        return
    assert not proc.stderr, proc.stderr
    return json.loads(proc.stdout)


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, obj):
    path.write_bytes(json.dumps(obj).encode())
    return pin(path)


def powershell(files, script):
    shell = files.system_directory / "WindowsPowerShell/v1.0/powershell.exe"
    return subprocess.check_output([shell, "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + script],
                                   timeout=30, creationflags=subprocess.CREATE_NO_WINDOW).strip()


def perf(files):
    source = """Get-CimInstance Win32_PerfRawData_PerfProc_Process -Filter "Name='MsMpEng'" |
        Select-Object IDProcess,ElapsedTime,PercentUserTime,PercentPrivilegedTime,IOReadBytesPersec,IOWriteBytesPersec |
        ConvertTo-Json -Compress"""
    return json.loads(powershell(files, source))


def offline_controls():
    raw = benign_archive(0)
    verify_archive(raw, 0)
    try:
        verify_archive(raw, 1)
    except ValueError as exc:
        assert "CSV contents" in str(exc)
    else:
        raise AssertionError("package was accepted for another corpus slot")
    start = dict(qpc=["10", "11"], values={k: dict(type=t, value="80") for k, (_, t) in COUNTERS.items()})
    end = deepcopy(start)
    end["qpc"] = ["50", "51"]
    end["values"]["user_100ns"]["value"] = "90"
    end["values"]["read_bytes"]["type"] = 0
    end["values"]["working_set_bytes"]["value"] = "70"
    metrics, generation, stable = engine_delta([start, end], 80, 20, 49)
    assert stable and generation == 80 and metrics["engine_user_100ns"] == 10 and metrics["engine_read_bytes"] is None
    assert metrics["engine_working_set_change_bytes"] == -10
    assert not service_read_progress(start, end, 80)
    end["values"]["read_bytes"] = dict(type=COUNTERS["read_bytes"][1], value="81")
    assert service_read_progress(start, end, 80)
    end["values"]["instance_start"]["value"] = "81"
    metrics, generation, stable = engine_delta([start, end], 80, 20, 49)
    assert stable is False and generation is None and all(v is None for v in metrics.values())
    assert not service_read_progress(start, end, 80)


def competing_start(folder, row, other):
    raw = {name: (folder/name).read_bytes() for name in ("start.xml", "finish.xml", "scan.evtx")}
    start = event(raw["start.xml"])
    # Leave one record between the start and finish for a second scan of the same folder.
    finish_xml = ET.fromstring(raw["finish.xml"])
    finish_xml.find(f"{NS}System/{NS}EventRecordID").text = str(start["record"] + 2)
    raw["finish.xml"] = ET.tostring(finish_xml, encoding="utf-8")
    rival = dict(start, scan=event((other/"start.xml").read_bytes())["scan"], record=start["record"] + 1)
    entries = [start, rival, event(raw["finish.xml"])]
    with patch("hunt_defender_cost.exported", return_value=entries):
        assert scan_source(raw, row, folder/"corpus", set())[2] == "ambiguous_resource"
        rival["resource"] += "-other"
        try:
            scan_source(raw, row, folder/"corpus", set())
        except ValueError as exc:
            assert "unrelated event" in str(exc)
        else:
            raise AssertionError("unrelated scan source was accepted")


def interrupted(files, exe, client, folder, archives, options):
    from capture_event_burden import Channel, handle
    from hunt_defender_cost import CHANNEL
    helpers = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    win, live = helpers["kernel"], helpers["TEST"]["live_child_of"]
    api = Channel(files.system_directory / "wevtapi.dll")
    resource = folder.resolve() / "01-o" / "corpus"
    query = f'*[System[EventID=1000] and EventData[Data[@Name="Scan Resources"]="folder:_{resource}"]]'
    # Start the job-owning CPython process directly with the same environment as the Windows venv launcher.
    env = dict(os.environ, __PYVENV_LAUNCHER__=sys.executable)
    args = [sys._base_executable, *CLI[1:], "capture", "--directory", folder, "--exe", exe, "--pairs", "1", "--archives", str(archives),
            "--rounds", "2", "--pause-ms", "7500", "--timeout-ms", "60000", *options]
    with subprocess.Popen(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as owner:
        reader = scanner = None
        try:
            deadline = time.monotonic() + 100
            while time.monotonic() < deadline and owner.poll() is None:
                reader = live(owner.pid, exe)
                if reader:
                    scanner = live(owner.pid, client)
                    break
                time.sleep(.025)
            assert owner.poll() is None, (owner.returncode, owner.stderr.read(512))
            assert reader and scanner and all(win.WaitForSingleObject(h, 0) == 258 for h in (reader, scanner))
            raw = None
            until = time.monotonic() + 10
            while raw is None and time.monotonic() < until:
                with handle(api.query(None, CHANNEL, query, 0x101), api.close) as result:
                    raw = api.read(result, 0)
                if raw is None:
                    time.sleep(.035)
            assert raw and all(win.WaitForSingleObject(h, 0) == 258 for h in (reader, scanner))
            opening = ET.fromstring(raw)
            scan_id = opening.find(f"{NS}EventData/{NS}Data[@Name='Scan ID']").text
            service_pid = int(opening.find(f"{NS}System/{NS}Execution").get("ProcessID"))
            if "--loose-csv" in options:
                try:
                    with (resource/"reading-000-000.csv").open("r+b"):
                        pass
                except PermissionError:
                    pass
                else:
                    raise AssertionError("the live loose input admitted a writer")
            owner.kill()
            owner.wait(15)
            assert all(win.WaitForSingleObject(h, 6000) == 0 for h in (reader, scanner))
            assert (folder/"plan.json").is_file() and not (folder/"study.json").exists()
        finally:
            if owner.poll() is None:
                owner.kill()
            for h in (reader, scanner):
                if h:
                    win.CloseHandle(h)
    terminal = f'*[System[(EventID=1001 or EventID=1002 or EventID=1005)] and EventData[Data[@Name="Scan ID"]="{scan_id}"]]'
    deadline = time.monotonic() + 75
    while time.monotonic() < deadline:
        with handle(api.query(None, CHANNEL, terminal, 0x101), api.close) as result:
            raw = api.read(result, 0)
        if raw:
            record = ET.fromstring(raw)
            assert int(record.find(f"{NS}System/{NS}Execution").get("ProcessID")) == service_pid == perf(files)["IDProcess"]
            return int(record.findtext(f"{NS}System/{NS}EventID"))
        time.sleep(.2)
    raise AssertionError("Defender did not publish an independently witnessed terminal for the interrupted custom scan")


def original_events(files, live):
    data = subprocess.check_output([files.system_directory / "wevtutil.exe", "qe", live/"scan.evtx", "/lf:true",
                                    "/f:xml", "/e:Events", "/uni:true"], timeout=15)
    records = ET.fromstring(data).findall(NS+"Event")
    assert [r.findtext(f"{NS}System/{NS}EventID") for r in records] == ["1000", "1001"]
    ids = [r.find(f"{NS}EventData/{NS}Data[@Name='Scan ID']").text for r in records]
    assert ids[0] == ids[1]
    resource = records[0].find(f"{NS}EventData/{NS}Data[@Name='Scan Resources']").text
    assert resource.startswith("folder:_") and Path(resource[8:]) == (live/"corpus").resolve()
    return ids[0]


def exercise(exe, tmp, args):
    files = WindowsFiles()
    avail = """$s = Get-Service WinDefend -ErrorAction SilentlyContinue
    if (-not $s -or $s.Status -ne 'Running') { 'inactive' }
    elseif ((Get-MpComputerStatus).AntivirusEnabled) { 'active' } else { 'inactive' }"""
    active = powershell(files, avail)
    assert active in (b"active", b"inactive")
    path = tmp / "registered scans"
    loose = ["--loose-csv"] if args.loose_csv else []
    options = [*loose, *(["--service-read-start"] if args.service_read_start else [])]
    command = ["capture", "--exe", exe, "--directory", path, "--pairs", "2", "--archives",
               str(args.archives) if active == b"active" else "1", "--timeout-ms", "60000", *options]
    prefix = perf(files) if active == b"active" else None
    acquired = run(command, 0)
    assert acquired["study_sha256"] == pin(path/"study.json") and acquired["plan_sha256"] == pin(path/"plan.json")
    read = ["replay", "--directory", path, "--sha256", acquired["study_sha256"]]
    if active == b"active" and args.allow_excluded_fixture:
        folders = sorted(path.glob("??-[io]"))
        assert len(folders) == 4
        image = json.loads((folders[0]/"arm.json").read_bytes())["before"]["image"]
        checker = Path(image).with_name("MpCmdRun.exe")
        statuses = [subprocess.run([checker, "-CheckExclusion", "-Path", folder/"corpus"], capture_output=True,
                                   timeout=10).returncode for folder in folders]
        if statuses == [0]*4:
            report = run(read, 1)
            assert report["registered_pairs"] == 2 and report["completed_scans"] == 4 and report["matched_pairs"] == 0
            assert report["arm_states"] == {"exited": 4} and report["scan_states"] == {"completed": 4}
            assert all(r["folder_exclusion"] == "excluded" and r["client_exit_code"] == 0 and not r["qualified"] for r in report["arms"])
            assert all(v["pairs"] == 0 and v["median"] is None for v in report["delta_summary"].values())
            assert report["incidents_per_observed_client_hour"] is None and report["hunt_totals"]["rounds"] is None
            assert len({original_events(files, folder) for folder in folders}) == 4
            return dict(host="active_excluded_fixture", registered_pairs=2, matched_pairs=0, completed_scans=4,
                        original_scan_100ns=[r["metrics"]["scan_elapsed_100ns"] for r in report["arms"]])
    report = run(read, 0 if active == b"active" else 1)
    assert report["registered_pairs"] == 2 and len(report["arms"]) == 4
    if active == b"inactive":
        assert args.allow_inactive_service and not args.require_covered_folder and powershell(files, avail) == b"inactive"
        assert report["arm_states"] == {"unavailable": 1, "not_run": 3} and report["completed_scans"] == report["matched_pairs"] == 0
        assert report["hunt_totals"]["rounds"] is None and report["incidents_per_observed_client_hour"] is None
        return dict(host="inactive", registered_pairs=2, matched_pairs=0, scan_states=report["scan_states"])
    suffix = perf(files)
    assert prefix["IDProcess"] == suffix["IDProcess"] and prefix["ElapsedTime"] == suffix["ElapsedTime"]
    assert report["completed_scans"] == 4 and report["matched_pairs"] == 2 and report["published_hunts"] == 2
    coverage = sorted({r["folder_exclusion"] for r in report["arms"]})
    signals = [r.get("start_signal", "event") for r in report["arms"] if r["arm"] == "observe"]
    if args.service_read_start:
        assert "service_read" in signals
    if args.require_covered_folder:
        assert coverage == ["not_excluded"], coverage
    assert report["hunt_totals"]["rounds"] == 6 and report["hunt_totals"]["exposure_100ns"] >= 2000000
    assert report["hunt_totals"]["investigations"] == 0 and report["incidents_per_observed_client_hour"]["value"] == 0
    assert list(r["arm"] for r in report["arms"][:2]) == list(r["arm"] for r in reversed(report["arms"][2:]))
    names = {"user_100ns": "PercentUserTime", "kernel_100ns": "PercentPrivilegedTime",
             "read_bytes": "IOReadBytesPersec", "written_bytes": "IOWriteBytesPersec"}
    for arm in report["arms"]:
        live = path / f"{arm['pair']:02}-{arm['arm'][0]}"
        row = json.loads((live/"arm.json").read_bytes())
        assert arm["scan_inside_client"] and arm["within_deadline"] and arm["stable_service"]
        assert row["before"]["pid"] == prefix["IDProcess"] and arm["engine_instance"] == prefix["ElapsedTime"]
        for sample in row["engine_samples"]:
            for key, counter in names.items():
                assert prefix[counter] <= int(sample["values"][key]["value"]) <= suffix[counter]
        original_events(files, live)
        assert len(list((live/"corpus").glob("*.zip"))) == args.archives
        assert len(list((live/"corpus").glob("*.csv"))) == report.get("loose_csv_per_scan", 0) == (args.archives*96 if loose else 0)
    for pair in report["pairs"]:
        arms = {r["arm"]: r for r in report["arms"] if r["pair"] == pair["pair"]}
        for key, value in pair["observed_minus_baseline"].items():
            assert value == arms["observe"]["metrics"][key] - arms["idle"]["metrics"][key]
    run(command, 2)
    run([*read[:-1], "0"*64], 2, "digest")
    with (path/"01-o"/"scan.evtx").open("ab") as aliased:
        blocked = subprocess.run([*CLI, *read], stdout=aliased, stderr=subprocess.PIPE, timeout=15)
        assert blocked.returncode == 2 and not blocked.stderr

    altered = tmp / "relocated originals"
    shutil.copytree(path, altered)
    assert run(["replay", "--directory", altered, "--sha256", acquired["study_sha256"]], 0) == report
    study_path, folder = altered / "study.json", altered / "01-o"
    arm_path = folder / "arm.json"
    study, original = (json.loads(p.read_bytes()) for p in (study_path, arm_path))
    index = study["arms"].index(pin(arm_path))

    def edit(row, rc, error=None):
        changed = deepcopy(study)
        changed["arms"][index] = save(arm_path, row)
        return run(["replay", "--directory", altered, "--sha256", save(study_path, changed)], rc, error)

    row = deepcopy(original)
    row["client"]["created_100ns"] = str(int(row["client"]["created_100ns"])+1)
    edit(row, 2, "registered scan client")
    row = deepcopy(original)
    for mark in row["reader_marks"]:
        mark[1] = str(int(mark[1]) + 600_000_000)
    late = edit(row, 1)
    assert late["matched_pairs"] == 1 and late["completed_scans"] == 4 and late["published_hunts"] == 2
    assert late["hunt_totals"]["rounds"] == 3 and not late["arms"][index]["hunt"]["inside_provider_scan"]
    row = deepcopy(original)
    row["after"]["definitions"] += "0"
    assert edit(row, 1)["matched_pairs"] == 1
    row = dict(original, folder_check_exit=0)
    excluded = edit(row, 1)
    assert excluded["completed_scans"] == 4 and excluded["matched_pairs"] == 1
    assert excluded["arms"][index]["hunt"]["inside_provider_scan"] and not excluded["arms"][index]["qualified"]
    if original.get("start_signal", {}).get("kind") == "service_read":
        row = deepcopy(original)
        first, last = row["start_signal"]["samples"]
        last["values"]["read_bytes"] = deepcopy(first["values"]["read_bytes"])
        edit(row, 2, "service-read trigger")
    competing_start(path/"01-o", original, path/"02-o")
    row = deepcopy(original)
    row["engine_samples"][1]["values"]["instance_start"] = None
    unbound = edit(row, 0)
    assert unbound["delta_summary"]["engine_user_100ns"]["pairs"] == 1 and unbound["matched_pairs"] == 2
    row = deepcopy(original)
    row["engine_samples"][1]["values"]["instance_start"]["value"] = "1"
    assert not edit(row, 1)["arms"][index]["stable_service"]
    row["engine_samples"][0]["values"]["instance_start"]["value"] = "1"
    if row.get("start_signal", {}).get("kind") == "service_read":
        edit(row, 2, "different engine generation")
        for sample in row["start_signal"]["samples"]:
            sample["values"]["instance_start"]["value"] = "1"
    assert edit(row, 1)["matched_pairs"] == 1
    if loose:
        document = folder/"corpus"/"reading-000-000.csv"
        contents = document.read_bytes()
        document.write_bytes(contents[:-1])
        edit(original, 2, "loose CSV")
        document.write_bytes(contents)
        with document.open("ab") as output:
            rc = subprocess.run([*CLI, "replay", "--directory", altered, "--sha256", pin(study_path)],
                                stdout=output, stderr=subprocess.PIPE, timeout=30)
        assert rc.returncode == 2 and not rc.stderr and document.read_bytes() == contents
    row = deepcopy(original)
    source = folder/"scan.evtx"
    retained = source.read_bytes()
    source.unlink()
    del row["logs"]["scan.evtx"]
    missing = edit(row, 1)
    assert missing["scan_states"]["export_missing"] == 1 and missing["matched_pairs"] == 1
    shutil.copyfile(altered/"02-o"/"scan.evtx", source)
    row["logs"]["scan.evtx"] = pin(source)
    edit(row, 2, "original EVTX")
    source.write_bytes(retained)
    with (folder/"corpus"/"observations-000.zip").open("ab") as f:
        f.write(b"x")
    edit(original, 2, "digest")
    assert run(read) == report

    short = tmp / "deadline"
    receipt = run(["capture", "--exe", exe, "--directory", short, "--pairs", "1", "--archives",
                   str(args.archives if loose else 12), "--timeout-ms", "50", *options], 0)
    expired = run(["replay", "--directory", short, "--sha256", receipt["study_sha256"]], 1)
    assert expired["registered_pairs"] == 1 and expired["matched_pairs"] == 0 and expired["deadline_exceeded_arms"] == 2
    assert expired["completed_scans"] == 2 and expired["incidents_per_observed_client_hour"] is None
    terminal = interrupted(files, exe, Path(original["before"]["image"]).with_name("MpCmdRun.exe"), tmp/"interruption", args.archives, options)
    return dict(host="active", registered_pairs=2, matched_pairs=report["matched_pairs"], completed_scans=report["completed_scans"],
                **report["hunt_totals"], folder_exclusion=coverage, observer_starts=signals,
                loose_csv_per_scan=report.get("loose_csv_per_scan", 0), interrupted_service_terminal=terminal,
                median_scan_delta_100ns=report["delta_summary"]["scan_elapsed_100ns"]["median"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--allow-inactive-service", action="store_true", help="exercise incomplete admission when Defender is inactive")
    eligibility = parser.add_mutually_exclusive_group()
    eligibility.add_argument("--allow-excluded-fixture", action="store_true", help="verify four real scans if all four owned folders are excluded")
    eligibility.add_argument("--require-covered-folder", action="store_true", help="require explicit exclusion checks for every measured folder")
    parser.add_argument("--scratch-parent", type=Path, help="existing local parent for the disposable test inputs")
    parser.add_argument("--archives", type=int, default=48)
    parser.add_argument("--loose-csv", action="store_true")
    parser.add_argument("--service-read-start", action="store_true")
    args = parser.parse_args()
    offline_controls()
    with tempfile.TemporaryDirectory(dir=args.scratch_parent) as directory:
        result = exercise(args.exe.resolve(), Path(directory), args)
    print("Defender custom scan verification", json.dumps(result))
