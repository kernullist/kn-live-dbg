"""Compare a pinned ETL with genuine exported Kernel-General boot records on Windows."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid


def run(command, codes=(0,), **kwargs):
    r = subprocess.run(command, capture_output=True, timeout=120, **kwargs)
    assert r.returncode in codes, (Path(command[0]).name, r.returncode, codes)
    return r.stdout


def pin(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def boot_events(path):
    # Get-WinEvent and the exported log are independent of the native ETL/EVTX join.
    script = r"""
$ErrorActionPreference='Stop'
$boots=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12} -MaxEvents 2)
$other=Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=1,13,16} -MaxEvents 1 -ErrorAction SilentlyContinue
$ids=@($boots | ForEach-Object RecordId)
if($other) { $ids+=$other.RecordId }
$query='*[System[('+(($ids | ForEach-Object {"EventRecordID=$_"}) -join ' or ')+')]]'
& wevtutil.exe epl System $env:KN_TEST_BOOT_EVTX "/q:$query"
if($LASTEXITCODE) { throw 'Event export failed' }
$saved=@(Get-WinEvent -Path $env:KN_TEST_BOOT_EVTX -Oldest)
$rows=@(foreach($b in $boots) {
    $row=@($saved | Where-Object RecordId -eq $b.RecordId)
    if($row.Count -ne 1 -or $row[0].Version -ne 0) { throw 'Boot selection unavailable' }
    $fields=@{}
    foreach($v in ([xml]$row[0].ToXml()).Event.EventData.Data) { $fields[$v.Name]=[string]$v.'#text' }
    [pscustomobject]@{record=[string]$b.RecordId;computer=$row[0].MachineName;build=[int]$fields.BuildVersion;
        revision=[int]$fields.QfeVersion;start=[string]([DateTimeOffset]::Parse($fields.StartTime).UtcDateTime.ToFileTimeUtc())}
})
[pscustomobject]@{boots=$rows;other=if($other){[string]$other.RecordId}else{$null}} | ConvertTo-Json -Compress -Depth 3
"""
    env = dict(os.environ, KN_TEST_BOOT_EVTX=str(path))
    return json.loads(run(["pwsh", "-NoProfile", "-NonInteractive", "-Command", script], env=env))


def kernel_trace(root, profile_name="BootPlatform", workload=None):
    profile = Path(__file__).with_name("etl-boot-platform.wprp").resolve()
    wpr = shutil.which("wpr.exe")
    assert wpr
    suffix = ["-instancename", "KnBoot-" + uuid.uuid4().hex]
    idle = run([wpr, "-status", *suffix])
    source = root / "kernel.etl"
    try:
        run([wpr, "-start", str(profile) + "!" + profile_name, "-filemode", *suffix])
        assert run([wpr, "-status", *suffix]) != idle
        if workload:
            workload()
        else:
            run([sys.executable, "-I", "-B", "-c", "pass"])
        run([wpr, "-stop", source, *suffix])
    finally:
        if run([wpr, "-status", *suffix]) != idle:
            run([wpr, "-cancel", *suffix])
    assert source.is_file() and run([wpr, "-status", *suffix]) == idle
    return source


def oracle(oracle_exe, path, event):
    env = dict(os.environ, KN_TEST_BOOT_COMPUTER=event["computer"], KN_TEST_BOOT_FILETIME=event["start"])
    rows = {}
    for line in run([oracle_exe, "--boot-rows", path], env=env).decode().splitlines():
        name, ordinal, equal = line.split()
        rows.setdefault(name, []).append((int(ordinal), bool(int(equal))))
    return rows


def controls(exe):
    raw = run([exe, "--boot-cases"]).decode()
    cases = {k: json.loads(v)["boot_revision"] for k, v in (line.split(" ", 1) for line in raw.splitlines())}
    assert "fixture.example" not in raw.lower()
    positives = {"match": 7, "case": 7, "private_header": 7, "zero_revision": 0, "width32": 7}
    for name, expected in positives.items():
        row = cases.pop(name)
        assert row["status"] == "matched_recorded_host_boot_and_build" and row["servicing_revision_at_boot"] == expected
    states = {"one_tick": "recorded_boot_time_mismatch", "wrong_minor": "recorded_build_mismatch",
              "wrong_build": "recorded_build_mismatch", "other_host": "recorded_computer_mismatch",
              "short_host": "recorded_computer_mismatch", "api_time": "etl_boot_header_unqualified",
              "duplicate": "etl_boot_header_unqualified", "other_logger": "etl_computer_unqualified",
              "mixed_hosts": "etl_computer_unqualified", "unterminated": "etl_computer_unqualified",
              "rotation": "etl_coverage_incomplete", "loss": "etl_coverage_incomplete", "skipped": "etl_coverage_incomplete"}
    assert set(cases) == set(states)
    for name, state in states.items():
        assert cases[name]["status"] == state and cases[name]["servicing_revision_at_boot"] is None, name
    assert cases["mixed_hosts"]["computer_issue"]["record"] == 4 and cases["duplicate"]["header_issue"]["record"] == 2
    return len(positives) + len(states)


def check_source(args, path, archive, event, require_match):
    legacy = ["--capabilities", "--probe-etl", path, "--sha256", pin(path), "--platform"]
    base = run([args.exe, *legacy], (0, 1))
    if args.baseline_exe:
        assert base == run([args.baseline_exe, *legacy], (0, 1))
    old = json.loads(base)["probe"]["platform"]
    old_receipt = ["--check-platform", old["source_evidence_sha256"]]
    assert json.loads(run([args.exe, *legacy, *old_receipt], (0, 1)))["probe"]["platform"]["verification"] == "matched"
    command = [args.exe, *legacy, "--boot-evtx", archive, "--event-sha256", pin(archive), "--record-id", event["record"]]
    output = run(command, (0, 1))
    p = json.loads(output)["probe"]["platform"]
    s = p["source"]
    b = s["boot_revision"]
    assert p["schema"] == "kn.etl_platform.v2" and b["schema"] == "kn.etl_boot_revision.v1"
    assert b["event_status"] == "read" and b["evtx_pin_revalidated"] and b["evtx_sha256"] == b["expected_evtx_sha256"] == pin(archive)
    assert b["event_record_id"] == event["record"] and json.dumps(event["computer"]).lower() not in output.decode().lower()
    original = b["reported_boot_event"]
    assert (original["channel"], original["event_id"], original["version"], original["build"], original["qfe"]) == (
        "System", 12, 0, event["build"], event["revision"])
    rows = oracle(args.oracle, path, event)
    assert len(rows["header"]) == 1 and (b["boot_header_record"]["record"], b["same_recorded_boot_start"]) == rows["header"][0]
    assert b["header_matches_open_trace"] and b["same_recorded_build"]
    if "computer" in rows:
        assert (b["computer_record"]["record"], b["same_recorded_computer"]) == rows["computer"][0]
    else:
        assert b["computer_record"] is None and b["same_recorded_computer"] is None
    if require_match:
        assert b["status"] == "matched_recorded_host_boot_and_build", (b["status"], b["same_recorded_boot_start"], b["same_recorded_computer"])
        assert b["servicing_revision_at_boot"] == event["revision"]
    else:
        assert b["servicing_revision_at_boot"] is None
    assert p["source_evidence_sha256"] != old["source_evidence_sha256"]
    assert hashlib.sha256(json.dumps(s, separators=(",", ":")).encode()).hexdigest() == p["source_evidence_sha256"]
    code = 0 if s["status"] == "available" else 1
    checked = json.loads(run([*command, "--check-platform", p["source_evidence_sha256"]], (code,)))["probe"]["platform"]
    assert checked["verification"] == "matched" and checked["source"] == s
    wrong = json.loads(run([*command, *old_receipt], (1,)))["probe"]["platform"]
    assert wrong["verification"] == "mismatch" and wrong["source"] == s
    return command, b, p["source_evidence_sha256"]


def check_earlier_boot(args, path, archive, previous, current_receipt):
    command, earlier, _ = check_source(args, path, archive, previous, False)
    assert earlier["status"] == "recorded_boot_time_mismatch" and earlier["same_recorded_boot_start"] is False
    replay = json.loads(run([*command, "--check-platform", current_receipt], (1,)))["probe"]["platform"]
    assert replay["verification"] == "mismatch" and replay["source"]["boot_revision"] == earlier
    return earlier


def failure_cases(cmd, path, archive, root, other):
    def read(command):
        return json.loads(run(command, (1,)))["probe"]["platform"]
    missing_id = str(max(int(cmd[-1]), int(other or 0)) + 100)
    missing = read([*cmd[:-1], missing_id])["source"]["boot_revision"]
    assert missing["event_status"] == "record_not_found" and missing["servicing_revision_at_boot"] is None
    if other:
        wrong = read([*cmd[:-1], other])["source"]["boot_revision"]
        assert wrong["event_status"] == "unsupported_event_template" and wrong["servicing_revision_at_boot"] is None
    bad = list(cmd)
    bad[bad.index("--event-sha256") + 1] = "0" * 64
    report = read([*bad, "--check-platform", "1" * 64])
    assert report["source"]["boot_revision"]["status"] == "event_digest_mismatch"
    assert report["source_evidence_sha256"] is None and report["verification"] == "unavailable"
    for value in ("0", "-1", "18446744073709551616"):
        assert not run([*cmd[:-1], value], (2,))
    for n, source in enumerate((archive, path)):
        alias = root / f"alias-{n}.log"
        os.link(source, alias)
        old_pin = pin(source)
        for channel, command in (("stdout", cmd), ("stderr", [*cmd[:-1], "x"])):
            with alias.open("ab") as target:
                streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                streams[channel] = target
                assert subprocess.run(command, **streams, timeout=60).returncode == 2
            assert pin(source) == old_pin
        for mode in ("offline", "observe"):
            with alias.open("ab") as target:
                denied = subprocess.run([cmd[0], "--mode", mode, *cmd[1:]], stdout=target, stderr=subprocess.PIPE, timeout=60)
            assert denied.returncode == 5 and pin(source) == old_pin


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("exe", "oracle", "capture-exe"):
        parser.add_argument("--" + item, type=Path, required=True)
    parser.add_argument("--baseline-exe", type=Path)
    parser.add_argument("--with-kernel", action="store_true")
    args = parser.parse_args()
    print("boot binding controls", controls(args.oracle))
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        archive = root / "boot.evtx"
        events = boot_events(archive)
        latest = events["boots"][0]
        capture = json.loads(run([args.capture_exe, root]))
        paths = list((root / capture["session_id"]).glob("capture.etl*"))
        assert len(paths) == 1
        private = paths[0]
        command, row, private_receipt = check_source(args, private, archive, latest, False)
        assert row["status"] == "etl_computer_unqualified" and row["same_recorded_boot_start"]
        failure_cases(command, private, archive, root, events["other"])
        previous = next((boot for boot in events["boots"][1:] if boot["build"] == latest["build"]
                         and boot["start"] != latest["start"]), None)
        if previous:
            check_earlier_boot(args, private, archive, previous, private_receipt)
            print("earlier boot on the same build rejected and current receipt mismatched")
        if args.with_kernel:
            kernel = kernel_trace(root)
            _, accepted, receipt = check_source(args, kernel, archive, latest, True)
            print("original kernel header and CPU matched saved OS boot", latest["build"], accepted["servicing_revision_at_boot"])
            if previous:
                earlier = check_earlier_boot(args, kernel, archive, previous, receipt)
                assert earlier["same_recorded_computer"] is not None
                print("earlier boot rejected for the original kernel trace")
        print("private ETL without a computer row preserved an unknown boot revision")


if __name__ == "__main__":
    main()
