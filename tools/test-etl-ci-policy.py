"""Compare a selected archived App Control load with Get-WinEvent and the original TDH trace properties."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


BOOT = runpy.run_path(str(Path(__file__).with_name("test-etl-boot-revision.py")))
run, pin = BOOT["run"], BOOT["pin"]


def policy_events(archive, export):
    # Read the existing channel passively. Only the chosen records go into the disposable archive.
    script = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$channel='Microsoft-Windows-CodeIntegrity/Operational'
if($env:KN_EXPORT_POLICY -eq '1') {
    $loads=@(Get-WinEvent -FilterHashtable @{LogName=$channel;ProviderName='Microsoft-Windows-CodeIntegrity';Id=3099} -MaxEvents 8)
    $other=Get-WinEvent -LogName $channel -FilterXPath '*[System[EventID!=3099]]' -MaxEvents 1 -ErrorAction SilentlyContinue
    $ids=@($loads | ForEach-Object RecordId)
    if($other) { $ids+=$other.RecordId }
    $query='*[System[('+(($ids | ForEach-Object {"EventRecordID=$_"}) -join ' or ')+')]]'
    & wevtutil.exe epl $channel $env:KN_POLICY_ARCHIVE "/q:$query"
    if($LASTEXITCODE) { throw 'Policy event export failed' }
}
$saved=@(Get-WinEvent -Path $env:KN_POLICY_ARCHIVE -Oldest)
function Bits($v) { [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$v),0) }
$rows=@(foreach($r in $saved | Where-Object Id -eq 3099) {
    $p=$r.Properties
    $v=[int]$r.Version
    $x=[xml]$r.ToXml()
    $d=@{}
    foreach($f in $x.Event.EventData.Data) {
        if($d.ContainsKey($f.Name)) { throw 'Duplicate manifest field' }
        $d[$f.Name]=[string]$f.'#text'
    }
    $bytes=[byte[]]$p[8].Value
    $hash=[BitConverter]::ToString($bytes).Replace('-','').ToLowerInvariant()
    if($r.ProviderName -cne 'Microsoft-Windows-CodeIntegrity' -or $r.LogName -cne $channel -or
        $hash -ine $d.PolicyHash -or $bytes.Length -ne $p[7].Value -or $bytes.Length -ne [uint32]$d.PolicyHashSize) {
        throw 'Independent archive fields disagree'
    }
    $type=$null; $guid=$null; $extra=$null
    if($v -eq 0) { $type=$p[4].Value } else { $guid=([guid]$p[4].Value).ToString('D') }
    if($v -eq 2) { $extra=Bits $p[9].Value }
    @{record=[string]$r.RecordId; computer=$r.MachineName; private_text=@($p[1].Value,$p[3].Value);
      fields=@{provider_guid=$r.ProviderId.ToString('D'); channel=$r.LogName; event_id=$r.Id; version=$v;
        time_created_filetime=[string]$r.TimeCreated.ToFileTimeUtc(); status_code=(Bits $p[5].Value);
        type_of_policy=$type; policy_guid=$guid; options=(Bits $p[6].Value); options_v2=$extra;
        policy_hash_bytes=$bytes.Length; policy_hash_hex=$hash}}
})
$other=$saved | Where-Object Id -ne 3099 | Select-Object -First 1
@{rows=$rows; other=if($other){[string]$other.RecordId}else{$null}} | ConvertTo-Json -Depth 6 -Compress
"""
    env = dict(os.environ, KN_POLICY_ARCHIVE=str(archive), KN_EXPORT_POLICY=str(int(export)))
    return json.loads(run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], env=env))


def controls(oracle):
    raw = run([oracle, "--policy-cases"]).decode()
    assert "fixture.example" not in raw.lower()
    cases = {name: json.loads(data)["ci_policy_load"] for name, data in (line.split(" ", 1) for line in raw.splitlines())}
    expected = {
        "matched_recorded_computer_and_time": "match at_boot at_start at_end case private_header width32",
        "outside_recorded_boot_to_trace_end": "before_boot after_end",
        "nonzero_policy_status": "nonzero",
        "etl_time_bounds_unqualified": "end_disagrees reversed duplicate api_time",
        "recorded_computer_mismatch": "other_host short_host",
        "etl_computer_unqualified": "mixed_hosts other_logger unterminated mixed_width cpu_width",
        "etl_coverage_incomplete": "skipped loss rotation",
    }
    for state, names in expected.items():
        for name in names.split():
            row = cases.pop(name)
            assert row["status"] == state, (name, row["status"])
            if name in ("at_boot", "match", "at_start", "at_end", "after_end", "before_boot"):
                relation = {"before_boot": "before_recorded_boot", "after_end": "after_trace_end",
                            "at_start": "within_trace", "at_end": "within_trace"}.get(name, "between_boot_and_trace_start")
                assert row["recorded_time_relation"] == relation
            if name == "nonzero":
                assert row["recorded_event"]["status_code"] == 0xc0000001
    assert not cases
    return sum(len(names.split()) for names in expected.values())


def request(exe, etl):
    return [exe, "--capabilities", "--probe-etl", etl, "--sha256", pin(etl), "--platform"]


def selection(archive, record):
    return ["--ci-policy-evtx", archive, "--policy-sha256", pin(archive), "--policy-record-id", record]


def read(command, codes=(0, 1)):
    r = subprocess.run(command, capture_output=True, timeout=120)
    assert r.returncode in codes, ("exit", r.returncode, codes)
    platform = json.loads(r.stdout)["probe"]["platform"]
    source = platform["source"]
    if platform["source_evidence_sha256"]:
        assert hashlib.sha256(json.dumps(source, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest() == platform["source_evidence_sha256"]
    if r.returncode == 0:
        assert source["status"] == "available" and platform["verification"] != "mismatch"
    else:
        assert not source or source["status"] == "partial" or platform["verification"] in ("mismatch", "unavailable")
    return platform


def original_window(oracle, etl, computer):
    env = dict(os.environ, KN_TEST_BOOT_COMPUTER=computer)
    lines = run([oracle, "--policy-rows", etl], env=env).decode().splitlines()
    bounds = [line.split()[1:] for line in lines if line.startswith("bounds ")]
    computers = [tuple(map(int, line.split()[1:])) for line in lines if line.startswith("computer ")]
    assert len(bounds) == 1 and len(lines) == 1 + len(computers)
    return list(map(int, bounds[0])), computers


def compare(args, etl, archive, event, window, mode=None):
    command = request(args.exe, etl) + selection(archive, event["record"])
    platform = read(command)
    row = platform["source"]["ci_policy_load"]
    assert platform["schema"] == "kn.etl_platform.v5" and row["schema"] == "kn.etl_ci_policy_load.v1"
    assert row["recorded_event"] == event["fields"] and row["event_record_id"] == event["record"]
    assert row["event_status"] == "read" and row["evtx_pin_revalidated"] and row["event_win32_status"] is None
    assert row["evtx_bytes"] == archive.stat().st_size and row["evtx_sha256"] == row["expected_evtx_sha256"] == pin(archive)
    output = json.dumps(row).casefold()
    for private in [event["computer"], *event["private_text"]]:
        if private and len(private) > 2 and private.casefold() != (event["fields"]["policy_guid"] or ""):
            assert json.dumps(private).casefold() not in output
    (ordinal, boot, start, end), computers = window
    assert row["boot_header_record"]["record"] == ordinal
    assert row["recorded_time_bounds"] == dict(boot_filetime=str(boot), start_filetime=str(start), end_filetime=str(end))
    t = int(event["fields"]["time_created_filetime"])
    relation = ("before_recorded_boot" if t < boot else "between_boot_and_trace_start" if t < start else
                "within_trace" if t <= end else "after_trace_end")
    assert row["recorded_time_relation"] == relation
    if computers:
        assert row["computer_record"]["record"] == computers[0][0]
        assert row["same_recorded_computer"] is bool(computers[0][1])
    else:
        assert row["same_recorded_computer"] is None and row["computer_record"] is None
    if mode == "missing":
        assert row["status"] == "etl_computer_unqualified"
    if mode == "foreign":
        assert row["status"] == "recorded_computer_mismatch"
    receipt = platform["source_evidence_sha256"]
    assert receipt and read([*command, "--check-platform", receipt])["verification"] == "matched"
    return row["status"], receipt


def failure_cases(command, root, other):
    for index in ("--sha256", "--policy-sha256"):
        bad = command.copy()
        bad[bad.index(index) + 1] = "0" * 64
        p = read([*bad, "--check-platform", "1" * 64], (1,))
        assert p["source_evidence_sha256"] is None and p["verification"] == "unavailable"
    invalid = list(command)
    invalid[invalid.index("--ci-policy-evtx") + 1] = root / "absent.evtx"
    assert read(invalid, (1,))["source"]["ci_policy_load"]["event_status"] == "event_source_unavailable"
    missing = read([*command[:-1], "18446744073709551615"], (1,))
    assert missing["source"]["ci_policy_load"]["event_status"] == "record_not_found"
    assert missing["source"]["ci_policy_load"]["recorded_event"] is None
    if other:
        wrong = read([*command[:-1], other], (1,))
        assert wrong["source"]["ci_policy_load"]["event_status"] == "unsupported_event_template"
    for tail in (["0"], ["-1"], ["18446744073709551616"], [command[-1], "--cpu-vendor"]):
        assert not run([*command[:-1], *tail], (2,))


def guard_outputs(command, root, sources):
    with tempfile.TemporaryDirectory(dir=root) as work:
        for i, source in enumerate(sources):
            # Exercise a real hard link even when the input archive lives on another volume.
            local = Path(work) / f"input-{i}{source.suffix}"
            target = Path(work) / f"output-{i}.tmp"
            before = pin(source)
            shutil.copyfile(source, local)
            checked = [local if arg == source else arg for arg in command]
            assert local in checked and pin(local) == before
            os.link(local, target)
            assert local.samefile(target)
            for stream, args, code in (("stdout", checked, 2), ("stderr", [*checked[:-1], "bad"], 2),
                                       *(("stdout", [checked[0], "--mode", mode, *checked[1:]], 5) for mode in ("offline", "observe"))):
                with target.open("ab") as sink:
                    streams = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    streams[stream] = sink
                    assert subprocess.run(args, **streams, timeout=60).returncode == code
                assert pin(local) == before
            assert pin(source) == before


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "oracle", "capture-exe"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("archive", "foreign-etl", "baseline-exe"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--with-kernel", action="store_true")
    args = parser.parse_args()
    print("ETL policy clock, host and coverage cases", controls(args.oracle), flush=True)
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        archive = args.archive.resolve() if args.archive else root / "ci.evtx"
        events = policy_events(archive, not args.archive)
        rows = events["rows"]
        assert rows and any(r["fields"]["status_code"] == 0 for r in rows)
        capture = json.loads(run([args.capture_exe, root]))
        private, = (root / capture["session_id"]).glob("capture.etl*")
        windows = {c: original_window(args.oracle, private, c) for c in {r["computer"] for r in rows}}
        receipts = [compare(args, private, archive, r, windows[r["computer"]], "missing")[1] for r in rows]
        assert len(set(receipts)) == len(rows)
        last = rows[-1]
        base = request(args.exe, private)
        chosen = selection(archive, last["record"])
        command = base + chosen
        if len(rows) > 1:
            assert read([*command, "--check-platform", receipts[0]], (1,))["verification"] == "mismatch"
        failure_cases(command, root, events["other"])
        boot_log = root / "system.evtx"
        boot = BOOT["boot_events"](boot_log)["boots"][0]
        boot_args = ["--boot-evtx", boot_log, "--event-sha256", pin(boot_log), "--record-id", boot["record"]]
        wrong_source = read(base + selection(boot_log, boot["record"]), (1,))["source"]["ci_policy_load"]
        assert wrong_source["event_status"] == "different_event_source" and wrong_source["recorded_event"] is None
        image, symbols = root / "image.bin", root / "symbols.bin"
        image.write_bytes(b"image control")
        symbols.write_bytes(b"symbol control")
        all_files = [*boot_args, "--kernel-build", "--kernel-image", image, "--image-sha256", pin(image),
                     "--kernel-pdb", symbols, "--pdb-sha256", pin(symbols), "--cpu-vendor"]
        combos = [[], boot_args, ["--kernel-build"], ["--cpu-vendor"], all_files]
        for old in combos:
            cmd = base + old
            old_json = run(cmd, (0, 1))
            p = json.loads(old_json)["probe"]["platform"]
            if args.baseline_exe:
                assert run([args.baseline_exe, *cmd[1:]], (0, 1)) == old_json
                replay = ["--check-platform", p["source_evidence_sha256"]]
                assert run([*cmd, *replay], (0, 1)) == run([args.baseline_exe, *cmd[1:], *replay], (0, 1))
            combined = read(cmd + chosen)
            assert combined["source"]["ci_policy_load"]["recorded_event"] == last["fields"]
            assert read(cmd + chosen + ["--check-platform", p["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
        guard_outputs(base + all_files + chosen, root, (private, boot_log, image, symbols, archive))
        for option in ("--event-sha256", "--image-sha256", "--pdb-sha256", "--policy-sha256"):
            bad = base + all_files + chosen
            bad[bad.index(option) + 1] = "0" * 64
            result = read([*bad, "--check-platform", receipts[-1]], (1,))
            assert result["source_evidence_sha256"] is None and result["verification"] == "unavailable"
        if args.foreign_etl:
            window = original_window(args.oracle, args.foreign_etl, last["computer"])
            compare(args, args.foreign_etl, archive, last, window, "foreign")
        print("Compared archived records", len(rows), "distinct policy GUIDs", len({r["fields"]["policy_guid"] for r in rows}),
              "event versions", sorted({r["fields"]["version"] for r in rows}), flush=True)
        if args.with_kernel:
            kernel = BOOT["kernel_trace"](root)
            windows = {c: original_window(args.oracle, kernel, c) for c in {r["computer"] for r in rows}}
            states = [compare(args, kernel, archive, r, windows[r["computer"]])[0] for r in rows]
            print("Same-run WPR comparisons", {s: states.count(s) for s in sorted(set(states))}, flush=True)
            assert "matched_recorded_computer_and_time" in states


if __name__ == "__main__":
    main()
