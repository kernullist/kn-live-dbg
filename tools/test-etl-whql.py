"""Check archived WHQL boot reports against Get-WinEvent and the original Windows TDH trace window."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import runpy
import shutil
import tempfile


CI = runpy.run_path(str(Path(__file__).with_name("test-etl-ci-policy.py")))
BOOT = CI["BOOT"]
run, pin, request, read = CI["run"], CI["pin"], CI["request"], CI["read"]


def load_archive(path, export):
    script = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
$channel='Microsoft-Windows-CodeIntegrity/Operational'
$provider='Microsoft-Windows-CodeIntegrity'
if($env:KN_WHQL_EXPORT -eq '1') {
    $ids=@(foreach($id in 3084,3085) {
        Get-WinEvent -FilterHashtable @{LogName=$channel;ProviderName=$provider;Id=$id} -MaxEvents 8 -ErrorAction SilentlyContinue | ForEach-Object RecordId
    })
    if(-not $ids.Count) { throw 'No WHQL records available' }
    $other=Get-WinEvent -FilterHashtable @{LogName=$channel;ProviderName=$provider;Id=3099} -MaxEvents 1 -ErrorAction SilentlyContinue
    if($other) { $ids+=$other.RecordId }
    $filter='*[System[('+(($ids | ForEach-Object {"EventRecordID=$_"}) -join ' or ')+')]]'
    & wevtutil.exe epl $channel $env:KN_WHQL_ARCHIVE "/q:$filter"
    if($LASTEXITCODE) { throw 'WHQL event export failed' }
}
$saved=@(Get-WinEvent -Path $env:KN_WHQL_ARCHIVE -Oldest)
$rows=@(foreach($r in $saved | Where-Object Id -in 3084,3085) {
    $p=$r.Properties
    $xml=[xml]$r.ToXml()
    $d=@($xml.Event.EventData.Data)
    if($r.ProviderName -cne $provider -or $r.LogName -cne $channel -or $r.Version -ne 0 -or $d.Count -ne 2 -or $p.Count -ne 2 -or
        $p[0].Value -isnot [int32] -or $p[1].Value -isnot [byte] -or $d[0].Name -cne 'Settings' -or $d[1].Name -cne 'Exemption') {
        throw 'Unexpected WHQL source or manifest fields'
    }
    $bits=[BitConverter]::ToUInt32([BitConverter]::GetBytes($p[0].Value),0)
    if([Convert]::ToUInt32($d[0].'#text',16) -ne $bits -or [byte]$d[1].'#text' -ne $p[1].Value -or
        [DateTimeOffset]::Parse($xml.Event.System.TimeCreated.SystemTime).UtcDateTime.ToFileTimeUtc() -ne $r.TimeCreated.ToFileTimeUtc()) {
        throw 'Independent XML and typed properties differ'
    }
    @{record=[string]$r.RecordId; computer=$r.MachineName; fields=@{provider_guid=$r.ProviderId.ToString('D');
        channel=$r.LogName; event_id=$r.Id; version=0; time_created_filetime=[string]$r.TimeCreated.ToFileTimeUtc();
        settings=$bits; exemption=$p[1].Value; reported_whql_enforced=($r.Id -eq 3084)}}
})
$other=$saved | Where-Object Id -notin 3084,3085 | Select-Object -First 1
$policy=$saved | Where-Object Id -eq 3099 | Select-Object -First 1
$samples=@($saved | Where-Object { $_.ProviderName -ceq $provider } | Group-Object Id | ForEach-Object { $_.Group[0].ToXml() })
@{rows=$rows; other=if($other){[string]$other.RecordId}else{$null}; policy=if($policy){[string]$policy.RecordId}else{$null}; samples=$samples} | ConvertTo-Json -Depth 6 -Compress
"""
    env = dict(os.environ, KN_WHQL_ARCHIVE=str(path), KN_WHQL_EXPORT=str(int(export)))
    saved = json.loads(run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], env=env))
    inspect = runpy.run_path(str(Path(__file__).with_name("validate-public-content.py")))["inspect"]
    samples = saved.pop("samples")
    assert samples
    for xml in samples:
        assert "private-code-integrity-event" in {f["rule"] for f in inspect("excerpt.txt", xml.encode())}
    return saved


def selection(archive, record):
    return ["--whql-evtx", archive, "--whql-sha256", pin(archive), "--whql-record-id", record]


def controls(oracle):
    raw = run([oracle, "--whql-cases"]).decode()
    cases = {name: json.loads(data)["whql_boot"] for name, data in (line.split(" ", 1) for line in raw.splitlines())}
    assert "fixture.example" not in raw.lower()
    count = len(cases)
    expected = {
        "matched_recorded_boot_window": "match at_boot at_start at_end case private_header width32 enforced two_agree exact_limit",
        "outside_recorded_boot_to_trace_end": "before_boot after_end",
        "etl_time_bounds_unqualified": "end_disagrees reversed duplicate api_time",
        "recorded_computer_mismatch": "other_host short_host",
        "etl_computer_unqualified": "mixed_hosts other_logger unterminated mixed_width cpu_width",
        "etl_coverage_incomplete": "skipped loss rotation",
        "conflicting_saved_reports": "opposite_first opposite_last opposite_partial",
        "unclassified_saved_reports": "unclassified changed_anchor",
        "selected_report_not_seen": "no_anchor",
        "saved_report_scan_incomplete": "over_limit deadline",
        "saved_reports_unavailable": "no_history",
    }
    for state, names in expected.items():
        for name in names.split():
            row = cases.pop(name)
            assert row["status"] == state, (name, row["status"])
            f, h = row["recorded_event"], row["retained_boot_reports"]
            assert f["settings"] == 0x80000001 and f["exemption"] == 255 and f["reported_whql_enforced"] is (f["event_id"] == 3084)
            assert row["whql_enforced_for_trace_boot"] is (f["reported_whql_enforced"] if state == "matched_recorded_boot_window" else None)
            if name.startswith("opposite_"):
                assert h["first_opposite_record_id"] == ("21" if name == "opposite_first" else "24")
                assert h["first_opposite_event"]["reported_whql_enforced"] != f["reported_whql_enforced"]
                assert h["enforcing_reports"] == h["non_enforcing_reports"] == 1
            if name in ("deadline", "opposite_partial", "over_limit"):
                assert not h["enumeration_complete"] and h["scan_failure"] == ("candidate_limit" if name == "over_limit" else "deadline_reached")
            if name in ("exact_limit", "over_limit"):
                assert h["candidates_examined"] == 4096
            if name in ("unclassified", "changed_anchor"):
                assert h["unresolved_reports"] == 1 and h["first_unresolved_record_id"] == ("23" if name == "unclassified" else "22")
            if name == "two_agree":
                assert h["non_enforcing_reports"] == 2 and h["first_opposite_record_id"] is None
    assert not cases
    return count


def compare(args, etl, archive, rows):
    windows = {c: CI["original_window"](args.oracle, etl, c) for c in {r["computer"] for r in rows}}
    base = request(args.exe, etl)
    baseline = read(base)
    outcomes, receipts = Counter(), []
    for r in rows:
        cmd = base + selection(archive, r["record"])
        p = read(cmd)
        source = p["source"].copy()
        w = source.pop("whql_boot")
        state = source.pop("status")
        old = baseline["source"].copy()
        old_state = old.pop("status")
        assert source == old and p["schema"] == "kn.etl_platform.v6" and w["schema"] == "kn.etl_whql_boot.v1"
        assert w["recorded_event"] == r["fields"] and w["event_record_id"] == r["record"] and w["event_status"] == "read"
        assert w["expected_evtx_sha256"] == w["evtx_sha256"] == pin(archive) and w["evtx_bytes"] == archive.stat().st_size
        assert w["evtx_pin_revalidated"] and w["event_win32_status"] is None
        assert json.dumps(r["computer"]).casefold() not in json.dumps(w).casefold()
        (ordinal, boot, start, end), computers = windows[r["computer"]]
        assert w["boot_header_record"]["record"] == ordinal and w["recorded_time_bounds"] == {
            "boot_filetime": str(boot), "start_filetime": str(start), "end_filetime": str(end)}
        same = bool(computers[0][1]) if computers else None
        assert w["same_recorded_computer"] is same
        assert (w["computer_record"]["record"] if computers else w["computer_record"]) == (computers[0][0] if computers else None)
        t = int(r["fields"]["time_created_filetime"])
        relation = ("before_recorded_boot" if t < boot else "between_boot_and_trace_start" if t < start else
                    "within_trace" if t <= end else "after_trace_end")
        assert w["recorded_time_relation"] == relation
        h = w["retained_boot_reports"]
        opposite = []
        if boot <= t <= end:
            relevant = [e for e in rows if e["computer"].casefold() == r["computer"].casefold() and
                        boot <= int(e["fields"]["time_created_filetime"]) <= end]
            opposite = [e for e in relevant if e["fields"]["event_id"] != r["fields"]["event_id"]]
            assert h["enforcing_reports"] == sum(e["fields"]["event_id"] == 3084 for e in relevant)
            assert h["non_enforcing_reports"] == sum(e["fields"]["event_id"] == 3085 for e in relevant)
            assert h["enumeration_complete"] and h["selected_record_seen"] and h["candidates_examined"] == len(rows)
            assert h["unresolved_reports"] == 0 and h["scan_failure"] is None and h["win32_status"] is None
            assert h["first_opposite_record_id"] == (opposite[0]["record"] if opposite else None)
            assert h["first_opposite_event"] == (opposite[0]["fields"] if opposite else None)
            assert h["status"] == ("conflicting_saved_reports" if opposite else "consistent_saved_reports")
        else:
            assert h is None
        status = ("etl_computer_unqualified" if same is None else "recorded_computer_mismatch" if not same else
                  "outside_recorded_boot_to_trace_end" if not boot <= t <= end else
                  "conflicting_saved_reports" if opposite else "matched_recorded_boot_window")
        assert w["status"] == status
        bound = status == "matched_recorded_boot_window"
        assert w["whql_enforced_for_trace_boot"] is (r["fields"]["reported_whql_enforced"] if bound else None)
        assert state == (old_state if bound else "partial")
        receipt = p["source_evidence_sha256"]
        assert receipt and read(cmd + ["--check-platform", receipt])["verification"] == "matched"
        outcomes[status] += 1
        receipts.append(receipt)
    assert len(set(receipts)) == len(rows)
    if len(rows) > 1:
        assert read(base + selection(archive, rows[-1]["record"]) + ["--check-platform", receipts[0]], (1,))["verification"] == "mismatch"
    return outcomes


def check_failures(args, root, etl, archive, saved):
    base = request(args.exe, etl)
    selected = selection(archive, saved["rows"][-1]["record"])
    cmd = base + selected
    original = read(cmd)
    key = original["source_evidence_sha256"]
    absent = read(cmd[:-1] + ["18446744073709551615"], (1,))["source"]["whql_boot"]
    assert absent["event_status"] == "record_not_found" and absent["retained_boot_reports"] is None
    if saved["other"]:
        assert read(cmd[:-1] + [saved["other"]], (1,))["source"]["whql_boot"]["event_status"] == "unsupported_event_template"
    if saved["policy"]:
        both = base + CI["selection"](archive, saved["policy"]) + selected
        p = read(both, (1,))
        assert p["source"]["ci_policy_load"]["event_status"] == "read" and p["source"]["whql_boot"] == original["source"]["whql_boot"]
        assert read(both + ["--check-platform", p["source_evidence_sha256"]], (1,))["verification"] == "matched"
        both[both.index("--policy-sha256") + 1] = "0" * 64
        p = read(both + ["--check-platform", key], (1,))
        assert p["source"]["whql_boot"] == original["source"]["whql_boot"] and p["verification"] == "unavailable"
    for tail in (["0"], ["-1"], ["18446744073709551616"], [selected[-1], "--cpu-vendor"], [selected[-1], *selected]):
        assert not run(cmd[:-1] + tail, (2,))
    for file, failure in ((root / "absent.evtx", "event_source_unavailable"), (etl, "unsupported_event_archive")):
        bad = [*base, "--whql-evtx", file, "--whql-sha256", pin(file) if file.exists() else "0" * 64, *selected[-2:]]
        p = read(bad + ["--check-platform", key], (1,))
        assert p["source"]["whql_boot"]["event_status"] == failure and p["source_evidence_sha256"] is None and p["verification"] == "unavailable"
    busy = root / "writer.evtx"
    shutil.copyfile(archive, busy)
    cmd = base + selection(busy, selected[-1]) + ["--check-platform", key]
    with busy.open("r+b"):
        assert read(cmd, (1,))["verification"] == "unavailable"
    assert read(cmd, (1,))["verification"] == "matched" and pin(busy) == pin(archive)

    system, policy = root / "system.evtx", root / "load.evtx"
    boot = BOOT["boot_events"](system)["boots"][0]
    load = CI["policy_events"](policy, True)["rows"][-1]
    boot_args = ["--boot-evtx", system, "--event-sha256", pin(system), "--record-id", boot["record"]]
    assert read(base + selection(system, boot["record"]), (1,))["source"]["whql_boot"]["event_status"] == "different_event_source"
    assert read(base + selection(policy, load["record"]), (1,))["source"]["whql_boot"]["event_status"] == "unsupported_event_template"
    image, pdb = root / "image.bin", root / "pdb.bin"
    image.write_bytes(b"image control")
    pdb.write_bytes(b"symbol control")
    files = ["--kernel-build", "--kernel-image", image, "--image-sha256", pin(image), "--kernel-pdb", pdb, "--pdb-sha256", pin(pdb)]
    load_args = CI["selection"](policy, load["record"])
    full = [*boot_args, *files, "--cpu-vendor", *load_args]
    for extra in ([], boot_args, ["--kernel-build"], ["--cpu-vendor"], load_args, full):
        earlier = base + extra
        raw = run(earlier, (0, 1))
        p = json.loads(raw)["probe"]["platform"]
        replay = ["--check-platform", p["source_evidence_sha256"]]
        if args.baseline_exe:
            assert raw == run([args.baseline_exe, *earlier[1:]], (0, 1))
            assert run(earlier + replay, (0, 1)) == run([args.baseline_exe, *earlier[1:], *replay], (0, 1))
        combined = read(earlier + selected + replay, (1,))
        assert combined["verification"] == "mismatch"
        s = combined["source"].copy()
        assert s.pop("whql_boot") == original["source"]["whql_boot"] and s == p["source"]
    cmd = base + full + selected
    CI["guard_outputs"](cmd, root, (etl, system, image, pdb, policy, archive))
    for option in ("--sha256", "--event-sha256", "--image-sha256", "--pdb-sha256", "--policy-sha256", "--whql-sha256"):
        bad = cmd.copy()
        bad[bad.index(option) + 1] = "0" * 64
        p = read(bad + ["--check-platform", key], (1,))
        assert p["source_evidence_sha256"] is None and p["verification"] == "unavailable"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "oracle", "capture-exe"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("archive", "foreign-etl", "baseline-exe"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--with-kernel", action="store_true")
    args = parser.parse_args()
    print("WHQL host, time and conflicting-history controls", controls(args.oracle), flush=True)
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        archive = args.archive.resolve() if args.archive else root / "whql.evtx"
        saved = load_archive(archive, not args.archive)
        rows = saved["rows"]
        assert rows
        capture = json.loads(run([args.capture_exe, root]))
        private, = (root / capture["session_id"]).glob("capture.etl*")
        assert compare(args, private, archive, rows) == {"etl_computer_unqualified": len(rows)}
        check_failures(args, root, private, archive, saved)
        print("Archived WHQL event IDs", dict(Counter(r["fields"]["event_id"] for r in rows)), flush=True)
        if args.foreign_etl:
            assert compare(args, args.foreign_etl, archive, rows) == {"recorded_computer_mismatch": len(rows)}
        if args.with_kernel:
            kernel = BOOT["kernel_trace"](root)
            states = compare(args, kernel, archive, rows)
            print("Same-run WPR WHQL reports", dict(states), flush=True)
            assert states["matched_recorded_boot_window"] > 0


if __name__ == "__main__":
    main()
