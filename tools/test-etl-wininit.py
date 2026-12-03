"""Compare selected Wininit records with Windows Event Log and the original ETL computer and clock."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
from urllib.request import urlopen
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
CI = runpy.run_path(str(HERE / "test-etl-ci-policy.py"))
run, read, pin = CI["run"], CI["read"], CI["pin"]
KINDS = {13: "credential_guard_started", 14: "credential_guard_configuration", 15: "secure_kernel_not_running",
         16: "isolated_process_launch_failed", 17: "uefi_configuration_read_failed"}
COUNTS = {13: "startup_reports", 14: "configuration_reports", 15: "secure_kernel_absence_reports",
          16: "launch_failure_reports", 17: "uefi_read_failure_reports"}
MANIFESTS = {17134: "0f0ec8f66ddaedcdc2cb338a9f1dc54f75a876e06cd1eab2797f4a078443547f",
             18990: "c6c8ca3ebdf040fd8051cd188ee14157f907db35ac931ac6411553ceabb4606e"}
PUBLIC = {
    "museum": ("AndrewRathbun/DFIRArtifactMuseum/b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/EventLogs/Win11/TheTechHiveScenario/System.evtx",
               3215360, "b0be2824894d30e44f142e50690bbb0e9960fd2b5b0202c572c9f280e166d853",
               "a3cc782beee34761d28a0aae060722090a6e3f975050e5e1848ea6775a3446c0",
               {(13, ()): 1, (14, (0, 0, 0)): 5, (14, (2, 0, 1)): 1}),
    "rdp": ("Velocidex/velociraptor/2aa234ceceda1016f22fa580458f9464105793ee/artifacts/testdata/files/RDPAuth_System.evtx",
            1187840, "10ea4ef1da3c29a7cab866cefe1e17c7d4234f24e336d522e5ad4ddd1e513443",
            "af402c4cb744e9142240ab5e92d5611d3e89c9f76ac17e5c409f61986079daa8", {(14, (0, 0)): 1}),
    "system": ("omerbenamram/evtx/93fd7e045150be88243761d6eed372c2cfc09666/samples/system.evtx",
               1118208, "60e5fd8f10a3deecd58bd7bee2e03b1308d190fd13b52908be9d576c7f5d6623",
               "46d336f6b49d6d8c2ca1d9da3958077d45ebfed94b970042a8b50151d8a12398", {(14, (0, 0)): 3}),
}


def historical_manifests(folder, download):
    revision = "d5f68e8acda5da154ab44e405b610dd8c2ba1164"
    for build, digest in MANIFESTS.items():
        path = folder / f"manifest-{build}.xml"
        if download and not path.exists():
            url = f"https://raw.githubusercontent.com/repnz/etw-providers-docs/{revision}/Manifests-Win10-{build}/Microsoft-Windows-Wininit.xml"
            with urlopen(url, timeout=45) as response:
                data = response.read(65537)
            assert len(data) <= 65536 and hashlib.sha256(data).hexdigest() == digest
            path.write_bytes(data)
        assert path.stat().st_size <= 65536 and pin(path) == digest
        provider = ElementTree.parse(path).find(".//{*}provider")
        assert provider.get("name") == "Microsoft-Windows-Wininit" and provider.get("guid").lower() == "{206f6dea-d3c5-4d10-bc72-989f03c8b84b}"
        templates = {t.get("tid"): [(p.get("name"), p.get("inType")) for p in t.findall("{*}data")] for t in provider.findall("{*}templates/{*}template")}
        observed = {int(e.get("value")): templates.get(e.get("template"), []) for e in provider.findall("{*}events/{*}event")
                    if e.get("version") == "0" and int(e.get("value")) in KINDS}
        level = [("Level", "win:UInt32")]
        assert observed == {13: level if build == 17134 else [], 14: [("Config", "win:UInt32"), ("IsTestConfig", "win:UInt32")],
                            15: level if build == 17134 else [], 16: level, 17: level}
    print("Verified ten Wininit declarations in the two pinned Windows 10 manifests.", flush=True)


def original(archive, export=False):
    args = ["pwsh", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", HERE / "test-wininit-oracle.ps1", "-Archive", archive]
    if export:
        args.append("-Export")
    saved = json.loads(subprocess.check_output(args, encoding="utf-8-sig", timeout=120))
    installed = saved["manifest"]
    assert installed["14"] in (["Config win:UInt32", "IsTestConfig win:UInt32"],
                               ["Config win:UInt32", "IsTestConfig win:UInt32", "IsAutoEnabled win:UInt32"])
    assert all(installed[str(i)] in ([], ["Level win:UInt32"]) for i in (13, 15))
    assert all(installed[str(i)] == ["Level win:UInt32"] for i in (16, 17))
    return saved


def selection(path, ids):
    options = ["--wininit-evtx", path, "--wininit-sha256", pin(path)]
    for record in ids:
        options.extend(["--wininit-record-id", str(record)])
    return options


def projected(row):
    f = row["fields"]
    def flag(k, maximum):
        return bool(f[k]) if k in f and 0 <= f[k] <= maximum else None
    return dict(provider_guid="206f6dea-d3c5-4d10-bc72-989f03c8b84b", channel="System", event_id=row["event"], version=row["version"],
                time_created_filetime=row["ticks"], rendered_xml_utf16le_sha256=row["xml_sha256"], wininit_report=KINDS[row["event"]],
                config_value=f.get("Config"), test_config_value=f.get("IsTestConfig"), auto_enabled_value=f.get("IsAutoEnabled"),
                manifest_level_value=f.get("Level"), configured_to_run_at_event=flag("Config", 2), test_mode_at_event=flag("IsTestConfig", 1),
                auto_enabled_at_event=flag("IsAutoEnabled", 1), isolated_process_start_succeeded={13: True, 16: False}.get(row["event"]),
                secure_kernel_running_at_event=False if row["event"] == 15 else None)


def controls(tdh):
    lines = run([tdh, "--wininit-cases"]).decode().splitlines()
    assert all("fixture.example" not in line.lower() for line in lines)
    cases = {k: json.loads(v)["credential_guard"] for k, v in (line.split(" ", 1) for line in lines)}
    expected = {
        "matched_recorded_computer_and_time": "match at_boot at_start at_end case private_header width32",
        "outside_recorded_boot_to_trace_end": "before_boot after_end", "etl_time_bounds_unqualified": "end_disagrees reversed duplicate api_time",
        "recorded_computer_mismatch": "other_host short_host", "etl_computer_unqualified": "mixed_hosts other_logger unterminated mixed_width cpu_width",
        "etl_coverage_incomplete": "skipped loss rotation",
    }
    tested = 0
    for status, names in expected.items():
        for name in names.split():
            g = cases.pop(name)
            qualified = status == "matched_recorded_computer_and_time"
            assert [r["status"] for r in g["records"]] == [status, status], name
            assert g["matched_record_count"] == 2 * qualified
            assert g["records"][0]["recorded_event"]["configured_to_run_at_event"] is True
            assert g["records"][1]["recorded_event"]["secure_kernel_running_at_event"] is False
            assert g["credential_guard_running_at_trace_end"] is g["vtl_visibility"] is None
            tested += 1
    all_kinds = cases.pop("all_kinds")
    assert all_kinds["status"] == "matched_selected_wininit_records" and all_kinds["matched_record_count"] == 5
    assert all_kinds["trace_window_reports"] == {key: 1 for key in COUNTS.values()}
    fields = {r["recorded_event"]["event_id"]: r["recorded_event"] for r in all_kinds["records"]}
    assert fields[13]["isolated_process_start_succeeded"] is True and fields[13]["secure_kernel_running_at_event"] is None
    assert fields[16]["isolated_process_start_succeeded"] is False and fields[16]["manifest_level_value"] == 0xc0000001
    assert fields[17]["isolated_process_start_succeeded"] is None and fields[17]["manifest_level_value"] == 0xc0000001
    single = cases.pop("config_only")
    assert single["matched_record_count"] == 1 and single["trace_window_reports"]["startup_reports"] == 0
    assert single["records"][0]["recorded_event"]["isolated_process_start_succeeded"] is None
    unknown = cases.pop("unknown_config")["records"][0]
    assert unknown["status"] == "unrecognized_configuration_values" and unknown["recorded_event"]["config_value"] == 3
    assert unknown["recorded_event"]["configured_to_run_at_event"] is None and unknown["recorded_event"]["test_mode_at_event"] is False
    for name, reason in (("mixed_hosts_in_selection", "recorded_computer_mismatch"), ("past_end_in_selection", "outside_recorded_boot_to_trace_end"),
                         ("missing_in_selection", "record_not_found")):
        g = cases.pop(name)
        assert g["matched_record_count"] == 1 and g["status"] == "unqualified_wininit_selection" and g["records"][1]["status"] == reason
    assert not cases.pop("unavailable_archive")["evtx_pin_revalidated"]
    assert not cases.pop("incomplete_lookups")["record_reads_complete"]
    assert not cases
    print("Wininit trace attribution and partial selection cases", tested + 8, flush=True)


def compare(exe, tdh, etl, archive, originals, baseline=None):
    base = CI["request"](exe, etl)
    old = read(base)
    if baseline:
        assert run(base, (0, 1)) == run([baseline, *base[1:]], (0, 1))
    originals = sorted(originals, key=lambda r: int(r["record"]))
    ids = [r["record"] for r in originals]
    assert 1 <= len(ids) <= 64
    windows = {r["computer"]: None for r in originals}
    for host in windows:
        windows[host] = CI["original_window"](tdh, etl, host)
    cmd = base + selection(archive, ids)
    platform = read(cmd)
    source = dict(platform["source"])
    group = source.pop("credential_guard")
    assert platform["schema"] == "kn.etl_platform.v11" and group["schema"] == "kn.etl_credential_guard.v1"
    assert group["evtx_sha256"] == group["expected_evtx_sha256"] == pin(archive)
    assert group["evtx_bytes"] == archive.stat().st_size and group["evtx_pin_revalidated"] and group["record_reads_complete"]
    assert group["selected_record_count"] == group["decoded_record_count"] == len(ids)
    assert group["credential_guard_running_at_trace_end"] is group["vtl_visibility"] is None
    assert [r["event_record_id"] for r in group["records"]] == ids
    counts = Counter()
    reasons = Counter()
    for r, ref in zip(group["records"], originals, strict=True):
        assert r["recorded_event"] == projected(ref) and r["event_status"] == "read" and r["event_win32_status"] is None, ref["event"]
        (ordinal, boot, start, end), computers = windows[ref["computer"]]
        assert r["boot_header_record"]["record"] == ordinal
        assert r["recorded_time_bounds"] == dict(boot_filetime=str(boot), start_filetime=str(start), end_filetime=str(end))
        t = int(ref["ticks"])
        relation = ("before_recorded_boot" if t < boot else "between_boot_and_trace_start" if t < start else
                    "within_trace" if t <= end else "after_trace_end")
        assert r["recorded_time_relation"] == relation
        same = None
        if computers:
            assert len({c[1] for c in computers}) == 1 and r["computer_record"]["record"] == computers[0][0]
            same = bool(computers[0][1])
        assert r["same_recorded_computer"] is same
        reason = ("etl_computer_unqualified" if same is None else "recorded_computer_mismatch" if not same else
                  "outside_recorded_boot_to_trace_end" if not boot <= t <= end else "matched_recorded_computer_and_time")
        assert r["status"] == reason
        if reason == "matched_recorded_computer_and_time":
            counts[ref["event"]] += 1
        reasons[reason] += 1
    assert group["trace_window_reports"] == {key: counts[i] for i, key in COUNTS.items()}
    assert group["matched_record_count"] == counts.total()
    assert group["status"] == ("matched_selected_wininit_records" if counts.total() == len(ids) else "unqualified_wininit_selection")
    assert source["status"] == (old["source"]["status"] if len(ids) == counts.total() else "partial")
    source["status"] = old["source"]["status"]
    assert source == old["source"]
    digest = platform["source_evidence_sha256"]
    assert digest and read(base + selection(archive, reversed(ids)) + ["--check-platform", digest])["verification"] == "matched"
    assert read(cmd + ["--check-platform", old["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
    return reasons, digest


def public_inputs(folder, download):
    if download:
        folder.mkdir(parents=True, exist_ok=True)
    etl = runpy.run_path(str(HERE / "test-etl-platform.py"))["acquire"]("taskbar", folder, download)
    for name, (location, size, expected, _, _) in PUBLIC.items():
        path = folder / (name + ".evtx")
        if download and not path.exists():
            with urlopen("https://raw.githubusercontent.com/" + location, timeout=60) as response:
                data = response.read(size + 1)
            assert len(data) == size and hashlib.sha256(data).hexdigest() == expected, name
            with path.open("xb") as dest:
                dest.write(data)
        assert path.stat().st_size == size and pin(path) == expected, name
        yield etl, name, path


def public_archives(exe, tdh, folder, download):
    for etl, name, path in public_inputs(folder, download):
        receipt, layouts = PUBLIC[name][-2:]
        rows = original(path)["rows"]
        assert Counter((r["event"], tuple(r["fields"].values())) for r in rows) == layouts, name
        if name == "museum":
            enabled, = (r for r in rows if r["fields"].get("Config") == 2)
            started, = (r for r in rows if r["event"] == 13)
            assert enabled["computer"] == started["computer"] and int(started["ticks"]) - int(enabled["ticks"]) == 61147
        reasons, digest = compare(exe, tdh, etl, path, rows)
        assert reasons == {"recorded_computer_mismatch": len(rows)} and digest == receipt, name
        print("Public Wininit archive", name, "original records", len(rows), "source evidence SHA-256", digest, flush=True)


def fail_cases(exe, etl, archive, saved, root):
    record = saved["rows"][-1]["record"]
    base = CI["request"](exe, etl)
    cmd = base + selection(archive, [record])
    digest = read(cmd)["source_evidence_sha256"]
    missing = "18446744073709551615"
    partial = read(cmd + ["--wininit-record-id", missing], (1,))
    rows = partial["source"]["credential_guard"]["records"]
    assert [r["event_status"] for r in rows] == ["read", "record_not_found"] and rows[1]["recorded_event"] is None
    replay = base + selection(archive, [missing, record]) + ["--check-platform", partial["source_evidence_sha256"]]
    assert read(replay, (1,))["verification"] == "matched"
    if saved["other"]:
        other = read(base + selection(archive, [saved["other"]]), (1,))["source"]["credential_guard"]["records"][0]
        assert other["event_status"] in ("different_event_source", "unsupported_event_template") and other["recorded_event"] is None
    for bad in (cmd[:-1], cmd[:-1] + ["0"], cmd + cmd[-2:], cmd + ["--wininit-record-id", "18446744073709551616"],
                base + selection(archive, range(1, 66))):
        run(bad, (2,))
    guarded = root / "leased.evtx"
    shutil.copyfile(archive, guarded)
    guard_cmd = base + selection(guarded, [record]) + ["--check-platform", digest]
    with guarded.open("r+b"):
        denied = read(guard_cmd, (1,))
        assert denied["verification"] == "unavailable" and denied["source_evidence_sha256"] is None
    assert read(guard_cmd)["verification"] == "matched"
    broken = root / "damaged.evtx"
    broken.write_bytes(b"ElfFile" + bytes(65536))
    damaged = read(base + selection(broken, [record]) + ["--check-platform", digest], (1,))
    assert damaged["source_evidence_sha256"] is None and damaged["verification"] == "unavailable"
    assert not damaged["source"]["credential_guard"]["record_reads_complete"]
    boot, policy, whql, evaluation = [root / (k + ".evtx") for k in ("system", "policy", "whql", "evaluation")]
    for other in (boot, policy, whql, evaluation):
        shutil.copyfile(archive, other)
    kernel, driver, pdb, cat = [root / k for k in ("kernel.pe", "driver.pe", "test.pdb", "test.cat")]
    for target in (driver, kernel):
        shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32/drivers/null.sys", target)
    pdb.write_bytes(b"unrelated pinned file")
    cat.write_bytes(bytes.fromhex("3000"))
    full = base + ["--boot-evtx", boot, "--event-sha256", pin(boot), "--record-id", record, "--kernel-build", "--kernel-image", kernel,
                   "--image-sha256", pin(kernel), "--kernel-pdb", pdb, "--pdb-sha256", pin(pdb), "--cpu-vendor",
                   "--ci-policy-evtx", policy, "--policy-sha256", pin(policy), "--policy-record-id", record,
                   "--whql-evtx", whql, "--whql-sha256", pin(whql), "--whql-record-id", record,
                   "--driver-name", "null.sys", "--driver-record", "1", "--driver-file", driver, "--driver-sha256", pin(driver),
                   "--driver-signature", "--driver-catalog", cat, "--catalog-sha256", pin(cat),
                   "--ci-evaluation-evtx", evaluation, "--ci-evaluation-sha256", pin(evaluation), "--ci-evaluation-record-id", record,
                   *selection(archive, [record])]
    receipt = read(full, (1,))["source_evidence_sha256"]
    assert receipt and read(full + ["--check-platform", receipt], (1,))["verification"] == "matched"
    pins = ("--sha256", "--event-sha256", "--image-sha256", "--pdb-sha256", "--policy-sha256", "--whql-sha256",
            "--driver-sha256", "--catalog-sha256", "--ci-evaluation-sha256", "--wininit-sha256")
    for option in pins:
        changed = full.copy()
        changed[changed.index(option) + 1] = "0" * 64
        p = read(changed + ["--check-platform", receipt], (1,))
        assert p["verification"] == "unavailable" and p["source_evidence_sha256"] is None, option
    CI["guard_outputs"](full, root, (etl, boot, kernel, pdb, policy, whql, driver, cat, evaluation, archive))
    print("Ten independent input pins, 40 output aliases, partial selections, option limits and writer recovery passed.", flush=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for k in ("exe", "oracle"):
        p.add_argument("--" + k, type=Path, required=True)
    for k in ("archive", "etl", "baseline-exe", "manifest-dir", "public-corpus"):
        p.add_argument("--" + k, type=Path)
    p.add_argument("--with-kernel", action="store_true")
    p.add_argument("--download-manifests", action="store_true")
    p.add_argument("--download-public", action="store_true")
    a = p.parse_args()
    assert a.with_kernel or a.etl
    controls(a.oracle)
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        if a.manifest_dir or a.download_manifests:
            historical_manifests(a.manifest_dir or root, a.download_manifests)
        if a.public_corpus or a.download_public:
            public_archives(a.exe, a.oracle, a.public_corpus or root, a.download_public)
        archive = a.archive.resolve() if a.archive else root / "wininit.evtx"
        saved = original(archive, export=not a.archive)
        rows = saved["rows"]
        assert rows
        etl = CI["BOOT"]["kernel_trace"](root) if a.with_kernel else a.etl
        reasons, kinds = Counter(), Counter()
        for start in range(0, len(rows), 64):
            window = rows[start:start + 64]
            observed, _ = compare(a.exe, a.oracle, etl, archive, window, a.baseline_exe)
            reasons.update(observed)
            kinds.update(r["event"] for r in window)
        print("Original Wininit events", dict(kinds), "and ETL comparisons", dict(reasons), flush=True)
        if a.with_kernel:
            assert reasons["matched_recorded_computer_and_time"] > 0, "The current boot had no qualified selected Wininit record"
        fail_cases(a.exe, etl, archive, saved, root)


if __name__ == "__main__":
    main()
