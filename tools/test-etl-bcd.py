"""Compare saved boot configuration audits with native Windows records and ETL time bounds."""
import argparse
from collections import Counter
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
from urllib.request import urlopen
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
VBS = runpy.run_path(str(HERE / "test-etl-vbs-boot.py"))
CI = VBS["CI"]
run, read, pin = CI["run"], CI["read"], CI["pin"]
SWITCHES = ("AdvancedOptions", "RemoteEventLogging", "KernelDebug", "TestSigning", "FlightSigning",
            "DisableIntegrityChecks", "HypervisorDebug")
LAUNCH = ("VsmLaunchType", "HypervisorLaunchType")
SETTINGS = {*SWITCHES, *LAUNCH, "ConfigAccessPolicy"}
SECURITY = {
    "museum": ("AndrewRathbun/DFIRArtifactMuseum/b26e860e0168a47870da9ce8e7681b87691c7ab7/Windows/EventLogs/Win11/TheTechHiveScenario/Security.evtx",
               20975616, "46f973b5481b7bf2a7ab2f425c96a4fdd2c0b8a8df6f4a712b2f8dd083474b65"),
    "rdp": ("Velocidex/velociraptor/2aa234ceceda1016f22fa580458f9464105793ee/artifacts/testdata/files/RDPAuth_Security.evtx",
            1187840, "e8aedecca631f5d69691d9c67b25f68947805ad37df13863567ca28778f6ddde"),
}
MANIFESTS = {
    7600: (188726, "87a2c1697f4b37a19e31ee39611831c6dd7b40064c36beecf5229ce95fbe15ce"),
    17134: (223289, "77ed6cd99a8e194bb0c524113adfd3ebfa2c4c703cb823aded1a5a09d40d6ebe"),
    18990: (229716, "f13ae72ce6821b28e1ad20746c31c298d519cb9838256de53069f4b74cc67be0"),
}
PUBLIC_RECEIPTS = {"museum": "57dae5bf1e8e016889d53b928ddca82e9d8179958a708176580d3fcbb3e77547",
                   "rdp": "2bf3919b5b6952d6e4c6b27c0510a86129c7b894e3ed9452f28cc3e8ad73f984"}


def acquire(path, remote, size, sha, download):
    if download and not path.exists():
        with urlopen("https://raw.githubusercontent.com/" + remote, timeout=60) as response:
            data = response.read(size + 1)
        assert len(data) == size and hashlib.sha256(data).hexdigest() == sha
        with path.open("xb") as destination:
            destination.write(data)
    assert path.stat().st_size == size and pin(path) == sha
    return path


def manifests(folder, download):
    layout = ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId", "LoadOptions",
              "AdvancedOptions", "ConfigAccessPolicy", "RemoteEventLogging", "KernelDebug", "VsmLaunchType",
              "TestSigning", "FlightSigning", "DisableIntegrityChecks", "HypervisorLoadOptions", "HypervisorLaunchType", "HypervisorDebug"]
    revision = "d5f68e8acda5da154ab44e405b610dd8c2ba1164"
    for build, (size, digest) in MANIFESTS.items():
        generation = "Win7" if build == 7600 else "Win10"
        remote = f"repnz/etw-providers-docs/{revision}/Manifests-{generation}-{build}/Microsoft-Windows-Security-Auditing.xml"
        path = acquire(folder/f"audit-{build}.xml", remote, size, digest, download)
        provider = ElementTree.parse(path).find(".//{*}provider")
        assert provider.get("guid").lower() == "{54849625-5478-4994-a5ba-3e3b0328c30d}"
        declarations = [evt for evt in provider.findall("{*}events/{*}event") if evt.get("value") == "4826"]
        if build == 7600:
            assert not declarations
            continue
        assert len(declarations) == 1 and declarations[0].get("version") == "0"
        template = declarations[0].get("template")
        data = provider.findall(f"{{*}}templates/{{*}}template[@tid='{template}']/{{*}}data")
        assert [item.get("name") for item in data] == layout
        assert [item.get("inType") for item in data] == ["win:SID", "win:UnicodeString", "win:UnicodeString", "win:HexInt64"] + ["win:UnicodeString"]*12


def check_resources():
    native = ctypes.WinDLL("kernel32", use_last_error=True)
    native.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
    native.LoadLibraryExW.restype = wintypes.HMODULE
    native.FormatMessageW.argtypes = [wintypes.DWORD, wintypes.HMODULE, wintypes.DWORD, wintypes.DWORD,
                                      wintypes.LPWSTR, wintypes.DWORD, ctypes.c_void_p]
    native.FormatMessageW.restype = wintypes.DWORD
    native.FreeLibrary.argtypes = [wintypes.HMODULE]
    dll = Path(os.environ["SystemRoot"]) / "System32" / "msobjs.dll"
    module = native.LoadLibraryExW(str(dll), None, 0x22)  # Data file and image resources
    assert module
    try:
        for number, expected in {1842:"Yes",1843:"No",1846:"Default",1847:"DisallowMmConfig",1848:"Off",1849:"Auto"}.items():
            target = ctypes.create_unicode_buffer(512)
            assert native.FormatMessageW(0x0a00, module, number, 0x0409, target, len(target), None)
            assert target.value.strip() == expected
    finally:
        native.FreeLibrary(module)


def original(archive, export=False):
    cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File", HERE/"test-bcd-oracle.ps1", "-Archive", archive]
    if export:
        cmd.append("-Export")
    return json.loads(subprocess.check_output(cmd, encoding="utf-8-sig", timeout=120))


def selection(archive, record):
    return ["--bcd-evtx", archive, "--bcd-sha256", pin(archive), "--bcd-record-id", str(record)]


def projected(row):
    settings = {}
    assert set(row["settings"]) == SETTINGS
    for name, raw in row["settings"].items():
        number = int(raw[2:]) if re.fullmatch(r"%%(?:0|[1-9][0-9]{0,9})", raw) else None
        if number is not None and number > 0xffffffff:
            number = None
        values = {1842: True, 1843: False} if name in SWITCHES else {1848: "off", 1849: "auto"} if name in LAUNCH else {1846: "default", 1847: "disallow_mmconfig"}
        settings[name] = dict(message_id=number, value=values.get(number))
    return dict(provider_guid="54849625-5478-4994-a5ba-3e3b0328c30d", channel="Security", event_id=4826, version=0,
                time_created_filetime=row["ticks"], rendered_xml_utf16le_sha256=row["digest"], settings=settings,
                unresolved_setting_count=sum(s["value"] is None for s in settings.values()))


def controls(oracle):
    cases = {name: json.loads(data)["boot_configuration_audit"] for name, data in
             (line.split(" ", 1) for line in run([oracle, "--bcd-cases"]).decode().splitlines())}
    matched = set("match at_boot at_start at_end case private_header width32 other_settings unknown_id wrong_domain unparsed_token".split())
    rejected = set("before_boot after_end end_disagrees reversed other_host short_host mixed_hosts other_logger loss duplicate api_time unterminated skipped rotation mixed_width cpu_width".split())
    no_row = {"missing_audit", "unavailable_archive", "interrupted_lookup"}
    assert cases.keys() == matched | rejected | no_row
    for key, audit in cases.items():
        assert audit["matched_to_trace_window"] is (key in matched)
        assert audit["kernel_debugger_attached_at_event"] is audit["kernel_debugger_attached_at_trace_end"] is None
        assert audit["record_read_complete"] is (key not in {"unavailable_archive", "interrupted_lookup"})
        if key in no_row:
            assert audit["recorded_event"] is None
            continue
        fields = audit["recorded_event"]
        assert fields["settings"].keys() == SETTINGS
        unknown = key in {"unknown_id", "wrong_domain", "unparsed_token"}
        assert fields["unresolved_setting_count"] == int(unknown)
        if key in matched:
            assert audit["status"] == ("unrecognized_boot_configuration_settings" if unknown else "matched_recorded_computer_and_time")
        for name, setting in fields["settings"].items():
            if unknown and name == "KernelDebug":
                assert setting == dict(message_id={"unknown_id": 0xffffffff, "wrong_domain": 1849, "unparsed_token": None}[key], value=None)
            elif name in SWITCHES:
                assert setting["value"] is (key == "other_settings")
            elif name in LAUNCH:
                assert setting["value"] == ("off" if key == "other_settings" else "auto")
            else:
                assert setting["value"] == ("disallow_mmconfig" if key == "other_settings" else "default")
    print("Boot configuration attribution and setting cases", len(cases), flush=True)


def compare(exe, oracle, etl, archive, rows):
    assert rows
    base = CI["request"](exe, etl)
    old = read(base)
    windows = {host: CI["original_window"](oracle, etl, host) for host in {r["computer"] for r in rows}}
    receipts, outcomes = [], Counter()
    for r in rows:
        cmd = base + selection(archive, r["record"])
        report = read(cmd)
        assert report["schema"] == "kn.etl_platform.v13"
        source = dict(report["source"])
        audit = source.pop("boot_configuration_audit")
        assert audit["schema"] == "kn.etl_boot_configuration.v1" and audit["record_read_complete"] and audit["evtx_pin_revalidated"]
        assert audit["evtx_sha256"] == pin(archive) and audit["event_record_id"] == r["record"] and audit["event_status"] == "read"
        fields = projected(r)
        assert audit["recorded_event"] == fields
        (ordinal, boot, start, end), computers = windows[r["computer"]]
        assert audit["boot_header_record"]["record"] == ordinal
        assert audit["recorded_time_bounds"] == dict(boot_filetime=str(boot), start_filetime=str(start), end_filetime=str(end))
        same = bool(computers[0][1]) if computers else None
        assert all(bool(value) == same for _, value in computers) and audit["same_recorded_computer"] is same
        tick = int(r["ticks"])
        relation = "before_recorded_boot" if tick < boot else "between_boot_and_trace_start" if tick < start else "within_trace" if tick <= end else "after_trace_end"
        assert audit["recorded_time_relation"] == relation
        in_window = bool(same and boot <= tick <= end)
        assert audit["matched_to_trace_window"] is in_window
        if in_window:
            assert audit["status"] == ("unrecognized_boot_configuration_settings" if fields["unresolved_setting_count"] else "matched_recorded_computer_and_time")
        assert audit["kernel_debugger_attached_at_event"] is audit["kernel_debugger_attached_at_trace_end"] is None
        assert "debugger_state" in source["not_probed"]
        source["status"] = old["source"]["status"]
        assert source == old["source"]
        sha = report["source_evidence_sha256"]
        assert sha and read(cmd + ["--check-platform", sha])["verification"] == "matched"
        assert read(cmd + ["--check-platform", old["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
        outcomes[audit["status"]] += 1
        receipts.append(sha)
    return hashlib.sha256(("\n".join(receipts)+"\n").encode("ascii")).hexdigest(), outcomes


def public_files(exe, oracle, folder, download):
    for etl, name, system in VBS["WININIT"]["public_inputs"](folder, download):
        if name not in SECURITY:
            continue
        archive = acquire(folder/(name+"-security.evtx"), *SECURITY[name], download)
        native = original(archive)
        rows = native["rows"]
        assert len(rows) == (2 if name == "museum" else 1)
        for r in rows:
            assert all(r["settings"][k] == "%%1843" for k in SWITCHES)
            assert all(r["settings"][k] == ("%%1849" if name == "museum" else "%%1848") for k in LAUNCH)
            assert r["settings"]["ConfigAccessPolicy"] == "%%1846"
        sha, statuses = compare(exe, oracle, etl, archive, rows)
        assert statuses == {"recorded_computer_mismatch": len(rows)} and sha == PUBLIC_RECEIPTS[name]
        print("Public boot audits", name, len(rows), "receipt set SHA-256", sha, flush=True)
        policies = VBS["originals"](system)["policies"]
        for file, record, status in ((system, policies[0]["anchor"]["id"], "different_event_source"),
                                     (archive, native["startup_records"][0], "unsupported_event_template")):
            different = CI["request"](exe, etl) + selection(file, record)
            result = read(different, (1,))
            rejected = result["source"]["boot_configuration_audit"]
            assert rejected["event_status"] == status and rejected["record_read_complete"] and rejected["recorded_event"] is None
            assert read(different+["--check-platform", result["source_evidence_sha256"]], (1,))["verification"] == "matched"
        for audit in rows:
            preceding = [p for p in policies if p["computer"] == audit["computer"] and int(p["anchor"]["start"]) <= int(audit["ticks"])]
            policy = max(preceding, key=lambda p: int(p["anchor"]["start"]))
            assert 0 < int(audit["ticks"])-int(policy["anchor"]["start"]) < 60 * 10_000_000
            base = CI["request"](exe, etl) + VBS["selection"](system, policy["anchor"]["id"], policy["id"])
            before = read(base)
            combined = base + selection(archive, audit["record"])
            after = read(combined)
            source = dict(after["source"])
            assert source.pop("boot_configuration_audit")["recorded_event"] == projected(audit)
            assert source == before["source"] and before["schema"] == "kn.etl_platform.v12"
            assert source["vbs_boot_policy"]["recorded_event"] == VBS["projected"](policy)
            assert read(combined + ["--check-platform", after["source_evidence_sha256"]])["verification"] == "matched"
    print("Both channels preserved their original policy records in all three comparisons.", flush=True)


def failure_cases(exe, etl, archive, row, directory):
    base = CI["request"](exe, etl)
    cmd = base + selection(archive, row["record"])
    receipt = read(cmd)["source_evidence_sha256"]
    for bad in (cmd[:-1], cmd[:-1]+["0"], cmd+cmd[-2:], cmd[:-1]+["18446744073709551616"], base+cmd[-2:]):
        run(bad, (2,))
    missing = base + selection(archive, "18446744073709551615")
    report = read(missing, (1,))
    audit = report["source"]["boot_configuration_audit"]
    assert audit["event_status"] == "record_not_found" and audit["record_read_complete"] and audit["recorded_event"] is None
    assert read(missing+["--check-platform",report["source_evidence_sha256"]],(1,))["verification"] == "matched"
    for opt in ("--sha256", "--bcd-sha256"):
        other = cmd.copy()
        other[other.index(opt)+1] = "0"*64
        assert read(other+["--check-platform",receipt],(1,))["verification"] == "unavailable"
    damaged = directory/"damaged.evtx"
    damaged.write_bytes(b"ElfFile"+bytes(65536))
    report = read(base+selection(damaged,row["record"])+["--check-platform",receipt],(1,))
    assert report["verification"] == "unavailable" and not report["source"]["boot_configuration_audit"]["record_read_complete"]
    copy = directory/"copy.evtx"
    shutil.copyfile(archive, copy)
    replay = base+selection(copy,row["record"])+["--check-platform",receipt]
    with copy.open("r+b"):
        assert read(replay,(1,))["verification"] == "unavailable"
    assert read(replay)["verification"] == "matched"
    CI["guard_outputs"](cmd,directory,(etl,archive))
    print("Missing records, syntax, pins, archive access and eight output aliases passed.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--public-corpus", type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--with-kernel", action="store_true")
    args = parser.parse_args()
    if args.download:
        args.public_corpus.mkdir(parents=True, exist_ok=True)
    manifests(args.public_corpus, args.download)
    check_resources()
    controls(args.oracle)
    public_files(args.exe, args.oracle, args.public_corpus, args.download)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        archive = args.public_corpus/"museum-security.evtx"
        etl = args.public_corpus/"taskbar.etl"
        if args.with_kernel:
            etl = CI["BOOT"]["kernel_trace"](root)
            archive = root/"boot-security.evtx"
            rows = original(archive, export=True)["rows"]
            _, modes = compare(args.exe, args.oracle, etl, archive, rows)
            print("Runner original boot audits", len(rows), "trace comparisons", dict(modes), flush=True)
            assert modes["matched_recorded_computer_and_time"] > 0
        else:
            rows = original(archive)["rows"]
        failure_cases(args.exe, etl, archive, rows[-1], root)


if __name__ == "__main__":
    main()
