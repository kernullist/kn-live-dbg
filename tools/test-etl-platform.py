"""Compare saved platform evidence with original Windows TDH properties and v1 probe bytes."""
import argparse
from collections import defaultdict
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen
import winreg
from zipfile import ZipFile


RAW = "https://raw.githubusercontent.com/"
CASES = {
    "taskbar": (RAW + "randomascii/blogstuff/138aae8b20e78183894612a1a7e98e2c8f293b29/TaskbarLatency/2019-09-08_22-34-56%20explorer%20jumplist%20delays.etl",
                "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5", 20858394, 18362, 8, 1093447),
    "allocator": (RAW + "microsoft/perfview/ea4e78e0e363a0838c963338619221f3e211ddb5/src/TraceEvent/TraceEvent.Tests/inputs/AutomatedAnalysis/SimpleAllocator-dotnet6.etl.zip",
                  "5876415dbc49e6b86bd96906e77a2237deced01a8841684644f3bd303a1cf812", 15868175, 22000, 12, 418378),
    "krabs": (RAW + "microsoft/krabsetw/43864e67d592779f05cd982b637ca660923e0e09/examples/NativeExamples/powershell.etl",
              "da682ce23ce8afe3d81e5a773d2f77ddfd3525e23a3a09178be02f4b29c48051", 212992, 22623, 32, 114),
}
FIELDS = {
    10: ("cpu", {"architecture_code": "ProcessorArchitecture", "processor_level": "ProcessorLevel",
                "processor_revision": "ProcessorRevision", "processor_count": "NumberOfProcessors",
                "page_size_bytes": "PageSize", "pae_enabled": "PaeEnabled", "nx_enabled": "NxEnabled"}),
    29: ("code_integrity", {"options": "CodeIntegrityInfo"}),
    35: ("processor_features", {"feature_set": "FeatureSet"}),
    36: ("virtualization", {"vbs_enabled": "VbsEnabled", "hvci_enabled": "HvciEnabled",
                          "hypervisor_enabled": "HyperVisorEnabled"}),
    37: ("boot", {"firmware_type": "FirmwareType", "secure_boot_enabled": "SecureBootEnabled",
                 "secure_boot_capable": "SecureBootCapable"}),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def acquire(name, folder, download):
    url, pin, size, *_ = CASES[name]
    path = folder / (name + ".etl")
    if download and not path.exists():
        with urlopen(url, timeout=90) as response:
            blob = response.read(32 * 1024 * 1024)
            assert not response.read(1)
        if url.endswith(".zip"):
            with ZipFile(io.BytesIO(blob)) as archive:
                members = [i for i in archive.infolist() if i.filename.lower().endswith(".etl") and i.file_size == size]
                assert len(members) == 1
                blob = archive.read(members[0])
        assert len(blob) == size and sha(blob) == pin
        with path.open("xb") as target:
            target.write(blob)
    assert path.stat().st_size == size and sha(path.read_bytes()) == pin, name
    return path


def run(command, code):
    result = subprocess.run(command, capture_output=True, timeout=180)
    assert result.returncode == code, (command[0].name, result.returncode, code)
    return result.stdout


def oracle_rows(oracle, path, *options):
    rows = defaultdict(list)
    for line in run([oracle, *options, path], 0).decode().splitlines():
        ordinal, op, logger, length, digest, *props = line.split()
        fields = {k: v if k == "VendorIdentifierSha256" else int(v) for k, v in (p.split("=") for p in props)}
        assert re.fullmatch("[0-9a-f]{64}", digest)
        rows[int(op)].append((int(ordinal), int(logger), int(length), digest, fields))
    return rows


def witness(evidence, rows, opcode):
    assert evidence["status"] == "observed" and evidence["decoded"] == len(rows)
    assert evidence["unsupported"] == evidence["conflicting"] == 0 and evidence["first_issue"] is None
    row = evidence["first_decoded"]
    assert (row["record"], row["logger_id"], row["payload_bytes"], row["payload_sha256"]) == rows[0][:4]
    assert row["event_id"] == 0 and row["opcode"] == opcode and row["version"] == (3 if opcode == 10 else 2)
    expected_guid = "01853a65-418f-4f36-aefc-dc0f1d2fd235" if opcode else "68fdd900-4a3e-11d1-84f4-0000f80464e3"
    assert row["provider_guid"] == expected_guid
    return evidence["values"], rows[0][4]


def compare(source, rows, name):
    _, pin, _, build, cpus, count = CASES[name]
    assert source["source_sha256"] == pin and source["records_seen"] == count
    assert source["single_header_matches_open_trace"] and not source["platform_records_skipped"]
    actual, fields = witness(source["header"], rows[0], 0)
    assert actual["build"] == fields["ProviderVersion"] == build
    assert actual["processor_count"] == fields["NumberOfProcessors"] == cpus
    assert actual["pointer_bytes"] == fields["PointerSize"] == 8
    assert actual["major"] == fields["Version"] & 255 and actual["minor"] == (fields["Version"] >> 8) & 255
    assert actual["servicing_revision"] is None and "installed_servicing_revision" in source["not_probed"]
    for op, (family, columns) in FIELDS.items():
        if op == 35:
            indexed = defaultdict(list)
            for r in rows[op]:
                indexed[r[4]["ProcessorIndex"]].append(r)
            items = [(v["evidence"], indexed[v["processor_index"]]) for v in source[family]]
            assert [v["processor_index"] for v in source[family]] == sorted(indexed)
            assert len(items) == (0 if name == "krabs" else cpus)
        elif not rows[op]:
            assert name == "krabs" and source[family]["status"] == "not_observed" and source[family]["values"] is None
            continue
        else:
            items = [(source[family], rows[op])]
        for record, originals in items:
            values, td = witness(record, originals, op)
            for prop, tdh_name in columns.items():
                assert values[prop] == td[tdh_name], (family, prop)
            if op == 10:
                assert values["architecture"] == "amd64" and values["architecture_code"] == 9
            if op == 29:
                assert values["unrecognized_bits"] == td["CodeIntegrityInfo"] & ~0x3fff
    assert source["status"] == ("partial" if name == "krabs" else "available")
    assert source["rotation_member"] == (name == "krabs")


def fixture_cases(oracle):
    cases = {n: json.loads(s) for n, s in (line.split(" ", 1) for line in run([oracle], 0).decode().splitlines())}
    for name in ("short", "version", "boolean", "width_flags"):
        v = cases[name]["virtualization"]
        assert v["status"] == "unsupported_layout" and v["first_issue"]["record"] == 3 and v["values"] is None
    assert cases["width32"]["header"]["values"]["pointer_bytes"] == 4
    assert cases["width32"]["cpu"]["values"] is None
    conflict = cases["late_conflict"]["virtualization"]
    assert conflict["status"] == "conflicting_records" and conflict["values"] is None
    assert conflict["first_decoded"]["record"] == 3 and conflict["first_issue"]["record"] == 350
    for name in ("duplicate_header", "disagree_api"):
        assert not cases[name]["single_header_matches_open_trace"] and cases[name]["header"]["values"] is None
        assert cases[name]["virtualization"]["values"] is None
    assert cases["duplicate_header"]["header"]["first_issue"]["record"] == 2
    assert cases["other_logger"]["virtualization"]["status"] == "unattributed"
    assert cases["budget"]["platform_records_skipped"] > 0 and cases["budget"]["virtualization"]["values"] is None
    assert cases["loss"]["trace_coverage_gap"] and cases["loss"]["virtualization"]["status"] == "observed"
    assert cases["unplaced"]["unplaced_processors"]["unsupported"] == 1
    assert cases["unplaced"]["processor_features"][0]["evidence"]["values"] is None
    mixed = cases["mixed_features"]["processor_features"]
    assert [v["evidence"]["values"]["feature_set"] for v in mixed] == [7, 8]
    return len(cases)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--baseline-exe", type=Path)
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    if not args.corpus and not args.download:
        parser.error("supply an existing --corpus or use --download")
    exe, oracle = args.exe.resolve(), args.oracle.resolve()
    baseline = args.baseline_exe.resolve() if args.baseline_exe else None
    print("layout cases", fixture_cases(oracle))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        folder = args.corpus or root
        if args.download:
            folder.mkdir(parents=True, exist_ok=True)
        if baseline:
            assert run([exe, "--capabilities"], 0) == run([baseline, "--capabilities"], 0)
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as reg:
            reader_build = int(winreg.QueryValueEx(reg, "CurrentBuildNumber")[0])
            reader_revision = winreg.QueryValueEx(reg, "UBR")[0]
        for name, (_, pin, _, _, _, _) in CASES.items():
            path = acquire(name, folder, args.download)
            args_v1 = ["--capabilities", "--probe-etl", path, "--sha256", pin]
            code = int(name == "krabs")
            old = run([exe, *args_v1], code)
            if baseline:
                assert run([baseline, *args_v1], code) == old
            assert json.loads(old)["probe"]["schema"] == "kn.etl_capability_probe.v1"
            command = [exe, *args_v1, "--platform"]
            report = json.loads(run(command, code))
            probe = report["probe"]
            assert probe["schema"] == "kn.etl_capability_probe.v2" and probe["source_revalidated"]
            assert len(set(report) ^ set(json.loads(old))) == 0
            assert all(report[k] == v for k, v in json.loads(old).items() if k != "probe")
            assert all(probe[k] == v for k, v in json.loads(old)["probe"].items() if k != "schema")
            platform = probe["platform"]
            source, reader = platform["source"], platform["reader"]
            assert reader["build"] == reader_build == sys.getwindowsversion().build and reader["servicing_revision"] == reader_revision
            assert reader["architecture"] == "amd64" and platform["verification"] == "not_requested"
            compare(source, oracle_rows(oracle, path), name)
            evidence = sha(json.dumps(source, separators=(",", ":")).encode("ascii"))
            assert evidence == platform["source_evidence_sha256"]
            check = json.loads(run([*command, "--check-platform", evidence.upper()], code))["probe"]["platform"]
            assert check["source"] == source and check["verification"] == "matched"
            mismatch = json.loads(run([*command, "--check-platform", "0" * 64], 1))["probe"]["platform"]
            assert mismatch["verification"] == "mismatch" and mismatch["source"] == source
            print(name, "build", source["header"]["values"]["build"], "source evidence", evidence,
                  "reader", f"{reader_build}.{reader_revision}", "status", source["status"])
        wrong_pin = [exe, "--capabilities", "--probe-etl", path, "--sha256", "0" * 64, "--platform"]
        rejected = json.loads(run([*wrong_pin, "--check-platform", "f" * 64], 1))["probe"]
        assert rejected["status"] == "digest_mismatch" and not rejected["trace_opened"]
        assert rejected["platform"]["source"] is None and rejected["platform"]["verification"] == "unavailable"
        for extra in (["--check-platform"], ["--check-platform", "x"], ["--platform"], ["--bogus"]):
            assert not run([*command, *extra], 2)
        copy = root / "alias-check.etl"
        shutil.copyfile(path, copy)
        alias = root / "alias.log"
        os.link(copy, alias)
        with alias.open("ab") as output:
            p = subprocess.run([exe, "--capabilities", "--probe-etl", copy, "--sha256", pin, "--platform"],
                               stdout=output, stderr=subprocess.PIPE, timeout=30)
        assert p.returncode == 2 and sha(copy.read_bytes()) == pin


if __name__ == "__main__":
    main()
