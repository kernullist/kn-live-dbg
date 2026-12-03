"""Compare original ETL processor records with Windows TDH and Microsoft TraceProcessor."""
import argparse
from collections import Counter
import ctypes
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile
import winreg


PLATFORM = runpy.run_path(str(Path(__file__).with_name("test-etl-platform.py")))
BOOT = runpy.run_path(str(Path(__file__).with_name("test-etl-boot-revision.py")))
INTEL = "GenuineIntel"
AMD = "AuthenticAMD"


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def get_report(exe, args, code=None):
    result = subprocess.run([exe, *args], capture_output=True, timeout=180)
    assert result.returncode in ((0, 1) if code is None else (code,)), (exe.name, result.returncode, code)
    return json.loads(result.stdout)["probe"]["platform"], result.stdout, result.returncode


def request(path):
    return ["--capabilities", "--probe-etl", path, "--sha256", pin(path), "--platform"]


def replay(exe, args, p, expected_code):
    receipt = p["source_evidence_sha256"]
    source = p["source"]
    raw = json.dumps(source, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert hashlib.sha256(raw).hexdigest() == receipt
    checked, output, _ = get_report(exe, [*args, "--check-platform", receipt], expected_code)
    assert checked["verification"] == "matched" and checked["source"] == source
    return output


def original(exe, tdh, typed, path, expected):
    command = [*request(path), "--cpu-vendor"]
    p, _, code = get_report(exe, command)
    source = p["source"]
    v = source["cpu_vendor"]
    assert p["schema"] == "kn.etl_platform.v4" and v["schema"] == "kn.etl_cpu_vendor.v1"
    assert "cpu_vendor" not in source["not_probed"]
    witnesses = PLATFORM["oracle_rows"](tdh, path, "--processor-rows")[35]
    independent = json.loads(PLATFORM["run"]([typed, path, "--processor-vendors"], 0))
    assert independent["header_count"] == source["header"]["values"]["processor_count"]
    assert Counter(independent["vendor_ids"]) == Counter(expected.values())
    assert len(v["processors"]) == len(expected)
    assert {w[4]["ProcessorIndex"] for w in witnesses} == set(expected)
    for item in v["processors"]:
        index = item["processor_index"]
        rows = [w for w in witnesses if w[4]["ProcessorIndex"] == index]
        value, _ = PLATFORM["witness"](item["vendor_evidence"], rows, 35)
        assert value == expected[index]
    distinct = set(expected.values())
    status = "not_observed" if not distinct else "one_recorded_id" if len(distinct) == 1 else "multiple_recorded_ids"
    assert v["status"] == status and v["common_vendor_id"] == (next(iter(distinct)) if len(distinct) == 1 else None)
    assert code == int(source["status"] != "available")
    replay(exe, command, p, code)
    return p["source_evidence_sha256"], witnesses


def cases(oracle):
    def rows(flag):
        output = PLATFORM["run"]([oracle, flag], 0).decode("utf-8")
        return {name: json.loads(body) for name, body in (line.split(" ", 1) for line in output.splitlines())}
    reports, base = rows("--vendor-cases"), rows("--vendor-base-cases")
    qualified = {"amd": AMD, "duplicate": AMD, "width32": AMD, "padding": AMD, "custom_id": 'Acme "\u03a9"', "spaces": "  Example  "}
    statuses = {"different": "multiple_recorded_ids", "missing": "processor_indices_incomplete",
                "conflict": "processor_records_unqualified", "other_logger": "processor_unattributed",
                "header_count": "source_unattributed", "duplicate_header": "source_unattributed",
                "cpu_other_logger": "source_unattributed", "wrong_width": "processor_unattributed",
                "duplicate_width": "processor_records_unqualified", "cpu_width": "source_unattributed",
                "cpu_duplicate_width": "source_unattributed", "version": "unplaced_processor_records",
                "short": "unplaced_processor_records", "unplaced": "unplaced_processor_records", "unplaced_short": "unplaced_processor_records",
                "index_range": "processor_unattributed", "empty": "processor_records_unqualified",
                "no_terminator": "processor_records_unqualified", "control": "processor_records_unqualified",
                "surrogate": "processor_records_unqualified", "wrong_slot": "processor_records_unqualified",
                "loss": "etl_coverage_incomplete", "rotation": "etl_coverage_incomplete", "budget": "etl_coverage_incomplete"}
    assert set(reports) == qualified.keys() | statuses.keys()
    for name, s in reports.items():
        v = s["cpu_vendor"]
        assert v["status"] == statuses.get(name, "one_recorded_id") and v["common_vendor_id"] == qualified.get(name), name
        for key in base[name].keys() - {"not_probed", "status"}:
            assert s[key] == base[name][key], (name, key)
    for name in ("conflict", "duplicate_width"):
        second = reports[name]["cpu_vendor"]["processors"][1]["vendor_evidence"]
        assert second["values"] is None and second["conflicting"] == 1
        assert second["first_decoded"]["record"] == 6 and second["first_issue"]["record"] == 7
    assert reports["cpu_duplicate_width"]["cpu_vendor"]["cpu_width_issue"]["record"] == 4
    assert reports["cpu_width"]["cpu_vendor"]["cpu_width_issue"]["record"] == 3
    assert [x["vendor_evidence"]["values"] for x in reports["different"]["cpu_vendor"]["processors"]] == [AMD, INTEL]
    for name in ("unplaced", "unplaced_short"):
        assert reports[name]["unplaced_processors"]["first_issue"]["record"] == 8
        for row in reports[name]["cpu_vendor"]["processors"]:
            assert row["vendor_evidence"]["values"] is None and row["vendor_evidence"]["first_decoded"]["record"] in (5, 6)
    assert reports["wrong_slot"]["cpu_vendor"]["processors"][0]["vendor_evidence"]["first_issue"]["record"] == 5
    print("Processor layout and source attribution cases", len(reports))


def compare_modes(exe, baseline, path, extra, previous_receipt):
    args = [*request(path), *extra]
    old, raw, code = get_report(exe, args)
    checked = replay(exe, args, old, code)
    if baseline:
        assert raw == PLATFORM["run"]([baseline, *args], code)
        assert checked == PLATFORM["run"]([baseline, *args, "--check-platform", old["source_evidence_sha256"]], code)
    new_args = [*args, "--cpu-vendor"]
    current, _, current_code = get_report(exe, new_args)
    assert current["schema"] == "kn.etl_platform.v4" and current["source_evidence_sha256"] != old["source_evidence_sha256"]
    for field in ("boot_revision", "kernel_build"):
        assert current["source"].get(field) == old["source"].get(field)
    replay(exe, new_args, current, current_code)
    checked, _, _ = get_report(exe, [*new_args, "--check-platform", previous_receipt], 1 if extra else current_code)
    assert checked["verification"] == ("mismatch" if extra else "matched")


def uncompressed(merge_dll, source, output):
    # Microsoft TraceEvent's x64 dependency. Zero merge flags request no extended data.
    merge = ctypes.WinDLL(str(merge_dll.resolve())).CreateMergedTraceFile
    merge.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_wchar_p), ctypes.c_int, ctypes.c_uint32]
    merge.restype = ctypes.c_uint32
    status = merge(str(output), (ctypes.c_wchar_p * 1)(str(source.resolve())), 1, 0)
    assert status == 0 and output.is_file(), status


def controlled_files(args, source, folder):
    base = folder / "uncompressed.etl"
    uncompressed(args.merge_dll, source, base)
    indices = {i: INTEL for i in range(12)}
    receipt, rows = original(args.exe, args.oracle, args.typed, base, indices)
    expected_hash = {r[4]["ProcessorIndex"]: r[3] for r in rows}
    label_hash = {r[4]["ProcessorIndex"]: r[4]["VendorIdentifierSha256"] for r in rows}
    assert len(expected_hash) == len(rows) == len(indices)
    raw = base.read_bytes()
    token = INTEL.encode("utf-16le")
    positions = {}
    offset = raw.find(token)
    while offset != -1:
        start = offset - 396
        payload = raw[start:start + 428]
        if len(payload) == 428:
            index, = struct.unpack_from("<I", payload)
            if hashlib.sha256(payload).hexdigest() == expected_hash.get(index):
                assert index not in positions
                assert hashlib.sha256(payload[140:172]).hexdigest() == label_hash[index]
                positions[index] = start
        offset = raw.find(token, offset + len(token))
    assert positions.keys() == indices.keys()
    target = folder / "controlled.etl"
    for name, count, field, text in (("tdh_label", 12, 140, AMD), ("all_amd", 12, 396, AMD),
                                      ("mixed", 1, 396, AMD), ("custom", 12, 396, 'Acme "\u03a9"')):
        changed = bytearray(raw)
        encoded = (text + "\0").encode("utf-16le")
        expected = indices.copy()
        for index in range(count):
            begin = positions[index] + field
            changed[begin:begin + len(encoded)] = encoded
            if field == 396:
                expected[index] = text
        target.write_bytes(changed)
        result, after = original(args.exe, args.oracle, args.typed, target, expected)
        for row in after:
            index = row[4]["ProcessorIndex"]
            assert (row[4]["VendorIdentifierSha256"] != label_hash[index]) == (index < count and field == 140)
        assert result != receipt, name
        out, _, _ = get_report(args.exe, [*request(target), "--cpu-vendor", "--check-platform", receipt], 1)
        assert out["verification"] == "mismatch"
    print("Controlled ETL copies compared with IProcessor.Vendor", 4)


def registered_ids():
    values = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor") as root:
        for i in range(winreg.QueryInfoKey(root)[0]):
            key = winreg.EnumKey(root, i)
            if key.isdecimal():
                with winreg.OpenKey(root, key) as cpu:
                    values[int(key)] = winreg.QueryValueEx(cpu, "VendorIdentifier")[0]
    assert values
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("exe", "oracle", "typed", "merge-dll"):
        parser.add_argument("--" + flag, required=True, type=Path)
    parser.add_argument("--baseline-exe", type=Path)
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--record-system", action="store_true")
    args = parser.parse_args()
    if not args.download and not args.corpus:
        parser.error("supply --corpus or --download")
    cases(args.oracle)
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        traces = {n: PLATFORM["acquire"](n, args.corpus or root, args.download) for n in PLATFORM["CASES"]}
        archive = root / "boot.evtx"
        event = BOOT["boot_events"](archive)["boots"][0]
        boot = ["--boot-evtx", archive, "--event-sha256", pin(archive), "--record-id", event["record"]]
        for name, path in traces.items():
            count = {"taskbar": 8, "allocator": 12, "krabs": 0}[name]
            receipt, rows = original(args.exe, args.oracle, args.typed, path, {i: INTEL for i in range(count)})
            assert len(rows) == count
            for extra in ([], boot, ["--kernel-build"], [*boot, "--kernel-build"]):
                compare_modes(args.exe, args.baseline_exe, path, extra, receipt)
            print(name, "original processor rows", count, "receipt", receipt)
        path = traces["allocator"]
        command = [*request(path), "--cpu-vendor"]
        assert not PLATFORM["run"]([args.exe, *command, "--cpu-vendor"], 2)
        bad_pin = command.copy()
        bad_pin[bad_pin.index("--sha256") + 1] = "0" * 64
        output, _, _ = get_report(args.exe, bad_pin, 1)
        assert output["source"] is None and output["source_evidence_sha256"] is None
        controlled_files(args, path, root)
        if args.record_system:
            expected = registered_ids()
            path = BOOT["kernel_trace"](root)
            receipt, _ = original(args.exe, args.oracle, args.typed, path, expected)
            assert registered_ids() == expected
            ids = set(expected.values())
            label = next(iter(ids)) if len(ids) == 1 and ids <= {AMD, INTEL} else "other_or_multiple"
            print("Same-run registry and ETL processor IDs matched", len(expected), "vendor", label, "receipt", receipt)


if __name__ == "__main__":
    main()
