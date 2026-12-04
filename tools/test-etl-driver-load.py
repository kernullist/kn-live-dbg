"""Check recorded Sysmon driver loads against native Event Log properties and independent TDH time bounds."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import runpy
import shutil
import struct
import subprocess
import tempfile
from urllib.parse import quote
from urllib.request import urlopen
from xml.etree import ElementTree

HERE = Path(__file__).resolve().parent
CI = runpy.run_path(str(HERE / "test-etl-ci-policy.py"))
numbers = runpy.run_path(str(HERE / "evtx_record_fixture.py"))
pin, read, run = CI["pin"], CI["read"], CI["run"]
CORPUS = {
    "audit-a": ("Defense Evasion/DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx",
                "4333c9b99b0560aadef37b41beb23278a117da5a", "1162521cb06986ddef24bff7c044b05d63f37ea8faeaa6acd8cc2529b05c7618"),
    "audit-b": ("Discovery/discovery_UEFI_Settings_rweverything_sysmon_6.evtx",
                "d8dcea32a6b0f96265cf5cdad7456aea447a2472", "1f1903ca9c4a89b9e463c0c0de671da0862b0aa06af9145cfabd0255468b5eba"),
}
PUBLIC_RECEIPTS = {"audit-a": "53f2b8791c8ae65bcda30a074cdcfb2e6f7ad49c32925dad1bf16c2f1646c52b",
                   "audit-b": "633de41a9394cd3019733727cf7e0e732e10d4afaf370f8916ce0500eed2b382"}
MANIFEST = "https://raw.githubusercontent.com/microsoft/SysmonCommon/6678ccf265e13ea7b849f3ff479e1da5b42cb6e3/manifest.xml"
USB_MAP = "https://raw.githubusercontent.com/EricZimmerman/evtx/3a133b4e9a809c03bee2bb20e42f4419c3e953f9/evtx/Maps/Microsoft-Windows-Sysmon-Operational_Microsoft-Windows-Sysmon_6.map"
USB_FILE = "https://msdl.microsoft.com/download/symbols/usbscan.sys/57899BE213000/usbscan.sys"


def fixed_file(path, url, size, digest, download):
    if download and not path.exists():
        with urlopen(url, timeout=60) as src:
            data = src.read(size + 1)
        assert len(data) == size and hashlib.sha256(data).hexdigest() == digest
        with path.open("xb") as out:
            out.write(data)
    assert path.stat().st_size == size and pin(path) == digest
    return path


def sources(directory, download):
    manifest = fixed_file(directory / "manifest.xml", MANIFEST, 471192,
                          "ba814866289e01b72e8920fc7323cced384715fad93f27142f27e85a0dd70f45", download)
    declarations = [e for e in ElementTree.parse(manifest).iter("event") if e.get("name") == "SYSMONEVENT_DRIVER_LOAD"]
    common = ("UtcTime", "ImageLoaded", "Hashes", "Signed")
    layouts = {(int(e.get("version")), tuple(d.get("name") for d in e.findall("data"))) for e in declarations}
    assert len(declarations) == 21 and layouts == {
        (2, ("SequenceNumber", *common, "Signature")), (3, (*common, "Signature")),
        (3, (*common, "Signature", "SignatureStatus")), (3, (*common, "SignatureStatus", "Signature")),
        (3, ("RuleName", *common, "Signature", "SignatureStatus")), (4, ("RuleName", *common, "Signature", "SignatureStatus"))}
    for e in declarations:
        assert e.get("value") == "6" and all(d.get("inType") == ("win:UInt64" if d.get("name") == "SequenceNumber" else "win:UnicodeString") for d in e.findall("data"))
    print("Microsoft publisher declarations", len(declarations), "distinct driver load layouts", len(layouts), flush=True)
    yield from published_archives(directory, download)


def published_archives(directory, download):
    base = "https://raw.githubusercontent.com/sbousseaden/EVTX-ATTACK-SAMPLES/4ceed2f4706daf601c212a8f91c113dd85349a2c/"
    for name, (filename, blob, sha) in CORPUS.items():
        path = fixed_file(directory / (name + ".evtx"), base + quote(filename), 69632, sha, download)
        data = path.read_bytes()
        assert data.startswith(b"ElfFile\0") and hashlib.sha1(b"blob 69632\0" + data).hexdigest() == blob
        yield name, path


def selection(path, record):
    return ["--driver-load-evtx", path, "--driver-load-sha256", pin(path), "--driver-load-record-id", str(record)]


def native(path, export=False):
    return json.loads(subprocess.check_output(["pwsh", "-NoProfile", "-NonInteractive", "-File", HERE / "test-driver-load-oracle.ps1",
                                               "-Archive", path, *(["-Export"] if export else [])], encoding="utf-8-sig", timeout=90))


def usb_example(args, directory, other):
    example = fixed_file(args.corpus / "published-6.map", USB_MAP, 2808, "03557befe0f9c843cbbc03f30ddebabceee30e279ae57ad554df6781164a781f", args.download)
    image = fixed_file(args.corpus / "usbscan-reference.pe", USB_FILE, 46592, "d97db59c9cae2b8b33c707e8cea7a65bf88712842cc715d270f7432a99d21bb6", args.download)
    lines = example.read_text(encoding="utf-8-sig").split("# Example Event Data:", 1)[1].splitlines()
    xml = "\n".join(line[2:] for line in lines if line.startswith("# ")).encode("utf-16le")
    event = ElementTree.fromstring(xml)
    record = event.findtext("{*}System/{*}EventRecordID")
    fields = {d.get("Name"): d.text for d in event.findall("{*}EventData/{*}Data")}
    assert len(fields) == 6 and PureWindowsPath(fields["ImageLoaded"]).name == "usbscan.sys"
    assert fields["Signed"] == "true" and fields["Signature"] == "Microsoft Windows" and fields["SignatureStatus"] == "Valid"
    assert fields["Hashes"].lower() == "sha256=" + pin(image)
    data = image.read_bytes()
    pe = struct.unpack_from("<I", data, 60)[0]
    assert data[pe:pe+4] == b"PE\0\0" and struct.unpack_from("<H", data, pe+24)[0] == 0x20b
    assert struct.unpack_from("<II", data, pe+24+112+4*8) == (0, 0)  # PE certificate table
    copy = directory / "published.xml"
    copy.write_bytes(xml)
    for reference, expected in ((image, "matched"), (other, "different")):
        result = run([args.xml_reader, "--driver-load-xml", copy, record, reference]).decode().split()
        assert result == ["3", "6", hashlib.sha256(xml).hexdigest(), pin(reference), expected]
    print("Published six-field USB scanner XML matched the Microsoft PE by SHA-256. Its embedded certificate table was empty.", flush=True)


def projected(row):
    f = row["fields"]
    first = int(row["load_ticks"])
    hashes = []
    hash_status = "not_recorded"
    if f["Hashes"] not in ("", "-"):
        if "=" in f["Hashes"]:
            hashes = [dict(algorithm=k.upper(), hex=v.lower()) for k, v in (part.split("=", 1) for part in f["Hashes"].split(","))]
            hash_status = "decoded"
        else:
            bytes.fromhex(f["Hashes"])
            hashes = [dict(algorithm=None, hex=f["Hashes"].lower())]
            hash_status = "unlabelled_hash"
    return dict(provider_guid="5770385f-c22a-43e0-bf4c-06f5698ffbd9", channel="Microsoft-Windows-Sysmon/Operational",
                event_id=6, version=row["version"], time_created_filetime=row["ticks"], rendered_xml_utf16le_sha256=row["xml_hash"],
                sequence_number=f.get("SequenceNumber"), load_time_first_filetime=str(first), load_time_last_filetime=str(first + 9999),
                loaded_image_leaf=PureWindowsPath(f["ImageLoaded"]).name, hash_list_status=hash_status,
                reported_image_hashes=hashes, reported_signed_text=f["Signed"], reported_signed={"true": True, "false": False}.get(f["Signed"]),
                reported_signature=f["Signature"], reported_signature_status=f.get("SignatureStatus"))


def relation(first, last, boot, start, end):
    if last < boot or first > end:
        return "before_recorded_boot" if last < boot else "after_trace_end"
    if first < boot or last > end:
        return "straddles_recorded_boot" if first < boot else "straddles_trace_end"
    if first < start:
        return "between_boot_and_trace_start" if last < start else "straddles_trace_start"
    return "within_trace"


def controls(oracle):
    cases = {k: json.loads(v)["driver_load_audit"] for k, v in
             (s.split(" ", 1) for s in run([oracle, "--driver-load-cases"]).decode().splitlines())}
    matched = set("match at_boot at_start case private_header width32 straddles_start last_millisecond reference_match unsigned".split())
    groups = {
        "load_time_outside_or_straddles_window": "at_end straddles_boot load_before_boot",
        "outside_recorded_boot_to_trace_end": "before_boot after_end",
        "etl_time_bounds_unqualified": "end_disagrees reversed duplicate api_time",
        "recorded_computer_mismatch": "other_host short_host",
        "etl_computer_unqualified": "mixed_hosts other_logger unterminated mixed_width cpu_width",
        "etl_coverage_incomplete": "loss skipped rotation",
        "recorded_clock_order_disagrees": "header_before_load", "recorded_load_time_unavailable": "no_load_time",
        "reference_bytes_differ": "reference_differs", "reference_unavailable": "reference_unavailable",
        "recorded_sha256_unavailable": "no_flat_hash", "recorded_hash_list_unqualified": "ambiguous_hash",
        "requested_driver_name_not_matched": "other_driver", "reported_signature_unresolved": "unknown_signature",
        "record_not_found": "missing_record", "event_source_unavailable": "no_archive"}
    expected = {k: status for status, names in groups.items() for k in names.split()}
    expected.update(dict.fromkeys(matched, "matched_recorded_computer_and_times"))
    assert cases.keys() == expected.keys(), cases.keys() ^ expected.keys()
    for k, row in cases.items():
        assert row["status"] == expected[k], (k, row["status"], expected[k])
        assert row["signer_trusted_at_load"] is row["etl_loader_instance_confirmed"] is row["driver_resident_at_trace_end"] is None
    assert cases["reference_match"]["reported_sha256_matches_reference"] is True
    assert cases["reference_differs"]["reported_sha256_matches_reference"] is False
    for k in ("no_flat_hash", "reference_unavailable", "ambiguous_hash"):
        assert cases[k]["reported_sha256_matches_reference"] is None
    assert cases["unsigned"]["recorded_event"]["reported_signed"] is False
    assert cases["at_end"]["load_time_relation"] == "straddles_trace_end" and not cases["at_end"]["matched_to_trace_window"]
    assert cases["straddles_start"]["load_time_relation"] == "straddles_trace_start" and cases["straddles_start"]["matched_to_trace_window"]
    print("Driver load attribution, time precision, signing and file cases", len(cases), flush=True)


def compare(exe, oracle, etl, path, row, reference=None):
    base = CI["request"](exe, etl)
    old = read(base)
    command = base + selection(path, row["record"])
    if reference:
        command.extend(["--driver-file", reference, "--driver-sha256", pin(reference)])
    report = read(command)
    data = dict(report["source"])
    load = data.pop("driver_load_audit")
    assert report["schema"] == "kn.etl_platform.v14" and load["schema"] == "kn.etl_driver_load.v1"
    data["status"] = old["source"]["status"]
    assert data == old["source"] and load["evtx_pin_revalidated"] and load["record_read_complete"]
    assert load["event_record_id"] == row["record"] and load["evtx_sha256"] == load["expected_evtx_sha256"] == pin(path)
    assert load["recorded_event"] == projected(row)
    (ordinal, boot, start, end), hosts = CI["original_window"](oracle, etl, row["computer"])
    assert hosts and len({answer for _, answer in hosts}) == 1
    same = all(flag for _, flag in hosts)
    assert load["boot_header_record"]["record"] == ordinal
    assert load["recorded_time_bounds"] == dict(boot_filetime=str(boot), start_filetime=str(start), end_filetime=str(end))
    assert load["same_recorded_computer"] is same
    tick, first = int(row["ticks"]), int(row["load_ticks"])
    assert load["recorded_time_relation"] == relation(tick, tick, boot, start, end)
    assert load["load_time_relation"] == relation(first, first + 9999, boot, start, end)
    inside = same and boot <= first <= tick <= end and first + 9999 <= end
    assert load["matched_to_trace_window"] is inside
    assert load["signer_trusted_at_load"] is load["etl_loader_instance_confirmed"] is load["driver_resident_at_trace_end"] is None
    if reference:
        hashes = {h["algorithm"]: h["hex"] for h in load["recorded_event"]["reported_image_hashes"]}
        assert load["reference_pin_revalidated"] and load["reference_read_status"] == "read"
        assert load["supplied_reference_sha256"] == pin(reference)
        expected = hashes["SHA256"] == pin(reference) if "SHA256" in hashes else None
        assert load["reported_sha256_matches_reference"] is expected
    else:
        assert load["reference_pin_revalidated"] is load["reported_sha256_matches_reference"] is None
    receipt = report["source_evidence_sha256"]
    assert receipt and read(command + ["--check-platform", receipt])["verification"] == "matched"
    assert read(command + ["--check-platform", old["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
    return command, receipt, load


def failure_cases(command, receipt, directory, etl, archive, reference):
    base = command[:command.index("--driver-load-evtx")]
    for bad in (base + selection(archive, 0), base + selection(archive, 2**64), command[:-1], command + command[-4:]):
        run(bad, (2,))
    for flag in ("--sha256", "--driver-load-sha256", "--driver-sha256"):
        other = command.copy()
        other[other.index(flag)+1] = "0"*64
        assert read(other + ["--check-platform", receipt], (1,))["verification"] == "unavailable"
    missing = base + selection(archive, 2**64-1)
    r = read(missing, (1,))
    assert r["source"]["driver_load_audit"]["event_status"] == "record_not_found" and r["source"]["driver_load_audit"]["record_read_complete"]
    assert read(missing + ["--check-platform", r["source_evidence_sha256"]], (1,))["verification"] == "matched"
    for flag, src in (("--driver-load-evtx", archive), ("--driver-file", reference)):
        copy = directory / ("owned-" + src.name)
        shutil.copyfile(src, copy)
        other = command.copy()
        other[other.index(flag)+1] = copy
        with copy.open("r+b"):
            assert read(other + ["--check-platform", receipt], (1,))["verification"] == "unavailable"
        assert read(other + ["--check-platform", receipt])["verification"] == "matched"
    CI["guard_outputs"](command, directory, (etl, archive, reference))
    print("Three pins, twelve output aliases, unavailable sources, interrupted access and replay passed.", flush=True)


def main():
    parser = argparse.ArgumentParser()
    for key in ("exe", "oracle", "etl", "corpus", "xml-reader"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--with-kernel", action="store_true")
    args = parser.parse_args()
    args.corpus.mkdir(exist_ok=True, parents=True)
    controls(args.oracle)
    reference = Path(os.environ["SystemRoot"]) / "System32/drivers/null.sys"
    with tempfile.TemporaryDirectory() as folder:
        directory = Path(folder)
        usb_example(args, directory, reference)
        for name, archive in sources(args.corpus, args.download):
            source = native(archive)
            rows = source["rows"]
            assert len(rows) == 1
            row = rows[0]
            _, original, load = compare(args.exe, args.oracle, args.etl, archive, row)
            assert load["recorded_event"]["reported_signed"] and load["recorded_event"]["reported_signature_status"] == "Valid"
            assert load["status"] == "recorded_computer_mismatch" and original == PUBLIC_RECEIPTS[name]
            command, receipt, with_file = compare(args.exe, args.oracle, args.etl, archive, row, reference)
            assert with_file["reported_sha256_matches_reference"] is False and receipt != original
            print("Public original driver load", name, "source evidence SHA-256", original, flush=True)
            if name == "audit-a":
                assert source["other_record"]
                other = CI["request"](args.exe, args.etl) + selection(archive, source["other_record"])
                wrong = read(other, (1,))
                audit = wrong["source"]["driver_load_audit"]
                assert audit["event_status"] == "unsupported_event_template" and audit["record_read_complete"] and audit["recorded_event"] is None
                assert read(other + ["--check-platform", wrong["source_evidence_sha256"]], (1,))["verification"] == "matched"
                failure_cases(command, receipt, directory, args.etl, archive, reference)
            if name == "audit-b":
                maximum = numbers["MAX_RECORD_ID"]
                high = directory / "maximum.evtx"
                numbers["numbered_copy"](archive, high, [(int(row["record"]), maximum)])
                wide, = native(high)["rows"]
                assert wide["record"] == str(maximum) and wide["fields"] == row["fields"]
                _, wide_receipt, selected = compare(args.exe, args.oracle, args.etl, high, wide)
                assert selected["event_status"] == "read" and wide_receipt != original
                adjacent = read(CI["request"](args.exe, args.etl) + selection(high, maximum - 1), (1,))
                audit = adjacent["source"]["driver_load_audit"]
                assert audit["event_status"] == "record_not_found" and audit["record_read_complete"] and audit["recorded_event"] is None
                print("Read and replayed the maximum Sysmon record. Its adjacent number was absent.", flush=True)
        if args.with_kernel:
            archive = directory / "runner-driver-load.evtx"
            source = native(archive, export=True)
            if source["availability"] == "read":
                etl = CI["BOOT"]["kernel_trace"](directory)
                results = [compare(args.exe, args.oracle, etl, archive, row)[2] for row in source["rows"]]
                print("Runner original driver loads", len(results), "inside its WPR boot window",
                      sum(r["matched_to_trace_window"] for r in results), flush=True)
            else:
                print("Runner original Sysmon driver load source:", source["availability"], flush=True)


if __name__ == "__main__":
    main()
