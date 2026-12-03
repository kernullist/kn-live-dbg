"""Check embedded driver signatures in pinned saved-file reports against .NET SignedCms."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "test-etl-driver-metadata.py"))
read, run, pin = M["read"], M["run"], M["pin"]
SELECTED = {("taskbar", "disk.sys"): 709, ("taskbar", "partmgr.sys"): 525,
            ("allocator", "disk.sys"): 765, ("allocator", "volmgr.sys"): 605}
DUAL = "6c4cac68010fe032218efe5e9fcf46eef9f77bfaa5f3bd33f03c5ff77d5a8fac"


def oracle(path):
    result = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                             "-File", HERE / "test-pe-embedded-signature.ps1", "-LiteralPath", path],
                            capture_output=True, timeout=60, check=True)
    return json.loads(result.stdout.decode("utf-8-sig"))


def check_message(expected, actual):
    assert actual["encoded_message_sha256"] == expected["sha"]
    assert actual["signed_content_oid"] == expected["content"] == "1.3.6.1.4.1.311.2.1.4"
    assert expected["objectId"] == "1.3.6.1.4.1.311.2.1.15"
    assert (actual["image_digest_oid"], actual["signed_image_digest_hex"]) == (expected["digestOid"], expected["signed"])
    assert actual["declared_signers"] == len(expected["signers"]) == len(actual["signers"])
    for n, (signer, want) in enumerate(zip(actual["signers"], expected["signers"])):
        assert signer["signer_index"] == n and signer["cms_signature_valid"] is want["valid"], (n, signer["status"], want["valid"])
        assert (signer["cms_verification_error"] is None) is want["valid"]
        assert signer["signer_subject_common_name"] == want["commonName"] and signer["signer_certificate_sha256"] == want["cert"]
        assert signer["signer_digest_oid"] == want["digestOid"] and signer["signature_algorithm_oid"] == want["signatureOid"]
        assert signer["nested_enumeration_complete"] and signer["nested_messages_declared"] == len(want["nested"]) == len(signer["nested_signatures"])
        for child, original in zip(signer["nested_signatures"], want["nested"]):
            check_message(original, child)


def compare(command, path, code, expected_build, original=None, baseline=None):
    args = M["with_file"](command, path)
    v7 = read(args)
    if baseline:
        assert run(args, (0, 1)) == run([baseline, *args[1:]], (0, 1))
        previous = ["--check-platform", v7["source_evidence_sha256"]]
        assert run(args + previous, (0, 1)) == run([baseline, *args[1:], *previous], (0, 1))
    v8 = read([*args, "--driver-signature"], (code,))
    assert v8["schema"] == "kn.etl_platform.v8" and v7["schema"] == "kn.etl_platform.v7"
    source = dict(v8["source"])
    driver = dict(source["driver_metadata"])
    assert driver["status"] == expected_build and driver["schema"] == "kn.etl_driver_metadata.v2"
    assert driver["signer_at_load"] is None and driver["capture_time_driver_sha256"] is None
    ref = dict(driver["driver_reference"])
    evidence = ref.pop("embedded_signature")
    driver["driver_reference"], driver["schema"] = ref, "kn.etl_driver_metadata.v1"
    source["driver_metadata"], source["status"] = driver, v7["source"]["status"]
    assert source == v7["source"]
    assert v8["source_evidence_sha256"] != v7["source_evidence_sha256"]
    replay = [*args, "--driver-signature", "--check-platform"]
    assert read(replay + [v8["source_evidence_sha256"]], (code,))["verification"] == "matched"
    assert read(replay + [v7["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
    if original:
        assert evidence["schema"] == "kn.pe_embedded_signature.v1" and evidence["scope"] == "supplied_driver_file"
        assert evidence["certificate_chain_trust"] is evidence["timestamp_trust"] is evidence["catalog_membership"] is None
        assert evidence["certificate_table_offset"] == original["offset"] and evidence["certificate_table_bytes"] == original["bytes"]
        data = path.read_bytes()[original["offset"]:original["offset"] + original["bytes"]]
        assert evidence["certificate_table_sha256"] == hashlib.sha256(data).hexdigest()
        assert evidence["entries_examined"] == len(original["entries"]) == len(evidence["entries"])
        for entry, expected in zip(evidence["entries"], original["entries"]):
            assert entry["entry_offset"] == expected["offset"] and entry["declared_bytes"] == expected["length"]
            check_message(expected["message"], entry["message"])
    return evidence, v8["source_evidence_sha256"]


def original_files(exe, baseline, etls, folder, download, dual):
    commands = {}
    certificates = set()
    for (case, name), ordinal in SELECTED.items():
        cmd = M["request"](exe, etls[case]) + ["--driver-name", name, "--driver-record", str(ordinal)]
        file = M["reference"](folder, case, name, download)
        commands[case, name] = cmd, file
        original = oracle(file)
        good = M["FILES"][case, name][-1]
        status = "matched_build_and_version" if good else "reference_fields_disagree"
        ev, receipt = compare(cmd, file, 0 if good else 1, status, original, baseline)
        assert ev["status"] == "verified_embedded_signatures" and ev["messages_examined"] == ev["signers_examined"] == 1
        msg = ev["entries"][0]["message"]
        assert msg["image_digest_matches"] and msg["sip_indirect_data_verified"]
        assert msg["signed_image_digest_hex"] == msg["computed_image_digest_hex"] != pin(file)
        assert msg["signers"][0]["signed_attribute_layout_valid"] and msg["signers"][0]["signer_subject_common_name"] == "Microsoft Windows"
        certificates.add(msg["signers"][0]["signer_certificate_sha256"])
        print(case, name, status, ev["status"], "receipt", receipt, flush=True)
    assert len(certificates) == 3
    assert dual.stat().st_size == 59024 and pin(dual) == DUAL
    cmd, file = commands["taskbar", "partmgr.sys"]
    ev, receipt = compare(cmd, dual, 1, "reference_fields_disagree", oracle(dual), baseline)
    assert ev["status"] == "verified_embedded_signatures" and ev["messages_examined"] == ev["signers_examined"] == 2
    parent = ev["entries"][0]["message"]
    child, = parent["signers"][0]["nested_signatures"]
    assert [m["image_digest_oid"] for m in (parent, child)] == ["1.3.14.3.2.26", "2.16.840.1.101.3.4.2.1"]
    assert all(m["image_digest_matches"] and m["sip_indirect_data_verified"] and
               m["computed_image_digest_hex"] == m["signed_image_digest_hex"] for m in (parent, child))
    assert parent["signers"][0]["signer_certificate_sha256"] != child["signers"][0]["signer_certificate_sha256"]
    assert all(m["signers"][0]["signer_subject_common_name"] == "Microsoft Corporation" for m in (parent, child))
    print("Dia2Lib outer and nested signatures verified with distinct certificates; receipt", receipt, flush=True)
    return cmd, file


def signature_offset(data, original, signer):
    start = original["offset"]
    end = start + original["bytes"]
    size = signer["signatureBytes"]
    offset, = [at for at in range(start, end - size + 1)
               if hashlib.sha256(data[at:at + size]).hexdigest() == signer["signatureHash"]]
    return offset


def nested_control(command, dual, root):
    original = oracle(dual)
    outer, = original["entries"][0]["message"]["signers"]
    inner, = outer["nested"][0]["signers"]
    data = bytearray(dual.read_bytes())
    data[signature_offset(data, original, inner)] ^= 1
    damaged = root / "nested.pe"
    damaged.write_bytes(data)
    ev, _ = compare(command, damaged, 1, "reference_fields_disagree", oracle(damaged))
    assert ev["status"] == "unverified_embedded_signatures" and ev["signers_examined"] == 2
    parent = ev["entries"][0]["message"]
    signer, = parent["signers"]
    child, = signer["nested_signatures"]
    assert all(m["image_digest_matches"] and m["sip_indirect_data_verified"] for m in (parent, child))
    assert signer["cms_signature_valid"] is True and child["signers"][0]["cms_signature_valid"] is False
    print("A damaged nested signer yielded a partial result with a valid parent and two matching image digests.", flush=True)


def integrity_controls(command, good, root):
    original = oracle(good)
    pe = M["Pe"](good)
    message = original["entries"][0]["message"]
    signer, = message["signers"]
    start, end = original["offset"], original["offset"] + original["bytes"]
    description = "FileDescription".encode("utf-16-le")
    text = pe.data.index(description, pe.roff, pe.roff + pe.rsize)
    signature = signature_offset(pe.data, original, signer)
    recorded_digest = bytes.fromhex(message["signed"])
    signed = pe.data.index(recorded_digest, start, end)
    for label, offset, file_match, cms_valid in (("description", text, False, True),
                                                 ("signature", signature, True, False),
                                                 ("signed-content", signed, False, False)):
        data = bytearray(pe.data)
        data[offset] ^= 1
        path = root / (label + ".pe")
        path.write_bytes(data)
        independent = oracle(path)
        ev, _ = compare(command, path, 1, "matched_build_and_version", independent)
        got = ev["entries"][0]["message"]
        assert ev["status"] == "unverified_embedded_signatures" and got["image_digest_matches"] is file_match
        assert got["sip_indirect_data_verified"] is file_match and got["signers"][0]["cms_signature_valid"] is cms_valid
    print("Independent changes to description, signer signature and signed content all yielded partial reports.", flush=True)


def table_controls(command, unsigned, root):
    data = unsigned.read_bytes()
    opt = struct.unpack_from("<I", data, 60)[0] + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    assert magic in (0x10b, 0x20b)
    field = opt + (112 if magic == 0x20b else 96) + 4 * 8
    assert struct.unpack_from("<II", data, field) == (0, 0)
    ev, _ = compare(command, unsigned, 1, "reference_fields_disagree")
    assert ev["status"] == "no_embedded_certificate_table" and not ev["entries"]
    start = (len(data) + 7) & ~7
    entry = struct.pack("<IHH", 8, 0, 0)
    empty_sequence = struct.pack("<IHH", 16, 512, 2) + bytes.fromhex("3000") + bytes(6)
    for name, offset, extent, tail, expected, examined in (
        ("odd-offset", start + 1, 8, entry + b"\0", "invalid_certificate_table", 0),
        ("short-entry", start, 8, struct.pack("<IHH", 7, 0, 0), "invalid_certificate_entry", 0),
        ("overrun", start, 8, struct.pack("<IHH", 9, 0, 0), "invalid_certificate_entry", 0),
        ("placement", start, 8, entry * 2, "unqualified_certificate_table_placement", 1),
        ("two-unknown", start, 16, entry * 2, "unverified_embedded_signatures", 2),
        ("later-invalid", start, 16, entry + struct.pack("<IHH", 48, 0, 0), "invalid_certificate_entry", 1),
        ("invalid-encoding", start, 16, struct.pack("<IHH", 16, 512, 2) + bytes(8), "unverified_embedded_signatures", 1),
        ("nonzero-padding", start, 16, empty_sequence[:-1] + b"\x01", "unverified_embedded_signatures", 1),
        ("message-limit", start, 16 * 33, empty_sequence * 33, "unverified_embedded_signatures", 33),
        ("entry-limit", start, 520, entry * 65, "certificate_entry_limit", 64),
    ):
        copy = bytearray(data.ljust(start, b"\0") + tail)
        struct.pack_into("<II", copy, field, offset, extent)
        path = root / (name + ".pe")
        path.write_bytes(copy)
        ev, _ = compare(command, path, 1, "reference_fields_disagree")
        assert ev["status"] == expected and ev["entries_examined"] == examined, (name, ev["status"])
        if name == "nonzero-padding":
            assert ev["messages_examined"] == 0 and ev["entries"][0]["status"] == "invalid_message_extent"
        if name == "message-limit":
            assert ev["messages_examined"] == 32 and ev["entries"][-1]["status"] == "message_limit"
    print("Unsigned fixture and ten certificate table boundary cases passed.", flush=True)


def guards(command, good, root, etl, baseline):
    full = M["with_file"](command, good) + ["--driver-signature"]
    before = read(full, (0,))
    expected = before["source_evidence_sha256"]
    bad = full.copy()
    bad[bad.index("--driver-sha256") + 1] = "0" * 64
    result = read(bad + ["--check-platform", expected], (1,))
    assert result["source_evidence_sha256"] is None and result["source"]["driver_metadata"]["driver_reference"]["embedded_signature"] is None
    opened = root / "held.pe"
    shutil.copyfile(good, opened)
    retry = M["with_file"](command, opened) + ["--driver-signature", "--check-platform", expected]
    with opened.open("r+b"):
        assert read(retry, (1,))["verification"] == "unavailable"
    assert read(retry, (0,))["verification"] == "matched"
    for wrong in (command + ["--driver-signature"], full + ["--driver-signature"],
                  M["request"](command[0], etl) + ["--driver-signature"]):
        assert not run(wrong, (2,))
    clocks, policy, whql = (root / name for name in ("boot.evtx", "policy.evtx", "whql.evtx"))
    boot = M["BOOT"]["boot_events"](clocks)["boots"][0]
    ci = M["CI"]["policy_events"](policy, True)["rows"][0]
    state = M["WHQL"]["load_archive"](whql, True)["rows"][0]
    kernel, pdb = root / "image.bin", root / "symbols.bin"
    kernel.write_bytes(b"separate control image")
    pdb.write_bytes(b"separate control symbols")
    base = M["request"](command[0], etl)
    prefix = ["--boot-evtx", clocks, "--event-sha256", pin(clocks), "--record-id", boot["record"],
              "--kernel-build", "--kernel-image", kernel, "--image-sha256", pin(kernel), "--kernel-pdb", pdb,
              "--pdb-sha256", pin(pdb), "--cpu-vendor", *M["CI"]["selection"](policy, ci["record"]),
              *M["WHQL"]["selection"](whql, state["record"])]
    all_inputs = base + prefix + command[len(base):]
    ev, _ = compare(all_inputs, good, 1, "matched_build_and_version", baseline=baseline)
    assert ev["status"] == "verified_embedded_signatures"
    combined = M["with_file"](all_inputs, good) + ["--driver-signature"]
    digest = read(combined, (1,))["source_evidence_sha256"]
    for flag in ("--sha256", "--event-sha256", "--image-sha256", "--pdb-sha256", "--policy-sha256", "--whql-sha256", "--driver-sha256"):
        changed = combined.copy()
        changed[changed.index(flag) + 1] = "0" * 64
        denied = read(changed + ["--check-platform", digest], (1,))
        assert denied["source_evidence_sha256"] is None and denied["verification"] == "unavailable"
    M["CI"]["guard_outputs"](combined, root, (etl, clocks, kernel, pdb, policy, whql, good))
    no_row = [*command[:-1], "1"]
    ev, _ = compare(no_row, good, 1, "selected_record_not_driver")
    assert ev["status"] == "verified_embedded_signatures"
    plain = root / "plain.data"
    plain.write_bytes(b"ordinary reference input")
    p = read(M["with_file"](command, plain) + ["--driver-signature"], (1,))
    assert p["source_evidence_sha256"] and p["source"]["driver_metadata"]["driver_reference"]["embedded_signature"] is None
    print("Replay, busy-file recovery, seven-input composition and 28 output aliases passed.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("exe", "dual", "unsigned"):
        parser.add_argument("--" + arg, type=Path, required=True)
    for arg in ("baseline-exe", "references", "corpus"):
        parser.add_argument("--" + arg, type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        etls = {case: M["PLATFORM"]["acquire"](case, args.corpus or root, args.download) for case in ("taskbar", "allocator")}
        cmd, file = original_files(args.exe, args.baseline_exe, etls, args.references or root, args.download, args.dual)
        nested_control(cmd, args.dual, root)
        integrity_controls(cmd, file, root)
        table_controls(cmd, args.unsigned, root)
        guards(cmd, file, root, etls["taskbar"], args.baseline_exe)


if __name__ == "__main__":
    main()
