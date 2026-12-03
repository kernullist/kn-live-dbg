"""Verify supplied driver/catalog pairs against signed CTL entries and Windows file hashes."""
import argparse
import ctypes
from ctypes import wintypes
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
M = runpy.run_path(str(HERE / "test-etl-driver-metadata.py"))
pin, read, run = M["pin"], M["read"], M["run"]
PACKAGE = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
PLATFORMS = ("amd64", "x86", "arm64", "arm")
PE_OID = "1.3.6.1.4.1.311.2.1.15"


def package_files(path, download, root):
    if path:
        archive = path.read_bytes()
    elif download:
        with urlopen("https://www.wintun.net/builds/wintun-0.14.1.zip", timeout=60) as response:
            archive = response.read(4 << 20)
            assert not response.read(1)
    else:
        raise ValueError("Supply the pinned Wintun 0.14.1 archive or use --download")
    assert sha256(archive).hexdigest() == PACKAGE
    kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
    handle = wintypes.HANDLE
    def declare(name, args, result):
        call = getattr(kernel, name)
        call.argtypes, call.restype = args, result
        return call
    as_data = declare("LoadLibraryExW", [wintypes.LPCWSTR, handle, wintypes.DWORD], handle)
    find = declare("FindResourceW", [handle, wintypes.LPCWSTR, ctypes.c_void_p], handle)
    open_resource = declare("LoadResource", [handle, handle], handle)
    size_resource = declare("SizeofResource", [handle, handle], wintypes.DWORD)
    lock = declare("LockResource", [handle], ctypes.c_void_p)
    release = declare("FreeLibrary", [handle], wintypes.BOOL)
    pairs = {}
    with ZipFile(io.BytesIO(archive)) as source:
        for cpu in PLATFORMS:
            folder = root / cpu
            folder.mkdir()
            wrapper = folder / "resources.bin"
            data = source.read(f"wintun/bin/{cpu}/wintun.dll")
            wrapper.write_bytes(data)
            module = as_data(str(wrapper), None, 0x40)  # LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE
            assert module, ctypes.get_last_error()
            try:
                for name in ("wintun.sys", "wintun.cat"):
                    item = find(module, name.upper(), 10)  # RT_RCDATA
                    assert item
                    length = size_resource(module, item)
                    pointer = lock(open_resource(module, item))
                    assert pointer and 0 < length <= len(data)
                    (folder / name).write_bytes(ctypes.string_at(pointer, length))
            finally:
                assert release(module)
            pairs[cpu] = folder / "wintun.sys", folder / "wintun.cat"
    return pairs


def oracle(image, catalog=None, all_rows=False):
    command = ["pwsh", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
               HERE / "test-pe-catalog.ps1", "-Image", image]
    if catalog:
        command += ["-Catalog", catalog]
    if all_rows:
        command.append("-AllRows")
    return json.loads(subprocess.check_output(command, timeout=120).decode("utf-8-sig"))


def catalog_request(base, image, catalog, embedded=False):
    command = M["with_file"](base, image)
    if embedded:
        command.append("--driver-signature")
    return command + ["--driver-catalog", catalog, "--catalog-sha256", pin(catalog)]


def compare(base, image, catalog, expected, embedded=False, baseline=None):
    command = catalog_request(base, image, catalog, embedded)
    prior = command[:-4]
    old = read(prior)
    if baseline:
        assert run(prior, (0, 1)) == run([baseline, *prior[1:]], (0, 1))
    result = read(command)
    assert result["schema"] == "kn.etl_platform.v9"
    source = dict(result["source"])
    driver = dict(source["driver_metadata"])
    assert driver["schema"] == "kn.etl_driver_metadata.v3"
    ref = dict(driver["driver_reference"])
    cat = ref.pop("catalog_reference")
    assert cat["expected_sha256"] == cat["supplied_sha256"] == pin(catalog) and cat["pin_revalidated"]
    assert cat["status"] == "read" and cat["bytes"] == catalog.stat().st_size
    receipt = result["source_evidence_sha256"]
    assert receipt and receipt != old["source_evidence_sha256"] and driver["signer_at_load"] is None
    member = cat["membership"]
    assert member["status"] == expected, (image.name, catalog.name, member["status"], member["first_unresolved_member"])
    assert member["schema"] == "kn.pe_catalog_membership.v1" and member["scope"] == "supplied_driver_and_catalog"
    assert member["certificate_chain_trust"] is member["timestamp_trust"] is None
    driver["driver_reference"], driver["schema"] = ref, old["source"]["driver_metadata"]["schema"]
    source["driver_metadata"], source["status"] = driver, old["source"]["status"]
    assert source == old["source"]
    code = 0 if result["source"]["status"] == "available" else 1
    assert read(command + ["--check-platform", receipt], (code,))["verification"] == "matched"
    assert read(command + ["--check-platform", old["source_evidence_sha256"]], (1,))["verification"] == "mismatch"
    return result, member


def check_rows(member, signed, image):
    assert member["catalog_member_algorithm"] == signed["format"]
    assert member["members_examined"] == member["declared_members"] == signed["count"]
    message = member["catalog_signature"]
    assert message["catalog_message_sha256"] == signed["catalogSha"] and message["signed_ctl_sha256"] == signed["ctlSha"] and message["same_signed_ctl"]
    assert message["declared_signers"] == len(signed["signers"]) == len(message["signers"])
    for actual, signer in zip(message["signers"], signed["signers"]):
        assert actual["signer_certificate_sha256"] == signer["cert"] and actual["signer_digest_oid"] == signer["hashOid"]
        assert actual["cms_signature_valid"] is signer["valid"]
    digests = {image["sha1"], image["sha256"]}
    rows = [row for row in signed["rows"] if row["tag"] in digests or
            row["indirect"] and row["indirect"]["object"] == PE_OID and row["indirect"]["hex"] in digests]
    assert member["candidate_member_rows"] == len(rows) == len(member["member_witnesses"])
    assert not member["unresolved_member_rows"] and not member["conflicting_member_rows"]
    for actual, row in zip(member["member_witnesses"], rows):
        assert actual["ordinal"] == row["ordinal"] and actual["subject_identifier_sha256"] == row["id"]
        assert actual["member_info_sha256"] == row["info"] and actual["member_cert_version"] == 512
        assert actual["member_subject_guid"].lower() == "{c689aab8-8e78-11d0-8c47-00c04fc295ee}"
        assert actual["identifier_digest_hex"] == actual["pe_sip_image_digest_hex"] == actual["catalog_api_image_digest_hex"] == row["tag"]
        assert actual["identifier_matches_image"]
        if row["indirect"]:
            ind = row["indirect"]
            assert actual["status"] == "verified_member_indirect_data" and actual["member_indirect_sha256"] == ind["sha"]
            assert actual["indirect_object_oid"] == ind["object"] and actual["image_digest_oid"] == ind["algorithm"]
            assert actual["signed_image_digest_hex"] == actual["computed_image_digest_hex"] == ind["hex"]
            assert actual["image_digest_matches"] and actual["sip_indirect_data_verified"]
        else:
            assert actual["status"] == "verified_member_identifier" and actual["member_indirect_sha256"] is None
            assert actual["sip_indirect_data_verified"] is None
    assert member["verified_member_rows"] == len(rows)


def public_cases(base, pairs, baseline):
    facts = {cpu: oracle(image, catalog, True) for cpu, (image, catalog) in pairs.items()}
    for cpu, (image, catalog) in pairs.items():
        result, member = compare(base, image, catalog, "verified_catalog_member", baseline=baseline)
        assert member["catalog_membership"] is True
        check_rows(member, facts[cpu], facts[cpu])
        assert member["verified_member_rows"] == (2 if cpu.startswith("arm") else 1)
        assert result["source"]["driver_metadata"]["status"] == "reference_fields_disagree"
        print(cpu, member["verified_member_rows"], "verified catalog rows receipt", result["source_evidence_sha256"], flush=True)
        _, both = compare(base, image, catalog, "verified_catalog_member", embedded=True, baseline=baseline)
        assert both == member
        for other in PLATFORMS:
            if other == cpu:
                continue
            _, missing = compare(base, image, pairs[other][1], "no_matching_catalog_member")
            assert missing["catalog_membership"] is False
            check_rows(missing, facts[other], facts[cpu])
    print("Twelve cross-architecture catalog comparisons had no matching member.", flush=True)
    return facts


def damage_controls(base, root, pairs, facts):
    image, catalog = pairs["arm64"]
    signed = facts["arm64"]
    data = bytearray(catalog.read_bytes())
    signer, = signed["signers"]
    n = signer["signatureBytes"]
    at, = [i for i in range(len(data) - n + 1) if sha256(data[i:i+n]).hexdigest() == signer["signatureHash"]]
    data[at] ^= 1
    damaged = root / "damaged.cat"
    damaged.write_bytes(data)
    _, member = compare(base, image, damaged, "catalog_signatures_unverified")
    assert member["catalog_membership"] is None
    other = oracle(image, damaged, True)
    assert not other["signers"][0]["valid"] and other["ctlSha"] == signed["ctlSha"]
    check_rows(member, other, signed)
    # Corrupt only the digest inside the signed CTL entry. Its identifier and the other SHA-1 witness still match.
    all_bytes = catalog.read_bytes()
    row, = [r for r in signed["rows"] if r["indirect"] and r["indirect"]["hex"] == signed["sha256"]]
    ind = row["indirect"]
    width = ind["bytes"]
    start, = [i for i in range(len(all_bytes) - width + 1) if sha256(all_bytes[i:i+width]).hexdigest() == ind["sha"]]
    offset = all_bytes.index(bytes.fromhex(ind["hex"]), start, start + width)
    bad_content = bytearray(all_bytes)
    bad_content[offset] ^= 1
    changed = root / "changed-ctl.cat"
    changed.write_bytes(bad_content)
    _, conflict = compare(base, image, changed, "catalog_signatures_unverified")
    assert conflict["catalog_membership"] is None and conflict["conflicting_member_rows"] == 1 and conflict["verified_member_rows"] == 1
    witness, = [r for r in conflict["member_witnesses"] if r["ordinal"] == row["ordinal"]]
    assert witness["identifier_matches_image"] and witness["image_digest_matches"] is False
    assert not oracle(image, changed)["signers"][0]["valid"]
    for name, body, status in (("trailing", catalog.read_bytes() + bytes(1), "invalid_catalog_encoding"),
                               ("empty-der", bytes.fromhex("3000"), "invalid_signed_ctl"),
                               ("wrong-file", image.read_bytes(), "invalid_catalog_encoding"),
                               ("over-limit", bytes((16 << 20) + 1), "catalog_size_limit")):
        path = root / (name + ".cat")
        path.write_bytes(body)
        _, partial = compare(base, image, path, status)
        assert partial["catalog_membership"] is None and partial["catalog_signature"] is None
    print("Damaged signatures and conflicting signed digests withheld membership; four catalog format and size controls passed.", flush=True)


def host_files(base):
    pairs = []
    for leaf in ("null.sys", "npsvctrig.sys", "beep.sys"):
        image = Path(os.environ["SystemRoot"]) / "System32/drivers" / leaf
        if not image.is_file():
            continue
        signed = oracle(image)
        catalog = Path(signed["catalog"])
        result, member = compare(base, image, catalog, "verified_catalog_member", embedded=True)
        check_rows(member, signed, signed)
        pe = image.read_bytes()
        opt = struct.unpack_from("<I", pe, 60)[0] + 24
        directories = opt + (112 if struct.unpack_from("<H", pe, opt)[0] == 0x20b else 96)
        embedded = result["source"]["driver_metadata"]["driver_reference"]["embedded_signature"]
        absent = struct.unpack_from("<II", pe, directories + 32) == (0, 0)
        if absent:
            assert embedded["status"] == "no_embedded_certificate_table"
        print("inbox", leaf, "catalog-only" if absent else "with certificate table", member["verified_member_rows"], "verified rows", flush=True)
        pairs.append((leaf, image, catalog, absent))
    assert any(p[3] for p in pairs)
    return pairs


def captured_driver(exe, rows_exe, root, inbox):
    etl = M["BOOT"]["kernel_trace"](root, "DriverPlatform")
    failures = []
    candidates = [(leaf, image, catalog) for leaf, image, catalog, _ in inbox]
    for leaf in ("partmgr.sys", "disk.sys", "volmgr.sys"):
        image = Path(os.environ["SystemRoot"]) / "System32/drivers" / leaf
        if image.is_file():
            candidates.append((leaf, image, None))
    for leaf, image, catalog in candidates:
        base = M["request"](exe, etl) + ["--driver-name", leaf]
        native = subprocess.check_output([rows_exe, "--driver-rows", leaf, etl], timeout=120).decode().splitlines()
        original = {int(row.split()[1]) for row in native if row.startswith("loader ")}
        listing = read(base)["source"]["driver_metadata"]
        for ordinal in listing["candidate_loader_records"]:
            assert ordinal in original
            selected = base + ["--driver-record", str(ordinal)]
            old = read(M["with_file"](selected, image))
            driver = old["source"]["driver_metadata"]
            if driver["status"] != "matched_build_and_version":
                failures.append((leaf, ordinal, driver["status"]))
                continue
            if catalog is None:
                catalog = Path(oracle(image)["catalog"])
            result, member = compare(selected, image, catalog, "verified_catalog_member")
            assert member["catalog_membership"] and all(driver["driver_reference"]["compared_fields"].values())
            assert result["source"]["status"] == old["source"]["status"]
            print("Same-host loader", leaf, "ordinal", ordinal, "matched six fields and the supplied catalog;",
                  "platform", result["source"]["status"], flush=True)
            return
        if not listing["candidate_loader_records"]:
            failures.append((leaf, listing["status"]))
    raise AssertionError(("No matching recorded driver in the owned kernel trace", failures))


def guards(base, root, image, catalog):
    command = catalog_request(base, image, catalog, True)
    digest = read(command)["source_evidence_sha256"]
    for flag in ("--sha256", "--driver-sha256", "--catalog-sha256"):
        bad = command.copy()
        bad[bad.index(flag) + 1] = "0" * 64
        result = read(bad + ["--check-platform", digest], (1,))
        assert result["verification"] == "unavailable" and result["source_evidence_sha256"] is None
        if flag != "--sha256":
            assert result["source"]["driver_metadata"]["driver_reference"]["catalog_reference"]["membership"] is None
    copy = root / "writer.cat"
    shutil.copyfile(catalog, copy)
    retry = catalog_request(base, image, copy, True) + ["--check-platform", digest]
    with copy.open("r+b"):
        assert read(retry, (1,))["verification"] == "unavailable"
    assert read(retry, (1,))["verification"] == "matched"
    for args in (base + command[-4:], command[:-1], command + command[-4:], command + ["--driver-signature"]):
        assert not run(args, (2,))
    clocks, policy, whql = (root / n for n in ("boot.evtx", "policy.evtx", "whql.evtx"))
    boot = M["BOOT"]["boot_events"](clocks)["boots"][0]
    ci = M["CI"]["policy_events"](policy, True)["rows"][0]
    state = M["WHQL"]["load_archive"](whql, True)["rows"][0]
    kernel, pdb = root / "image.bin", root / "symbols.bin"
    kernel.write_bytes(b"test kernel image")
    pdb.write_bytes(b"test symbols")
    idx = base.index("--driver-name")
    prefix = ["--boot-evtx", clocks, "--event-sha256", pin(clocks), "--record-id", boot["record"],
              "--kernel-build", "--kernel-image", kernel, "--image-sha256", pin(kernel), "--kernel-pdb", pdb, "--pdb-sha256", pin(pdb),
              "--cpu-vendor", *M["CI"]["selection"](policy, ci["record"]), *M["WHQL"]["selection"](whql, state["record"])]
    all_args = catalog_request(base[:idx] + prefix + base[idx:], image, catalog, True)
    full = read(all_args, (1,))
    for flag in ("--sha256", "--event-sha256", "--image-sha256", "--pdb-sha256", "--policy-sha256",
                 "--whql-sha256", "--driver-sha256", "--catalog-sha256"):
        bad = all_args.copy()
        bad[bad.index(flag) + 1] = "0" * 64
        denied = read(bad + ["--check-platform", full["source_evidence_sha256"]], (1,))
        assert denied["source_evidence_sha256"] is None and denied["verification"] == "unavailable"
    etl = base[base.index("--probe-etl") + 1]
    M["CI"]["guard_outputs"](all_args, root, (etl, clocks, kernel, pdb, policy, whql, image, catalog))
    print("Eight independent input pins, 32 hard-link output aliases and catalog writer recovery passed.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    for name in ("baseline-exe", "corpus", "package"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--inbox", action="store_true")
    parser.add_argument("--capture-with-rows", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        etl = M["PLATFORM"]["acquire"]("taskbar", args.corpus or root, args.download)
        base = M["request"](args.exe, etl) + ["--driver-name", "partmgr.sys", "--driver-record", "525"]
        pairs = package_files(args.package, args.download, root)
        facts = public_cases(base, pairs, args.baseline_exe)
        damage_controls(base, root, pairs, facts)
        guards(base, root, *pairs["arm64"])
        if args.inbox or args.capture_with_rows:
            inbox = host_files(base)
            if args.capture_with_rows:
                captured_driver(args.exe, args.capture_with_rows, root, inbox)


if __name__ == "__main__":
    main()
