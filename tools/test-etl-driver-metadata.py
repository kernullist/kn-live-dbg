"""Compare original ETL driver rows with Windows TDH, Microsoft TraceEvent and pinned PE version resources."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import shutil
import struct
import tempfile
from urllib.request import urlopen
import uuid

HERE = Path(__file__).resolve().parent
WHQL = runpy.run_path(str(HERE / "test-etl-whql.py"))
CI, BOOT = WHQL["CI"], WHQL["BOOT"]
PLATFORM = runpy.run_path(str(HERE / "test-etl-platform.py"))
read, request, run, pin = CI["read"], CI["request"], CI["run"], CI["pin"]
FILES = {
    ("taskbar", "disk.sys"): ("384FEFED1c000", 99160, "dd851b6cc039712d6565fdf1f0a3ebe3d22ee5d7e5ca9f35950cef689395e1ac", False),
    ("taskbar", "partmgr.sys"): ("89C96AD130000", 178192, "fa46720715bfc0b4eb85151071a069d0b2dbc8f581dc99ad3f876d4879d71ce3", True),
    ("allocator", "disk.sys"): ("810490F41c000", 119072, "76ec5a13ad4f6e813b7a3f8c8ee89086fa48eaed6119bd232f7bd53201986985", False),
    ("allocator", "volmgr.sys"): ("794124961b000", 119112, "73ea2a38b9fff110991112bf1a34917c7a65f81c9df8d140ecf565392692f240", True),
}
# These source-only receipts cover the original rundown-start record and the supplied public PE.
RECEIPTS = {
    ("taskbar", "disk.sys"): "198065f9a975ebea06b384cf2db5e1fa51545fb540997b581c65dd131a6477f8",
    ("taskbar", "partmgr.sys"): "1526618cd3e0430401e78ab4d41f4cd33ecf69823d732cc37d1b24e7e093556b",
    ("allocator", "disk.sys"): "9eaaa6d185f3c5275061fb115de933de670cac31b67383eb4ef8717ebd0733d3",
    ("allocator", "volmgr.sys"): "2d049d5478eb1d478fc06510e6cba9568bc0f4ffb661bc0922547a99bb6bac1f",
}


def reference(folder, case, leaf, download):
    key, size, digest, _ = FILES[case, leaf]
    path = folder / (case + "-" + leaf[:-4] + ".pe")
    if download and not path.exists():
        with urlopen("https://msdl.microsoft.com/download/symbols/" + "/".join((leaf, key, leaf)), timeout=60) as response:
            data = response.read(size + 1)
        assert len(data) == size and hashlib.sha256(data).hexdigest() == digest
        path.write_bytes(data)
    assert path.stat().st_size == size and pin(path) == digest
    return path


class Pe:
    def __init__(self, path):
        self.data = path.read_bytes()
        nt = struct.unpack_from("<I", self.data, 60)[0]
        self.machine, sections, self.stamp = struct.unpack_from("<HHI", self.data, nt + 4)
        self.opt = nt + 24
        assert self.data[nt:nt+4] == b"PE\0\0" and self.machine == 0x8664 and struct.unpack_from("<H", self.data, self.opt)[0] == 0x20b
        self.size, _, self.check = struct.unpack_from("<III", self.data, self.opt + 56)
        start = self.opt + struct.unpack_from("<H", self.data, nt + 20)[0]
        self.sections = [struct.unpack_from("<IIII", self.data, start + 40 * i + 8) for i in range(sections)]
        self.resources, self.rsize = struct.unpack_from("<II", self.data, self.opt + 112 + 2 * 8)
        self.roff = self.offset(self.resources)
        debug, size = struct.unpack_from("<II", self.data, self.opt + 112 + 6 * 8)
        entries = [struct.unpack_from("<III", self.data, self.offset(debug) + i + 12) for i in range(0, size, 28)]
        [cv] = [self.offset(rva) for kind, length, rva in entries if kind == 2 and length >= 25]
        assert self.data[cv:cv+4] == b"RSDS"
        self.guid = "{" + str(uuid.UUID(bytes_le=self.data[cv+4:cv+20])).upper() + "}"
        self.age_offset = cv + 20
        self.age = struct.unpack_from("<I", self.data, self.age_offset)[0]

    def offset(self, rva):
        [offset] = [raw + rva - base for vs, base, rs, raw in self.sections if base <= rva < base + min(rs, vs)]
        return offset


def tdh_rows(oracle, etl, name):
    loaders, versions = [], []
    for line in run([oracle, "--driver-rows", name, etl]).decode().splitlines():
        kind, ordinal, op, ver, logger, size, sha, tick, *fields = line.split()
        row = dict(record=int(ordinal), opcode=int(op), version=int(ver), logger_id=int(logger), payload_bytes=int(size), payload_sha256=sha)
        if kind == "version":
            assert not fields
            versions.append((tick, row))
        else:
            assert kind == "loader"
            pid, image_size, stamp, check, level, typ = [None if n == "-" else int(n) for n in fields]
            if not pid:
                loaders.append(dict(row=row, raw_timestamp=tick, payload_pid=pid, pointer_bytes=8, image_bytes=image_size, coff_stamp=stamp,
                                    pe_checksum=check, recorded_signature_level=level, recorded_signature_type=typ))
    return loaders, versions


def with_file(cmd, path):
    return [*cmd, "--driver-file", path, "--driver-sha256", pin(path)]


def driver(cmd, codes=(0, 1)):
    return read(cmd, codes)["source"]["driver_metadata"]


def check_case(args, etl, case, name, path):
    expected_match = FILES[case, name][-1]
    typed = json.loads(run([args.typed, etl, "--driver-metadata", name, path]))
    pe = Pe(path)
    loaders, markers = tdh_rows(args.oracle, etl, name)
    assert len(typed["loaders"]) == len(loaders) == 2 and len(typed["versions"]) == len(markers) == 1
    base = request(args.exe, etl) + ["--driver-name", name]
    listing = read(base, (0,))
    assert listing["schema"] == "kn.etl_platform.v7"
    rows = listing["source"]["driver_metadata"]
    assert rows["candidate_loader_records"] == [i["row"]["record"] for i in loaders] and rows["status"] == "listed_driver_records"
    assert rows["selected_loader"] is None and rows["merge_version"] is None and rows["driver_reference"] is None
    assert rows["schema"] == "kn.etl_driver_metadata.v1" and rows["requested_driver_name"] == name
    assert rows["unsupported_loader_rows"] == rows["omitted_loader_rows"] == rows["omitted_version_rows"] == 0
    assert read(base + ["--check-platform", listing["source_evidence_sha256"]], (0,))["verification"] == "matched"
    [v] = typed["versions"]
    (tick, marker), = markers
    assert tick == v["tick"] and marker["payload_sha256"] == v["sha"]
    positive = None
    receipts = []
    for raw, oracle in zip(loaders, typed["loaders"]):
        cmd = [*base, "--driver-record", str(raw["row"]["record"])]
        p = read(cmd, (0,) if tick == oracle["tick"] else (1,))
        d = p["source"]["driver_metadata"]
        assert d["selected_loader"] == raw and oracle["sha"] == raw["row"]["payload_sha256"] and oracle["check"] == raw["pe_checksum"]
        assert oracle["tick"] == raw["raw_timestamp"] and oracle["opcode"] == raw["row"]["opcode"]
        assert d["capture_time_driver_sha256"] is None and d["signer_at_load"] is None
        debug, version = d["merge_debug_identity"], d["merge_version"]
        assert debug["status"] == "unique_merge_records" and (debug["rsds_guid"], debug["rsds_age"]) == (oracle["rsds"]["guid"], oracle["rsds"]["age"])
        assert debug["rsds"]["payload_sha256"] == oracle["rsds"]["sha"]
        rc = (0,) if expected_match and tick == oracle["tick"] else (1,)
        supplied = with_file(cmd, path)
        comparison = read(supplied, rc)
        sr = comparison["source"]["driver_metadata"]
        f = sr["driver_reference"]
        assert f["pin_revalidated"] and f["supplied_sha256"] == f["expected_sha256"] == pin(path) and f["bytes"] == len(pe.data)
        values = f["pe_fields"]
        assert (values["machine"], values["image_bytes"], values["coff_stamp"], values["pe_checksum"]) == (pe.machine, pe.size, pe.stamp, pe.check)
        assert (values["rsds_guid"], values["rsds_age"], values["fixed_file_version"]) == (pe.guid, pe.age, typed["fixedVersion"])
        assert values["version_resource_status"] == "read" and values["languages_read"] >= 1
        match = f["compared_fields"]
        assert match["pe_checksum"] is (raw["pe_checksum"] == pe.check)
        assert match["machine"] and match["coff_stamp"] and match["image_size"]
        assert match["rsds_guid_and_age"] is ((pe.guid, pe.age) == (debug["rsds_guid"], debug["rsds_age"]))
        if tick == oracle["tick"]:
            assert version["status"] == d["status"] == "recorded_merge_version" and version["candidate_count"] == version["loader_key_count"] == 1
            assert version["recorded_binary_version"] == v["binary"] and version["first"]["row"] == marker and version["second"] is None
            assert version["first"]["header_pid"] == 0 and version["first"]["original_name_matches"]
            assert (version["first"]["image_bytes"], version["first"]["coff_stamp"]) == (v["size"], v["stamp"])
            assert match["fixed_file_version"] is (v["binary"] == typed["fixedVersion"])
            assert match["fixed_file_version"] is expected_match
            assert sr["status"] == ("matched_build_and_version" if expected_match else "reference_fields_disagree")
            assert comparison["source_evidence_sha256"] == RECEIPTS[case, name]
            positive = cmd
            print(case, name, "recorded", v["binary"], "reference", typed["fixedVersion"], sr["status"],
                  "receipt", comparison["source_evidence_sha256"], flush=True)
        else:
            assert d["status"] == "merge_version_not_observed" and not version["candidate_count"] and version["recorded_binary_version"] is None
            assert match["fixed_file_version"] is None and sr["status"] != "matched_build_and_version"
        assert read(supplied + ["--check-platform", comparison["source_evidence_sha256"]], rc)["verification"] == "matched"
        receipts.extend([p["source_evidence_sha256"], comparison["source_evidence_sha256"]])
    assert len(set(receipts)) == 4 and positive is not None
    return positive


def version_tree(pe, parts, languages):
    # Two independently named language resources, each with a canonical binary VS_VERSION_INFO root.
    data = bytearray(pe.data)
    span = 0x200
    assert pe.rsize >= span
    resource = bytearray(span)
    for parent, entries in ((0, [(16, 0x80000020)]), (0x20, [(1, 0x80000040)]),
                            (0x40, [(n, 0x70 + 16 * i) for i, n in enumerate(languages)])):
        struct.pack_into("<IIHHHH", resource, parent, 0, 0, 0, 0, 0, len(entries))
        for i, entry in enumerate(entries):
            struct.pack_into("<II", resource, parent + 16 + 8 * i, *entry)
    for i, (a, b, c, d) in enumerate(parts):
        start = 0xb0 + 0x70 * i
        struct.pack_into("<IIII", resource, 0x70 + 16 * i, pe.resources + start, 92, 0, 0)
        struct.pack_into("<HHH", resource, start, 92, 52, 0)
        resource[start+6:start+38] = "VS_VERSION_INFO\0".encode("utf-16-le")
        struct.pack_into("<IIII", resource, start + 40, 0xfeef04bd, 0x10000, (a << 16) | b, (c << 16) | d)
    data[pe.roff:pe.roff + span] = resource
    return data


def controls(cmd, good, root):
    pe = Pe(good)
    original = read(with_file(cmd, good), (0,))
    v = original["source"]["driver_metadata"]["driver_reference"]["pe_fields"]["fixed_file_version"]
    base_version = tuple(map(int, v.split(".")))
    other = (*base_version[:3], base_version[3] ^ 1)

    def check(name, data, expected, rc=1):
        f = root / (name + ".pe")
        f.write_bytes(data)
        request = with_file(cmd, f)
        p = read(request, (rc,))
        d = p["source"]["driver_metadata"]
        assert d["status"] == expected and p["source_evidence_sha256"] != original["source_evidence_sha256"], (name, d["status"])
        assert read(request + ["--check-platform", p["source_evidence_sha256"]], (rc,))["verification"] == "matched"
        return d["driver_reference"]

    b = bytearray(pe.data)
    struct.pack_into("<I", b, pe.opt + 64, pe.check ^ 1)
    assert check("checksum", b, "reference_fields_disagree")["compared_fields"] == dict(
        machine=True, image_size=True, coff_stamp=True, pe_checksum=False, rsds_guid_and_age=True, fixed_file_version=True)
    b = bytearray(pe.data)
    struct.pack_into("<I", b, pe.age_offset, pe.age + 1)
    assert check("debug-age", b, "reference_fields_disagree")["compared_fields"]["rsds_guid_and_age"] is False
    agreed = version_tree(pe, [base_version, base_version], [0x409, 0x411])
    f = check("two-languages", agreed, "matched_build_and_version", 0)["pe_fields"]
    assert f["languages_read"] == 2 and f["fixed_file_version"] == v
    f = check("version-only", version_tree(pe, [other, other], [0x409, 0x411]), "reference_fields_disagree")["compared_fields"]
    assert f["fixed_file_version"] is False and all(value for key, value in f.items() if key != "fixed_file_version")
    f = check("language-conflict", version_tree(pe, [base_version, other], [0x409, 0x411]), "reference_unqualified")["pe_fields"]
    assert f["version_resource_status"] == "conflicting_fixed_versions" and f["fixed_file_version"] is None and f["conflicting_language"] == 0x411
    f = check("repeated-language", version_tree(pe, [base_version, base_version], [0x409, 0x409]), "reference_unqualified")["pe_fields"]
    assert f["version_resource_status"] == "invalid_resource_directory"
    padded = bytearray(agreed)
    struct.pack_into("<I", padded, pe.roff + 0x70 + 4, 108)
    assert check("padded-root", padded, "matched_build_and_version", 0)["pe_fields"]["fixed_file_version"] == v
    padded[pe.roff + 0xb0 + 98] = 1
    assert check("nonzero-trailer", padded, "reference_unqualified")["pe_fields"]["version_resource_status"] == "invalid_fixed_file_version"
    for name, offset, value, failure in (
        ("bad-value", pe.roff + 0xb0 + 40, 0, "invalid_fixed_file_version"),
        ("misclassified-id", pe.roff + 12, 1, "invalid_resource_directory"),
        ("invalid-leaf", pe.roff + 0x70, 0xffffffff, "invalid_resource_directory"),
        ("cycle", pe.roff + 20, 0x80000000, "ambiguous_resource_directory"),
        ("excessive", pe.opt + 112 + 2 * 8 + 4, 0x2000000, "resource_directory_limit"),
    ):
        b = bytearray(agreed)
        struct.pack_into("<I", b, offset, value)
        got = check(name, b, "reference_unqualified")["pe_fields"]["version_resource_status"]
        assert got == failure, (name, got)
    f = check("wrong-format", b"ordinary input", "reference_unqualified")
    assert f["status"] == "invalid_pe" and f["pe_fields"] is None
    bad = with_file(cmd, good)
    bad[-1] = "0" * 64
    p = read(bad + ["--check-platform", original["source_evidence_sha256"]], (1,))
    assert p["source_evidence_sha256"] is None and p["verification"] == "unavailable"
    busy = root / "writer.pe"
    shutil.copyfile(good, busy)
    same = with_file(cmd, busy) + ["--check-platform", original["source_evidence_sha256"]]
    with busy.open("r+b"):
        assert read(same, (1,))["verification"] == "unavailable"
    assert read(same, (0,))["verification"] == "matched"


def past_and_guards(args, root, etl, ref, selected):
    base = request(args.exe, etl)
    whqlfile, policyfile, bootfile = (root / f for f in ("signing.evtx", "policy.evtx", "boot.evtx"))
    whql_record = WHQL["load_archive"](whqlfile, True)["rows"][0]["record"]
    policy_record = CI["policy_events"](policyfile, True)["rows"][0]["record"]
    boot_record = BOOT["boot_events"](bootfile)["boots"][0]["record"]
    boot = ["--boot-evtx", bootfile, "--event-sha256", pin(bootfile), "--record-id", boot_record]
    policy = CI["selection"](policyfile, policy_record)
    whql = WHQL["selection"](whqlfile, whql_record)
    image, pdb = root / "kernel.pe", root / "kernel.pdb"
    image.write_bytes(b"independent kernel image control")
    pdb.write_bytes(b"independent symbol control")
    kernel = ["--kernel-build", "--kernel-image", image, "--image-sha256", pin(image),
              "--kernel-pdb", pdb, "--pdb-sha256", pin(pdb)]
    suffix = with_file(selected[len(base):], ref)
    combined = [*boot, *kernel, "--cpu-vendor", *policy, *whql]
    for prefix in ([], boot, kernel, ["--cpu-vendor"], policy, whql, combined):
        old = run(base + prefix, (0, 1))
        prior = json.loads(old)["probe"]["platform"]
        replay = ["--check-platform", prior["source_evidence_sha256"]]
        if args.baseline_exe:
            prior_command = [args.baseline_exe, *base[1:], *prefix]
            assert old == run(prior_command, (0, 1))
            assert run(base + prefix + replay, (0, 1)) == run(prior_command + replay, (0, 1))
        together = read(base + prefix + suffix + replay, (1,))
        assert together["verification"] == "mismatch" and together["source"]["driver_metadata"]["status"] == "matched_build_and_version"
        source = dict(together["source"])
        source.pop("driver_metadata")
        fields = source["not_probed"]
        i = fields.index("capture_time_driver_bytes")
        assert fields[i + 1] == "driver_signer_trust"
        fields[i:i + 2] = ["driver_identity"]
        assert source == prior["source"]
    full = base + combined + suffix
    receipt = read(full, (1,))["source_evidence_sha256"]
    replay = ["--check-platform", receipt]
    assert read(full + replay, (1,))["verification"] == "matched"
    CI["guard_outputs"](full, root, (etl, bootfile, image, pdb, policyfile, whqlfile, ref))
    for flag in ("--sha256", "--event-sha256", "--image-sha256", "--pdb-sha256",
                 "--policy-sha256", "--whql-sha256", "--driver-sha256"):
        bad = full.copy()
        bad[bad.index(flag) + 1] = "0" * 64
        assert read(bad + replay, (1,))["verification"] == "unavailable"
    for tail in (["..\\disk.sys"], [".sys"], ["a*.sys"], ["disk.sys", "--driver-file", ref],
                 ["disk.sys", "--driver-record", "0"], ["disk.sys", "--driver-record", "4294967296"],
                 ["disk.sys", "--driver-record", "-1"], ["disk.sys", "--whql-evtx", whqlfile]):
        assert not run(base + ["--driver-name", *tail], (2,))
    selection = base + ["--driver-name", "disk.sys", "--driver-record"]
    assert driver(selection + ["1"], (1,))["status"] == "selected_record_not_driver"
    assert driver(selection + [selected[-1]], (1,))["status"] == "selected_record_not_driver"
    assert driver(selection + ["4294967295"], (1,))["status"] == "record_not_seen"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "oracle", "typed"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("corpus", "references", "baseline-exe"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    widths = run([args.oracle, "--driver-cpu-widths"]).decode().splitlines()
    assert widths == [f"{vendor} {name} {valid}" for vendor in (0, 1) for name, valid in
                      (("amd", 1), ("width32", 1), ("cpu_width", 0), ("cpu_duplicate_width", 0))]
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        cases = {case: PLATFORM["acquire"](case, args.corpus or root, args.download) for case in PLATFORM["CASES"]}
        proofs = {}
        for case, name in FILES:
            ref = reference(args.references or root, case, name, args.download)
            cmd = check_case(args, cases[case], case, name, ref)
            proofs[case, name] = cmd, ref
        empty = driver(request(args.exe, cases["krabs"]) + ["--driver-name", "disk.sys"], (1,))
        assert empty["status"] == "etl_coverage_unqualified" and not empty["candidate_loader_records"]
        absent = driver(request(args.exe, cases["taskbar"]) + ["--driver-name", "absent-test-driver.sys"], (1,))
        assert absent["status"] == "driver_not_observed" and not absent["candidate_loader_records"]
        cmd, ref = proofs["taskbar", "partmgr.sys"]
        mixed = [*cmd[:-3], "PARTMGR.SYS", *cmd[-2:]]
        assert driver(with_file(mixed, ref), (0,))["status"] == "matched_build_and_version"
        controls(cmd, ref, root)
        past_and_guards(args, root, cases["taskbar"], ref, cmd)
        print("Four original driver comparisons, missing rows, PE resource controls, seven input pins and 28 output aliases passed.", flush=True)


if __name__ == "__main__":
    main()
