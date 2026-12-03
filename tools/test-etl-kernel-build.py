"""Compare saved kernel loader and merge rows with TraceEvent and pinned Microsoft PE/PDB files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
from urllib.request import urlopen


PLATFORM = runpy.run_path(str(Path(__file__).with_name("test-etl-platform.py")))
FILES = {
    "taskbar": (("35707659ab5000", 9926672, "3e4bb89d4dcf19cf6bb5c19e8dda22fc186c7c2b71cb2de1b4bcde587bbb3799"),
                ("11BC9A513F1140CA359ECDF50F0122C11", 7719936, "fd6a3d1c4f109954db44f7d528ff6521c4028ce8cad97b6471bdecafb48efacc")),
    "allocator": (("50C56FA51047000", 11740504, "b8b5725dfc472528f9c003328d2320da03ad7f0eb409d53a8bcec1ceca969aa8"),
                  ("DCC3FFCBE9C59B5668C1DE2BD6CBC6DF1", 12455936, "b7169852cf38515e472e82fc1cc2f2a42d965d8d3d5710ca0df2015579fdf9f0")),
}
RECORDS = {"taskbar": [(299, 295, 296), (849195, 849191, 849192)],
           "allocator": [(367, 363, 364), (130062, 130058, 130059)]}


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(folder, name, leaf, spec, download):
    key, size, expected = spec
    path = folder / name / leaf
    if download and not path.exists():
        with urlopen("https://msdl.microsoft.com/download/symbols/" + "/".join((leaf, key, leaf)), timeout=90) as response:
            data = response.read(size + 1)
        assert len(data) == size and hashlib.sha256(data).hexdigest() == expected
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(data)
    assert path.stat().st_size == size and pin(path) == expected
    return path


def args_for(trace, image=None, pdb=None):
    cmd = ["--capabilities", "--probe-etl", trace, "--sha256", pin(trace), "--platform", "--kernel-build"]
    if image:
        cmd += ["--kernel-image", image, "--image-sha256", pin(image)]
    if pdb:
        cmd += ["--kernel-pdb", pdb, "--pdb-sha256", pin(pdb)]
    return cmd


def report(exe, cmd, code):
    raw = PLATFORM["run"]([exe, *cmd], code)
    p = json.loads(raw)["probe"]["platform"]
    assert p["schema"] == "kn.etl_platform.v3"
    assert p["source"]["kernel_build"]["schema"] == "kn.etl_kernel_build.v1"
    if p["source_evidence_sha256"]:
        assert hashlib.sha256(json.dumps(p["source"], separators=(",", ":")).encode()).hexdigest() == p["source_evidence_sha256"]
    return p


def compare_originals(exe, oracle, name, trace, image, pdb):
    typed = json.loads(PLATFORM["run"]([oracle, trace, "--kernel-build-rows", pdb], 0))
    cmd = args_for(trace, image, pdb)
    p = report(exe, cmd, 0)
    k = p["source"]["kernel_build"]
    assert k["status"] == "matched_supplied_references" and k["kernel_loader_records"] == len(typed["rows"]) == 2
    assert k["same_name_other_pid_records"] == typed["otherPid"] == (2 if name == "allocator" else 0)
    assert k["first_issue"] is None and k["capture_time_image_sha256"] is None and k["capture_time_pdb_sha256"] is None
    for field, source, ids in zip(("first", "last"), typed["rows"], RECORDS[name]):
        point = k[field]
        assert point["merge_relation"] == "unique_merge_records" and point["image_name"] == "ntoskrnl.exe"
        assert typed["systemRoot"] and point["directory_basis"] == "recorded_volume_mapping"
        for key, ordinal, digest in (("system_directory_record", 5, typed["systemHash"]),
                                     ("volume_mapping_record", 9 if name == "taskbar" else 10, typed["volumeHash"])):
            assert point[key]["record"] == ordinal and point[key]["payload_sha256"] == digest
        assert source["infos"] == source["rsds"] == 1 and point["loader"]["opcode"] == source["opcode"]
        for key, digest, ordinal in zip(("loader", "image_id", "native_rsds"),
                                        (source["loader"], source["infoHash"], source["idHash"]), ids):
            assert point[key]["record"] == ordinal and point[key]["payload_sha256"] == digest
        assert k["recorded_identity"] == {"guid": source["guid"], "age": source["age"], "image_bytes": source["bytes"],
                                           "coff_stamp": source["stamp"], "checksum": source["checksum"]}
    pe, symbols = k["image_reference"], k["pdb_reference"]
    for ref, path in ((pe, image), (symbols, pdb)):
        assert ref["status"] == "read" and ref["comparison"] == "matched_recorded_fields" and ref["pin_revalidated"]
        assert ref["expected_sha256"] == ref["supplied_sha256"] == pin(path) and ref["bytes"] == path.stat().st_size
    pi, si = pe["identity"], symbols["identity"]
    assert pi["rsds_guid"] == si["info_guid"] == k["recorded_identity"]["guid"]
    assert pi["rsds_age"] == si["dbi_age"] == 1 and si["info_age"] == (2 if name == "taskbar" else 5)
    assert typed["symbolFile"] == {"guid": si["info_guid"], "age": si["dbi_age"]}
    assert si["machine"] == pi["machine"] == 0x8664
    receipt = p["source_evidence_sha256"]
    replay = report(exe, [*cmd, "--check-platform", receipt], 0)
    assert replay["verification"] == "matched" and replay["source"] == p["source"]
    for i, s in ((None, None), (image, None), (None, pdb)):
        selection = report(exe, args_for(trace, i, s), 0)
        row = selection["source"]["kernel_build"]
        assert row["recorded_identity"] == k["recorded_identity"] and row["image_reference"] == (pe if i else None)
        assert row["pdb_reference"] == (symbols if s else None) and selection["source_evidence_sha256"] != receipt
    print(name, "original kernel records", len(typed["rows"]), "other PID", typed["otherPid"],
          "PE and DBI age", si["dbi_age"], "PDB Info age", si["info_age"], "receipt", receipt)
    return receipt


def pdb_controls(exe, trace, pdb, root):
    clean = pdb.read_bytes()
    block, active, count, length, _, index = struct.unpack_from("<6I", clean, 32)
    pages = struct.unpack_from("<" + "I" * ((length + block - 1) // block), clean, index * block)
    directory = b"".join(clean[i * block:(i + 1) * block] for i in pages)[:length]
    sizes = struct.unpack_from("<" + "I" * struct.unpack_from("<I", directory)[0], directory, 4)
    first = (len(sizes) + 1) * 4
    offsets = []
    for size in sizes[:4]:
        offsets.append(first)
        first += 0 if size == 0xffffffff else 4 * ((size + block - 1) // block)
    info, dbi = (struct.unpack_from("<I", directory, offsets[i])[0] for i in (1, 3))
    dbi_entry = pages[offsets[3] // block] * block + offsets[3] % block
    changes = (
        ("invalid_msf_directory", 52, struct.pack("<I", count)),
        ("invalid_msf_directory", dbi_entry, struct.pack("<I", info)),
        ("invalid_msf_directory", (active + dbi // (block * 8) * block) * block + dbi // 8 % block,
         bytes([clean[(active + dbi // (block * 8) * block) * block + dbi // 8 % block] | (1 << (dbi % 8))])),
        ("unsupported_pdb_stream_header", info * block, b"\0" * 4),
        ("pdb_identity_incomplete", dbi * block + 8, b"\0" * 4),
        ("recorded_fields_mismatch", dbi * block + 8, struct.pack("<I", 2)),
        ("recorded_fields_mismatch", dbi * block + 58, struct.pack("<H", 0xaa64)),
        ("recorded_fields_mismatch", info * block + 12, b"\x51" * 16),
    )
    target = root / "control.pdb"
    for reason, offset, data in changes:
        mutated = bytearray(clean)
        mutated[offset:offset + len(data)] = data
        target.write_bytes(mutated)
        r = report(exe, args_for(trace, pdb=target), 1)["source"]["kernel_build"]
        assert r["status"] == "reference_unqualified" and r["pdb_reference"]["pin_revalidated"]
        ref = r["pdb_reference"]
        assert (ref["comparison"] if ref["status"] == "read" else ref["status"]) == reason
    print("PDB directory and identity controls", len(changes))


def file_controls(exe, traces, images, pdbs, receipt, root):
    trace, image, pdb = traces["taskbar"], images["taskbar"], pdbs["taskbar"]
    for i, s, wrong in ((images["allocator"], pdb, "image_reference"), (image, pdbs["allocator"], "pdb_reference")):
        out = report(exe, [*args_for(trace, i, s), "--check-platform", receipt], 1)
        assert out["verification"] == "mismatch" and out["source"]["kernel_build"][wrong]["comparison"] == "recorded_fields_mismatch"
    original = args_for(trace, image, pdb)
    for opt in ("--image-sha256", "--pdb-sha256"):
        bad = list(original)
        bad[bad.index(opt) + 1] = "0" * 64
        out = report(exe, [*bad, "--check-platform", receipt], 1)
        assert out["verification"] == "unavailable" and out["source_evidence_sha256"] is None
    missing = list(original)
    missing[missing.index("--kernel-pdb") + 1] = root / "missing.pdb"
    out = report(exe, [*missing, "--check-platform", receipt], 1)
    assert out["source"]["kernel_build"]["pdb_reference"]["status"] == "file_unavailable"
    assert out["verification"] == "unavailable" and out["source_evidence_sha256"] is None
    moved = []
    for n, path in enumerate((trace, image, pdb)):
        alt = root / ("input%d.bin" % n)
        shutil.copyfile(path, alt)
        moved.append(alt)
    cmd = args_for(*moved)
    assert report(exe, [*cmd, "--check-platform", receipt], 0)["verification"] == "matched"
    for n, path in enumerate(moved):
        alias = root / ("link%d" % n)
        os.link(path, alias)
        expected = pin(path)
        for stream, call in (("stdout", cmd), ("stderr", [*cmd, "--invalid"])):
            with alias.open("ab") as target:
                io = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                io[stream] = target
                assert subprocess.run([exe, *call], **io, timeout=120).returncode == 2
            assert pin(path) == expected
        for mode in ("offline", "observe"):
            with alias.open("ab") as target:
                denied = subprocess.run([exe, "--mode", mode, *cmd], stdout=target, stderr=subprocess.PIPE, timeout=30)
            assert denied.returncode == 5 and pin(path) == expected
    with moved[1].open("ab") as f:
        f.write(b"alternate supplied file")
    out = report(exe, [*args_for(*moved), "--check-platform", receipt], 1)
    assert out["verification"] == "mismatch" and out["source"]["kernel_build"]["status"] == "matched_supplied_references"
    assert out["source"]["kernel_build"]["image_reference"]["supplied_sha256"] != pin(image)
    r = report(exe, args_for(traces["krabs"], image, pdb), 1)["source"]["kernel_build"]
    assert r["recorded_identity"] is None and r["kernel_loader_records"] == 0 and r["image_reference"]["comparison"] == "not_compared"
    for invalid in ([*original, "--kernel-build"], [*original[:-1], "bad"], [*original, "--kernel-pdb"]):
        assert not PLATFORM["run"]([exe, *invalid], 2)
    pdb_controls(exe, trace, pdb, root)


def previous_modes(exe, baseline, traces, directory, receipt):
    boot = runpy.run_path(str(Path(__file__).with_name("test-etl-boot-revision.py")))
    archive = directory / "boot.evtx"
    event = boot["boot_events"](archive)["boots"][0]
    opts = ["--boot-evtx", archive, "--event-sha256", pin(archive), "--record-id", event["record"]]
    for name, trace in traces.items():
        legacy = args_for(trace)[:-1]
        for extra, code in (([], int(name == "krabs")), (opts, 1)):
            cmd = [*legacy, *extra]
            raw = PLATFORM["run"]([exe, *cmd], code)
            p = json.loads(raw)["probe"]["platform"]
            replay = [*cmd, "--check-platform", p["source_evidence_sha256"]]
            checked = PLATFORM["run"]([exe, *replay], code)
            assert json.loads(checked)["probe"]["platform"]["verification"] == "matched"
            if baseline:
                assert raw == PLATFORM["run"]([baseline, *cmd], code) and checked == PLATFORM["run"]([baseline, *replay], code)
        combined = report(exe, [*legacy, *opts, "--kernel-build", "--check-platform", receipt], 1)
        assert "boot_revision" in combined["source"] and combined["verification"] == "mismatch"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--oracle", required=True, type=Path)
    parser.add_argument("--corpus", type=Path)
    parser.add_argument("--artifacts", type=Path)
    parser.add_argument("--baseline-exe", type=Path)
    parser.add_argument("--download", action="store_true")
    args = parser.parse_args()
    if not args.download and (not args.corpus or not args.artifacts):
        parser.error("supply corpus and artifacts, or request download")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        traces = {n: PLATFORM["acquire"](n, args.corpus or root, args.download) for n in PLATFORM["CASES"]}
        images, pdbs, receipts = {}, {}, {}
        for n, (pe, pdb) in FILES.items():
            images[n] = artifact(args.artifacts or root, n, "ntoskrnl.exe", pe, args.download)
            pdbs[n] = artifact(args.artifacts or root, n, "ntkrnlmp.pdb", pdb, args.download)
            receipts[n] = compare_originals(args.exe, args.oracle, n, traces[n], images[n], pdbs[n])
        file_controls(args.exe, traces, images, pdbs, receipts["taskbar"], root)
        previous_modes(args.exe, args.baseline_exe, traces, root, receipts["taskbar"])
        print("Three pinned ETLs, two Microsoft PE/PDB pairs and existing platform modes verified")


if __name__ == "__main__":
    main()
