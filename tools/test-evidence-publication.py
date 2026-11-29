"""Check retained Windows file publication times against a separate clock and file handle."""

import argparse
import ctypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import _winapi


def run(args, code=0):
    result = subprocess.run(list(map(str, args)), capture_output=True, timeout=30)
    assert result.returncode == code, (args[1:3], result.returncode, result.stderr[:300])
    return result.stdout


def file_identity(path):
    class FileId(ctypes.Structure):
        _fields_ = [("volume", ctypes.c_uint64), ("identifier", ctypes.c_ubyte * 16)]

    identity = FileId()
    with path.open("rb") as file:
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(file.fileno()))
        assert ctypes.windll.kernel32.GetFileInformationByHandleEx(handle, 18, ctypes.byref(identity), ctypes.sizeof(identity))
    return str(identity.volume), bytes(identity.identifier).hex()


def exercise(cli, fixture, root, previous):
    originals, receipts = root / "cases", root / "case-publication-times"
    originals.mkdir()
    files = [originals / f"{i}.kncase" for i in (1, 2, 3)]

    def receipt(path):
        return receipts / (path.name + ".knpubtime")

    def publish(folder, directory, budget=12288):
        lines = run([fixture, "--publish-times", folder, directory, budget]).decode().splitlines()
        result = {}
        for line in lines:
            i, lo, hi, status, size = line.split()
            result[int(i)] = (int(lo), int(hi), status, int(size))
        return result

    def query(paths=files, *extra, directory=receipts, code=0):
        command = [cli, "--offline", "!kmon", "relate", *paths]
        if directory is not None:
            command.extend(["/publication-times", directory])
        return json.loads(run([*command, *extra, "/json"], code))

    def by_path(report):
        return {Path(n["source_path"]): n for n in report["observations"]}

    def expect_unknown(status, paths=files, directory=receipts):
        report = query(paths, directory=directory)
        assert json.loads(run([fixture, "--read-publications", directory, *paths])) == report
        current = by_path(report)[paths[0]]
        assert current["publication_time"] is None and current["publication_receipt_status"] == status, status
        assert all(d["publication_order"] == "unestablished" for d in report["decisions"] if current["id"] in (d["left"], d["right"]))
        return report

    truth = publish(originals, receipts)
    run([fixture, "--publication-bounds"])
    full = query()
    assert json.loads(run([fixture, "--read-publications", receipts, *files])) == full
    assert full["status"] == "ok" and query(files[::-1]) == full
    freq = ctypes.c_longlong()
    assert ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(freq))
    sample = json.loads(run([cli, "--capture-clock-sample", "1" * 32]))
    windows = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))
    assert sample["status"] == "sampled" and sample["local_boot_id"] == windows["os_boot_guid"]()
    protection = windows["Protection"]()
    rows = by_path(full)
    for i, path in enumerate(files, 1):
        lo, hi, status, size = truth[i]
        raw = receipt(path).read_bytes()
        row = rows[path]
        claim = row["publication_time"]
        assert status == "recorded" and size == len(raw) and row["publication_receipt_status"] == "bound"
        document = json.loads(raw)
        assert claim == document["statement"] and row["publication_receipt_sha256"] == hashlib.sha256(raw).hexdigest()
        rule, message = protection.decode(bytes.fromhex(document["local_protection"]))
        assert rule == "LOCAL=userANDLOCAL=machine"
        assert message == b"kn.evidence_publication.v1:" + json.dumps(claim, separators=(",", ":")).encode("ascii")
        assert claim["original_bytes_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert (claim["volume_serial"], claim["file_id_128"]) == file_identity(path)
        assert lo <= int(claim["begin_qpc"]) <= int(claim["end_qpc"]) <= hi
        assert int(claim["frequency_hz"]) == freq.value and claim["publisher_boot_id"] == sample["local_boot_id"]
        assert claim["publisher_boot_id"] != row["origin"]["local_boot_id"] and claim["comparison_padding_ticks"] == "1"
    assert len(list(originals.iterdir())) == len(list(receipts.iterdir())) == 3
    assert len({row["publication_time"]["publisher_scope"] for row in rows.values()}) == 1
    ordinals = {node["id"]: int(path.stem) for path, node in rows.items()}
    for edge in full["decisions"]:
        earlier = ordinals[edge["left"]] > ordinals[edge["right"]]
        assert edge["publication_order"] == ("left_before_right" if earlier else "right_before_left")
        assert edge["recorded_order"] != edge["publication_order"] and not edge["causality_established"]
    baseline = query(directory=None)
    assert all(row["publication_time"] is None and "publication_receipt_status" not in row for row in baseline["observations"])
    assert all("publication_order" not in edge for edge in baseline["decisions"])
    if previous:
        command = ["--offline", "!kmon", "relate", *files, "/json"]
        assert run([cli, *command]) == run([previous, *command])

    first = query(files, "/limit", "1")
    cursor = first["next_cursor"]
    assert cursor and query(files[::-1], "/limit", "1", "/cursor", cursor)["offset"] == "1"
    assert query(files, "/limit", "1", "/cursor", cursor, directory=None, code=1)["status"] == "stale_or_invalid_cursor"
    target = receipt(files[0])
    original, sealed = files[0].read_bytes(), target.read_bytes()
    target.unlink()
    other_rows = by_path(expect_unknown("receipt_unavailable"))
    assert all(other_rows[path]["publication_receipt_status"] == "bound" for path in files[1:])
    assert query(files, "/limit", "1", "/cursor", cursor, code=1)["status"] == "stale_or_invalid_cursor"
    assert query(directory=None) == baseline
    doc = json.loads(sealed)
    edited = dict(doc, statement=dict(doc["statement"], frequency_hz=str(freq.value + 1)))
    _, original_message = protection.decode(bytes.fromhex(doc["local_protection"]))
    weak = dict(doc, local_protection=protection.alternate_policy(original_message, "LOCAL=user").hex())
    for data, status in (
        (b"x" * 12289, "receipt_unavailable"),
        (b"{}", "invalid_receipt"), (b"\xef\xbb\xbf" + sealed, "invalid_receipt"),
        (sealed.replace(b'{"schema":', b'{"schema":"extra","schema":', 1), "invalid_receipt"),
        (sealed.replace(b'"begin_qpc":"', b'"begin_qpc":"0', 1), "invalid_receipt"),
        (json.dumps(edited, separators=(",", ":")).encode(), "local_protection_unverified"),
        (json.dumps(weak, separators=(",", ":")).encode(), "local_protection_unverified"),
        (receipt(files[1]).read_bytes(), "original_bytes_mismatch"),
    ):
        target.write_bytes(data)
        expect_unknown(status)
    target.write_bytes(sealed)
    files[0].write_bytes(b"\xef\xbb\xbf" + original)
    expect_unknown("original_bytes_mismatch")
    files[0].write_bytes(original)
    os.utime(files[0], (1700000000, 1700000000))
    assert query() == full

    copies = root / "copies"
    copies.mkdir()
    copy = copies / files[0].name
    copy.write_bytes(original)
    expect_unknown("original_file_identity_mismatch", [copy, files[1]])
    copy.unlink()
    os.link(files[0], copy)
    assert by_path(query([copy, files[1]]))[copy]["publication_receipt_status"] == "bound"
    junction = root / "junction"
    _winapi.CreateJunction(str(receipts), str(junction))
    try:
        expect_unknown("receipt_unavailable", directory=junction)
    finally:
        junction.rmdir()
    _winapi.CreateJunction(str(originals), str(junction))
    try:
        expect_unknown("original_file_identity_unavailable", [junction / files[0].name, files[1]])
    finally:
        junction.rmdir()
    indirect = root / "indirect-originals"
    indirect.mkdir()
    _winapi.CreateJunction(str(indirect), str(junction))
    try:
        attempts = publish(junction, root / "indirect-receipts")
        assert all(a[2:] == ("clock_or_file_identity_unavailable", 0) for a in attempts.values())
        assert all((indirect / f.name).read_bytes() == f.read_bytes() for f in files)
    finally:
        junction.rmdir()

    alias = root / "receipt-output"
    os.link(target, alias)
    for stream, tail in (("stdout", []), ("stderr", ["/invalid"])):
        with alias.open("r+b") as sink:
            result = subprocess.run([cli, "--offline", "!kmon", "relate", *files, *tail, "/publication-times", receipts],
                                    timeout=30, **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink})
        assert result.returncode == 2 and not result.stdout and not result.stderr and target.read_bytes() == sealed
    with alias.open("r+b") as sink:
        denied = subprocess.run([cli, "--mode", "offline", "--offline", "!kmon", "relate", *files, "/publication-times", receipts],
                                stdout=sink, stderr=subprocess.PIPE, timeout=30)
    assert denied.returncode and not denied.stderr and target.read_bytes() == sealed
    for opts in (["/publication-times"], ["/publication-times", "/json"], ["/publication-times", receipts, "/publication-times", receipts]):
        run([cli, "--offline", "!kmon", "relate", *files, *opts], 2)

    # Every original remains a successful immutable save even if its witness cannot publish.
    for label, budget, status in (("collision", 12288, "receipt_write_failed"), ("zero", 0, "receipt_budget_exhausted"),
                                  ("short", 1, "receipt_budget_exhausted")):
        folder = root / label
        folder.mkdir()
        destinations = receipts if label == "collision" else root / (label + "-receipts")
        attempts = publish(folder, destinations, budget)
        assert all(a[2:] == (status, 0) for a in attempts.values())
        assert all((folder / f.name).read_bytes() == f.read_bytes() for f in files)
        if label == "collision":
            expect_unknown("original_file_identity_mismatch", [folder / files[0].name, files[1]])
        assert not list(root.rglob("*.pending-*"))
    run([fixture, "--publish-times", originals, receipts, 12288], 1)
    assert target.read_bytes() == sealed and query() == full
    print("3 native rename brackets enclosed by independent QPC samples, 3 reverse capture/publication orders, "
          "raw SHA-256 and native file IDs matched; missing, copied, tampered, budget, collision, cursor and output-alias controls passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cli", "fixture", "previous-cli"):
        parser.add_argument("--" + name, type=Path, required=name != "previous-cli")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-publication-time-") as folder:
        exercise(options.cli.resolve(), options.fixture.resolve(), Path(folder), options.previous_cli)
