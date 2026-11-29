"""Check KMON admission receipts against independently observed sequence, QPC and CNG data."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import _winapi


def run(command, code=0):
    result = subprocess.run(list(map(str, command)), capture_output=True, timeout=45)
    assert result.returncode == code, (command[1:3], result.returncode, result.stderr[:300])
    return result.stdout


def compact(value):
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def exercise(cli, fixture, root, previous):
    cases, receipts = root / "cases", root / "case-arrival-times"
    cases.mkdir()
    run([fixture, "--arrival-epochs"])
    truth = {}
    for line in run([fixture, "--write-arrivals", cases, receipts]).decode().splitlines():
        label, lo, hi, status, size = line.split()
        truth[int(label)] = (int(lo), int(hi), status, int(size))
    files = [cases / f"{n}.kncase" for n in range(1, 37)]
    assert len(truth) == len(files) and all(p.is_file() for p in files)
    windows = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))
    protection, boot = windows["Protection"](), windows["os_boot_guid"]()
    frequency = ctypes.c_longlong()
    assert ctypes.windll.kernel32.QueryPerformanceFrequency(ctypes.byref(frequency))

    def sidecar(path):
        return receipts / (path.name + ".knarrival")

    def query(paths, *options, directory=receipts, code=0):
        cmd = [cli, "--offline", "!kmon", "relate", *paths]
        if directory is not None:
            cmd.extend(["/arrival-times", directory])
        return json.loads(run([*cmd, *options, "/json"], code))

    def observations(report):
        return {Path(row["source_path"]): row for row in report["observations"]}

    page = query(files[:32], "/limit", "128")
    rows = observations(page)
    labels = {row["id"]: int(path.stem) for path, row in rows.items()}
    epochs = set()
    for path, row in rows.items():
        label = int(path.stem)
        lo, hi, status, size = truth[label]
        raw = sidecar(path).read_bytes()
        doc = json.loads(raw)
        claim = row["arrival_time"]
        assert row["arrival_basis"] == "local_admission_sample" and not row["arrival_inferred"]
        assert row["arrival_receipt_status"] == "bound" and doc["statement"] == claim
        assert status == "recorded" and len(raw) == size and row["arrival_receipt_sha256"] == hashlib.sha256(raw).hexdigest()
        assert int(claim["arrival_sequence"]) == 33 - label and claim["arrival_sequence"] == row["arrival_sequence"]
        assert claim["arrival_tick_ms"] == row["arrival_tick"] and lo <= int(claim["begin_qpc"]) <= int(claim["end_qpc"]) <= hi
        assert claim["comparison_padding_ticks"] == "1" and int(claim["frequency_hz"]) == frequency.value
        assert claim["admission_boot_id"] == boot and claim["original_bytes_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert protection.decode(bytes.fromhex(doc["local_protection"])) == (
            "LOCAL=userANDLOCAL=machine", b"kn.evidence_arrival.v1:" + compact(claim))
        epochs.add((claim["admission_recorder"], claim["index_epoch"]))
    assert len(epochs) == 1
    pairs = set()
    while True:
        for edge in page["decisions"]:
            left, right = labels[edge["left"]], labels[edge["right"]]
            assert truth[max(left, right)][1] + 2 < truth[min(left, right)][0]
            order = "left_before_right" if left > right else "right_before_left"
            assert edge["arrival_order"] == dict(index_order=order, sample_time_order=order)
            assert not edge["causality_established"] and (min(left, right), max(left, right)) not in pairs
            pairs.add((min(left, right), max(left, right)))
        if not page["next_cursor"]:
            break
        page = query(files[:32][::-1], "/limit", "128", "/cursor", page["next_cursor"])
    assert len(pairs) == 496

    mixed = [files[31], *files[32:]]
    result = query(mixed)
    assert json.loads(run([fixture, "--read-arrivals", receipts, *mixed])) == result
    rows = observations(result)
    for label, basis in ((34, "supplied_tick"), (35, "index_fallback")):
        row = rows[files[label - 1]]
        assert row["arrival_basis"] == basis and row["arrival_inferred"] == (label == 35)
        assert row["arrival_time"] is None and truth[label][2:] == ("no_matching_admission_sample", 0)
        assert all(edge["arrival_order"]["index_order"] == "unestablished" for edge in result["decisions"]
                   if row["id"] in (edge["left"], edge["right"]))
    first, reset = rows[files[31]], rows[files[32]]
    assert first["collection_id"] == reset["collection_id"] and first["arrival_sequence"] == reset["arrival_sequence"] == "1"
    assert first["arrival_time"]["index_epoch"] != reset["arrival_time"]["index_epoch"]
    assert query([files[31], files[32]])["decisions"][0]["arrival_order"]["index_order"] == "different_index_clock"
    assert json.loads(files[35].read_bytes())["payload"]["receipt"]["current_disposition"] == "future_event"
    assert rows[files[35]]["arrival_receipt_status"] == "bound"

    target, peer = files[0], files[1]
    few = files[:3]
    if previous:
        args = ["--offline", "!kmon", "relate", *mixed, "/json"]
        assert run([cli, *args]) == run([previous, *args])
    assert all("arrival_basis" not in row for row in query(few, directory=None)["observations"])
    cursor = query(few, "/limit", "1")["next_cursor"]
    assert cursor and query(few[::-1], "/limit", "1", "/cursor", cursor)["offset"] == "1"
    assert query(few, "/limit", "1", "/cursor", cursor, directory=None, code=1)["status"] == "stale_or_invalid_cursor"
    sealed, original = sidecar(target).read_bytes(), target.read_bytes()

    def unknown(status, directory=receipts):
        report = query(few, directory=directory)
        row = observations(report)[target]
        assert row["arrival_receipt_status"] == status and row["arrival_time"] is None and row["arrival_basis"] == "supplied_tick"
        assert all(edge["arrival_order"]["index_order"] == "unestablished" for edge in report["decisions"]
                   if row["id"] in (edge["left"], edge["right"]))

    def envelope(claim, rule="LOCAL=user AND LOCAL=machine"):
        document = json.loads(sealed)
        document["statement"] = claim
        document["local_protection"] = protection.alternate_policy(b"kn.evidence_arrival.v1:" + compact(claim), rule).hex()
        return compact(document)

    claim = json.loads(sealed)["statement"]
    sidecar(target).unlink()
    unknown("receipt_unavailable")
    assert query(few, "/limit", "1", "/cursor", cursor, code=1)["status"] == "stale_or_invalid_cursor"
    for data, status in (
        (b"x" * 12289, "receipt_unavailable"), (b"\xef\xbb\xbf" + sealed, "invalid_receipt"),
        (sealed.replace(b'{"schema":', b'{"schema":"extra","schema":', 1), "invalid_receipt"),
        (sealed.replace(b'"index_epoch":"', b'"index_epoch":"0', 1), "invalid_receipt"),
        (compact(dict(json.loads(sealed), statement=dict(claim, frequency_hz="1"))), "local_protection_unverified"),
        (envelope(claim, "LOCAL=user"), "local_protection_unverified"),
        (sidecar(peer).read_bytes(), "original_bytes_mismatch"),
        (envelope(dict(claim, arrival_sequence="777")), "arrival_fields_mismatch"),
        (envelope(dict(claim, arrival_tick_ms="1")), "arrival_fields_mismatch"),
        (envelope(dict(claim, begin_qpc="0")), "invalid_receipt"),
        (envelope(dict(claim, end_qpc=str(1 << 63))), "invalid_receipt"),
    ):
        sidecar(target).write_bytes(data)
        unknown(status)
    sidecar(target).write_bytes(sealed)
    target.write_bytes(b"\xef\xbb\xbf" + original)
    unknown("original_bytes_mismatch")
    target.write_bytes(original)
    copy = root / target.name
    copy.write_bytes(original)
    assert observations(query([copy, peer]))[copy]["arrival_time"] == claim
    remote_process = root / "second-recorder"
    remote_process.mkdir()
    other_receipts = remote_process / "receipts"
    run([fixture, "--write-arrivals", remote_process, other_receipts])
    other_original = remote_process / "independent.kncase"
    other_original.write_bytes((remote_process / target.name).read_bytes())
    sidecar(other_original).write_bytes((other_receipts / sidecar(target).name).read_bytes())
    independent = query([other_original, target])
    independent_row = observations(independent)[other_original]["arrival_time"]
    assert independent_row["admission_boot_id"] == boot and independent_row["admission_recorder"] != claim["admission_recorder"]
    assert independent["decisions"][0]["arrival_order"]["index_order"] == "different_index_clock"
    junction = root / "junction"
    _winapi.CreateJunction(str(receipts), str(junction))
    try:
        unknown("receipt_unavailable", junction)
    finally:
        junction.rmdir()

    # Check inclusive padding and inconsistent records with a separate integer oracle.
    other = json.loads(sidecar(peer).read_bytes())
    for origin in (1, (1 << 63) - 18):
        for gap in range(4):
            earlier = dict(other["statement"], begin_qpc=str(origin), end_qpc=str(origin + 5))
            later = dict(claim, begin_qpc=str(origin + 5 + gap), end_qpc=str(origin + 16))
            sidecar(peer).write_bytes(envelope(earlier))
            sidecar(target).write_bytes(envelope(later))
            report = query([peer, target])
            edge = report["decisions"][0]
            expected = "left_before_right" if observations(report)[peer]["id"] == edge["left"] else "right_before_left"
            assert edge["arrival_order"] == dict(index_order=expected,
                sample_time_order=expected if gap > 2 else "indeterminate_within_bounds")
    sidecar(peer).write_bytes(compact(other))
    for change, expected in (
        (dict(index_epoch=str(int(claim["index_epoch"]) + 1)), "different_index_clock"),
        (dict(admission_recorder="1" * 32), "different_index_clock"),
        (dict(admission_boot_id="1" * 32), "different_index_clock"),
        (dict(frequency_hz="1"), "different_index_clock"),
        (dict(begin_qpc="1", end_qpc="2"), "inconsistent_admission_records"),
    ):
        sidecar(target).write_bytes(envelope(dict(claim, **change)))
        order = query([peer, target])["decisions"][0]["arrival_order"]
        assert order == dict(index_order=expected, sample_time_order=expected)
    # Two originals can legitimately contain the same admission receipt. Their
    # capture metadata distinguishes the bundles but no new sequence was issued.
    raw = json.loads(original)
    raw["payload"]["capture_started_ms"] = str(int(raw["payload"]["capture_started_ms"]) - 1)
    raw["payload_sha256"] = hashlib.sha256(compact(raw["payload"])).hexdigest()
    duplicate = root / "another.kncase"
    duplicate.write_bytes(compact(raw))
    dup_claim = dict(claim, original_bytes_sha256=hashlib.sha256(duplicate.read_bytes()).hexdigest())
    sidecar(duplicate).write_bytes(envelope(dup_claim))
    sidecar(target).write_bytes(sealed)
    assert query([duplicate, target])["decisions"][0]["arrival_order"]["index_order"] == "duplicate_sequence"
    assert query(few, "/limit", "1", "/cursor", cursor)["offset"] == "1"
    alias = root / "output-alias"
    os.link(sidecar(target), alias)
    for stream, extra in (("stdout", []), ("stderr", ["/invalid"])):
        with alias.open("r+b") as sink:
            code = subprocess.run([cli, "--offline", "!kmon", "relate", *few, *extra, "/arrival-times", receipts], timeout=30,
                                  **{"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink})
        assert code.returncode == 2 and not code.stdout and not code.stderr and sidecar(target).read_bytes() == sealed
    for opts in (["/arrival-times"], ["/arrival-times", "/json"], ["/arrival-times", receipts, "/arrival-times", receipts]):
        run([cli, "--offline", "!kmon", "relate", *few, *opts], 2)
    assert not list(root.rglob("*.pending-*"))
    print("34 native admissions per recorder in two processes, 496 ordered pairs, same-collection reset, inferred and supplied ticks, "
          "QPC boundaries, byte binding, local protection, cursors and output aliases passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for name in ("cli", "fixture", "previous-cli"):
        parser.add_argument("--" + name, type=Path, required=name != "previous-cli")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-arrival-time-") as directory:
        exercise(args.cli.resolve(), args.fixture.resolve(), Path(directory), args.previous_cli)
