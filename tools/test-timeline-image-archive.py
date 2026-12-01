"""Check single-event image archives against their four originals and the Windows protection provider."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import struct
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
retained = runpy.run_path(str(HERE / "test-timeline-retained-reference.py"))
Protection = runpy.run_path(str(HERE / "test-snapshot-boot.py"))["Protection"]
replace_acl = runpy.run_path(str(HERE / "test-evidence-privacy.py"))["replace_acl"]
HEADER = struct.Struct("<8sQ6I64s")
DOMAIN = b"kn.timeline_image_archive.v1:"
LOCAL = "LOCAL=user AND LOCAL=machine"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def remove_fixture_trees(root, *children):
    parent = root.resolve(strict=True)
    for child in children:
        if (child.resolve(strict=True) != parent / child.name or
                child.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            raise ValueError("fixture directory identity changed before cleanup")
        shutil.rmtree(child)


def native(cli, operands, code=0):
    result = retained["run"]([cli, "--offline", "!timeline", *operands], code)
    assert not result.stderr
    return json.loads(result.stdout)


def output_aliases(cli, operands, paths, alias):
    for path in paths:
        original = path.read_bytes()
        os.link(path, alias)
        try:
            for stream in ("stdout", "stderr"):
                with alias.open("ab") as out:
                    sinks = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    sinks[stream] = out
                    result = subprocess.run([cli, "--offline", "!timeline", *operands], timeout=30, **sinks)
                assert result.returncode == 2 and not result.stderr and not result.stdout and path.read_bytes() == original
        finally:
            alias.unlink()


def exercise(cli, fixture, prior, root, efs):
    root.mkdir()
    source, origin, packing, restored = (root / s for s in ("capture", "original store", "packing", "restored"))
    source.mkdir()
    for store in (origin, packing, restored):
        retained["initialize"](cli, store, efs)
    public = root / "ordinary"
    public.mkdir()
    first = source / "first.dll"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "version.dll", first)
    binary = first.read_bytes()
    os.link(first, source / "alias.dll")
    shutil.copyfile(first, source / "copy.dll")
    Path(str(first) + ":alternate").write_bytes(binary)
    retained["run"]([fixture, "--streams", source, origin])
    observed = source / "observations"
    timeline = observed / "archive.jsonl"
    rows = timeline.read_bytes().splitlines()
    assert len(rows) == 19
    canary = b"unrelated-event-only-" + b"q" * 70000
    rows[-1] = rows[-1][:-1] + b',"comment":"' + canary + b'"}'
    timeline.write_bytes(b"\n".join(rows) + b"\n")
    full = sha(timeline.read_bytes())
    marker = origin / "store.knprivacy"
    policy = marker.read_bytes()
    blob = origin / (sha(binary) + ".knstreamref")
    assert blob.read_bytes() == binary
    protection = Protection()
    receipts = {i: observed / f"{i}.knimagemap" for i in range(1, 20)}
    packages, reports = {}, {}

    def pack(i, out, *, source_file=timeline, member=blob):
        return ["pack-mapped-from", source_file, receipts[i], member, out]

    def replay(path, pin=None):
        return ["replay-mapped-from", path, pin or sha(path.read_bytes())]

    def rejected(operands, reason):
        report = native(cli, operands, 1)
        assert report["status"] == "rejected" and report["reason"] == reason and "observation" not in report, report

    for i in receipts:
        target = packing / f"{i}.kntimeline"
        if i in (7, 10, 14, 15, 16, 17, 18, 19):
            rejected(pack(i, target), "receipt_unavailable" if i in (10, 19) else "retention_unverified")
            assert not target.exists()
            continue
        direct = ["mapped-from", timeline, receipts[i], "/retained", blob]
        direct_code = 0 if i <= 5 else 1
        previous_stdout = retained["run"]([prior, "--offline", "!timeline", *direct], direct_code).stdout
        assert retained["run"]([cli, "--offline", "!timeline", *direct], direct_code).stdout == previous_stdout
        baseline = json.loads(previous_stdout)
        packed = native(cli, pack(i, target))
        assert packed["status"] == "archived" and packed["observation"] == baseline and packed["included_events"] == 1
        assert packed["package_requires_efs"] is efs and packed["current_store_policy_sha256"] == sha((packing / marker.name).read_bytes())
        assert packed["source_timeline_membership"] == "locally_attested_at_pack"
        data = target.read_bytes()
        assert packed["package_sha256"] == sha(data) and canary not in data
        magic, line, required, *rest = HEADER.unpack_from(data)
        lengths, reserved, timeline_hash = rest[:4], rest[4], rest[5]
        assert magic == b"KNTLIMG1" and line == i and required == int(efs) and not reserved and timeline_hash.decode() == full
        at = HEADER.size
        for length, original in zip(lengths, (rows[i - 1], receipts[i].read_bytes(), policy, binary)):
            assert length == len(original) and data[at:at + length] == original
            at += length
        rule, statement = protection.decode(bytes.fromhex(data[at:].decode()))
        assert rule == LOCAL.replace(" ", "") and statement == DOMAIN + sha(data[:at]).encode()
        capture = json.loads(receipts[i].read_bytes())
        rule, statement = protection.decode(bytes.fromhex(capture["local_protection"]))
        captured = capture["statement"]
        assert captured["event_id"] == str(i) and captured["original_event_sha256"] == sha(rows[i - 1])
        body = json.dumps(captured, separators=(",", ":")).encode()
        assert rule == LOCAL.replace(" ", "") and statement == capture["schema"].encode() + b":" + body
        packages[i], reports[i] = packed["package_sha256"], baseline
        shutil.copyfile(target, restored / target.name)

    final = packing / "1.kntimeline"
    original = final.read_bytes()
    identity = final.stat()
    assert native(cli, pack(1, final))["package_sha256"] == packages[1]
    assert final.stat().st_ino == identity.st_ino and final.stat().st_mtime_ns == identity.st_mtime_ns
    rejected(pack(3, final), "package_inputs_differ")
    assert final.read_bytes() == original
    output_aliases(cli, pack(1, final), (timeline, receipts[1], blob, final, marker, packing / marker.name), root / "sink")
    output_aliases(cli, replay(final), (final, packing / marker.name), root / "sink")
    assert native(cli, replay(final, packages[1].upper()))["observation"] == reports[1]
    # A displaced destination leaves the real policy outside the valid operand positions.
    with (packing / marker.name).open("ab") as sink:
        misplaced = [cli, "--offline", "!timeline", "pack-mapped-from", "extra", *pack(1, final)[1:]]
        denied = subprocess.run(misplaced, stdout=subprocess.PIPE, stderr=sink, timeout=30)
        assert denied.returncode == 2 and not denied.stdout
    assert sha((packing / marker.name).read_bytes()) == packed["current_store_policy_sha256"]
    broken = source / "out-of-order.jsonl"
    broken.write_bytes(timeline.read_bytes() + rows[0] + b"\n")
    new = packing / "new.kntimeline"
    rejected(pack(1, new, source_file=broken), "invalid_archive_order_or_format")
    altered = bytearray(rows[0])
    altered[-1] = ord(" ")
    broken.write_bytes(bytes(altered) + b"\n")
    rejected(pack(1, new, source_file=broken), "original_bytes_mismatch")
    copied_blob = restored / blob.name
    shutil.copyfile(blob, copied_blob)
    rejected(pack(1, new, member=copied_blob), "retained_policy_mismatch")
    copied_blob.unlink()
    rejected(pack(1, public / new.name), "package_store_unavailable")
    assert not new.exists()
    if efs:
        lower = root / "acl-only"
        retained["initialize"](cli, lower, False)
        rejected(pack(1, lower / new.name), "source_requires_efs")
        weak = lower / final.name
        weak.write_bytes(original)
        rejected(replay(weak), "package_requires_efs")
    else:
        stronger = root / "encrypted destination"
        retained["initialize"](cli, stronger, True)
        escalated = stronger / final.name
        shutil.copyfile(final, escalated)
        assert native(cli, replay(escalated))["observation"] == reports[1]
        encrypted_pack = stronger / "new.kntimeline"
        upgraded = native(cli, pack(1, encrypted_pack))
        assert upgraded["package_requires_efs"] and upgraded["observation"] == reports[1]
        weaker = restored / "copied-from-encrypted.kntimeline"
        weaker.write_bytes(encrypted_pack.read_bytes())
        rejected(replay(weaker), "package_requires_efs")
        for member in (timeline, receipts[1], blob, marker):
            retained["set_encrypted"](member, True)
            try:
                rejected(pack(1, new), "source_requires_efs")
                assert not new.exists()
            finally:
                retained["set_encrypted"](member, False)
        # The ACL policy permits a parent with additional NTFS encryption.
        # The actual new file must pass the reader's admission before publication.
        extra = root / "encrypted acl directory"
        retained["initialize"](cli, extra, False)
        retained["set_encrypted"](extra, True)
        unexpected = extra / new.name
        failed = native(cli, pack(1, unexpected), 1)
        assert failed["status"] == "rejected" and not unexpected.exists(), "rejected package was published"
        assert sorted(p.name for p in extra.iterdir()) == [marker.name]

    def compete(i):
        result = subprocess.run([cli, "--offline", "!timeline", *pack(i, new)], capture_output=True, timeout=90)
        return i, result.returncode

    with ThreadPoolExecutor(max_workers=2) as pool:
        race = list(pool.map(compete, (1, 3)))
    winners = [i for i, status in race if status == 0]
    assert len(winners) == 1 and all(status in (0, 1) for _, status in race)
    assert native(cli, replay(new))["observation"] == reports[winners[0]]
    fragment = packing / "retry.kntimeline.pending-fixture"
    fragment.write_bytes(original[:HEADER.size + 7])
    rejected(replay(fragment), "package_name_rejected")
    retry = packing / "retry.kntimeline"
    assert native(cli, pack(1, retry))["observation"] == reports[1] and fragment.read_bytes() == original[:HEADER.size + 7]

    different_receipt = receipts[3].read_bytes()
    remove_fixture_trees(root, source, origin, packing)
    for i, pin in packages.items():
        moved = restored / f"{i}.kntimeline"
        replayed = native(cli, replay(moved, pin))
        assert replayed["status"] == "replayed" and replayed["package_sha256"] == pin and replayed["observation"] == reports[i]
        assert replayed["current_store_policy_sha256"] == sha((restored / marker.name).read_bytes()) != sha(policy)
    moved = restored / "1.kntimeline"
    rejected(replay(moved, "0" * 64), "package_digest_mismatch")
    rejected(replay(public / moved.name, packages[1]), "package_store_unavailable")
    alias = root / "extra-link"
    os.link(moved, alias)
    rejected(replay(moved), "package_file_protection_mismatch")
    alias.unlink()
    stream = Path(str(moved) + ":extra")
    stream.write_bytes(b"unlisted data")
    rejected(replay(moved), "package_file_protection_mismatch")
    stream.unlink()
    principal = json.loads(policy)["owner_sid"]
    replace_acl(moved, f"D:P(A;;FR;;;{principal})(A;;FR;;;SY)")
    try:
        rejected(replay(moved), "package_file_protection_mismatch")
    finally:
        replace_acl(moved, f"D:P(A;;FA;;;{principal})(A;;FA;;;SY)")
    if efs:
        retained["set_encrypted"](moved, False)
        rejected(replay(moved), "package_file_protection_mismatch")
        retained["set_encrypted"](moved, True)

    edited = restored / "edited.kntimeline"
    _, _, _, row, receipt, pol, reference, _, _ = HEADER.unpack_from(original)
    starts = [HEADER.size, HEADER.size + row, HEADER.size + row + receipt, HEADER.size + row + receipt + pol]
    length = starts[-1] + reference
    for offset in (8, 40, *starts, length):
        changed = bytearray(original)
        changed[offset] = ord("e") if changed[offset] == ord("f") else ord("f")
        edited.write_bytes(changed)
        rejected(replay(edited), "packaging_protection_unverified")
    # Even a locally issued packaging statement cannot substitute for the capture receipt.
    for offset, reason in zip(starts, ("original_bytes_mismatch", "invalid_receipt", "origin_policy_mismatch", "reference_bytes_mismatch")):
        changed = bytearray(original[:length])
        changed[offset] ^= 1
        message = DOMAIN + sha(changed).encode()
        sealed = protection.alternate_policy(message, LOCAL)
        edited.write_bytes(changed + sealed.hex().encode())
        rejected(replay(edited), reason)
    user_only = protection.alternate_policy(DOMAIN + sha(original[:length]).encode(), "LOCAL=user")
    edited.write_bytes(original[:length] + user_only.hex().encode())
    rejected(replay(edited), "packaging_protection_unverified")
    header = list(HEADER.unpack_from(original))
    header[4] = len(different_receipt)
    swapped = HEADER.pack(*header) + original[starts[0]:starts[1]] + different_receipt + original[starts[2]:length]
    edited.write_bytes(swapped + protection.alternate_policy(DOMAIN + sha(swapped).encode(), LOCAL).hex().encode())
    rejected(replay(edited), "original_bytes_mismatch")
    header[6] = (64 << 20) + 1
    edited.write_bytes(HEADER.pack(*header) + original[HEADER.size:])
    rejected(replay(edited), "invalid_package_header")
    for truncated in (original[:16], original[:length], original + b"f" * 8193):
        edited.write_bytes(truncated)
        rejected(replay(edited), "invalid_package_size" if len(truncated) < HEADER.size else "invalid_package_extent")
    if efs:
        header = list(HEADER.unpack_from(original))
        header[2] = 0
        downgraded = HEADER.pack(*header) + original[HEADER.size:length]
        weak.write_bytes(downgraded + protection.alternate_policy(DOMAIN + sha(downgraded).encode(), LOCAL).hex().encode())
        rejected(replay(weak), "origin_requires_efs")
    assert native(cli, replay(moved, packages[1]))["observation"] == reports[1]
    assert not any(p.name.startswith(".") for p in restored.iterdir())
    print("EFS" if efs else "ACL", len(packages), "relocated events after original removal, 4 originals and two local seals checked")


def maximum_reference(cli, fixture, root):
    source, origin, destination = (root / s for s in ("large capture", "large reference", "large archive"))
    source.mkdir()
    retained["initialize"](cli, origin, False)
    retained["initialize"](cli, destination, False)
    first = source / "first.dll"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "version.dll", first)
    with first.open("ab") as out:
        out.truncate(64 << 20)
    os.link(first, source / "alias.dll")
    shutil.copyfile(first, source / "copy.dll")
    with first.open("rb") as data, Path(str(first) + ":alternate").open("wb") as alternate:
        shutil.copyfileobj(data, alternate)
    retained["run"]([fixture, "--streams", source, origin])
    blob, = origin.glob("*.knstreamref")
    assert blob.stat().st_size == 64 << 20
    observed = source / "observations"
    inputs = [observed / "archive.jsonl", observed / "1.knimagemap"]
    target = destination / "large.kntimeline"
    pack = ["pack-mapped-from", *inputs, blob, target]
    baseline = native(cli, ["mapped-from", *inputs, "/retained", blob])
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    first_change, wait, close = api.FindFirstChangeNotificationW, api.WaitForSingleObject, api.FindCloseChangeNotification
    first_change.argtypes, first_change.restype = (wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD), wintypes.HANDLE
    wait.argtypes, wait.restype = (wintypes.HANDLE, wintypes.DWORD), wintypes.DWORD
    close.argtypes = (wintypes.HANDLE,)
    # This new destination has exactly one writer. Arm the name-change notification before starting it.
    witness = first_change(str(destination), False, 1)
    assert witness not in (None, ctypes.c_void_p(-1).value)
    try:
        with subprocess.Popen([cli, "--offline", "!timeline", *pack], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                assert wait(witness, 60000) == 0 and child.poll() is None
            finally:
                if child.poll() is None:
                    child.kill()
                child.communicate(timeout=30)
    finally:
        close(witness)
    partials = list(destination.glob(target.name + ".pending-*"))
    if not target.exists():
        assert len(partials) == 1 and partials[0].name.startswith(target.name + f".pending-{child.pid}-")
        interrupted = "before rename"
    else:
        assert not partials and native(cli, ["replay-mapped-from", target, sha(target.read_bytes())])["observation"] == baseline
        interrupted = "after rename"
    part_hashes = [(p, sha(p.read_bytes())) for p in partials]
    packed = native(cli, pack)
    assert packed["observation"] == baseline and target.stat().st_size > (64 << 20)
    remove_fixture_trees(root, source, origin)
    assert native(cli, ["replay-mapped-from", target, packed["package_sha256"]])["observation"] == baseline
    assert all(sha(p.read_bytes()) == digest for p, digest in part_hashes)
    print("64 MiB reference replayed after writer termination", interrupted, "and removal of the source and reference store")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("cli", "fixture", "previous_cli"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-image-archive-") as temporary:
        for efs in (False, True):
            exercise(args.cli.resolve(strict=True), args.fixture.resolve(strict=True), args.previous_cli.resolve(strict=True),
                     Path(temporary) / ("efs" if efs else "acl"), efs)
        maximum_reference(args.cli.resolve(strict=True), args.fixture.resolve(strict=True), Path(temporary))
