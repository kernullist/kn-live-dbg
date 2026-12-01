"""Exercise private reference retention, native image stream comparison and post-exit replay on NTFS."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def set_encrypted(path, encrypted):
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    if encrypted:
        api.EncryptFileW.argtypes, api.EncryptFileW.restype = (wintypes.LPCWSTR,), wintypes.BOOL
        assert api.EncryptFileW(str(path))
    else:
        api.DecryptFileW.argtypes, api.DecryptFileW.restype = (wintypes.LPCWSTR, wintypes.DWORD), wintypes.BOOL
        assert api.DecryptFileW(str(path), 0)


def run(args, expected=0):
    result = subprocess.run(args, input=b"", capture_output=True, timeout=60)
    assert result.returncode == expected, (result.returncode, result.stderr[-300:], result.stdout[-300:])
    return result


def initialize(cli, store, encrypted):
    options = [] if encrypted else ["/acl-only"]
    policy = json.loads(run([cli, "--offline", "!kmon", "init-store", store, *options, "/json"]).stdout)
    assert policy["status"] == "ready" and policy["efs_required"] == encrypted
    return policy


def exercise(cli, fixture, previous, base, encrypted):
    root = base / ("encrypted" if encrypted else "acl")
    root.mkdir()
    inputs = root / "source"
    inputs.mkdir()
    store = root / "private store"
    policy = initialize(cli, store, encrypted)
    policy_file = store / "store.knprivacy"
    original_policy = policy_file.read_bytes()
    assert digest(original_policy) == policy["policy_sha256"]
    first = inputs / "first.dll"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "version.dll", first)
    os.link(first, inputs / "alias.dll")
    shutil.copyfile(first, inputs / "copy.dll")
    alternate = Path(str(first) + ":alternate")
    original = first.read_bytes()
    alternate.write_bytes(original)
    name = digest(original) + ".knstreamref"
    blob = store / name
    cmd = [fixture, "--retain-file", first, store]
    plain = root / "uninitialized"
    plain.mkdir()
    run([*cmd[:-1], plain], 41)
    assert not list(plain.iterdir())
    protected = root / "encrypted-source.bin"
    protected.write_bytes(original)
    set_encrypted(protected, True)
    if not encrypted:
        downgrade = run([fixture, "--retain-file", protected, store], 41)
        assert b"requires an EFS private store" in downgrade.stderr and not blob.exists()

    with ThreadPoolExecutor(max_workers=3) as pool:
        def publish(_):
            return subprocess.run(cmd, input=b"", capture_output=True, timeout=45).returncode
        results = list(pool.map(publish, range(3)))
    assert 0 in results and set(results) <= {0, 41}
    assert blob.read_bytes() == original and not os.path.samefile(first, blob)
    mark = blob.stat()
    assert bool(mark.st_file_attributes & 0x4000) == encrypted
    run([fixture, "--retain-file", protected, store], 0 if encrypted else 41)
    protected.unlink()
    for result in results:
        if result:
            run(cmd)
    run([fixture, "--retain-file", blob, store], 41)

    with subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as held:
        try:
            with ThreadPoolExecutor(max_workers=1) as pool:
                ready = pool.submit(held.stdout.readline)
                try:
                    assert ready.result(timeout=45).strip() == b"retained"
                    run(cmd)
                    assert blob.stat().st_ino == mark.st_ino and blob.stat().st_mtime_ns == mark.st_mtime_ns
                finally:
                    held.kill()
            held.communicate(timeout=15)
        finally:
            if held.poll() is None:
                held.kill()
                held.communicate(timeout=15)
    assert sorted(p.name for p in store.iterdir()) == sorted([name, policy_file.name])
    run([fixture, "--streams", inputs, store])
    observed = root / "observations"
    (inputs / "observations").rename(observed)
    for path in (alternate, inputs / "alias.dll", inputs / "copy.dll", first):
        path.unlink()
    inputs.rmdir()
    archive = observed / "archive.jsonl"
    lines = archive.read_bytes().splitlines()
    rows = [json.loads(line) for line in lines]
    assert len(rows) == 19 and not (observed / "10.knimagemap").exists() and not (observed / "19.knimagemap").exists()
    assert not inputs.exists() and blob.read_bytes() == original and blob.stat().st_ino == mark.st_ino

    def replay(i, member=blob, *, flag="/retained", expected=0, source=archive, product=cli):
        args = [product, "--offline", "!timeline", "mapped-from", source, observed / f"{i}.knimagemap", flag, member]
        result = run(args, expected)
        assert not result.stderr
        return json.loads(result.stdout)

    statuses = {1: "same_stream", 2: "same_stream", 3: "different_stream", 4: "different_stream", 5: "same_stream",
                6: "comparison_unavailable", 7: "comparison_unavailable", 8: "comparison_unavailable",
                9: "reference_not_retained", 11: "file_cleanup_completed", 12: "stream_unavailable",
                13: "source_stream_changed", 14: "comparison_unavailable", 15: "comparison_unavailable",
                16: "retention_not_recorded", 17: "retention_invalid", 18: "retention_invalid"}
    for i, expected in statuses.items():
        checked = expected in {"same_stream", "different_stream"}
        report = replay(i, expected=0 if checked else 1)
        actual = report["reference_stream"]
        assert report["status"] == "bound" and actual["status"] == expected
        verified = checked or i in (6, 8, 9, 11, 12, 13)
        assert actual["retention_verified"] == verified and ("reference_trust" in actual) == verified
        if verified:
            assert actual["reference_trust"] == "R-retained" and actual["supplied_bytes_match"]
            assert (actual["edge"] is not None) == (expected == "same_stream")
            ev = rows[i - 1]["evidence"]
            proof = report["edge"]["evidence"]["stream_comparison"]["retention"]
            assert proof["policy"] == policy["policy"] == ev["image_stream_store_policy"]
            assert proof["policy_sha256"] == digest(original_policy) == ev["image_stream_store_policy_sha256"]
            assert int(ev["image_stream_read_end_utc"]) <= int(proof["verified_utc"]) <= rows[i - 1]["timestampFileTime"]
            assert all(pointer[10:] in ev for pointer in proof["source_fields"])
            if i in (6, 8):
                assert "recorded_comparison" not in actual and actual["edge"] is None
        if i >= 16:
            raw = replay(i, flag="/reference")["reference_stream"]
            assert raw["status"] == "same_stream" and "retention_verified" not in raw
        if previous and i in (1, 4, 9):
            old = replay(i, flag="/reference", product=previous, expected=0 if checked else 1)
            assert old["reference_stream"]["status"] == expected and old["edge"]["to"] == report["edge"]["to"]
            assert "retention" not in old["edge"]["evidence"]["stream_comparison"]

    other = root / "other store"
    initialize(cli, other, encrypted)
    copied = other / name
    shutil.copyfile(blob, copied)
    assert replay(1, copied, expected=1)["reference_stream"]["status"] == "retained_policy_mismatch"
    assert replay(1, copied, flag="/reference")["reference_stream"]["status"] == "same_stream"
    inputs.mkdir()
    first.write_bytes(b"replacement at the original path")
    assert replay(1, first, flag="/reference", expected=1)["reference_stream"]["status"] == "reference_bytes_mismatch"
    assert replay(1)["reference_stream"]["retention_verified"]
    assert replay(1, root / "renamed.bin", expected=1)["reference_stream"]["status"] == "retained_name_mismatch"
    assert replay(1, plain / name, expected=1)["reference_stream"]["status"] == "retained_store_unavailable"
    changed_archive = root / "altered.jsonl"
    changed_archive.write_bytes(archive.read_bytes().replace(digest(original_policy).encode(), b"0" * 64, 1))
    unbound = replay(1, source=changed_archive, expected=1)
    assert unbound["status"] == "original_bytes_mismatch" and unbound["edge"] is None
    unverified = unbound["reference_stream"]
    assert set(unverified) == {"status", "retention_verified", "edge"}
    assert unverified["status"] == "original_unverified" and unverified["retention_verified"] is False and unverified["edge"] is None
    for path in (archive, observed / "1.knimagemap", blob, policy_file):
        alias = root / "sink"
        os.link(path, alias)
        original_bytes = path.read_bytes()
        if path == blob:
            assert replay(1, expected=1)["reference_stream"]["status"] == "retained_file_protection_mismatch"
        for stream in ("stdout", "stderr"):
            with alias.open("ab") as sink:
                streams = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                args = [cli, "--offline", "!timeline", "mapped-from", archive, observed / "1.knimagemap", "/retained", blob]
                result = subprocess.run(args, timeout=45, **streams)
            assert result.returncode == 2 and not result.stdout and not result.stderr and path.read_bytes() == original_bytes
        alias.unlink()
    if encrypted:
        set_encrypted(blob, False)
        assert replay(1, expected=1)["reference_stream"]["status"] == "retained_file_protection_mismatch"
        set_encrypted(blob, True)
    changed = bytes([original[0] ^ 1]) + original[1:]
    blob.write_bytes(changed)
    rejected = replay(1, expected=1)["reference_stream"]
    assert rejected["status"] == "reference_bytes_mismatch" and not rejected["retention_verified"] and not rejected["supplied_bytes_match"]
    run([fixture, "--retain-file", copied, store], 41)
    assert blob.read_bytes() == changed
    blob.unlink()
    orphan = store / (name + ".pending-1-2-3")
    orphan.write_bytes(original[:8])
    assert replay(1, expected=1)["reference_stream"]["status"] == "reference_unavailable"
    run([fixture, "--retain-file", copied, store])
    assert blob.read_bytes() == original and replay(1)["reference_stream"]["retention_verified"]
    assert orphan.read_bytes() == original[:8]
    assert policy_file.read_bytes() == original_policy
    print(policy["policy"], len(statuses), "post-exit receipts, 8 output alias checks, 3 racing publishers, verified retry after termination")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("fixture", type=Path)
    parser.add_argument("--previous-cli", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        for encrypted in (False, True):
            exercise(args.cli.resolve(), args.fixture.resolve(), args.previous_cli.resolve() if args.previous_cli else None,
                     Path(directory), encrypted)
