"""Compare a running process's creation image with held files, then replay after exit."""

import argparse
import ctypes as ct
from ctypes import wintypes as wt
import hashlib
import json
import os
from pathlib import Path
import queue
import runpy
import shutil
import struct
import subprocess
import tempfile
import threading


kernel = ct.WinDLL("kernel32", use_last_error=True)
kernel.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ct.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
kernel.CreateFileW.restype = wt.HANDLE
kernel.GetFileInformationByHandleEx.argtypes = [wt.HANDLE, wt.DWORD, ct.c_void_p, wt.DWORD]
kernel.CloseHandle.argtypes = [wt.HANDLE]
kernel.K32EnumProcessModules.argtypes = [wt.HANDLE, ct.POINTER(wt.HMODULE), wt.DWORD, ct.POINTER(wt.DWORD)]
kernel.K32GetModuleBaseNameW.argtypes = [wt.HANDLE, wt.HMODULE, wt.LPWSTR, wt.DWORD]
kernel.GetProcessTimes.argtypes = [wt.HANDLE] + [ct.POINTER(wt.FILETIME)] * 4
process_birth = runpy.run_path(str(Path(__file__).with_name("test-image-loader-window.py")))["process_birth"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compact(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def file_id(path):
    handle = kernel.CreateFileW(str(path), 0x80, 7, None, 3, 0x80, None)
    if handle == wt.HANDLE(-1).value:
        raise ct.WinError(ct.get_last_error())
    try:
        buf = ct.create_string_buffer(24)
        if not kernel.GetFileInformationByHandleEx(handle, 18, buf, len(buf)):
            raise ct.WinError(ct.get_last_error())
        volume, identifier = struct.unpack("<Q16s", buf.raw)
        return f"{volume}:{identifier.hex()}"
    finally:
        kernel.CloseHandle(handle)


def modules(handle):
    entries = (wt.HMODULE * 128)()
    used = wt.DWORD()
    if not kernel.K32EnumProcessModules(handle, entries, ct.sizeof(entries), ct.byref(used)) or used.value > ct.sizeof(entries):
        raise AssertionError("could not enumerate the owned fixture modules")
    result = {}
    for base in entries[:used.value // ct.sizeof(wt.HMODULE)]:
        name = ct.create_unicode_buffer(1024)
        if kernel.K32GetModuleBaseNameW(handle, base, name, len(name)):
            result[name.value.lower()] = base
    return result


def exercise(cli, root, parent):
    def run(args, code=0, product=cli):
        result = subprocess.run([product, *map(str, args)], capture_output=True, timeout=60)
        assert result.returncode == code, (args[0], result.returncode, result.stdout[-180:], result.stderr[-180:])
        return result.stdout

    source = root / "owned-image.exe"
    shutil.copyfile(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe", source)
    original_bytes = source.read_bytes()
    pe = struct.unpack_from("<I", original_bytes, 0x3c)[0]
    entry_rva = struct.unpack_from("<I", original_bytes, pe + 24 + 16)[0]
    namespace = root / "candidate"
    namespace.mkdir()
    ref = namespace / "candidate.exe"
    os.link(source, ref)
    original_id = file_id(source)
    assert file_id(ref) == original_id
    results = {}
    measured = {}
    target = subprocess.Popen([source, "/d", "/q", "/k", "echo KN_IMAGE_READY"], creationflags=subprocess.CREATE_NO_WINDOW,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        ready = queue.Queue()

        def wait_ready():
            for line in iter(target.stdout.readline, b""):
                if line.strip() == b"KN_IMAGE_READY":
                    ready.put(True)
                    return
            ready.put(False)

        threading.Thread(target=wait_ready, daemon=True).start()
        assert ready.get(timeout=20) and target.poll() is None
        birth = process_birth(kernel, int(target._handle))
        images = modules(int(target._handle))
        base = images[source.name]

        def capture(name, path, address=base, product=cli):
            case = root / (name + "-case")
            raw = run(["--verify-process-image", target.pid, birth, path, hex(address), hex(entry_rva), 32,
                       case, "--allow-residency"], product=product)
            report = root / (name + ".json")
            report.write_bytes(raw)
            payload = json.loads(raw)
            assert payload["status"] == "recorded" and payload["original_claim_recorded"]
            assert payload["reference_sha256"] == sha(original_bytes)
            results[name] = (report, case, payload)
            return payload

        if parent:
            assert "primary_image_file" not in capture("previous", ref, product=parent)
        capture("original", source)
        capture("alias", ref)
        capture("other-range", ref, images["ntdll.dll"])
        # Reuse precisely the same candidate pathname and bytes while the original
        # process keeps running. Its creation section still identifies the first file.
        old = root / "before-rebind"
        assert namespace.resolve().parent == old.resolve().parent == root.resolve()
        namespace.rename(old)
        namespace.mkdir()
        shutil.copyfile(source, ref)
        new_id = file_id(ref)
        assert new_id != original_id and ref.read_bytes() == original_bytes
        capture("rebound", ref)
        denied = root / "execute-denied.exe"
        shutil.copyfile(source, denied)
        denied_id = file_id(denied)
        acl = Path(os.environ["SystemRoot"]) / "System32" / "icacls.exe"
        subprocess.run([acl, denied, "/deny", "*S-1-1-0:(X)"], check=True, capture_output=True, timeout=20)
        try:
            capture("denied", denied)
        finally:
            subprocess.run([acl, denied, "/remove:d", "*S-1-1-0"], check=True, capture_output=True, timeout=20)
        measured = {"original": original_id, "alias": original_id, "other-range": original_id,
                    "rebound": new_id, "denied": denied_id}
    finally:
        try:
            target.communicate(b"exit\r\n", timeout=10)
        except subprocess.TimeoutExpired:
            target.kill()
            target.communicate(timeout=10)
    assert target.returncode == 0
    boot = ct.create_string_buffer(64)
    returned = wt.DWORD()
    query = ct.WinDLL("ntdll").NtQuerySystemInformation
    query.argtypes = [wt.DWORD, ct.c_void_p, wt.DWORD, ct.POINTER(wt.DWORD)]
    known_boot = query(90, boot, len(boot), ct.byref(returned)) >= 0 and returned.value >= 16 and any(boot.raw[:16])
    boot_id = boot.raw[:16].hex() if known_boot else ""
    # Replay can use only the source report and retained case. Remove both names
    # of the first file and the replacement originally passed to the verifier.
    source.unlink()
    (old / ref.name).unlink()
    ref.unlink()
    denied.unlink()
    original_hashes = {path: sha(path.read_bytes()) for report, case, _ in results.values()
                       for path in (report, *case.iterdir()) if path.is_file()}
    reads = 0

    def replay(report, case, expected=0, pinned=None):
        nonlocal reads
        reads += 1
        return json.loads(run(["--offline", "!kmon", "replay-image-source", report, pinned or sha(report.read_bytes()),
                               case, "/json"], code=expected))

    for name, (report, case, saved) in results.items():
        result = replay(report, case)
        assert result["status"] == "replayed" and result["original_claim_matched"]
        if name == "previous":
            assert "primary_image_file" not in result
            continue
        receipt = saved["primary_image_file"]
        relation = result["primary_image_file"]
        statement = receipt["statement"]
        assert receipt["schema"] == "kn.process_primary_image_file.v1" and receipt["local_protection"]
        assert statement == relation["statement"] and statement["original_file_identity"] == measured[name]
        assert statement["recipe_sha256"] == saved["recipe_sha256"] and statement["reference_sha256"] == sha(original_bytes)
        assert int(statement["pid"]) == target.pid and int(statement["creation_filetime"]) == birth
        assert statement["boot_id"] == boot_id
        assert int(statement["started_filetime"]) and int(statement["returned_filetime"])
        if name in ("original", "alias", "other-range"):
            edge = relation["edge"]
            assert relation["status"] == "bound" and statement["status_code"] == "0"
            assert edge["kind"] == "mapped_from" and edge["scope"] == "process_creation_image"
            assert edge["target_id"] == f"process:{target.pid}:{birth}"
            assert edge["from"] == f"process-creation-image:{boot_id or saved['recipe_sha256']}:{target.pid}:{birth}"
            assert edge["to"] == f"volume-file:{original_id}:{saved['recipe_sha256']}"
            assert edge["report_sha256"] == sha(report.read_bytes()) and edge["receipt_pointer"] == "/primary_image_file/statement"
        elif name == "rebound":
            assert relation["status"] == "not_established" and relation["edge"] is None
            assert statement["status_domain"] == "ntstatus" and int(statement["status_code"]) == 0xc0000001
        else:
            assert relation["status"] == "query_unavailable" and relation["edge"] is None
            assert statement["step"] == "reopen_file" and statement["status_domain"] == "win32" and int(statement["status_code"]) == 5

    report, case, saved = results["original"]
    receipt = saved["primary_image_file"]
    altered = root / "altered.json"
    protection = runpy.run_path(str(Path(__file__).with_name("test-snapshot-boot.py")))["Protection"]()
    policy, plain = protection.decode(bytes.fromhex(receipt["local_protection"]))
    assert plain == b"kn.process_primary_image_file.v1:" + compact(receipt["statement"])
    for claim, status in (
        ({**receipt, "statement": {**receipt["statement"], "pid": str(target.pid + 1)}}, "local_protection_unverified"),
        ({**receipt, "local_protection": protection.alternate_policy(plain, "LOCAL=user").hex()}, "local_protection_unverified"),
        (results["alias"][2]["primary_image_file"], "original_mismatch"),
        (results["rebound"][2]["primary_image_file"], "original_mismatch"),
        ({**receipt, "schema": "unknown"}, "invalid_receipt"),
        (None, "not_measured"),
    ):
        altered.write_bytes(compact({**saved, "primary_image_file": claim}))
        tested = replay(altered, case)
        assert tested["original_claim_matched"] and tested["primary_image_file"] == {"status": status, "edge": None}
    altered.write_bytes(compact({key: value for key, value in saved.items() if key != "primary_image_file"}))
    assert "primary_image_file" not in replay(altered, case)
    rejected = replay(report, results["other-range"][1], expected=1)
    assert not rejected["original_claim_matched"] and "primary_image_file" not in rejected
    assert all(sha(path.read_bytes()) == digest for path, digest in original_hashes.items())
    store = root / "archive"
    initialized = json.loads(run(["--offline", "!kmon", "init-store", store, "/acl-only", "/json"]))
    assert initialized["root_acl_verified"]
    pin = sha(report.read_bytes())
    direct = replay(report, case)
    archived = json.loads(run(["--offline", "!kmon", "journal-image-source", report, pin, store, "1", case, "/json"]))
    assert archived["closed"] and archived["indexed"] and archived["report_sha256"] == pin
    held = store / archived["report_path"]
    assert held.read_bytes() == report.read_bytes()
    assert case.resolve().parent == report.resolve().parent == root.resolve()
    case.rename(root / "retired-case")
    report.rename(root / "retired-report")
    closed = json.loads(run(["--offline", "!kmon", "replay-image-source", held, pin, "/json"]))
    assert closed == direct
    print(f"{len(measured)} native file comparisons, {reads + 1} post-exit replays, {len(original_hashes)} unchanged originals and one closed archive")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--previous", type=Path, help="also replay a capture created by the preceding product")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as name:
        exercise(args.exe.resolve(strict=True), Path(name), args.previous.resolve(strict=True) if args.previous else None)
