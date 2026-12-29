"""Owned LoadLibrary MEM_IMAGE -> live capture -> private journal -> post-exit replay."""
import argparse
import contextlib
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import queue
import runpy
import struct
import subprocess
import sys
import tempfile
import threading

from image_claim_oracle import check_original_claim, check_report, normalized_pe, unpack_recipe


def child(path, mode):
    assert mode in ("clean", "modified", "denied", "interrupted")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LoadLibraryExW.argtypes = [wintypes.LPCWSTR, wintypes.HANDLE, wintypes.DWORD]
    kernel.LoadLibraryExW.restype = wintypes.HMODULE
    kernel.FreeLibrary.argtypes = [wintypes.HMODULE]
    kernel.FreeLibrary.restype = wintypes.BOOL
    kernel.GetProcAddress.argtypes = [wintypes.HMODULE, ctypes.c_char_p]
    kernel.GetProcAddress.restype = ctypes.c_void_p
    kernel.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, wintypes.DWORD]
    kernel.VirtualAlloc.restype = ctypes.c_void_p
    kernel.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD]
    kernel.VirtualFree.restype = wintypes.BOOL
    kernel.VirtualProtect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    kernel.VirtualProtect.restype = wintypes.BOOL

    class MemoryInfo(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("allocation", ctypes.c_void_p), ("allocation_protect", wintypes.DWORD),
                    ("partition", wintypes.WORD), ("size", ctypes.c_size_t), ("state", wintypes.DWORD),
                    ("protect", wintypes.DWORD), ("type", wintypes.DWORD)]

    kernel.VirtualQuery.argtypes = [ctypes.c_void_p, ctypes.POINTER(MemoryInfo), ctypes.c_size_t]
    kernel.VirtualQuery.restype = ctypes.c_size_t
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetCurrentProcessId.restype = wintypes.DWORD
    kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(wintypes.FILETIME)] * 4
    kernel.GetProcessTimes.restype = wintypes.BOOL
    raw = Path(path).read_bytes()
    nt = struct.unpack_from("<I", raw, 0x3c)[0]
    optional = nt + 24
    preferred = struct.unpack_from("<Q", raw, optional + 24)[0]
    size = struct.unpack_from("<I", raw, optional + 56)[0]
    assert raw[nt:nt + 4] == b"PE\0\0" and struct.unpack_from("<H", raw, nt + 4)[0] == 0x8664
    assert struct.unpack_from("<I", raw, optional + 16)[0] == 0, "owned DLL has no entry point"
    reserved = kernel.VirtualAlloc(preferred, size, 0x2000, 0x01)
    module = None
    denied_at = None
    try:
        module = kernel.LoadLibraryExW(str(Path(path).resolve()), None, 0x1100)
        if not module:
            raise ctypes.WinError(ctypes.get_last_error())
        address = kernel.GetProcAddress(module, b"KnOwnedImageProbe")
        assert address and module != preferred, "real loader relocation is required"
        region = MemoryInfo()
        assert kernel.VirtualQuery(address, ctypes.byref(region), ctypes.sizeof(region)) == ctypes.sizeof(region)
        assert region.type == 0x1000000 and region.state == 0x1000 and region.protect == 0x20 and region.allocation == module
        rva = address - module
        expected = bytes(normalized_pe(raw, module, rva, 64))
        assert ctypes.string_at(address, 64) == expected and int.from_bytes(expected[:8], "little") == address
        if mode == "modified":
            old, restored = wintypes.DWORD(), wintypes.DWORD()
            assert kernel.VirtualProtect(address, 64, 0x04, ctypes.byref(old))
            try:
                ctypes.c_ubyte.from_address(address + 32).value ^= 1
            finally:
                assert kernel.VirtualProtect(address, 64, old.value, ctypes.byref(restored))
        assert kernel.VirtualQuery(address, ctypes.byref(region), ctypes.sizeof(region)) == ctypes.sizeof(region)
        # VirtualQuery retains MEM_IMAGE for a modified copy-on-write image page.
        # This test asserts mapped byte provenance, never page sharing or execution.
        assert region.type == 0x1000000 and region.protect == 0x20
        if mode == "denied":
            # Keep the private test image mapped, but deny reads of its unused probe.
            old = wintypes.DWORD()
            assert kernel.VirtualProtect(address, 64, 0x01, ctypes.byref(old))
            denied_at = address
            assert kernel.VirtualQuery(address, ctypes.byref(region), ctypes.sizeof(region)) == ctypes.sizeof(region)
            assert region.type == 0x1000000 and region.protect == 0x01 and region.allocation == module
        times = [wintypes.FILETIME() for _ in range(4)]
        assert kernel.GetProcessTimes(kernel.GetCurrentProcess(), *(ctypes.byref(value) for value in times))
        print(json.dumps({"pid": kernel.GetCurrentProcessId(), "creation": times[0].dwHighDateTime << 32 | times[0].dwLowDateTime,
                          "base": module, "preferred": preferred, "rva": rva, "type": region.type, "protection": region.protect}), flush=True)
        assert sys.stdin.readline().strip() == "release", "parent explicitly releases the owned image"
    finally:
        if denied_at:
            restored = wintypes.DWORD()
            assert kernel.VirtualProtect(denied_at, 64, old.value, ctypes.byref(restored))
        if module:
            assert kernel.FreeLibrary(module)
        if reserved:
            assert kernel.VirtualFree(reserved, 0, 0x8000)


def load_json(data):
    def distinct(items):
        result = dict(items)
        if len(result) != len(items):
            raise AssertionError("duplicate JSON key")
        return result

    def invalid(value):
        raise AssertionError(f"invalid JSON number {value}")

    return json.loads(data, object_pairs_hook=distinct, parse_constant=invalid)


@contextlib.contextmanager
def owned_image(image, mode, probe, check):
    ready = queue.Queue()
    command = [sys.executable, "-B", str(Path(__file__).resolve()), "--child", str(image), mode]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True, encoding="utf-8", creationflags=subprocess.CREATE_NO_WINDOW) as target:
        reader = threading.Thread(target=lambda: ready.put(target.stdout.readline()), daemon=True)
        try:
            reader.start()
            line = ready.get(timeout=30)
            if not line:
                raise AssertionError(target.communicate(timeout=10)[1])
            identity = load_json(line)
            reader.join(timeout=1)
            check(not reader.is_alive() and target.poll() is None and identity["pid"] == target.pid and
                  identity["base"] != identity["preferred"] and identity["type"] == 0x1000000 and
                  identity["rva"] == probe and identity["protection"] == (0x01 if mode == "denied" else 0x20),
                  "owned relocated MEM_IMAGE contains the pinned object")
            yield identity
            check(target.poll() is None, "journals closed while the target was still present")
            rest, errors = target.communicate("release\n", timeout=10)
            check(target.returncode == 0 and not rest and not errors, "observed unload and child exit precede replay")
        finally:
            if target.poll() is None:
                target.kill()
                target.wait(timeout=10)
            if reader.ident is not None:
                reader.join(timeout=2)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(document):
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def pin_change(raw):
    """Derive the one permitted change from the built fixture before any child starts."""
    nt = struct.unpack_from("<I", raw, 0x3c)[0]
    optional = nt + 24
    preferred = struct.unpack_from("<Q", raw, optional + 24)[0]
    table = optional + struct.unpack_from("<H", raw, nt + 20)[0]
    candidates = []
    for index in range(struct.unpack_from("<H", raw, nt + 6)[0]):
        offset = table + index * 40
        if raw[offset:offset + 8].rstrip(b"\0") != b".text":
            continue
        rva, size, start = struct.unpack_from("<III", raw, offset + 12)
        # The fixture's exported object has a DIR64 self pointer and a fixed 56-byte tail.
        tail = b"ABCDQRST" + bytes(48)
        position = raw.index(tail, start + 8, start + size) - 8
        assert raw.count(tail, start + 8, start + size) == 1
        probe = rva + position - start
        assert raw[position:position + 8] == struct.pack("<Q", preferred + probe)
        candidates.append(probe)
    probe, = candidates
    change = {"schema": "kn.authorized_image_changes.v1", "image_sha256": digest(raw), "issuer": "owned-probe-build",
              "policy_epoch": "1", "not_before_filetime": "1", "not_after_filetime": "18446744073709551615",
              "comparison_policy": "kn.executable_page.direct.v1", "hash_basis": "non_fixup_compared_bytes.v1",
              "changes": [{"rva": str(probe + 32), "length": "1", "before_sha256": digest(b"\0"),
                           "after_sha256": digest(b"\1")}]}
    manifest = encode(change)
    policy = {"schema": "kn.image_approval_policy.v1", "policy_id": "owned-probe-approval", "policy_epoch": "1",
              "not_before_filetime": "1", "not_after_filetime": "18446744073709551615",
              "approvals": [{"image_sha256": change["image_sha256"], "manifest_sha256": digest(manifest),
                             "issuer": change["issuer"]}]}
    return probe, manifest, encode(policy)


def acquire(exe, command, mode, check):
    if mode == "interrupted":
        # Reuse the isolated console and its membership check. This never signals the caller's console.
        helper = runpy.run_path(str(Path(__file__).with_name("test-live-image-recipe.py")))
        diagnostic = helper["run_console_capture"](exe, command, 1)
        check(diagnostic["code"] == 1 and not diagnostic["stderr"], "Ctrl+Break returned a capture failure")
        return diagnostic["stdout"].encode("utf-8")
    result = subprocess.run([str(exe), *map(str, command)], capture_output=True, timeout=60)
    check(result.returncode == 0 and not result.stderr, f"{mode} capture exited {result.returncode}")
    return result.stdout


def native_user_ceiling():
    class SystemInfo(ctypes.Structure):
        _fields_ = [
            ("processor", wintypes.DWORD), ("page_size", wintypes.DWORD),
            ("minimum", ctypes.c_void_p), ("maximum", ctypes.c_void_p), ("mask", ctypes.c_size_t),
            ("count", wintypes.DWORD), ("type", wintypes.DWORD), ("granularity", wintypes.DWORD),
            ("level", wintypes.WORD), ("revision", wintypes.WORD),
        ]

    query = ctypes.WinDLL("kernel32").GetNativeSystemInfo
    query.argtypes = [ctypes.POINTER(SystemInfo)]
    query.restype = None
    info = SystemInfo()
    query(ctypes.byref(info))
    return info.maximum


def check_observations(identity, captured, recipe, expected, mode, check):
    stopped = mode == "interrupted"
    complete = mode in ("clean", "modified")
    payload = recipe["payload"]
    result = captured["result"]
    check(captured["status"] == ("interrupted" if stopped else "recorded") and
          not captured["execution_observed"] and captured["original_claim_recorded"], "original acquisition outcome")
    ownership = {"clean": "owned_verified", "modified": "owned_modified"}.get(mode, "owned_unverified")
    check(result["ownership"] == ownership and int(result["requested_bytes"]) == 64 and
          int(result["compared_bytes"]) == (64 if complete else 0), f"{mode} preserves the comparison denominator")
    if complete:
        observed = bytes.fromhex(result["observed_hex"])
        check(len(observed) == 64 and expected[:8] == struct.pack("<Q", identity["base"] + identity["rva"]),
              "independent DIR64 relocation points to the observed probe")
        differences = [i for i in range(64) if expected[i] != observed[i]]
        check(differences == ([32] if mode == "modified" else []), "exact owned mutation outside the fixup")
    mapping = result["mapping"]
    if not stopped:
        check(mapping["status"] == "consistent_observations" and mapping["native_image_mapping_observed"],
              "before/after/final native queries retain actual MEM_IMAGE allocation")
    check(not any(mapping[key] for key in ("original_backing_verified", "physical_identity_known", "aba_excluded", "mapping_lifetime_bound")),
          "MEM_IMAGE alone does not prove sharing, backing or continuous mapping lifetime")
    read_set = payload["read_set"]
    reads = read_set["reads"]
    ceiling = native_user_ceiling()
    check(payload["virtual_address_bits"] == "48" and identity["base"] + identity["rva"] + 63 <= ceiling < 1 << 47 and
          captured["source_initialization"]["user_maximum"] == str(ceiling), "legacy process image and native OS ceiling")
    shape = dict(virtual_bits="48", pointer_bytes="8", physical_bits=None, legacy_assumed=True,
                 user_maximum=str(ceiling), kernel_minimum="0")
    check(reads and all(r["address_shape"] == shape for r in reads), "original read shapes include the OS user ceiling")
    invoked = [r for r in reads if r["source_invoked"]]
    check(read_set["operation_id"] == captured["operation_id"] and
          read_set["target_id"] == f'process:{identity["pid"]}:{identity["creation"]}' and
          read_set["recording_complete"] is True and read_set["cancelled"] is stopped and
          int(read_set["attempts"]) == len(reads) and int(read_set["unrecorded_attempts"]) == 0,
          "original target, cancellation and receipt denominator")
    check(int(read_set["charged_source_calls"]) == len(invoked) and
          int(read_set["charged_requested_bytes"]) == sum(int(r["requested_bytes"]) for r in invoked),
          "charge exactly the source work that occurred")
    matching = [r for r in invoked if int(r["address"]) == identity["base"] + identity["rva"]]
    if not stopped:
        check(len(matching) == (2 if mode == "modified" else 1), "only the changed range requires confirmation")
    for index, receipt in enumerate(reads, 1):
        read = receipt["read"]
        check(type(receipt["source_invoked"]) is bool and read["read_receipt_id"] == str(index) and read["operation_id"] == captured["operation_id"],
              "every read retains its position and operation")
        if not receipt["source_invoked"]:
            continue
        check(read["backend_contract"] == "win32_read_process_memory" and receipt["residency_consent"] and
              read["identity_revalidated"] and read["native_status_domain"] == "win32" and
              read["backend_copy_attempted"] is True and read["driver_abi"] is None and
              read["transport_status_domain"] == "unavailable" and read["transport_status"] is None and
              read["transport_succeeded"] is None and receipt["fallback"] is None,
              "handle-based reads retain Win32 identity and never claim driver transport")
    if mode == "denied":
        read = matching[0]["read"]
        check(type(read["native_status"]) is int and 0 < read["native_status"] <= 0xffffffff and
              type(read["transferred_bytes"]) is int and read["transferred_bytes"] == 0 and read["spans"] and
              all(not span["bytes_hex"] for span in read["spans"]) and int(result["failed_bytes"]) == 64,
              "an inaccessible image retains the original read error without parser bytes")
    error = matching[0]["read"]["native_status"] if mode == "denied" else "n/a"
    print(f"[image.mapped.observation] mode={mode} attempts={len(reads)} calls={len(invoked)} "
          f"compared={result['compared_bytes']} failed={result['failed_bytes']} denied_win32={error}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--dll", type=Path, required=True)
    parser.add_argument("--fixtures", type=Path, required=True)
    args = parser.parse_args()
    checks = 0

    def check(value, message):
        nonlocal checks
        assert value, message
        checks += 1

    def run(arguments, code=0):
        result = subprocess.run([str(args.exe.resolve()), *map(str, arguments)], capture_output=True, text=True, encoding="utf-8", timeout=60)
        action = arguments[2] if arguments[0] == "--offline" else arguments[0]
        check(result.returncode == code, f"{action} exited {result.returncode}")
        return load_json(result.stdout)

    with tempfile.TemporaryDirectory(prefix="mapped-image-", dir=args.fixtures) as temporary:
        root = Path(temporary)
        inventory = run(["--capabilities"])
        paths, = (row["address_paths"] for row in inventory["capabilities"] if
                  (row["domain"], row["operation"], row["backend"]) == ("image", "capture_verification", "process_handle"))
        path = [p for p in paths if p["decoder"] == "amd64_pe_dir64"]
        check(path == [dict(reader="process_observation_source", decoder="amd64_pe_dir64", range="user",
                            basis="legacy_la48_os_user_ceiling", virtual_bits=[48], descriptor_pointer_bytes=8,
                            decoded_field_bytes=8, direct_probe=None)], "live image reader and field contract")
        store = root / "private"
        check(run(["--offline", "!kmon", "init-store", store, "/acl-only"])["status"] == "ready", "explicit owned private store")
        # Pad all copies identically. The unmapped overlay leaves time to signal after case creation.
        built = args.dll.read_bytes()
        raw = built.ljust(32 * 1024 * 1024, b"\0")
        reference_digest = digest(raw)
        probe, change_bytes, policy_bytes = pin_change(raw)
        anchor = digest(policy_bytes)
        change_path, policy_path = root / "change.knchange", root / "policy.knapproval"
        modes = ("clean", "modified", "denied", "interrupted")
        first_capture = None
        for identifier, mode in enumerate(modes, 1):
            image = root / (mode + ".dll")
            image.write_bytes(raw)
            change_path.write_bytes(change_bytes)
            policy_path.write_bytes(policy_bytes)
            check(digest(image.read_bytes()) == reference_digest and digest(policy_path.read_bytes()) == anchor and
                  change_path.read_bytes() == change_bytes,
                  "original reference and preselected approval are present before the child starts")
            with owned_image(image, mode, probe, check) as identity:
                case = root / (mode + "-case")
                report = root / (mode + ".json")
                command = ["--verify-process-image", identity["pid"], identity["creation"], image, f'{identity["base"]:x}',
                           f'{probe:x}', "64", case, "--allow-residency"]
                original = acquire(args.exe.resolve(), command, mode, check)
                report.write_bytes(original)
                pin = digest(original)
                captured = load_json(original)
                publication = (case / "recipe.knverify").read_bytes()
                document = load_json(publication)
                recipe = unpack_recipe(document)
                payload = recipe["payload"]
                check(recipe["schema"] == "kn.image_recipe.v3" and payload["reference_sha256"] == reference_digest and
                      (int(payload["image_base"]), int(payload["rva"]), int(payload["length"])) == (identity["base"], probe, 64),
                      "reference bytes and original observation scope match the planned acquisition")
                check_observations(identity, captured, recipe, normalized_pe(raw, identity["base"], probe, 64), mode, check)
                archived = run(["--offline", "!kmon", "journal-image", case, store, identifier])
                check(archived["closed"] and archived["indexed"] and archived["reference_created"] == (identifier == 1), "live capture archived with shared exact reference")
                if first_capture is None:
                    first_capture = store / archived["capture_path"]
                else:
                    mismatch = run(["--offline", "!kmon", "replay-image-source", report, pin, first_capture], code=1)
                    check(mismatch["status"] == "image_case_mismatch" and not mismatch["original_claim_matched"],
                          "the same reference cannot bind the report to another acquisition")
                source_id = identifier + 200
                acquisition = run(["--offline", "!kmon", "journal-image-source", report, pin, store, source_id, case])
                check(acquisition["closed"] and acquisition["indexed"] and acquisition["report_committed"] and
                      acquisition["capture_status"] == captured["status"] and acquisition["report_sha256"] == pin and
                      (store / acquisition["report_path"]).read_bytes() == original and
                      (store / acquisition["capture_path"]).read_bytes() == publication,
                      "source journal commits the exact stdout and original comparison")
                source = run(["--offline", "!kmon", "replay-image-source", report, pin, case])
                check(source["capture_status"] == captured["status"] and source["original_claim_matched"] and
                      source["source_initialization"]["status"] == "ready", "acquisition started on the intended process")
                before_exit = run(["--offline", "!kmon", "replay-image", case])
            image.unlink()
            report.unlink()
            (case / "recipe.knverify").unlink()
            (case / (reference_digest + ".knblob")).unlink()
            case.rmdir()
            retained = run(["--offline", "!kmon", "replay-image-source", store / acquisition["report_path"], pin])
            check(encode(retained) == encode(source), "source replay after unload and original removal matches pre-exit replay")
            budget = run(["--offline", "!kmon", "store", store, "/retention"])["collection_retention"]
            row = next(r for r in budget["roots"] if r["collection_id"] == str(source_id))
            complete = mode in ("clean", "modified")
            check(row["class"] == ("first_observation" if complete else "observation_gap") and
                  row["source_copies"]["report_sha256"] == pin, "a closed partial acquisition remains a coverage gap")
            replayed = run(["--offline", "!kmon", "replay-image", store / archived["capture_path"]])
            check(replayed["status"] == "replayed" and replayed["recorded_result"] == captured["result"] and
                  encode(replayed) == encode(before_exit), "exact managed replay after target and case removal")
            check_original_claim(document, replayed)
            check_report(recipe, raw, replayed)
            check(replayed["result"] == captured["result"], "original comparison survives managed replay")
            check(replayed.get("capture_interrupted") is True if mode == "interrupted" else "capture_interrupted" not in replayed,
                  "only an interrupted capture has the replay cancellation flag")
            assessed = run(["--offline", "!kmon", "assess-image", store / archived["capture_path"], change_path, policy_path, anchor])
            check(assessed["reference_trust"] == "R-approved" and assessed["comparison_complete"] == complete,
                  "approval of the exact reference remains separate from coverage")
            decision = {"clean": "no_observed_change", "modified": "all_observed_changes_authorized"}.get(mode, "incomplete_comparison")
            state = {"clean": "not_applied", "modified": "authorized"}.get(mode, "not_fully_compared")
            check(assessed["decision"] == decision and assessed["rules"][0]["state"] == state,
                  f"{mode} retains the expected non-fixup rule and coverage")
            check(assessed["authorized_changed_bytes"] == ("1" if mode == "modified" else "0") and assessed["unexplained_changed_bytes"] == "0", "exact approved byte denominator")
            # Historical approval v1 embeds the exact replay encoding from before the CLI stop flag.
            embedded = replayed.copy()
            if mode == "interrupted":
                del embedded["capture_interrupted"]
            check(encode(assessed["replay"]) == encode(embedded) and not assessed["issuer_signature_verified"] and
                  not assessed["current_image_state_known"], f"{mode} approval preserves the embedded original claim")
            approval = run(["--offline", "!kmon", "journal-image-approval", store / archived["capture_path"],
                            change_path, policy_path, anchor, store, identifier + 100])
            check(approval["closed"] and approval["indexed"] and not approval["current_approval_established"], "managed capture retains historical approval after target exit")
            change_path.unlink()
            policy_path.unlink()
            denied = run(["--offline", "!kmon", "replay-image-approval", store / approval["approval_path"], "0" * 64], code=1)
            check(denied["issue"] == "recorded_policy_anchor_mismatch" and not denied["original_assessment_reproduced"],
                  "a different policy pin cannot reproduce the assessment")
            historical = run(["--offline", "!kmon", "replay-image-approval", store / approval["approval_path"], anchor])
            check(historical["status"] == "reproduced" and historical["original_assessment_reproduced"] and
                  encode(historical["assessment"]) == encode(historical["recorded_assessment"]), "exact historical result survives original policy and manifest deletion")
            check(historical["assessment"]["decision"] == assessed["decision"] and
                  encode(historical["assessment"]["replay"]) == encode(embedded) and
                  historical["assessment"]["authorized_changed_bytes"] == assessed["authorized_changed_bytes"], "retained approval preserves exact native byte result")
            check_original_claim(document, historical["assessment"]["replay"])
            check_report(recipe, raw, historical["assessment"]["replay"])
            approved_membership = run(["--offline", "!kmon", "journal", store / "collections" / str(identifier + 100), "/index"])
            check(approved_membership["closed"] and approved_membership["committed_approval_paths"] == [approval["approval_path"]] and
                  approved_membership["unique_paths"] == "6" and not approved_membership["replay_established"], "five original approval members plus closure ledger")
            disclosure_root = root / (mode + "-disclosure")
            redacted = run(["--offline", "!kmon", "redact-image", store / archived["capture_path"], disclosure_root, "/acl-only"])
            check(redacted["status"] == "ready", "managed capture supports original-policy count redaction")
            manifest = load_json((disclosure_root / "redaction.knredact").read_bytes())
            check(manifest["source_file_sha256"] == hashlib.sha256((store / archived["capture_path"]).read_bytes()).hexdigest() and
                  manifest["source_semantic_sha256"] == document["publication_sha256"] and not manifest["transfer_authorized"],
                  "redaction links exact managed original and grants no transfer approval")
            recovered = run(["--offline", "!kmon", "journal", store / "collections" / str(identifier), "/index"])
            check(recovered["closed"] and recovered["committed_direct_capture_paths"] == [archived["capture_path"]] and
                  not recovered["replay_established"], "separate committed membership and semantic replay")
        check(run(["--offline", "!kmon", "privacy", store, "/audit"])["status"] == "ready", "all archived outputs remain private")
    print(f"[image.mapped.journal] checks={checks} cases={len(modes)} children_remaining=0 "
          f"dll_sha256={digest(built)} reference_sha256={reference_digest}")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("This test requires Python assertions.")
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        child(sys.argv[2], sys.argv[3])
    else:
        main()
