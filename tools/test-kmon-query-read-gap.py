"""Exercise original zero-transfer KMON failures and independently read the archived inputs on Windows."""
import argparse
from contextlib import ExitStack
import ctypes
import json
import msvcrt
from pathlib import Path
import runpy
import struct
import sys
import tempfile
import uuid

from etl_reader_process import WindowsFiles
from windows_private_archive import extend_sparse_file, private_archive_stream


HERE = Path(__file__).resolve().parent
inputs_test = runpy.run_path(str(HERE / "test-kmon-query-inputs.py"))
collect, run, archive, sha = (inputs_test[key] for key in ("COLLECT", "run", "archive", "sha"))
paused_publisher = runpy.run_path(str(HERE / "test-kmon-query-archive.py"))["paused_publisher"]
ROLES = ("bundle", "mapping", "allocation")
MEMBERS = ("comparison", "source", "recipe", "reference", *ROLES)
CAPS = (2 << 20, 12 << 10, 12 << 10)


def operands(paths):
    return [arg for role, path in paths.items() for arg in ("--" + role, path)]


def inspect_members(body, role, efs, reader_pin, sources):
    magic, flags, reader = struct.unpack_from("<8sI32s", body)
    assert magic == b"KNKQARC3" and flags == 2 * (1 + ROLES.index(role)) + int(efs) and reader.hex() == reader_pin
    offset = 44 + len(MEMBERS) * 36
    ranges = {}
    for i, name in enumerate(MEMBERS):
        size, pin = struct.unpack_from("<I32s", body, 44 + i * 36)
        if name in sources:
            retained = body[offset:offset + size]
            assert retained == sources[name].read_bytes() and sha(retained) == pin.hex()
            ranges[name] = (offset, size)
        else:
            assert (size, pin) == (0, bytes(32))
        offset += size
    assert offset == len(body)
    return ranges


def recovery_and_cleanup(auth, full, target, members, ranges, store, policy, check_gap):
    body = target.read_bytes()
    archive_args = [*auth, "--archive", target, "--archive-sha256", sha(body), "--private-workspace", store]
    member = "mapping"
    for label, cut, needed in (("short-header", 9, members), ("last-member", ranges[member][0] + 17, {member: members[member]}),
                               ("complete", len(body), {})):
        pending = store / (".knqueryarchive.pending-" + uuid.uuid4().hex)
        with private_archive_stream(WindowsFiles(), pending, policy, create=True) as stream:
            stream.write(body[:cut])
        dest = store / (label + ".knqueryarchive")
        args = ["recover", *auth, "--out", dest, "--pending", pending, "--pending-sha256", sha(body[:cut])]
        if label == "last-member":
            bad = members[member].with_name("substitute.bin")
            data = members[member].read_bytes()
            bad.write_bytes(b"X" + data[1:])
            assert archive([*args, "--mapping", bad], 1)["status"] == "rejected"
        wrong = args.copy()
        wrong[wrong.index("--retain-read-gap") + 1] = "mapping"
        assert archive([*wrong, *operands(needed)], 1)["status"] == "rejected"
        assert pending.read_bytes() == body[:cut] and not dest.exists()
        saved = archive([*args, *operands(needed)])
        assert saved["status"] == "recovered_with_gap" and saved["read_gap"] == check_gap
        assert int(saved["retained_prefix_bytes"]) == cut and int(saved["appended_bytes"]) == len(body) - cut
        assert dest.read_bytes() == body and not pending.exists()

    stopped = store / "stopped.knqueryarchive"
    child = paused_publisher([*full, "--out", stopped], before_native=True)
    try:
        scratch, = store.glob(".knquery-replay-*")
        clear = ["discard-replay", *archive_args, "--scratch", scratch]
        assert archive(clear, 1)["reason"] == "replay workspace is still in use"
    finally:
        child.kill()
        child.communicate(timeout=10)
    copies = {path: path.read_bytes() for path in scratch.rglob("*") if path.is_file()}
    omitted = scratch / "observation.kncase.knallocation"
    assert not omitted.exists() and not stopped.exists()
    omitted.write_bytes(b"unattributed")
    assert archive(clear, 1)["status"] == "rejected" and omitted.read_bytes() == b"unattributed"
    assert all(path.read_bytes() == data for path, data in copies.items())
    omitted.unlink()
    cleared = archive(clear)
    assert cleared["status"] == "discarded" and cleared["read_gap"] == check_gap and not scratch.exists()
    assert cleared["removed_copy_files"] == len(copies) - 1


def exercise(exe, fixture, store, policy, root, previous):
    report, case, _, birth = collect(exe, fixture, root / "owned")
    receipts = root / "receipts"
    receipts.mkdir()
    bundle = root / "input.kncase"
    paths = [bundle, *(receipts / (bundle.name + ".kn" + role) for role in ROLES[1:])]
    original = report.parent / "cases/1.kncase"
    source_folder = report.parent / "case-mapping-generations"
    good = [original.read_bytes(), *((source_folder / (original.name + ".kn" + r)).read_bytes() for r in ROLES[1:])]
    comparison = root / "stdout.json"
    fixed = dict(comparison=comparison, source=report, recipe=case / "recipe.knverify",
                 reference=case / (json.loads(report.read_bytes())["reference_sha256"] + ".knblob"))
    reader_pin = sha(exe.read_bytes())
    reader = ["--debugger", exe, "--debugger-sha256", reader_pin]
    base = [exe, "--offline", "!kmon", "replay-image-source", report, sha(report.read_bytes()), case, "/iat:MissingExport", "/kmon-query-inputs"]
    archives = []
    for i, path in enumerate(paths):
        role = ROLES[i]
        conditions = ["share", "range", "directory", "size"]
        if i < 2:
            conditions.append("parent")
        for condition in conditions:
            for file, data in zip(paths, good):
                file.write_bytes(data)
            selection = [bundle, receipts, "/json"]
            win = WindowsFiles()
            with ExitStack() as locks:
                if condition == "share":
                    handle = win.create(str(path), 0x80000000, 0, None, 3, 0x80, None)
                    assert handle and handle != ctypes.c_void_p(-1).value
                    locks.callback(win.close, handle)
                elif condition == "range":
                    stream = locks.enter_context(path.open("rb"))
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                elif condition == "directory":
                    path.unlink()
                    path.mkdir()
                    locks.callback(path.rmdir)
                elif condition == "size":
                    path.write_bytes(b"")
                    run([win.tracerpt.with_name("fsutil.exe"), "sparse", "setflag", path])
                    with path.open("r+b") as stream:
                        extend_sparse_file(stream, (1 << 32) + 37 if i == 0 else (64 << 10) + 1)
                else:
                    selection[i] = root / "absent" / bundle.name if i == 0 else root / "absent"
                historical = run([*base, *selection])
            path.unlink(missing_ok=True)
            current_raw = run([*base, bundle, receipts, "/json"])
            original_doc, current_doc = map(json.loads, (historical, current_raw))
            reads = original_doc["kmon_process_context"]["input_reads"]
            now = current_doc["kmon_process_context"]["input_reads"][role]
            status, error = {"share": ("open_failed", "32"), "range": ("read_failed", "33"), "directory": ("directory_rejected", None),
                             "size": ("size_limit_exceeded", None), "parent": ("parent_unavailable", "2")}[condition]
            size = len(good[i]) if condition == "range" else None
            if condition == "size":
                size = (1 << 32) + 37 if i == 0 else (64 << 10) + 1
            assert reads[role] == dict(status=status, limit_bytes=str(CAPS[i]), file_bytes=str(size) if size else None,
                                       bytes_read="0", win32_error=error, bytes_sha256=None)
            assert now == dict(status="attributes_failed", limit_bytes=str(CAPS[i]), file_bytes=None, bytes_read="0",
                               win32_error="2", bytes_sha256=None)
            current_doc["kmon_process_context"]["input_reads"][role] = reads[role]
            assert original_doc == current_doc and historical != current_raw and original_doc["iat_reference"]["export"] == "MissingExport"
            assert [reads[r]["status"] for r in ROLES[:i]] == ["complete"] * i
            assert [reads[r]["status"] for r in ROLES[i + 1:]] == ["not_attempted"] * (2 - i)
            comparison.write_bytes(historical)
            members = {**fixed, **dict(zip(ROLES[:i], paths[:i]))}
            checks = [*reader, "--comparison-sha256", sha(historical)]
            auth = [*checks, "--retain-read-gap", role]
            full = ["pack", *auth, *operands(members)]
            target = store / (role + "-" + condition + ".knqueryarchive")
            assert archive(["pack", *checks, *operands(members), "--out", target], 1)["status"] == "rejected" and not target.exists()
            saved = archive([*full, "--out", target])
            body = target.read_bytes()
            ranges = inspect_members(body, role, policy["efs_required"], reader_pin, members)
            gap = saved["read_gap"]
            assert gap == dict(role=role, pointer="/kmon_process_context/input_reads/" + role, historical_read=reads[role],
                               replay_read=now, replay_stdout_sha256=sha(current_raw), matching_input_roles=[r for r in ROLES if r != role])
            assert saved["status"] == "archived_with_gap" and saved["archive_sha256"] == sha(body)
            assert saved["member_count"] == len(members) and saved["retained_unread_sha256"] == {}
            read = ["--archive", target, "--archive-sha256", sha(body), "--private-workspace", store]
            archives.append(([*auth, *read], original_doc, gap))
            if i == 2 and condition == "range":
                recovery_and_cleanup(auth, full, target, members, ranges, store, policy, gap)
                reject_controls(checks, read, role, historical, members, store, previous, current_raw)
    for file, data in zip(paths, good):
        file.write_bytes(data)
    complete = run([*base, bundle, receipts, "/json"])
    comparison.write_bytes(complete)
    denied = store / "complete-as-gap.knqueryarchive"
    assert json.loads(complete)["kmon_process_context"]["status"] == "supported"
    assert archive(["pack", *reader, "--comparison-sha256", sha(complete), "--retain-read-gap", "allocation",
                    *operands({**fixed, "bundle": bundle, "mapping": paths[1]}), "--out", denied], 1)["status"] == "rejected"
    assert not denied.exists()

    # A failed acquisition has no image case. Preserve that original even when the KMON read also failed.
    failed = root / "open-failure.json"
    failed.write_bytes(run([exe, "--verify-process-image", 0xffffffff, birth, fixture, "0x10000", "0x1000",
                            32, root / "unused", "--allow-residency"], 1))
    assert json.loads(failed.read_bytes())["source_initialization"]["status"] == "open_failed"
    command = [exe, "--offline", "!kmon", "replay-image-source", failed, sha(failed.read_bytes()), "/kmon-query-inputs"]
    historical = run([*command, root / "absent" / bundle.name, receipts, "/json"])
    bundle.unlink()
    current = run([*command, bundle, receipts, "/json"])
    comparison.write_bytes(historical)
    members = dict(source=failed, comparison=comparison)
    auth = [*reader, "--comparison-sha256", sha(historical), "--retain-read-gap", "bundle"]
    target = store / "both-inputs-unavailable.knqueryarchive"
    saved = archive(["pack", *auth, *operands(members), "--out", target])
    assert saved["status"] == "archived_with_gap" and saved["member_count"] == 2 and saved["recipe_file_sha256"] is None
    assert saved["read_gap"]["replay_stdout_sha256"] == sha(current)
    inspect_members(target.read_bytes(), "bundle", policy["efs_required"], reader_pin, members)
    archives.append(([*auth, "--archive", target, "--archive-sha256", sha(target.read_bytes()), "--private-workspace", store],
                     json.loads(historical), saved["read_gap"]))
    return archives


def reject_controls(checks, read, role, historical, members, store, previous, current):
    assert archive(["replay", *checks, *read], 1)["reason"] == "archive read gap differs from the selected role"
    assert archive(["replay", *checks, "--retain-read-gap", "bundle", *read], 1)["status"] == "rejected"
    denied = store / "denied.knqueryarchive"
    output = members["comparison"]
    original = json.loads(historical)
    receipt = original["kmon_process_context"]["input_reads"][role]
    def compact(value):
        return json.dumps(value, separators=(",", ":")).encode("ascii")
    old = compact(receipt)
    assert historical.count(old) == 1
    changed = [historical + b" ", historical.replace(b'"page_backing_established":false', b'"page_backing_established":true'),
               historical.replace(b'"original_claim_matched":true', b'"original_claim_matched":false'),
               historical.replace(b'"edge":null', b'"edge":{}'), historical.replace(b'"status":"unfulfilled"', b'"status":"supported"'),
               historical.replace(b'"limit_bytes":"2097152"', b'"limit_bytes":"2097153"'),
               historical.replace(old, old[:-1] + b',"win32_error":"33"}'), historical.replace(old, old.replace(b'{', b'{ ', 1)), current]
    for field, value in (("bytes_read", "1"), ("bytes_sha256", "a" * 64), ("win32_error", "32"), ("status", "complete"),
                         ("file_bytes", "0"), ("file_bytes", str(1 << 63)), ("file_bytes", "01"), ("operator", "unknown")):
        changed.append(historical.replace(old, compact({**receipt, field: value})))
    for raw in changed:
        assert raw != historical
        output.write_bytes(raw)
        response = archive(["pack", *checks[:-1], sha(raw), "--retain-read-gap", role, *operands(members), "--out", denied], 1)
        assert response["status"] == "rejected" and not denied.exists()
    # Another plausible lock receipt must still carry the digest recorded at acquisition.
    substituted = historical.replace(old, compact({**receipt, "file_bytes": str(int(receipt["file_bytes"]) - 1)}))
    output.write_bytes(substituted)
    assert archive(["pack", *checks, "--retain-read-gap", role, *operands(members), "--out", denied], 1)["reason"] == "comparison digest mismatch"
    output.write_bytes(historical)
    for extra in (["--allocation", members["mapping"]], ["--allocation-sha256", sha(b"foreign")]):
        assert archive(["pack", *checks, "--retain-read-gap", role, *operands(members), *extra, "--out", denied], 1)["status"] == "rejected"
    raw = Path(read[1]).read_bytes()
    altered = [magic + struct.pack("<I", flags) + raw[12:]
               for magic, flags in ((b"KNKQARC2", 0), (b"KNKQARC3", 0), (b"KNKQARC3", 8), (b"KNKQARC3", 2))]
    offset = 44 + MEMBERS.index(role) * 36
    for extra in (b"", b"new"):
        entry = struct.pack("<I32s", len(extra), bytes.fromhex(sha(extra)))
        altered.append(raw[:offset] + entry + raw[offset + 36:] + extra)
    for damaged in altered:
        forged = store / "relabeled.knqueryarchive"
        forged.write_bytes(damaged)
        assert archive(["replay", *checks, "--retain-read-gap", role, "--archive", forged, "--archive-sha256", sha(damaged), *read[-2:]], 1)["status"] == "rejected"
    audit = runpy.run_path(str(HERE / "validate-public-content.py"))
    with Path(read[1]).open("rb") as stream:
        n, findings = audit["inspect_stream"]("renamed.bin", stream)
    assert n == len(raw) and any(row["rule"] == "private-evidence-bundle" for row in findings)
    verified = archive(["replay", *checks, "--retain-read-gap", role, *read])
    for record in (verified["read_gap"], verified["historical_observation"]):
        for data in (compact(record), b"native log\n" + compact(record)[:-1]):
            assert any(row["rule"] == "private-evidence-bundle" for row in audit["inspect"]("excerpt.log", data))
    if previous:
        old = [sys.executable, "-B", previous]
        assert json.loads(run([*old, "replay", *checks, *read], 1))["status"] == "rejected"
        output.write_bytes(current)
        exact = ["pack", *checks[:-1], sha(current), *operands(members)]
        before, after = (store / (name + "-strict.knqueryarchive") for name in ("before", "after"))
        assert json.loads(run([*old, *exact, "--out", before]))["archive_sha256"] == archive([*exact, "--out", after])["archive_sha256"]
        assert before.read_bytes() == after.read_bytes() and before.read_bytes()[:8] == b"KNKQARC2"
        output.write_bytes(historical)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    parser.add_argument("--fixture", required=True, type=Path)
    parser.add_argument("--previous-archiver", type=Path, help="v2 companion and original dependencies")
    parser.add_argument("--require-efs", action="store_true")
    args = parser.parse_args()
    exe = args.exe.resolve(strict=True)
    with tempfile.TemporaryDirectory() as tmp:
        store = Path(tmp) / "private archive"
        init = [exe, "--offline", "!kmon", "init-store"]
        policy = json.loads(run([*init, store, *([] if args.require_efs else ["/acl-only"]), "/json"]))
        assert policy["efs_required"] == args.require_efs
        with tempfile.TemporaryDirectory(dir=tmp) as source:
            archives = exercise(exe, args.fixture.resolve(strict=True), store, policy, Path(source), args.previous_archiver)
        assert not Path(source).exists()
        if args.require_efs:
            plain = Path(tmp) / "acl archive"
            run([*init, plain, "/acl-only", "/json"])
            assert archive(["replay", *archives[0][0][:-1], plain], 1)["reason"] == "workspace would drop archive encryption"
        for command, original, gap in archives:
            replay = archive(["replay", *command])
            assert replay["status"] == "partially_reproduced" and replay["historical_observation"] == original
            assert replay["read_gap"] == gap and "observation" not in replay
        assert not list(store.glob(".knquery-replay-*")) and not list(store.glob(".knqueryarchive.pending-*"))
        print(f"{len(archives)} historical comparisons after source removal, three prefix recoveries, stopped-copy cleanup, "
              f"v2 writer={bool(args.previous_archiver)}, EFS={args.require_efs}.")
