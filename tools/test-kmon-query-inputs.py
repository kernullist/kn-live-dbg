"""Check KMON input receipts against Windows file contents, sizes and sharing conflicts."""
import argparse
from contextlib import ExitStack
import ctypes
import hashlib
import json
import msvcrt
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import uuid

from etl_reader_process import WindowsFiles
from windows_private_archive import extend_sparse_file, private_archive_stream


HERE = Path(__file__).resolve().parent
TOOL = HERE / "archive-kmon-process-query.py"
COLLECT = runpy.run_path(str(HERE / "test-kmon-process-image-context.py"))["collect"]
ROLES = ("bundle", "mapping", "allocation")
LIMITS = (2 << 20, 12 << 10, 12 << 10)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, code=0, **streams):
    result = subprocess.run(list(map(str, args)), stdout=streams.get("stdout", subprocess.PIPE),
                            stderr=streams.get("stderr", subprocess.PIPE), timeout=90)
    assert result.returncode == code, (result.returncode, code, (result.stdout or b"")[-160:], (result.stderr or b"")[-160:])
    return result.stdout


def archive(args, code=0):
    return json.loads(run([sys.executable, "-B", TOOL, *args], code))


def slots(data):
    assert data[:8] == b"KNKQARC2"
    pos = 44 + 36 * 7
    found = {}
    for index, name in enumerate(("comparison", "source", "recipe", "reference", *ROLES)):
        length, pin = struct.unpack_from("<I32s", data, 44 + 36 * index)
        member = data[pos:pos + length]
        if length or pin != bytes(32):
            assert sha(member) == pin.hex()
            found[name] = (pos, member)
        pos += length
    assert pos == len(data)
    return found


def exercise(exe, fixture, previous, store, inputs, previous_archiver, require_efs):
    cli = [exe, "--offline", "!kmon"]
    private = json.loads(run([*cli, "init-store", store, "/acl-only", "/json"]))
    report, case, _, _ = COLLECT(exe, fixture, inputs / "owned")
    report_pin = sha(report.read_bytes())
    reference = case / (json.loads(report.read_bytes())["reference_sha256"] + ".knblob")
    reader = ["--debugger", exe, "--debugger-sha256", sha(exe.read_bytes())]
    old_bundle = report.parent / "cases/1.kncase"
    old_receipts = report.parent / "case-mapping-generations"
    originals = [old_bundle, *(old_receipts / (old_bundle.name + ".kn" + role) for role in ROLES[1:])]
    good = [file.read_bytes() for file in originals]
    folder = inputs / "receipts"
    folder.mkdir()
    bundle = inputs / "input.kncase"
    paths = [bundle, *(folder / (bundle.name + ".kn" + role) for role in ROLES[1:])]
    fixed = {"source": report, "recipe": case / "recipe.knverify", "reference": reference}
    retained = []
    native_pairs = 0

    def compare(*, selected=bundle, receipts=folder):
        nonlocal native_pairs
        operands = ["--offline", "!kmon", "replay-image-source", report, report_pin, case]
        tail = [selected, receipts, "/json"]
        old = run([previous, *operands, "/kmon-query", *tail])
        assert run([exe, *operands, "/kmon-query", *tail]) == old
        native_pairs += 1
        raw = run([exe, *operands, "/kmon-query-inputs", *tail])
        context = json.loads(raw)["kmon_process_context"]
        assert context["reason"] == json.loads(old)["kmon_process_context"]["reason"]
        assert context["input_reads"]["schema"] == "kn.kmon_query_input_reads.v1"
        return raw, context

    def reset():
        for path, value in zip(paths, good):
            path.write_bytes(value)

    def check_row(rows, index, state, size=None, count=0, pin=None, error=None):
        assert rows[ROLES[index]] == dict(status=state, limit_bytes=str(LIMITS[index]),
                                          file_bytes=None if size is None else str(size), bytes_read=str(count),
                                          win32_error=None if error is None else str(error), bytes_sha256=pin), (ROLES[index], state)

    def pack(tag, raw, included, pins=(), *, reject=False):
        output = inputs / "original-stdout.json"
        output.write_bytes(raw)
        auth = [*reader, "--comparison-sha256", sha(raw)]
        members = {**fixed, "comparison": output, **{role: paths[ROLES.index(role)] for role in included}}
        target = store / (tag + ".knqueryarchive")
        args = ["pack", *auth, "--out", target, *(arg for role, path in members.items() for arg in ("--" + role, path)), *pins]
        if reject:
            result = archive(args, 1)
            assert not target.exists()
            return result
        result = archive(args)
        body = target.read_bytes()
        found = slots(body)
        assert result["status"] == "archived" and sha(body) == result["archive_sha256"] and set(found) == set(members)
        assert all(found[role][1] == path.read_bytes() for role, path in members.items())
        replay = [*auth, "--archive", target, "--archive-sha256", sha(body), "--private-workspace", store]
        retained.append((replay, raw, result["retained_unread_sha256"]))
        return result, target, found, auth

    reset()
    raw, context = compare()
    assert context["status"] == "supported"
    for i, body in enumerate(good):
        check_row(context["input_reads"], i, "complete", len(body), len(body), sha(body))
    _, detailed_archive, _, detailed_auth = pack("healthy", raw, ROLES)
    mislabeled = store / "wrong-version.knqueryarchive"
    mislabeled.write_bytes(b"KNKQARC1" + detailed_archive.read_bytes()[8:])
    wrong_version = archive(["replay", *detailed_auth, "--archive", mislabeled,
                             "--archive-sha256", sha(mislabeled.read_bytes()), "--private-workspace", store], 1)
    assert wrong_version["reason"] == "archive version disagrees with the original input receipts"
    audit = runpy.run_path(str(HERE / "validate-public-content.py"))
    with detailed_archive.open("rb") as evidence:
        size, findings = audit["inspect_stream"]("renamed.dat", evidence)
    assert size == detailed_archive.stat().st_size and any(row["rule"] == "private-evidence-bundle" for row in findings)
    for value in (context["input_reads"], context["input_reads"]["mapping"]):
        findings = audit["inspect"]("excerpt.txt", json.dumps(value).encode())
        assert any(row["rule"] == "private-evidence-bundle" for row in findings)
    altered = json.loads(raw)
    altered["kmon_process_context"]["input_reads"]["mapping"]["file_bytes"] = "operator-private-test-text"
    denied = pack("untrusted-size", json.dumps(altered).encode(), ROLES, reject=True)
    assert denied["reason"] == "invalid native input file size" and "operator-private-test-text" not in json.dumps(denied)
    if previous_archiver:
        old = [sys.executable, "-B", previous_archiver]
        direct = [previous, "--offline", "!kmon", "replay-image-source", report, report_pin, case, "/kmon-query", bundle, folder, "/json"]
        legacy_output = inputs / "v1-stdout.json"
        legacy_raw = run(direct)
        legacy_output.write_bytes(legacy_raw)
        old_reader = ["--debugger", previous, "--debugger-sha256", sha(previous.read_bytes())]
        case_files = {**fixed, **dict(zip(ROLES, paths)), "comparison": legacy_output}
        target = store / "v1.knqueryarchive"
        packing = ["pack", *old_reader, "--comparison-sha256", sha(legacy_raw),
                   *(arg for role, path in case_files.items() for arg in ("--" + role, path))]
        old_saved = json.loads(run([*old, *packing, "--out", target]))
        current_target = store / "v1-current-writer.knqueryarchive"
        assert archive([*packing, "--out", current_target])["archive_sha256"] == old_saved["archive_sha256"]
        assert target.read_bytes()[:8] == b"KNKQARC1" and current_target.read_bytes() == target.read_bytes()
        assert json.loads(run([*old, "replay", *old_reader, "--comparison-sha256", sha(raw), "--archive", detailed_archive,
                               "--archive-sha256", sha(detailed_archive.read_bytes()), "--private-workspace", store], 1))["status"] == "rejected"
        retained.append(([*reader, "--comparison-sha256", sha(legacy_raw), "--archive", target, "--archive-sha256",
                          old_saved["archive_sha256"], "--private-workspace", store], legacy_raw, None))
    aliases = 0
    for i, path in enumerate(paths):
        role = ROLES[i]
        for label in ("missing", "empty", "torn", "oversized", "locked", "range-locked", "directory"):
            reset()
            if label == "missing":
                path.unlink()
            elif label == "directory":
                path.unlink()
                path.mkdir()
            elif label in ("empty", "torn", "oversized"):
                body = {"empty": b"", "torn": b'{"torn":', "oversized": b"Z" * (LIMITS[i] + 1)}[label]
                path.write_bytes(body)
            try:
                with ExitStack() as locks:
                    if label == "locked":
                        files = WindowsFiles()
                        handle = files.create(str(path), 0x80000000, 0, None, 3, 0x80, None)
                        assert handle and handle != ctypes.c_void_p(-1).value
                        locks.callback(files.close, handle)
                    if label == "range-locked":
                        stream = locks.enter_context(path.open("rb"))
                        msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                    raw, context = compare()
            finally:
                if label == "directory":
                    path.rmdir()
            assert context["status"] == "unfulfilled" and context["edge"] is None
            rows = context["input_reads"]
            for k in range(i):
                check_row(rows, k, "complete", len(good[k]), len(good[k]), sha(good[k]))
            for k in range(i + 1, 3):
                check_row(rows, k, "not_attempted")
            tag = role + "-" + label
            if label in ("locked", "range-locked", "directory"):
                if label == "range-locked":
                    check_row(rows, i, "read_failed", len(good[i]), error=33)
                else:
                    check_row(rows, i, "open_failed" if label == "locked" else "directory_rejected", error=32 if label == "locked" else None)
                result = pack(tag, raw, ROLES[:i], reject=True)
                assert result["different_input_reads"] == [role] and result["current_context_status"] == "unfulfilled"
                continue
            if label == "missing":
                check_row(rows, i, "attributes_failed", error=2)
                pack(tag, raw, ROLES[:i])
            elif label == "oversized":
                check_row(rows, i, "size_limit_exceeded", len(body))
                select = ["--" + role + "-sha256", sha(body)]
                assert "SHA-256 required" in pack(tag, raw, ROLES[:i + 1], reject=True)["reason"]
                path.write_bytes(b"X" + body[1:])
                assert pack(tag, raw, ROLES[:i + 1], select, reject=True)["reason"] == role + " digest mismatch"
                path.write_bytes(body)
                result, target, found, auth = pack(tag, raw, ROLES[:i + 1], select)
                assert result["retained_unread_sha256"] == {role: sha(body)}
                complete = target.read_bytes()
                cut = found[role][0] + 11
                pending = store / (".knqueryarchive.pending-" + uuid.uuid4().hex)
                with private_archive_stream(WindowsFiles(), pending, private, create=True) as stream:
                    stream.write(complete[:cut])
                recovered = store / (tag + "-recovered.knqueryarchive")
                recover = ["recover", *auth, "--out", recovered, "--pending", pending, "--pending-sha256", sha(complete[:cut]), "--" + role, path]
                path.write_bytes(b"Y" + body[1:])
                assert archive(recover, 1)["status"] == "rejected" and pending.read_bytes() == complete[:cut] and not recovered.exists()
                path.write_bytes(body)
                restored = archive(recover)
                assert int(restored["retained_prefix_bytes"]) == cut and restored["retained_unread_sha256"] == {role: sha(body)}
                assert recovered.read_bytes() == complete and not pending.exists()
            else:
                check_row(rows, i, "empty_file" if not body else "complete", len(body), len(body), sha(body))
                _, target, _, auth = pack(tag, raw, ROLES[:i + 1])
                if not body:
                    changed = bytearray(target.read_bytes())
                    offset = 44 + 36 * (4 + i) + 4
                    changed[offset:offset + 32] = bytes(32)
                    wrong = store / (tag + "-omitted.knqueryarchive")
                    wrong.write_bytes(changed)
                    assert archive(["replay", *auth, "--archive", wrong, "--archive-sha256", sha(changed),
                                    "--private-workspace", store], 1)["status"] == "rejected"

        reset()
        with (inputs / "not-used").open("wb") as normal, path.open("ab") as sink:
            args = [exe, "--offline", "!kmon", "replay-image-source", report, report_pin, case, "/kmon-query-inputs", bundle, folder, "/json"]
            run(args, 2, stdout=sink)
            run([*args, "/wrong"], 2, stdout=normal, stderr=sink)
        aliases += 2
        assert path.read_bytes() == good[i]

    reset()
    _, context = compare(receipts=inputs / "missing-parent")
    check_row(context["input_reads"], 1, "parent_unavailable", error=2)
    _, context = compare(selected=inputs / "missing-parent" / "gone.kncase")
    check_row(context["input_reads"], 0, "parent_unavailable", error=2)
    path = paths[1]
    path.write_bytes(bytes((64 << 10) + 1))
    raw, context = compare()
    check_row(context["input_reads"], 1, "size_limit_exceeded", path.stat().st_size)
    assert "outside archive limit" in pack("over-archive-budget", raw, ROLES[:2], ["--mapping-sha256", sha(path.read_bytes())], reject=True)["reason"]
    reset()
    bundle.write_bytes(b"")
    fsutil = WindowsFiles().tracerpt.with_name("fsutil.exe")
    run([fsutil, "sparse", "setflag", bundle])
    large_size = (1 << 32) + 37
    with bundle.open("r+b") as sparse:
        extend_sparse_file(sparse, large_size)
    assert bundle.stat().st_size == large_size
    raw, context = compare()
    check_row(context["input_reads"], 0, "size_limit_exceeded", large_size)
    check_row(context["input_reads"], 1, "not_attempted")
    assert "outside archive limit" in pack("over-four-gib", raw, ROLES[:1], ["--bundle-sha256", "0" * 64], reject=True)["reason"]
    if require_efs:
        reset()
        paths[2].write_bytes(b"")
        raw, context = compare()
        check_row(context["input_reads"], 2, "empty_file", 0, pin=sha(b""))
        plain = store
        store = store.parent / "encrypted private archive"
        assert json.loads(run([*cli, "init-store", store, "/json"]))["efs_required"]
        result, _, _, _ = pack("encrypted-empty", raw, ROLES)
        assert result["archive_requires_efs"]
        unsafe = retained[-1][0].copy()
        unsafe[-1] = plain
        assert archive(["replay", *unsafe], 1)["reason"] == "workspace would drop archive encryption"
    return retained, native_pairs, aliases


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("exe", "fixture", "previous"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--previous-archiver", type=Path, help="released v1 Python companion with its original dependencies")
    parser.add_argument("--require-efs", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        store = Path(tmp) / "private archive"
        with tempfile.TemporaryDirectory(dir=tmp) as source:
            retained, native_pairs, aliases = exercise(args.exe.resolve(), args.fixture.resolve(), args.previous.resolve(), store,
                                                       Path(source), args.previous_archiver, args.require_efs)
        assert not Path(source).exists()
        for replay, raw, supplementary in retained:
            result = archive(["replay", *replay])
            assert result["status"] == "reproduced" and result["observation"] == json.loads(raw)
            assert result.get("retained_unread_sha256") == supplementary
        assert not list(store.glob(".knquery-replay-*")) and not list(store.glob(".knqueryarchive.pending-*"))
        print(f"{native_pairs} legacy reader byte comparisons, {len(retained)} archives reproduced after source removal, "
              f"3 oversized-member recoveries and {aliases} redirected-output checks passed; "
              f"v1 writer={bool(args.previous_archiver)}, EFS={args.require_efs}.")
