"""Exercise the live rename comparison, an independent NTFS observer, and rehashed conflicting sources."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

import io_directory_changes
import io_rename_actor
import io_rename_evidence as evidence
import io_wait_study as study
from owned_module_benchmark import encoded, sha
from saved_etl_comparison import original, record_bytes


HERE = Path(__file__).resolve().parent
CLI = HERE/"measure-directory-rename.py"


def run(args, code=0, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=45)
    assert result.returncode == code, (str(args[0]), result.returncode, code, result.stderr[:500])
    return result.stdout


def body(obj, limit):
    return record_bytes(io.BytesIO(encoded(obj)), limit)


def parts(package):
    a, _ = original(package["rename_actor"], evidence.ACTOR_LIMIT)
    w, _ = original(package["wait_capture"], study.PACKAGE_LIMIT)
    return json.loads(a), json.loads(w)


def journal(w):
    raw, full = original(w["producer"]["stdout"], study.IO["CHANGE_JOURNAL_LIMIT"])
    assert full
    return raw.splitlines(keepends=True)


def comparison(p):
    return evidence.assess(p, sha(encoded(p)))


def sdk_rows(data):
    return [(int(offset), int(action), int(file), int(parent), name.decode()) for offset, action, file, parent, name in
            (line.split() for line in data.splitlines())]


def observed(folder, exe, oracle, slot, *, basic=False):
    processes = []
    init = io_rename_actor.RenameActor.__init__

    def arm(self, files, stack, directory, path, *, before_rename=None):
        init(self, files, stack, directory, path, before_rename=before_rename)
        ref = self.references[1]
        os.set_handle_inheritable(ref, True)
        try:
            info = subprocess.STARTUPINFO(lpAttributeList={"handle_list":[ref]})
            child = subprocess.Popen([oracle, "--watch-extended" if basic else "--watch", directory, str(ref)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, startupinfo=info)
        finally:
            os.set_handle_inheritable(ref, False)
        processes.append((child, []))
        with ThreadPoolExecutor(max_workers=1) as pool:
            try:
                armed, file_id, parent_id = pool.submit(child.stdout.readline).result(timeout=12).split()
                assert armed == b"armed"
                processes[-1][1].extend((int(file_id), int(parent_id)))
            except BaseException:
                child.kill()
                raise

    path = folder/f"slot-{slot}.json"
    args = SimpleNamespace(output=path, exe=exe, exe_sha256=sha(exe.read_bytes()), wait_ms=4000, slot=slot,
                           notification_api="basic" if basic else "extended")
    callbacks = []
    try:
        with patch.object(io_rename_actor.RenameActor, "__init__", arm):
            report, pin, _ = runpy.run_path(str(CLI))["capture"](args, before_rename=lambda: callbacks.append(slot))
        assert callbacks == [slot]
        child, indexes = processes[0]
        stdout, _ = child.communicate(timeout=12)
        assert child.returncode == 0
    finally:
        for child, _ in processes:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=12)
            child.stdout.close()
            child.stderr.close()
    package = json.loads(path.read_bytes())
    assert sha(path.read_bytes()) == pin and comparison(package) == report
    assert report["relation"] == ("matched_rename_names" if basic else "matched_rename") and report["request_generation"] == slot
    assert report["kernel_signaling_thread"] is report["kernel_irp_generation"] is None
    a, w = parts(package)
    diagnostic, full = original(w["producer"]["stderr"], study.DIAGNOSTIC)
    assert full and diagnostic.splitlines() == [b"kn-io-clear-sweep"]
    lines = journal(w)
    for ref in report["journal_records"]:
        start, size = ref["byte_offset"], ref["byte_length"]
        chunk = b"".join(lines)[start:start+size]
        assert chunk == lines[ref["line"]-1] and sha(chunk) == ref["line_sha256"]
    rows = list(map(json.loads, lines))
    outcome = report["notification"]
    raw = bytes.fromhex(rows[outcome["result_line"]-1]["notification_buffer_hex"])
    sdk = sdk_rows(run([oracle, "--decode-basic" if basic else "--decode"], data=raw))
    peer = sdk_rows(stdout)
    assert [x[1] for x in peer] == [4, 5] and [(x[1], x[4]) for x in peer] == [(x[1], x[4]) for x in sdk]
    for row, (offset, action, f, p, name), alt in zip(outcome["entries"], sdk, peer, strict=True):
        assert (row["buffer_offset"], row["action"], row["name_utf16le"]) == (offset, action, name)
        if basic:
            assert indexes == list(alt[2:4]) and f == p == 0 and row["file_id_le"] is row["parent_file_id_le"] is None
            assert report["file_identity_source"] == "held_handles"
        else:
            assert indexes == [f, p] == [int.from_bytes(bytes.fromhex(row[k]), "little") for k in ("file_id_le", "parent_file_id_le")]
        assert sha(raw[offset:offset+row["record_bytes"]]) == row["record_sha256"]
    assert report["actor"] == dict(**a["process"], tid=a["tid"], thread_created=a["thread_created"])
    assert sum(r["kind"]=="result" and r["error"]==995 and r["notification_buffer_hex"] is None for r in rows) == 1
    destination = folder/f"report-{slot}.json"
    query = [sys.executable, "-B", CLI, "replay", "--capture", path, "--sha256", pin]
    receipt = json.loads(run([*query, "--output", destination]))
    assert json.loads(destination.read_bytes()) == report and receipt["report_sha256"] == sha(destination.read_bytes())
    assert json.loads(run([*query, "--check-report", receipt["report_sha256"]]))["status"] == "matched"
    assert json.loads(run([*query, "--check-report", "0"*64], 1))["status"] == "mismatch"
    run([*query, "--output", destination], 2)
    wrong = folder/f"wrong-{slot}.json"
    run([sys.executable, "-B", CLI, "replay", "--capture", path, "--sha256", "0"*64, "--output", wrong], 2)
    assert not wrong.exists() and json.loads(destination.read_bytes()) == report
    alias = folder/f"alias-{slot}.json"
    os.link(path, alias)
    with alias.open("ab") as sink:
        assert subprocess.run(query+["--check-report", "0"*64], stdout=sink, stderr=subprocess.PIPE, timeout=20).returncode == 2
    assert sha(path.read_bytes()) == pin
    return package


def controls(base, peer):
    actor, waits = parts(base)
    def check(expected, *, edit_actor=None, edit_rows=None):
        a, w = deepcopy(actor), deepcopy(waits)
        if edit_actor:
            edit_actor(a)
        if edit_rows:
            old = journal(w)
            rows = list(map(json.loads, old))
            edit_rows(rows)
            raw = b"".join(b if json.loads(b)==r else encoded(r) for b, r in zip(old, rows, strict=True))
            w["producer"]["stdout"] = record_bytes(io.BytesIO(raw), study.IO["CHANGE_JOURNAL_LIMIT"])
        p = dict(base, rename_actor=body(a, evidence.ACTOR_LIMIT), wait_capture=body(w, study.PACKAGE_LIMIT))
        r = comparison(p)
        allowed = (expected,) if isinstance(expected, str) else expected
        assert r["relation"] in allowed and r["request_generation"] is r["actor"] is None, r["relation"]
        return p

    def result(rows):
        return next(r for r in rows if r["kind"]=="result" and r["ok"])
    def corrupt(rows, at, value):
        r = result(rows)
        data = bytearray.fromhex(r["notification_buffer_hex"])
        data[at] ^= value
        r["notification_buffer_hex"] = data.hex()
    check("notification_coverage_unqualified", edit_rows=lambda rows: corrupt(rows, 0, 1))
    check("notification_unmatched", edit_rows=lambda rows: corrupt(rows, 4, 1))
    check("notification_unmatched", edit_rows=lambda rows: corrupt(rows, 64, 1))
    check("notification_unmatched", edit_rows=lambda rows: corrupt(rows, 72, 1))
    check("notification_coverage_unqualified", edit_rows=lambda rows: corrupt(rows, 80, 1))
    check("notification_unmatched", edit_rows=lambda rows: corrupt(rows, 84, 1))
    check("notification_coverage_unqualified", edit_rows=lambda rows: result(rows).update(bytes=0, notification_buffer_hex=""))
    check("watched_directory_conflict", edit_rows=lambda rows: next(r for r in rows if r["kind"]=="admit" and r["generation"]==1).update(volume="0"))
    check("actor_identity_conflict", edit_rows=lambda rows: rows[-1]["rename_reference"]["identity"].update(tid=1))
    check("independent_file_reference_conflict", edit_rows=lambda rows: rows[-1]["rename_reference"]["identity"].update(normalized_name_sha256="0"*64))
    check("actor_references_unavailable", edit_rows=lambda rows: rows[-1].update(rename_reference=None))
    check("rename_name_conflict", edit_actor=lambda a: a["call"].update(rename_info_hex="ff"+a["call"]["rename_info_hex"][2:]))
    check("file_identity_unqualified", edit_actor=lambda a: a["file_final"].update(file_id_info_hex="00"*24))
    check("actor_identity_conflict", edit_actor=lambda a: a["call"].update(handle="1"))
    check("capture_identity_conflict", edit_actor=lambda a: a["call"].update(monitor_line_sha256="0"*64))
    check("waiting_sample_unqualified", edit_actor=lambda a: a["call"].update(sample_slots=[1, 1]))
    check("clock_order_conflict", edit_actor=lambda a: a["call"].update(begin_qpc="1"))
    check("clock_order_conflict", edit_actor=lambda a: a["call"].update(begin_ms=str(2**63), end_ms=str(2**63)))
    first_wait = next(r for r in map(json.loads, journal(waits)) if r["kind"] == "wait")
    returned = int(first_wait["event_witness"]["wait_return_qpc"])

    def earlier_signal(rows):
        w = next(r for r in rows if r["kind"] == "wait")
        w["event_witness"]["sweeps"] = max(w["event_witness"]["sweeps"], 2)
        slots = w["event_witness"]["slots"]
        for member in slots:
            member["last_clear"] = member["first_clear"]
        selected = slots[w["result"]]
        selected["first_signal"] = dict(selected["after"], begin_qpc=str(returned-3), end_qpc=str(returned-2))

    def later_rename(a):
        c = a["call"]
        c.update(begin_qpc=str(returned-1), end_qpc=str(max(returned, int(c["end_qpc"]))))

    check("signal_predates_rename", edit_actor=later_rename, edit_rows=earlier_signal)

    def missing_clear(rows):
        w = next(r for r in rows if r["kind"] == "wait")
        w["event_witness"]["slots"][w["result"]].update(first_clear=None, last_clear=None)

    check(("wait_capture_incomplete", "wait_selection_unqualified"), edit_rows=missing_clear)
    def duplicate_directory(rows):
        left, right = [r for r in rows if r["kind"] == "admit"]
        right.update(file_id=left["file_id"], volume=left["volume"])
    check("watched_directory_conflict", edit_rows=duplicate_directory)
    check("rename_ownership_unqualified", edit_actor=lambda a: a.update(share=7))
    check("rename_failed", edit_actor=lambda a: a["call"].update(win32=5))
    check("rename_not_attempted", edit_actor=lambda a: a.update(call=None))
    mixed = dict(base, rename_actor=peer["rename_actor"])
    assert comparison(mixed)["relation"] == "capture_identity_conflict"
    raw = bytes.fromhex(result(list(map(json.loads, journal(waits))))["notification_buffer_hex"])
    first = struct.unpack_from("<I", raw)[0]
    padded = struct.pack("<I", first+16) + raw[4:first] + bytes(16) + raw[first:]
    parsed, entries = io_directory_changes.decode_buffer(padded)
    assert parsed == "decoded" and [r["buffer_offset"] for r in entries] == [0, first+16]
    for malformed in (raw[:83], raw[:first], raw+b"x", raw[:-1], struct.pack("<I", 0xfffffffc)+raw[4:]):
        assert io_directory_changes.decode_buffer(malformed) == ("malformed_buffer", [])
    assert io_directory_changes.decode_buffer(b"") == ("empty_completion", [])
    for err, status in ((995, "cancelled"), (1022, "changes_lost"), (5, "result_unavailable")):
        row = dict(kind="result", generation=1, notification_buffer_hex=None, error=err, bytes=None)
        item, = io_directory_changes.results([row], [])
        assert (item["buffer_status"], item["result_win32"], item["buffer_sha256"], item["entries"]) == (status, err, None, [])
    originals = journal(waits)
    for incomplete in (b"".join(originals[:-1]), b"".join(originals)+b'{"kind"', b"".join(originals[:4]+originals[5:])):
        w = deepcopy(waits)
        w["producer"]["stdout"] = record_bytes(io.BytesIO(incomplete), study.IO["CHANGE_JOURNAL_LIMIT"])
        altered = dict(base, wait_capture=body(w, study.PACKAGE_LIMIT))
        answer = comparison(altered)
        assert answer["relation"] == "wait_capture_incomplete" and answer["request_generation"] is None
    damaged = deepcopy(base)
    damaged["rename_actor"]["original_sha256"] = "0"*64
    try:
        comparison(damaged)
    except ValueError:
        pass
    else:
        raise AssertionError("corrupted original accepted")


def failed_renames(folder, exe):
    capture = runpy.run_path(str(CLI))["capture"]
    init, finish = io_rename_actor.RenameActor.__init__, io_rename_actor.RenameActor.finish
    dest = []
    sentinel = b"keep existing destination"

    def collide(self, files, handles, directory, path, *, before_rename=None):
        init(self, files, handles, directory, path, before_rename=before_rename)
        dest.append(directory/self.new_name)
        with dest[0].open("xb") as output:
            output.write(sentinel)

    def preserved(self):
        result = finish(self)
        assert dest[0].read_bytes() == sentinel
        assert result["file_before"] == result["call"]["file_after"] == result["file_final"]
        return result

    args = SimpleNamespace(exe=exe, exe_sha256=sha(exe.read_bytes()), wait_ms=850, slot=1, output=folder/"collision.json")
    callbacks = []
    with patch.object(io_rename_actor.RenameActor, "__init__", collide), patch.object(io_rename_actor.RenameActor, "finish", preserved):
        failed, pin, _ = capture(args, before_rename=lambda: callbacks.append("collision"))
    assert callbacks == ["collision"]
    assert failed["relation"] == "rename_failed" and failed["request_generation"] is None
    package = json.loads(args.output.read_bytes())
    a, w = parts(package)
    assert a["call"]["win32"] in (80, 183) and not dest[0].exists()
    assert [r["error"] for r in map(json.loads, journal(w)) if r["kind"]=="result"] == [995, 995]
    assert comparison(package) == failed and sha(args.output.read_bytes()) == pin

    # Keep the native observer running but withhold its acknowledgement from
    # the launcher. Waiting samples alone must never trigger the rename.
    open_path = Path.open
    def without_ack(path, mode="r", *pos, **kw):
        if path.name == "observer.bin" and mode == "rb":
            return io.BytesIO(b"kn-io-clear-sweep")
        return open_path(path, mode, *pos, **kw)

    args.output = folder/"withheld.json"
    with patch.object(Path, "open", without_ack):
        withheld, _, _ = capture(args, before_rename=lambda: callbacks.append("withheld"))
    assert callbacks == ["collision"]
    a, w = parts(json.loads(args.output.read_bytes()))
    diagnostic, full = original(w["producer"]["stderr"], study.DIAGNOSTIC)
    assert full and diagnostic.splitlines() == [b"kn-io-clear-sweep"]
    assert w["sampler"]["samples"] and a["call"] is None and withheld["relation"] == "rename_not_attempted"

    path = folder/"quiet.json"
    command = [sys.executable, "-B", CLI, "capture", "--exe", exe, "--exe-sha256", args.exe_sha256,
               "--wait-ms", "1", "--output", path]
    receipt = json.loads(run(command, 1))
    assert receipt["relation"] == "rename_not_attempted"
    untouched = path.read_bytes()
    assert parts(json.loads(untouched))[0]["call"] is None
    run(command, 2)
    assert path.read_bytes() == untouched
    receipt = json.loads(run([sys.executable, "-B", CLI, "replay", "--capture", path, "--sha256", receipt["capture_sha256"],
                              "--check-report", receipt["report_sha256"]], 1))
    assert receipt["status"] == "matched" and receipt["relation"] == "rename_not_attempted"


def generic_wait_all(folder, exe, oracle, *, basic=False):
    roots = [folder/"left", folder/"right"]
    names = [("old-\u03b1", "\U0001f642-finished"), ("before-\u03b2-more", "\uac1c\uba85")]
    for root, (old, _) in zip(roots, names, strict=True):
        root.mkdir()
        (root/old).touch()
    # Unbuffered stdout makes the transition from reading the monitor to communicate lossless.
    flag = "--basic-change-witness" if basic else "--change-witness"
    native = [exe, "--io-lifecycle", flag, "--wait-all", "2500", *roots]
    with subprocess.Popen(native, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as child:
        prefix = []
        for line in child.stdout:
            prefix.append(line)
            if json.loads(line)["kind"] == "monitor":
                break
        for root, (old, new) in zip(roots, names, strict=True):
            (root/old).rename(root/new)
        tail, err = child.communicate(timeout=12)
    assert not err and child.returncode == 0
    raw = b"".join(prefix)+tail
    lines = []
    pin = sha(raw)
    records = study.IO["read_journal_stream"](io.BytesIO(raw), pin, event_lines=lines)
    report = study.IO["assess"](*records, pin, True, event_lines=lines)
    assert report["journal_complete"] and report["schema"] == ("kn.io_basic_change_wait_timing.v1" if basic else "kn.io_change_wait_timing.v1")
    rows = records[0]
    assert rows[0]["rename_reference"] is rows[-1]["rename_reference"] is None
    wait, = report["event_waits"]
    assert wait["satisfied_generations"] == [1, 2] and not wait["issues"]
    for change, root, (old, new) in zip(report["notification_results"], roots, names, strict=True):
        data = bytes.fromhex(rows[change["result_line"]-1]["notification_buffer_hex"])
        assert change["buffer_status"] == "decoded" and change["satisfied_wait_line"] == wait["wait_line"]
        sdk = sdk_rows(run([oracle, "--decode-basic" if basic else "--decode"], data=data))
        assert [r[1] for r in sdk] == [4, 5]
        for row, (_, action, file_id, parent_id, name), leaf in zip(change["entries"], sdk, (old, new), strict=True):
            assert row["action"] == action and name == row["name_utf16le"] == leaf.encode("utf-16-le").hex()
            if basic:
                assert file_id == parent_id == 0 and row["file_id_le"] is row["parent_file_id_le"] is None
            else:
                assert file_id == (root/new).stat().st_ino and parent_id == root.stat().st_ino

    cli = [sys.executable, "-B", HERE/"measure-io-waits.py"]
    path = folder/"wait-all.json"
    receipt = json.loads(run([*cli, "capture", flag, "--wait-all", "--exe", exe, "--exe-sha256", sha(exe.read_bytes()),
                              "--wait-ms", "500", "--output", path, *roots]))
    assert receipt["coverage"]["change_buffers"] == {"cancelled":2}
    query = [*cli, "replay", "--capture", path, "--sha256", receipt["capture_sha256"]]
    written = json.loads(run([*query, "--output", folder/"wait-all-report.json"]))
    assert json.loads(run([*query, "--check-report", written["report_sha256"]]))["status"] == "matched"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--oracle", type=Path, required=True)
    parser.add_argument("--keep", type=Path)
    args = parser.parse_args()
    exe, oracle = args.exe.resolve(strict=True), args.oracle.resolve(strict=True)
    def suite(folder):
        one, two = (observed(folder, exe, oracle, slot) for slot in (1, 2))
        controls(one, two)
        failed_renames(folder, exe)
        generic_wait_all(folder, exe, oracle)
        basic = folder/"basic"
        basic.mkdir()
        captures = [observed(basic, exe, oracle, slot, basic=True) for slot in (1, 2)]
        a, w = parts(captures[0])
        records = [json.loads(line) for line in journal(w)]
        assert records[0]["notify_information_class"] is None and records[0]["notification_api"] == "ReadDirectoryChangesW"
        starts = [int(r[k]) for r in records if r["kind"] == "submit" for k in ("submit_begin_qpc", "submit_return_qpc")]
        assert len(starts) == 4 and 0 < starts[0] <= starts[1] < starts[2] <= starts[3] < int(a["call"]["begin_qpc"])
        notification = next(r for r in records if r["kind"] == "result" and r["ok"])
        data = bytes.fromhex(notification["notification_buffer_hex"])
        following, = struct.unpack_from("<I", data)
        for damaged in (data[:11], data[:following], data+b"x", struct.pack("<I", 0xfffffffc)+data[4:]):
            assert io_directory_changes.decode_buffer(damaged, basic=True) == ("malformed_buffer", [])
        aligned = struct.pack("<III", 0, 5, 8) + "four".encode("utf-16-le")
        assert io_directory_changes.decode_buffer(aligned, basic=True)[0] == "decoded"
        assert io_directory_changes.decode_buffer(aligned+b"ABCD", basic=True) == ("malformed_buffer", [])
        assert comparison(dict(captures[0], rename_actor=captures[1]["rename_actor"]))["relation"] == "capture_identity_conflict"
        try:
            comparison(dict(captures[0], wait_capture=one["wait_capture"]))
        except ValueError:
            pass
        else:
            raise AssertionError("cross-layout source accepted")
        generic_wait_all(basic, exe, oracle, basic=True)
        assert not list(folder.glob(".kn-rename-*"))
    if args.keep:
        folder = args.keep.resolve()
        folder.mkdir()
        suite(folder)
    else:
        with tempfile.TemporaryDirectory() as temp:
            suite(Path(temp))
    print("Both slots matched basic and extended Win32 notifications, SDK fields and independently queried file IDs.")
    print("Conflicting and interrupted sources, no-replace collision, timeout, Unicode wait-all and pinned replay passed.")


if __name__ == "__main__":
    main()
