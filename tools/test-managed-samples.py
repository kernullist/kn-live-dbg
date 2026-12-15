"""Exercise capture and offline comparison of an owned Windows managed workload."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

from managed_sample_trace import Cursor, PREFIX, Recording, object_type
from owned_module_benchmark import encoded


TOOL = [sys.executable, "-B", Path(__file__).with_name("managed-samples.py")]


def pin(data):
    return hashlib.sha256(data).hexdigest()


def run(command, status, *, env=None):
    child = subprocess.run(command, capture_output=True, timeout=125, env=env)
    assert not child.stderr, "unexpected diagnostics"
    result = json.loads(child.stdout)
    code = any(flag in command for flag in ("--verify-code", "--jit-trace", "--jit-sha256"))
    assert result["schema"] == ("kn.managed_sample_replay.v2" if code else "kn.managed_sample_replay.v1")
    assert (result["status"], child.returncode) == (status, int(status != "matched")), (
        result["status"], result.get("stage"), child.returncode, result.get("sample_relations"))
    if status == "unavailable":
        assert set(result) == {"schema", "status", "stage"}
    else:
        assert result["verified_level"] == "unqualified" and result["profile_kind"] == "eventpipe_thread_time"
        for flag in ("cpu_sample", "execution_observed", "collector_authenticated", "runtime_mapping_verified"):
            assert result[flag] is False
        assert result["sample_count"] == len(result["samples"])
        assert result["sample_relations"] == Counter(s["relation"] for s in result["samples"])
        if status == "partial":
            assert "reported_jit_range" not in result["sample_relations"]
            assert all(s["method_offset"] is None for s in result["samples"])
    return result, child.stdout


def replay(trace, report):
    return [*TOOL, "replay", "--trace", trace, "--sha256", pin(trace.read_bytes()),
            "--receipt", report, "--receipt-sha256", pin(report.read_bytes())]


def compare(result, raw, report):
    assert (pin(raw), pin(report)) == (result["nettrace_sha256"], result["managed_receipt_sha256"])
    assert result["collector_pid"] != result["target_pid"]
    assert result["collector_created"] <= result["target_process_created"] <= result["target_thread_created"]
    assert result["target_thread_created"] <= result["target_thread_exited"] <= result["target_process_exited"]
    assert result["target_process_exited"] <= result["collector_exited"]
    assert (result["events_lost"], result["sequence_gaps"], result["transitions_unresolved"]) == (0, 0, False)
    method = result["observed_method"]
    _, begin, end, _ = result["marker_limits"]
    assert result["nettrace_begin_qpc"] < begin <= method["tick"] < end < result["nettrace_end_qpc"]
    assert method["tid"] == result["target_tid"]
    hits = []
    for row in result["samples"]:
        offset = (row["leaf_pc"] or 0) - method["start_address"]
        if (row["tid"] == result["target_tid"] and method["tick"] < row["tick"] < end and
                0 <= offset < method["size"]):
            assert row["relation"] == "reported_jit_range" and row["method_offset"] == offset
            hits.append(row)
        else:
            assert row["relation"] != "reported_jit_range" and row["method_offset"] is None
    assert hits and all(s["depth"] and s["stack_id"] for s in hits)
    print("Live samples", len(result["samples"]), "in the reported range", len(hits))
    return hits[0]


def change_leaf(raw, hit, new_pc):
    stream = Cursor(raw)
    stream.take(len(PREFIX))
    assert object_type(stream) == b"Trace"
    stream.take(16 + 32 + 1)
    while stream.remaining() > 1:
        tag = object_type(stream)
        size = stream.u32()
        stream.take(-stream.pos % 4)
        start = stream.pos
        block = Cursor(stream.take(size))
        assert stream.take(1) == b"\6"
        if tag != b"StackBlock":
            continue
        first, count = block.values("II")
        for index in range(first, first + count):
            length = block.u32()
            if index == hit["stack_id"]:
                offset = start + block.pos
                assert length >= 8 and struct.unpack_from("<Q", raw, offset)[0] == hit["leaf_pc"]
                return raw[:offset] + struct.pack("<Q", new_pc) + raw[offset + 8:]
            block.take(length)
    raise AssertionError("Missing sample stack")


def test_changes(root, raw, report, hit):
    trace, receipt = root / "edited.nettrace", root / "edited.knmanaged"
    original = json.loads(report)
    controller = original["controller"]
    typed = controller["traceevent"]
    method = typed["methods"][0]
    trace.write_bytes(raw)
    changes = [
        ("collector_pid", controller["target_pid"]), ("collector_created", controller["process_created"] + 1),
        ("collector_exited", controller["process_exited"] - 1), ("qpc_frequency", original["qpc_frequency"] + 1),
        ("collector_begin_qpc", controller["launch_qpc"] + 1), ("collector_end_qpc", controller["exit_observed_qpc"] - 1),
        ("controller.target_pid", controller["target_pid"] + 1), ("controller.target_tid", controller["target_tid"] + 1),
        ("controller.thread_exited", controller["process_exited"] + 1), ("controller.challenge", 0),
        ("controller.release_qpc", controller["marker_limits"][0] + 1), ("controller.extra", False),
        ("controller.traceevent.sample_stacks_sha256", "0" * 64), ("controller.traceevent.records", True),
        ("controller.traceevent.sample_count", typed["sample_count"] - 1),
        ("controller.traceevent.methods", [method, method]),
        ("controller.traceevent.methods.0.start_address", method["start_address"] + 1),
        ("controller.traceevent.methods.0.size", method["size"] + 1),
        ("controller.traceevent.markers.0", typed["markers"][0] + 1),
        ("controller.traceevent.markers.1", typed["markers"][1] - 1),
    ]
    for field, value in changes:
        changed = deepcopy(original)
        obj = changed
        *path, key = field.split(".")
        for name in path:
            obj = obj[int(name) if name.isdecimal() else name]
        obj[int(key) if key.isdecimal() else key] = value
        receipt.write_bytes(encoded(changed))
        assert run(replay(trace, receipt), "unavailable")[0]["stage"] == "comparison", field
    receipt.write_bytes(b'{"schema":"duplicate",' + report[1:])
    assert run(replay(trace, receipt), "unavailable")[0]["stage"] == "comparison"
    print("Rejected receipt changes with refreshed pins", len(changes) + 1)

    def changed_recording(data, status):
        assert data != raw
        copy = deepcopy(original)
        copy["controller"]["nettrace_sha256"] = pin(data)
        receipt.write_bytes(encoded(copy))
        trace.write_bytes(data)
        return run(replay(trace, receipt), status)[0]

    def replace_method(row, start):
        key = struct.pack("<QQQ", row["method_id"], row["module_id"], row["start_address"])
        assert raw.count(key) == 1
        return raw.replace(key, key[:16] + struct.pack("<Q", start))

    stamp = struct.pack("<qqq", 1, controller["challenge"], controller["marker_limits"][0])
    other_pc = method["start_address"] + (hit["method_offset"] + 1) % method["size"]
    assert raw.count(stamp) == 1 and other_pc != hit["leaf_pc"]
    leaf_edit = change_leaf(raw, hit, other_pc)
    # Reach the stack comparison with the same number of events, a different
    # leaf still inside the range and no change to the method load record.
    parsed = Recording().parse(leaf_edit)
    assert any(s["leaf_pc"] == other_pc and s["ordinal"] == hit["ordinal"] for s in parsed.samples)
    assert parsed.methods == Recording().parse(raw).methods
    variants = [b"?" + raw[1:], raw[:-1], raw + b"\1", raw.replace(b"StackBlock", b"OtherBlock", 1),
                raw[:85] + struct.pack("<I", 4) + raw[89:], raw[:89] + bytes(4) + raw[93:],
                raw[:77] + bytes(8) + raw[85:], raw.replace(stamp, stamp[:8] + bytes(8) + stamp[16:]),
                replace_method(method, method["start_address"] + 1), leaf_edit]
    for data in variants:
        assert changed_recording(data, "unavailable")["stage"] == "comparison"
    print("Rejected NetTrace changes with refreshed pins", len(variants))
    # A known hole or another declaration at the same address keeps the rows
    # available for inspection but must remove all positive associations.
    seq, = struct.unpack("<I", raw[-6:-2])
    assert raw[-2:] == b"\6\1"
    gap = changed_recording(raw[:-6] + struct.pack("<I", seq + 1) + raw[-2:], "partial")
    assert gap["sequence_gaps"] == 1 and gap["sample_relations"]["loss"] > 0
    other = next(row for match, _, row in parsed.methods if not match)
    overlap = changed_recording(replace_method(other, method["start_address"]), "partial")
    assert overlap["transitions_unresolved"] and overlap["sample_relations"]["mapping_ambiguous"] > 0
    trace.write_bytes(raw)
    copy = deepcopy(original)
    copy["controller"]["traceevent"]["events_lost"] = 1
    receipt.write_bytes(encoded(copy))
    loss = run(replay(trace, receipt), "partial")[0]
    assert loss["events_lost"] == 1 and loss["sample_relations"]["loss"] > 0
    assert all(case["sample_count"] == typed["sample_count"] for case in (gap, overlap, loss))
    print("Retained partial rows for sequence loss, mapping overlap and decoder loss")


def exercise(root, exe):
    out = root / "live samples"
    capture = [*TOOL, "capture", "--collector", exe, "--collector-sha256", pin(exe.read_bytes()), "--output", out]
    assert run([*capture[:-3], "0" * 64, *capture[-2:]], "unavailable")[0]["stage"] == "inputs"
    assert not out.exists()
    for args in ([*capture, "--pid", "1"], [exe, "--collect", "--pid", "1"]):
        trial = subprocess.run(args, input=b"", capture_output=True, timeout=15)
        assert trial.returncode == 2 and not trial.stdout and not out.exists()
    result, expected = run(capture, "matched")
    assert sorted(p.name for p in out.iterdir()) == ["capture.nettrace", "controller.knmanaged"]
    trace, receipt = out / "capture.nettrace", out / "controller.knmanaged"
    raw, report = trace.read_bytes(), receipt.read_bytes()
    assert result["collector_sha256"] == pin(exe.read_bytes())
    hit = compare(result, raw, report)
    assert run(capture, "unavailable")[0]["stage"] == "output_directory"
    assert (raw, report) == (trace.read_bytes(), receipt.read_bytes())
    old = replay(trace, receipt)
    saved = root / "saved"
    out.rename(saved)
    run(old, "unavailable")
    trace, receipt = saved / trace.name, saved / receipt.name
    command = replay(trace, receipt)
    assert run(command, "matched")[1] == expected
    for index in (-5, -1):
        wrong = command.copy()
        wrong[index] = "0" * 64
        run(wrong, "unavailable")
    for path in (trace, receipt):
        with path.open("r+b") as stream:
            run(command, "unavailable")
            for channel in ("stdout", "stderr"):
                trial = subprocess.run(command, timeout=30, **{**dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE),
                                                              channel: stream})
                assert trial.returncode == 2
    subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", "junction", "saved"], cwd=root,
                   check=True, capture_output=True, timeout=10)
    junction = root / "junction"
    try:
        for i in (-7, -3):
            linked = command.copy()
            linked[i] = junction / command[i].name
            run(linked, "unavailable")
    finally:
        junction.rmdir()
    test_changes(root, raw, report, hit)
    assert (raw, report) == (trace.read_bytes(), receipt.read_bytes())
    assert run(command, "matched")[1] == expected
    print("Identical relocated replay before and after failure checks")


def with_preparation(command, jit):
    return [*command, "--jit-trace", jit, "--jit-sha256", pin(jit.read_bytes())]


def check_window(result, raw, report, jit):
    controller = json.loads(report)["controller"]
    window = controller["code_window"]
    reads = window["reads"]
    assert len(reads) == 4
    assert result["code_window_status"] == "consistent"
    assert result["jit_trace_sha256"] == pin(jit) == window["preparation"]["jit_trace_sha256"]
    assert result["code_window_sha256"] == pin(encoded(window)[:-1])
    assert raw.count(result["code_window_sha256"].encode("utf-16le")) == 1
    assert result["code_reads"] == [{k: v for k, v in r.items() if k != "jit_code_hex"} for r in reads]
    assert len({r["jit_code_hex"] for r in reads}) == 1
    code = bytes.fromhex(reads[0]["jit_code_hex"])
    method = result["observed_method"]
    assert len(code) == method["size"] and all(pin(code) == r["jit_code_sha256"] for r in reads)
    assert method["start_address"] == window["preparation"]["start_address"]
    assert len(result["workload_intervals"]) == 3
    assert not result["sequence_gaps"] and not result["events_lost"] and not result["preparation_sequence_gaps"]
    for i, (start, end) in enumerate(result["workload_intervals"]):
        assert reads[i]["end_qpc"] <= start < end <= reads[i + 1]["begin_qpc"]
    count = 0
    for sample in result["samples"]:
        slot = next((i for i, (lo, hi) in enumerate(result["workload_intervals"]) if lo < sample["tick"] < hi), None)
        delta = (sample["leaf_pc"] or 0) - method["start_address"]
        if sample["tid"] == result["target_tid"] and slot is not None and 0 <= delta < len(code):
            assert sample["code_read_pair"] == [slot, slot + 1]
            assert sample["method_offset"] == delta and sample["relation"] == "reported_jit_range"
            count += 1
        else:
            assert sample["code_read_pair"] is None and sample["method_offset"] is None
    assert count > 0
    print("Read the owned method four times, associated samples", count)


def window_changes(root, raw, report, jit_bytes):
    trace, receipt, jit = root / "sample.nettrace", root / "observed.knmanaged", root / "prepared.nettrace"
    original = json.loads(report)["controller"]["code_window"]
    old = pin(encoded(original)[:-1]).encode("utf-16le")

    def trial(window, expected="unavailable", *, commit=True, preparation=jit_bytes, data=raw):
        # Refresh even the digest in the original session to reach field
        # and timing checks. This is a consistency test of unsigned evidence.
        window["preparation"]["jit_trace_sha256"] = pin(preparation)
        if commit:
            data = data.replace(old, pin(encoded(window)[:-1]).encode("utf-16le"))
        record = json.loads(report)
        record["controller"].update(code_window=window, nettrace_sha256=pin(data))
        trace.write_bytes(data)
        jit.write_bytes(preparation)
        receipt.write_bytes(encoded(record))
        result = run(with_preparation(replay(trace, receipt), jit), expected)[0]
        if expected == "unavailable":
            assert result["stage"] == "comparison"
        else:
            assert all(s["code_read_pair"] is None for s in result["samples"])
        return result

    def edit_byte(read):
        code = bytearray.fromhex(read["jit_code_hex"])
        code[0] ^= 1
        read.update(jit_code_hex=code.hex(), jit_code_sha256=pin(code))

    changed = deepcopy(original)
    for read in changed["reads"]:
        edit_byte(read)
    trial(changed, commit=False)
    changed = deepcopy(original)
    edit_byte(changed["reads"][1])
    assert trial(changed, "partial")["code_window_status"] == "code_changed"
    changed = deepcopy(original)
    changed["reads"][2]["region_size"] += 4096
    assert trial(changed, "partial")["code_window_status"] == "mapping_changed"

    for field in ("target_tid", "process_created", "collector_pid", "challenge"):
        changed = deepcopy(original)
        changed[field] += 1
        trial(changed)
    for field in ("method_id", "token", "load_qpc", "records", "start_address", "size"):
        changed = deepcopy(original)
        changed["preparation"][field] += 1
        trial(changed)
    for index in range(4):
        changed = deepcopy(original)
        changed["reads"][index]["begin_qpc"] = 1
        trial(changed)
    for field, value in (("state", 0), ("type", 0), ("protect", 1), ("allocation", 3), ("region_size", 1),
                         ("jit_code_hex", "aa"), ("jit_code_sha256", "0" * 64), ("unknown", 1)):
        changed = deepcopy(original)
        changed["reads"][1][field] = value
        trial(changed)
    for count in (2, 3, 5):
        changed = deepcopy(original)
        changed["reads"] = (changed["reads"] * 2)[:count]
        trial(changed)
    trial(deepcopy(original), preparation=jit_bytes[:-1])
    trial(deepcopy(original), preparation=raw)
    control = json.loads(report)["controller"]
    recording = Recording().parse(raw)
    _, flags, method = next(entry for entry in recording.methods if entry[0])
    key = struct.pack("<QQQIII", method["method_id"], method["module_id"], method["start_address"],
                      method["size"], method["token"], flags)
    assert raw.count(key) == 1
    trial(deepcopy(original), data=raw.replace(key, key[:-4] + struct.pack("<I", flags ^ 0x80)))
    issued = recording.checkpoints[1][2]
    stamp = struct.pack("<qqq", 2, control["challenge"], issued)
    assert raw.count(stamp) == 1
    trial(deepcopy(original), data=raw.replace(stamp, bytes(8) + stamp[8:]))
    seq, = struct.unpack("<I", jit_bytes[-6:-2])
    incomplete = jit_bytes[:-6] + struct.pack("<I", seq + 1) + jit_bytes[-2:]
    loss = trial(deepcopy(original), "partial", preparation=incomplete)
    assert loss["preparation_sequence_gaps"] == 1 and loss["code_window_status"] == "preparation_loss"
    seq, = struct.unpack("<I", raw[-6:-2])
    incomplete = raw[:-6] + struct.pack("<I", seq + 1) + raw[-2:]
    loss = trial(deepcopy(original), "partial", data=incomplete)
    assert loss["sequence_gaps"] == 1 and loss["code_window_status"] == "recording_loss"
    print("Checked owner, declaration, read windows, raw commitment, loss and changed code or mapping")


def live_mapping(root, exe):
    # With the normal runtime policy other JIT loads can extend the region
    # containing the method. Require evidence of that difference for a partial.
    folder = root / "runtime policy"
    args = [*TOOL, "capture", "--collector", exe, "--collector-sha256", pin(exe.read_bytes()),
            "--output", folder, "--verify-code"]
    trial = subprocess.run(args, capture_output=True, timeout=125)
    assert not trial.stderr
    result = json.loads(trial.stdout)
    assert result["status"] in ("matched", "partial"), result.get("stage")
    trace, report, jit = folder / "capture.nettrace", folder / "controller.knmanaged", folder / "jit.nettrace"
    replayed, output = run(with_preparation(replay(trace, report), jit), result["status"])
    assert trial.returncode == int(result["status"] == "partial") and output == trial.stdout
    if replayed["status"] == "matched":
        check_window(replayed, trace.read_bytes(), report.read_bytes(), jit.read_bytes())
    else:
        assert replayed["code_window_status"] == "mapping_changed"
        reads = json.loads(report.read_bytes())["controller"]["code_window"]["reads"]
        assert len(reads) == 4 and len({r["jit_code_hex"] for r in reads}) == 1
        assert len({r["region_size"] for r in reads}) > 1
        assert replayed["sample_relations"]["mapping_changed"] > 0
        assert all(row["code_read_pair"] is None for row in replayed["samples"])
        print("Observed a real change in region size with unchanged bytes")


def exercise_code(root, exe):
    folder = root / "code observation"
    capture = [*TOOL, "capture", "--collector", exe, "--collector-sha256", pin(exe.read_bytes()),
               "--output", folder, "--verify-code"]
    # Keep a separate positive control for every mutation below, regardless
    # of the live mapping outcome. Only this child invocation gets the override.
    result, expected = run(capture, "matched", env=dict(os.environ, DOTNET_TieredCompilation="0"))
    assert sorted(p.name for p in folder.iterdir()) == ["capture.nettrace", "controller.knmanaged", "jit.nettrace"]
    assert run(capture, "unavailable")[0]["stage"] == "output_directory"
    moved = root / "relocated"
    folder.rename(moved)
    trace, receipt, jit = moved / "capture.nettrace", moved / "controller.knmanaged", moved / "jit.nettrace"
    raw, report, jit_bytes = (p.read_bytes() for p in (trace, receipt, jit))
    check_window(result, raw, report, jit_bytes)
    pair = replay(trace, receipt)
    full = with_preparation(pair, jit)
    assert run(full, "matched")[1] == expected
    for missing in (pair, full[:-2], [*pair, *full[-2:]], [*full[:-1], "0" * 64], with_preparation(pair, trace)):
        run(missing, "unavailable")
    prior = root / "saved"
    run(with_preparation(replay(prior / trace.name, prior / receipt.name), jit), "unavailable")
    with jit.open("r+b") as stream:
        run(full, "unavailable")
        assert subprocess.run(full, stdout=stream, stderr=subprocess.PIPE, timeout=30).returncode == 2
    window_changes(root, raw, report, jit_bytes)
    assert run(full, "matched")[1] == expected
    print("Replayed the relocated three-file capture after failure tests")


def silent_parent(exe):
    with subprocess.Popen([exe, "--workload"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as child:
        start = time.monotonic()
        try:
            assert child.wait(timeout=30) == 1
            assert len(child.stdout.readline().split()) == 3 and child.stderr.read().strip() == b"startup"
            assert time.monotonic() - start >= 19
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    print("Workload exited with the command pipe still open")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collector", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    with tempfile.TemporaryDirectory(prefix="kn-eventpipe-") as folder:
        exercise(Path(folder), args.collector.absolute())
        live_mapping(Path(folder), args.collector.absolute())
        exercise_code(Path(folder), args.collector.absolute())
        silent_parent(args.collector.absolute())


if __name__ == "__main__":
    main()
