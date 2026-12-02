"""Check the six original TaskbarLatency read transitions against typed TraceEvent stacks."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import uuid


PIN = "8a59fa63479e49d68fc9bf878f1960313ce2ee179f30ee14655973a5bd7ec3d5"
# File read, disk start, switch out, disk end, ReadyThread, stack, switch in, file end.
READS = (
    (373168, 373169, 373170, 373206, 373207, 373208, 373210, 373213),
    (373244, 373246, 373251, 373269, 373271, 373273, 373277, 373280),
    (397441, 397446, 397455, 398296, 398298, 398302, 398305, 398307),
    (398318, 398322, 398326, 398368, 398369, 398370, 398372, 398374),
    (418377, 418378, 418379, 418382, 418383, 418384, 418386, 418388),
    (452060, 452067, 452079, 452126, 452127, 452130, 452132, 452134),
)
MODULES = {"ntoskrnl.exe", "ntfs.sys", "classpnp.sys", "wdf01000.sys", "ehstorclass.sys", "storport.sys"}


def run(command, code=0):
    result = subprocess.run(command, capture_output=True, timeout=240)
    assert result.returncode == code, (command[1], result.returncode, code, result.stderr[:300])
    return result.stdout


def io_timing(tdh, etl, ordinals, page):
    start, init, _, done, _, _, _, stop = ordinals
    raw = run([tdh, etl, "--file-window", str(start), str(stop)])
    *events, footer = map(json.loads, raw.splitlines())
    assert footer["records_seen"] == page["records_seen"] == 1093447 and footer["frequency"] == 10000000
    records = {e["record"]: e for e in events}
    a, b, c, d = (records[n] for n in (start, init, done, stop))
    assert [e["op"] for e in (a, b, c, d)] == [67, 12, 10, 76]
    assert a["packet"] == d["packet"] != 0 and b["packet"] == c["packet"] != 0 and d["status"] == 0
    ready = page["selected_ready"]
    assert a["tid"] == b["tid"] == c["tid"] == ready["payload_tid"]
    target = page["target_dispatch"]
    out, wake, resumed = (int(e["raw_timestamp"]) for e in (target["switch_out"], ready, target["switch_in"]))
    assert a["tick"] <= b["tick"] <= out < c["tick"] < wake < resumed <= d["tick"]
    return wake - c["tick"], resumed - wake


def verify_frames(record, oracle, with_symbols):
    assert (record["original_event_qpc"], record["cpu"], record["pointer_bytes"], record["stack_pid"], record["stack_tid"]) == (
        oracle["qpc"], oracle["cpu"], oracle["width"], oracle["pid"], oracle["tid"])
    assert record["stack_payload_sha256"] == oracle["stack_payload_sha256"]
    assert record["stack_payload_bytes"] == 16 + 22 * 8
    assert len(oracle["frames"]) == record["frame_count"] == len(record["frames"]) == 22
    modules = Counter()
    functions = []
    for i, (native, typed) in enumerate(zip(record["frames"], oracle["frames"], strict=True)):
        assert (native["frame_index"], native["payload_offset"]) == (i, 16 + i * 8)
        assert native["image_relation"] == "rundown_bracket" and native["image_candidates"] == 1
        assert native["image_before_record"] < record["record_ordinal"] < native["image_after_record"]
        image = native["image"]
        leaf = image["leaf"].lower()
        assert leaf == ("ntoskrnl.exe" if typed["leaf"].lower() == "ntoskrnl" else typed["leaf"].lower())
        assert image["rva"] == typed["rva"] < image["size"] and image["recorded_pid"] == 0
        assert image["build_relation"] == "paired_merge_build" and image["pdb_age"] == typed["age"]
        assert image["pdb_guid"].strip("{}").lower() == typed["guid"].lower()
        assert image["before_rsds"] < record["record_ordinal"] < image["after_rsds"]
        assert image["before_image_id"] < record["record_ordinal"] < image["after_image_id"]
        modules[leaf] += 1
        functions.append(typed["function"])
    assert set(modules) == MODULES
    if with_symbols:
        assert functions[1:3] == ["KeSetEvent", "NtfsMasterIrpSyncCompletionRoutine"]
        assert functions[5] == "TransferPktComplete"
        assert functions[16:19] == ["RaidCompleteRequestEx", "RaidUnitCompleteRequest", "RaidpAdapterRedirectDpcRoutine"]
    else:
        assert all(f is None for f in functions)


def wrong_pdb(oracle, etl, directory, row):
    def relative(frame):
        name = frame["pdb_leaf"]
        assert name == Path(name).name and name.lower().endswith(".pdb")
        return Path(name, uuid.UUID(frame["guid"]).hex.upper() + format(frame["age"], "x"), name)

    first, foreign = relative(row["frames"][0]), relative(row["frames"][2])
    assert first != foreign
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / first
        target.parent.mkdir(parents=True)
        shutil.copyfile(directory / foreign, target)
        result = subprocess.run([oracle, etl, "--ready-stack", row["qpc"], tmp], capture_output=True, timeout=240)
        assert result.returncode == 1 and not result.stdout and result.stderr.strip() == b"InvalidDataException"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "etl", "oracle", "tdh"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--symbols", type=Path, help="Existing Microsoft public PDB store for the six captured images")
    parser.add_argument("--baseline", type=Path, help="Previous reader for exact ready-origin compatibility")
    args = parser.parse_args()
    etl = args.etl.resolve()
    data = etl.read_bytes()
    assert hashlib.sha256(data).hexdigest() == PIN
    command = [args.exe, "--etl-switches", etl, "--sha256", PIN, "--ready-stack"]
    records = {}
    timings = []
    for ordinals in READS:
        file_start, disk_init, switched_out, disk_end, ready, stack, switched_in, file_end = ordinals
        result = run([*command, str(ready)])
        page = json.loads(result)
        assert page["schema"] == "kn.etl_ready_stack.v1" and page["status"] == "read" and page["source_sha256"] == PIN
        assert page["selected_ready"]["record_ordinal"] == page["requested_ready_record"] == ready
        assert page["executing_dpc"] and page["relationship"]["relation"] == "dpc_context"
        assert page["source_cpu_context"]["relation"] == "idle_on_cpu"
        assert page["relationship"]["readying_pid"] is page["relationship"]["readying_tid"] is None
        target = page["target_dispatch"]
        assert target["relation"] == "waiting_ready_switch_in"
        assert file_start < disk_init < target["switch_out"]["record_ordinal"] == switched_out < disk_end < ready
        assert stack < target["switch_in"]["record_ordinal"] == switched_in < file_end
        timings.append(io_timing(args.tdh, etl, ordinals, page))
        matched = page["ready_stack"]
        assert matched["stack_relation"] == "matched_inline_stack" and matched["trigger_record"] == ready
        assert matched["same_tick_trigger_records"] == matched["matching_stack_records"] == 1
        assert matched["first_other_trigger"] is None and matched["unplaced_inline_records"] == 0
        assert matched["inline_records"] == 112367 and matched["other_stack_records"] == 0
        assert matched["causing_irp"] is matched["kernel_wait_object"] is matched["symbol_lookup"] is None
        record, = matched["stack_records"]
        assert record["record_ordinal"] == stack and record["original_event_qpc"] == page["selected_ready"]["raw_timestamp"]
        assert record["logger_id"] == page["selected_ready"]["logger_id"] and record["stack_issue"] is None
        assert record["stack_tid"] == page["source_cpu_context"]["switch_out"]["payload_tid"] == 0
        records[record["original_event_qpc"]] = record
        digest = hashlib.sha256(result).hexdigest()
        replay = json.loads(run([*command, str(ready), "--check-page", digest]))
        assert replay["status"] == "matched" and replay["source_kind"] == "ready_stack" and replay["page_bytes_match"]
        old_command = [*command[1:-1], "--ready-origin", str(ready)]
        old_bytes = run([args.exe, *old_command])
        if args.baseline:
            assert old_bytes == run([args.baseline, *old_command])
        old = json.loads(old_bytes)
        assert all(old[k] == v for k, v in page.items() if k not in ("schema", "ready_stack"))
    assert timings == [(20, 100), (17, 99), (32, 106), (17, 87), (43, 167), (90, 383)]
    oracle = [args.oracle, etl, "--ready-stack", ",".join(records)]
    if args.symbols:
        oracle.append(args.symbols.resolve())
    reference = None
    for line in run(oracle).splitlines():
        typed = json.loads(line)
        assert typed["schema"] == "kn.traceevent_ready_stack.v1"
        verify_frames(records.pop(typed["qpc"]), typed, args.symbols is not None)
        if reference is None:
            reference = typed
    assert not records
    if args.symbols:
        wrong_pdb(args.oracle, etl, args.symbols.resolve(), reference)

    selection = str(READS[0][4])
    split_page = json.loads(run([*command, "369897"]))
    split = split_page["ready_stack"]
    assert split["stack_relation"] == "multiple_inline_stacks" and split["matching_stack_records"] == 2
    assert [r["frame_count"] for r in split["stack_records"]] == [4, 24]
    assert all(f["image"] is None for r in split["stack_records"] for f in r["frames"])
    # The pinned trace contains both a ReadyThread tied with another event class
    # and two ReadyThread events at one tick. Neither admits a frame attribution.
    other_event = json.loads(run([*command, "47408"]))
    two_ready = json.loads(run([*command, "87049"]))
    for item, candidates in ((other_event, 3), (two_ready, 2)):
        stack = item["ready_stack"]
        assert stack["stack_relation"] == "trigger_time_ambiguous" and stack["matching_stack_records"] == candidates
        assert stack["first_other_trigger"] and all(f["image_relation"] == "frame_unqualified" and f["image"] is None
                                                  for row in stack["stack_records"] for f in row["frames"])
    for page, counts in ((json.loads(run([*command, selection])), (1, 0, 1)), (split_page, (1, 0, 1)),
                         (other_event, (1, 0, 2)), (two_ready, (2, 0, 2))):
        ready = page["selected_ready"]
        args_typed = [args.oracle, etl, "--ready-stack-records", ready["raw_timestamp"]]
        typed = json.loads(run([*args_typed, str(ready["payload_tid"])]))
        census = json.loads(run([args.oracle, etl, "--directory-ready-stack-records", ready["raw_timestamp"], str(ready["payload_tid"])]))
        assert census["schema"] == "kn.traceevent_directory_ready_records.v1" and (census["cpu"], census["records"]) == (typed["cpu"], typed["records"])
        assert (census["same_tick_ready"], census["same_tick_driver_calls"], census["same_tick_nonstack"]) == counts
        assert census["same_tick_nonstack"] == page["ready_stack"]["same_tick_trigger_records"]
        original = page["ready_stack"]["stack_records"]
        assert typed["cpu"] == ready["cpu"] and len(typed["records"]) == len(original)
        for a, b in zip(typed["records"], original, strict=True):
            assert a == dict(qpc=b["raw_timestamp"], cpu=b["cpu"], width=b["pointer_bytes"], pid=b["stack_pid"],
                             tid=b["stack_tid"], frames=b["frame_count"], stack_payload_bytes=b["stack_payload_bytes"],
                             stack_payload_sha256=b["stack_payload_sha256"])
        assert not run([*args_typed, str(ready["payload_tid"] + 1)], 1)
    for n, status in ((1, "not_ready_thread"), (2000000, "ready_record_not_observed")):
        assert json.loads(run([*command, str(n)], 1))["status"] == status
    wrong = json.loads(run([*command, selection, "--check-page", "0" * 64], 1))
    assert wrong["status"] == "page_mismatch" and not wrong["page_bytes_match"]
    assert json.loads(run([*command[:4], "0" * 64, *command[5:], selection], 1))["status"] == "digest_mismatch"
    for tail in (["0"], ["1,2"], [selection, "--after", "0"], [selection, "--ready-origin", selection]):
        assert not run([*command, *tail], 2)
    with subprocess.Popen([*command, selection], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as child:
        child.stdout.close()
        assert child.wait(timeout=120) == 2
    with tempfile.TemporaryDirectory() as tmp:
        source = Path(tmp) / "source.etl"
        alias = source.with_name("alias.etl")
        source.write_bytes(data)
        os.link(source, alias)
        cmd = [*command[:2], source, *command[3:], selection]
        for target in (source, alias):
            with target.open("ab") as output:
                assert subprocess.run(cmd, stdout=output, stderr=subprocess.PIPE, timeout=120).returncode != 0
            assert hashlib.sha256(source.read_bytes()).hexdigest() == PIN
        damaged = bytearray(data)
        assert struct.unpack_from("<4I", damaged, 140) == (115, 1, 8, 0)
        struct.pack_into("<I", damaged, 152, 1)
        source.write_bytes(damaged)
        cmd[4] = hashlib.sha256(damaged).hexdigest()
        partial = json.loads(run(cmd, 1))
        assert partial["status"] == "partial" and partial["ready_stack"]["stack_relation"] == "trace_coverage_unqualified"
        record, = partial["ready_stack"]["stack_records"]
        assert record["frame_count"] == 22 and all(f["image"] is None for f in record["frames"])
    print("Six ready transitions, 132 frames, exact replay, source loss and alias controls passed.")


if __name__ == "__main__":
    main()
