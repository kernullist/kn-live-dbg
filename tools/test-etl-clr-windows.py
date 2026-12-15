"""Windows, native and controlled comparisons for sampled arithmetic windows."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
from dataclasses import replace
import hashlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import uuid

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import etl_clr_windows as aw
from etl_reader_process import WindowsFiles

CLI = TOOLS / "check-etl-clr-windows.py"
CHECK = runpy.run_path(str(CLI))
AUDIT = runpy.run_path(str(TOOLS / "validate-public-content.py"))


def pin(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise AssertionError("accepted contradictory evidence")


def controlled():
    """An explicit in-memory event order. No source file or live execution is implied."""
    events = aw.Events("1"*32)
    events.records = 800
    events.process_count = events.thread_count = 2
    events.processes[10] = [(1, 1, 1, 10), (701, 7001, 2, 10)]
    events.threads[20] = [(2, 2, 1, 10), (700, 7000, 2, 10)]
    events.switches[0] = [aw.Switch(1, 3, 3, 0, 21, 20, 3)]
    for serial in aw.SERIALS:
        n, t = serial*100, serial*1000
        jit = aw.Method(n, t, 10, 20, 145, 31, 32, 7, 0)
        load = replace(jit, record=n+1, tick=t+10, event_id=143, start=0x20000, size=60, flags=265)
        end = replace(load, record=n+8, tick=t+550, tid=27, event_id=144)
        events.methods[serial] = [jit, load, end]
        events.windows.append(aw.Window(n+7, t+510, serial, 10, 20, t+20, t+500, 1000, 4, (7*serial+9)*1_000_000))
        events.switches[0].extend((aw.Switch(serial*2, n+2, t+40, 0, 20, 21, 3),
                                   aw.Switch(serial*2+1, n+6, t+490, 0, 21, 20, 3)))
        events.samples.append(aw.Sample(serial, n+3, t+100, 0, 0x20010, 20))
    events.switch_count = 13
    source = dict(records_seen=800, status="read", buffer_comparison="matched", loss_marker_records=0, decoded_samples=6,
                  log_header=dict(events_lost=0, buffers_lost=0),
                  unsupported_profile_records=0, clock=dict(kind="qpc", header_perf_frequency="1000"),
                  clr_source=dict(clock_reversed=False, unsupported_events=0, unknown_pid_events=0),
                  sample_switch_source=dict(decoded_switches=13, scheduler_clock_reversed=False, unsupported_switch_records=0),
                  thread_source=dict(decoded_events=2, unsupported_events=0),
                  process_source=dict(decoded_events=2, source_clock_reversed=False, unsupported_events=0))
    return events, source


def page(a, b):
    rows, methods = [], []
    for i in (a, b):
        n, t = i*100, i*1000
        prev, pt = (3, 3) if i == 1 else (n-94, t-510)

        def edge(record, tick, seq):
            return dict(record_ordinal=record, raw_timestamp=str(tick), switch_ordinal=seq, payload_tid=20,
                        version=3, cpu=0)

        rows.append(dict(sample_ordinal=i, record_ordinal=n+3, raw_timestamp=str(t+100), cpu=0,
                         instruction_pointer="0x20010", sampled_thread_id=20,
                         process_evidence=dict(recorded_generation=dict(payload_pid=10, start_record=1),
                                               before_record=1, after_record=701),
                         thread_evidence=dict(paired_record_pid=10,
                             before=dict(record_ordinal=2, raw_timestamp="2", opcode=1, payload_tid=20, payload_pid=10),
                             after=dict(record_ordinal=700, raw_timestamp="7000", opcode=2, payload_tid=20, payload_pid=10)),
                         sample_schedule=dict(relation="running_on_cpu", conflicting_sample_record=None,
                                              switch_in=edge(n+2, t+40, 2*i), switch_out=edge(n+6, t+490, 2*i+1)),
                         sample_migration=dict(previous_switch_out=edge(prev, pt, 2*i-1), off_cpu_ticks=str(t+40-pt),
                                               process_start_record=1, conflicting_sample_record=None, relation="same_cpu",
                                               clr_load_phase="while_off_cpu"),
                         clr_evidence=dict(witnesses=[dict(before_record=n+1, after_record=n+8)]), clr_history={}))
        for ident, record, tick in ((143, n+1, t+10), (144, n+8, t+550)):
            methods.append(dict(event_id=ident, record_ordinal=record, raw_timestamp=str(tick), header_process_id=10,
                                method_id="0x1f", module_id="0x20", clr_instance_id=7, method_token="0x0",
                                method_start="0x20000", method_size=60, method_flags="0x109", rejit_id=None))
    return dict(status="read", samples=rows, clr_records=methods,
                process_records=[dict(record_ordinal=1, raw_timestamp="1", opcode=1, payload_pid=10),
                                 dict(record_ordinal=701, raw_timestamp="7001", opcode=2, payload_pid=10)],
                clr_sample_pair=dict(relation="range_reused", same_start=True, same_thread_bracket=True,
                                     first_sample_ordinal=a, second_sample_ordinal=b, same_method_id=True,
                                     same_scheduled_cpu=True, ticks_between_samples=str((b-a)*1000),
                                     ticks_unload_to_load=str((b-a)*1000-540))), "2"*64


def controls():
    events, source = controlled()
    answer = aw.analyze(events, source, page)
    assert not answer["gaps"] and answer["checked_reused_starts"] == answer["observed_reused_starts"] == 5
    assert [(item["first_sample_ordinal"], item["second_sample_ordinal"]) for item in answer["sampled_reuse_pairs"]] == [
        (i, i+1) for i in range(1, 6)]
    assert not answer["execution_independently_verified"] and not answer["sample_time_bytes_verified"]
    tied = deepcopy(events)
    tied.switches[0][1] = replace(tied.switches[0][1], tick=1010)

    def tied_arrival(a, b):
        data, value = page(a, b)
        if a == 1:
            row = data["samples"][0]
            row["sample_migration"].update(clr_load_phase="clock_unqualified", off_cpu_ticks="1007")
            row["sample_schedule"]["switch_in"]["raw_timestamp"] = "1010"
        return data, value

    result = aw.analyze(tied, source, tied_arrival)
    assert result["checked_reused_starts"] == 4 and result["gaps"] == {"load_clock_unqualified": 1}
    assert result["sampled_reuse_pairs"][0]["status"] == "load_clock_unqualified"
    for changes in (dict(status="partial"), dict(loss_marker_records=1), dict(unsupported_profile_records=1),
                    dict(log_header=dict(events_lost=1, buffers_lost=0)), dict(log_header=dict(events_lost=0, buffers_lost=1)),
                    dict(clock=dict(kind="system_time")), dict(clr_source=dict(source["clr_source"], clock_reversed=True))):
        result = aw.analyze(events, dict(source, **changes), None)
        assert result["gaps"] and result["checked_reused_starts"] == 0 and result["withheld_profile_samples"] == 6
    for changes in (dict(ip=0x2003c), dict(tick=3020), dict(tick=3500), dict(cpu=1), dict(tid=21)):
        edited = deepcopy(events)
        edited.samples[2] = replace(edited.samples[2], **changes)
        result = aw.analyze(edited, source, page)
        assert result["checked_reused_starts"] == 3 and result["gaps"]["missing_scheduled_sample"] == 2
    for key, value in (("tid", 25), ("method", 88), ("start", 0x1ffff), ("size", 0), ("tick", 2020)):
        edited = deepcopy(events)
        edited.methods[2][1] = replace(edited.methods[2][1], **{key: value})
        rejected(lambda: aw.analyze(edited, source, page))
    for points in ("threads", "processes"):
        edited = deepcopy(events)
        next(iter(getattr(edited, points).values())).insert(1, (310, 3600, 2, 10))
        result = aw.analyze(edited, source, None)
        assert result["checked_reused_starts"] == 0 and result["gaps"]
    for edit in (
            lambda p: p["samples"][0]["sample_migration"].update(clr_load_phase="after_arrival"),
            lambda p: p["process_records"][1].update(raw_timestamp="7002"),
            lambda p: p["samples"][1]["sample_schedule"]["switch_out"].update(cpu=1),
            lambda p: p["samples"][1]["thread_evidence"]["after"].update(opcode=4),
            lambda p: p["clr_records"][2].update(method_id="0x20"),
            lambda p: p["clr_sample_pair"].update(ticks_unload_to_load="461")):
        def changed(a, b):
            data, value = page(a, b)
            edit(data)
            return data, value
        rejected(lambda: aw.analyze(events, source, changed))
    print("Controlled timing, range, process, thread and replay comparisons passed")


def controlled_code():
    """Make space for a before and after marker without moving the six selected samples."""
    events, source = controlled()
    assert aw.analyze(events, source, page, require_code=True)["gaps"] == {"missing_code_reads": 12}
    events.window_version = 2
    for serial in aw.SERIALS:
        n, t = serial*100, serial*1000
        jit, load, end = events.methods[serial]
        events.methods[serial] = [replace(jit, record=n-2), replace(load, record=n-1), replace(end, record=n+9)]
        first = aw.CodeRead(n+1, t+15, serial, 10, 20, 1, 31, 32, 0x20000, 60, 265, 7,
                            t+11, t+12, t+14, 0x10000, 0x20000, 4096, 64, 4096, 32, 0x40000, bytes([serial])*32)
        events.code_reads[serial, 1] = first
        events.code_reads[serial, 2] = replace(first, phase=2, record=n+8, begin=t+520, end=t+530, tick=t+540)

    def native(a, b):
        doc, value = page(a, b)
        for method in doc["clr_records"]:
            method["record_ordinal"] += -2 if method["event_id"] == 143 else 1
        for row in doc["samples"]:
            witness = row["clr_evidence"]["witnesses"][0]
            witness["before_record"] -= 2
            witness["after_record"] += 1
        return doc, value

    return events, source, native


def code_controls():
    events, source, native = controlled_code()
    answer = aw.analyze(events, source, native)
    assert not answer["gaps"] and answer["bracketed_reuse_pairs"] == answer["code_changed_reused_starts"] == 5
    assert all(row["samples_between_reads"] and row["reuse_mappings_equal"] for row in answer["sampled_reuse_pairs"])
    assert not answer["sample_time_bytes_verified"] and not answer["execution_independently_verified"]
    lost = aw.analyze(events, dict(source, loss_marker_records=1), None)
    assert lost["withheld_profile_samples"] == 6 and not lost["window_code_observations"]
    assert not lost["bracketed_reuse_pairs"] and not lost["code_compared_reused_starts"]
    absent = deepcopy(events)
    absent.code_reads.clear()
    missing = aw.analyze(absent, source, native)
    assert missing["gaps"] == {"missing_code_reads": 12} and not missing["bracketed_reuse_pairs"]
    assert missing["checked_reused_starts"] == 5
    for change, gap in ((None, "missing_code_reads"), (dict(digest=b"f"*32), "window_hash_changed"),
                        (dict(region_size=8192), "window_mapping_changed")):
        edited = deepcopy(events)
        read = edited.code_reads.pop((3, 2))
        if change:
            edited.code_reads[3, 2] = replace(read, **change)
        out = aw.analyze(edited, source, native)
        assert out["gaps"] == {gap: 1} and out["bracketed_reuse_pairs"] == out["code_compared_reused_starts"] == 3
        assert out["checked_reused_starts"] == 5 and all(p["reuse_hashes_equal"] is None and
            p["reuse_mappings_equal"] is None and not p["samples_between_reads"] for p in out["sampled_reuse_pairs"][1:3])
    same = deepcopy(events)
    for phase in (1, 2):
        same.code_reads[2, phase] = replace(same.code_reads[2, phase], digest=events.code_reads[1, 1].digest,
                                           region_size=8192)
    out = aw.analyze(same, source, native)
    assert not out["gaps"] and out["code_changed_reused_starts"] == 4
    assert out["sampled_reuse_pairs"][0]["reuse_hashes_equal"] and not out["sampled_reuse_pairs"][0]["reuse_mappings_equal"]
    unequal = deepcopy(events)
    unequal.samples.clear()
    for phase in (1, 2):
        unequal.methods[2][phase] = replace(unequal.methods[2][phase], size=59)
        unequal.code_reads[2, phase] = replace(unequal.code_reads[2, phase], size=59)
    out = aw.analyze(unequal, dict(source, decoded_samples=0), None)
    assert out["gaps"]["unequal_code_extents"] == 2 and out["code_compared_reused_starts"] == 3
    assert all(p["reuse_hashes_equal"] is None and not p["same_code_extent"] for p in out["sampled_reuse_pairs"][:2])
    for phase, change in ((1, dict(received=3010)), (1, dict(end=3015)), (1, dict(tick=3020)),
                          (1, dict(record=303)), (2, dict(begin=3510)), (2, dict(tick=3550)),
                          (2, dict(received=3012)), (2, dict(record=309))):
        edited = deepcopy(events)
        edited.code_reads[3, phase] = replace(edited.code_reads[3, phase], **change)
        rejected(lambda: aw.analyze(edited, source, native))
    cut = deepcopy(events)
    cut.threads[20][-1] = (609, 6535, 2, 10)
    out = aw.analyze(cut, source, None)
    assert out["gaps"]["thread_lifetime_unavailable"] and not out["bracketed_reuse_pairs"]
    print("Controlled code, mapping, missing observation, size, lifetime, ordering and loss cases passed")

def public_schedule(config):
    # This ETL has no arithmetic markers. Independently locate the thread
    # lifetimes and three switches for real samples in the existing fixture.
    files = WindowsFiles()
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kn-clr-public-")))
        files.parents(stack, directory, set())
        reader = CHECK["Readers"](config, files, stack, directory)
        source, _ = reader.profile(["--clr-history", "--limit", "1"], 11)
        events = aw.Events("1"*32)
        reader.decode(events, source["log_header"]["pointer_bytes"])
        result = aw.analyze(events, source, None)
        assert result["gaps"] == {"incomplete_arithmetic_run": 1}
        assert (events.records, len(events.samples), events.switch_count) == (877318, 18556, 168474)
        for first, second, relation in ((3295, 3532, "same_lifetime"), (4749, 4905, "same_lifetime"),
                                        (3295, 3509, "different_ranges")):
            doc, _ = reader.pair(first, second)
            assert doc["clr_sample_pair"]["relation"] == relation
            for row in doc["samples"]:
                sample = events.samples[row["sample_ordinal"]-1]
                pid = row["thread_evidence"]["paired_record_pid"]
                thread = aw.bracket(events.threads[sample.tid], sample, sample, pid)
                process = aw.bracket(events.processes[pid], sample, sample, pid)
                run = aw.Scheduler(events, sample.tid).run(sample, thread)
                assert process and thread and run
                aw.verify_run(row, run, process, thread)
                aw.verify_process(doc, process)
    print("Independent Windows comparison and exact replay passed for three public pairs")


def private_fragment(text):
    for encoding in ("utf-8", "utf-16-le", "utf-16-be"):
        matches = AUDIT["inspect"]("snippet.txt", text.encode(encoding))
        assert any(item["rule"] == "private-evidence-bundle" for item in matches), encoding


def code_evidence(events, report, token, target, cli, check_failures):
    assert report["recorded_code_reads"] == len(events.code_reads) == 12
    assert not report["sample_time_bytes_verified"] and not report["execution_independently_verified"]
    assert not report["bracketed_reuse_pairs"] and not report["producer_authenticated"]
    assert report["code_compared_reused_starts"] == report["observed_reused_starts"]
    assert len(report["window_code_observations"]) == 6
    # Read the fixed offsets directly in the original private ETL. A replay
    # of the same XML decoder alone cannot establish the digest offsets.
    data = target.read_bytes()
    head = b"KAC1"+uuid.UUID(hex=token).bytes_le
    assert data.count(head) == 12
    markers = {}
    for row, serial in zip(report["window_code_observations"], aw.SERIALS, strict=True):
        load = events.methods[serial][1]
        assert row["serial"] == serial and row["code_extent_bytes"] == load.size
        assert row["window_hashes_equal"] and row["window_mappings_equal"]
        for phase, side in ((1, "before"), (2, "after")):
            prefix = head+struct.pack("<4I", serial, load.pid, load.tid, phase)
            assert data.count(prefix) == 1
            pos = data.index(prefix)
            marker = data[pos:pos+168]
            markers[serial, phase] = marker
            assert struct.unpack_from("<3Q3I", marker, 36) == (
                load.method, load.module, load.start, load.size, load.flags, load.instance)
            start, end = struct.unpack_from("<qq", marker, 80)
            read = row[side]
            assert read["window_code_sha256"] == marker[136:].hex()
            assert read["window_code_read_record"] == events.code_reads[serial, phase].record
            assert (int(read["begin_qpc"]), int(read["end_qpc"])) == (start, end)
        assert markers[serial, 1][96:] == markers[serial, 2][96:]
    changed = ids = mappings = 0
    for item in report["sampled_reuse_pairs"]:
        a, b = item["previous_window"], item["next_window"]
        x, y = markers[a, 2], markers[b, 1]
        assert x[52:64] == y[52:64] and item["same_code_extent"] and not item["samples_between_reads"]
        assert item["same_method_id"] is (x[36:44] == y[36:44])
        assert item["reuse_mappings_equal"] is (x[96:136] == y[96:136])
        assert item["reuse_hashes_equal"] is (x[136:] == y[136:])
        changed += not item["reuse_hashes_equal"]
        ids += item["same_method_id"]
        mappings += item["reuse_mappings_equal"]
    assert changed == report["code_changed_reused_starts"] > 0
    print("Equal ID / equal mapping / different digest at reused starts", ids, mappings, changed)
    if not check_failures:
        return
    serial = report["sampled_reuse_pairs"][0]["previous_window"]
    original = markers[serial, 2]
    private_fragment(original.hex().upper())
    private_fragment(original.hex())
    private_fragment(json.dumps(report))
    private_fragment(json.dumps(report["window_code_observations"][0]["before"]))
    trial = target.with_suffix(".trial.etl")

    def replay(replacement, expected=2):
        trial.write_bytes(data.replace(original, replacement))
        cmd = list(cli)
        cmd[cmd.index("--etl")+1] = trial
        cmd[cmd.index("--sha256")+1] = pin(trial)
        result = subprocess.run(cmd, capture_output=True, timeout=60)
        assert result.returncode == expected and bool(result.stdout) == (expected == 1)
        return json.loads(result.stdout) if expected == 1 else None

    for index, length in ((0, 4), (20, 4), (24, 4), (28, 4), (32, 4), (36, 8), (44, 8),
                          (52, 8), (60, 4), (64, 4), (68, 4), (72, 8), (80, 8), (88, 8),
                          (96, 8), (104, 8), (112, 8), (120, 4), (124, 4), (128, 4), (132, 4), (136, 32)):
        replay(original[:index]+bytes(length)+original[index+length:])
    replay(markers[serial, 1])
    replay(markers[serial+1, 2])
    for initial in (3, 0xffffffff):
        replay(original[:120]+struct.pack("<I", initial)+original[124:])
    for offset, gap in ((4, "missing_code_reads"), (136, "window_hash_changed")):
        modified = bytearray(original)
        modified[offset] ^= 1
        doc = replay(bytes(modified), 1)
        assert doc["gaps"][gap] == 1 and doc["code_compared_reused_starts"] < report["code_compared_reused_starts"]
        assert not doc["bracketed_reuse_pairs"]
    assert pin(target) == report["etl_sha256"]
    print("Rejected 26 edited private ETLs and withheld cross-run and changed-digest comparisons")


def private_run(args, folder, check_failures, with_code=False):
    token = uuid.uuid4().hex
    target = folder / (token+".etl")
    mode = "sample-reuse-code" if with_code else "sample-reuse"
    worker = [args.workload, target, token, mode]
    result = subprocess.run(worker, check=True, capture_output=True, timeout=60)
    lines = result.stdout.decode("ascii").splitlines()
    assert len(lines) == 7 and lines[-1] == "stopped 0 0 0"
    expected = [list(map(int, line.split()[1:])) for line in lines[:6]]
    source_pin = pin(target)
    cli = [sys.executable, "-I", "-B", CLI, "--exe", args.exe, "--exe-sha256", args.exe_sha256,
           "--etl", target, "--sha256", source_pin, "--run-id", token]

    def partial(cmd):
        run = subprocess.run(cmd, capture_output=True, timeout=60)
        assert run.returncode == 1 and not run.stderr, (run.returncode, run.stderr[:120])
        doc = json.loads(run.stdout)
        version = "CODE_SCHEMA" if with_code or "--require-code" in cmd else "SCHEMA"
        assert doc["schema"] == CHECK[version] and doc["status"] == "partial" and doc["etl_sha256"] == source_pin
        assert doc["recorded_samples"] == doc["recorded_switches"] == doc["checked_reused_starts"] == 0
        return doc

    report = partial(cli)
    assert report == partial(cli)
    if with_code or check_failures:
        required = partial([*cli, "--require-code"])
        if with_code:
            assert required == report
        else:
            assert required["gaps"]["missing_code_reads"] == 12 and not required["code_compared_reused_starts"]
            assert "window_code_observations" not in report
    assert len(report["arithmetic_windows"]) == 6 and report["gaps"]["no_cpu_samples"] == 1
    assert report["observed_reused_starts"] == len(report["sampled_reuse_pairs"]) > 0
    assert all(p["first_sample_ordinal"] is p["second_sample_ordinal"] is p["pair_page_sha256"] is None
               for p in report["sampled_reuse_pairs"])
    files = WindowsFiles()
    xml = folder / (token+".xml")
    subprocess.run([files.tracerpt, target, "-o", xml, "-of", "XML", "-rts"], cwd=folder, capture_output=True,
                   timeout=45, check=True)
    with xml.open("rb") as stream:
        events = aw.Events(token).decode(stream, 8)
    assert len(events.windows) == 6 and events.records == report["records_seen"]
    for w, line, row in zip(events.windows, expected, report["arithmetic_windows"], strict=True):
        assert [w.serial, w.pid, w.tid, w.begin, w.end, w.frequency, w.calls, w.result] == line
        assert row["elapsed_qpc"] == str(w.end-w.begin) and row["window_marker_record"] == w.record
        assert row["jit_start_record"] < row["load_record"] < w.record < row["unload_record"]
    print("Private ETL", events.records, "events, six named windows, observed reused starts",
          report["observed_reused_starts"], "sampled pairs", report["checked_reused_starts"])
    if with_code:
        code_evidence(events, report, token, target, cli, check_failures)
    if not check_failures:
        return
    mismatched = partial([*cli[:-1], uuid.uuid4().hex] + (["--require-code"] if with_code else []))
    duplicate = subprocess.run([*cli, "--require-code", "--require-code"], capture_output=True, timeout=30)
    assert duplicate.returncode == 2 and not duplicate.stdout
    assert mismatched["gaps"] == {"incomplete_arithmetic_run": 1} and not mismatched["arithmetic_windows"]
    for index in (cli.index("--exe-sha256")+1, cli.index("--sha256")+1, cli.index("--run-id")+1):
        changed = list(cli)
        changed[index] = "0"*len(changed[index])
        run = subprocess.run(changed, capture_output=True, timeout=45)
        assert run.returncode == 2 and not run.stdout
    for channel in ("stdout", "stderr"):
        with target.open("ab") as sink:
            run = subprocess.run(cli, **{channel: sink}, timeout=45)
        assert run.returncode == 2 and pin(target) == source_pin
    again = subprocess.run(worker, capture_output=True, timeout=30)
    assert again.returncode == 2 and not again.stdout and pin(target) == source_pin
    bad = folder / "zero.etl"
    assert subprocess.run([args.workload, bad, "0"*32, mode], timeout=30).returncode == 2 and not bad.exists()
    private_fragment(lines[1])
    private_fragment("KnArithmetic_"+token+"_2")
    private_fragment(json.dumps(report))
    marker = aw.PAYLOAD.pack(b"KAW2" if with_code else b"KAW1", uuid.UUID(hex=token).bytes_le, *expected[0])
    private_fragment(marker.hex().upper())
    # Real Windows XML with a modified marker must fail even if every
    # surrounding method record is unchanged.
    raw = xml.read_bytes()
    pos = raw.index(marker.hex().upper().encode("ascii"))
    for offset in (0, 20, 24, 28, 32, 40, 48, 56, 64):
        updated = bytearray(marker)
        width = 8 if offset >= 32 else 4
        updated[offset:offset+width] = bytes(width)
        data = raw[:pos] + updated.hex().upper().encode("ascii") + raw[pos+2*len(marker):]
        rejected(lambda: aw.Events(token).decode(io.BytesIO(data), 8).lifetimes(expected[0][5]))
    print("Rejected changed pins, output collisions, repeated output and nine marker edits")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("exe", "workload", "etl"):
        parser.add_argument("--"+key, type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    args.exe = args.exe.resolve(strict=True)
    args.exe_sha256 = pin(args.exe)
    args.workload = args.workload.resolve(strict=True)
    args.etl = args.etl.resolve(strict=True)
    assert pin(args.etl) == args.sha256.lower()
    profile = TOOLS / "ClrHistoryWorkload/ClrReuse.wprp"
    details = subprocess.check_output([WindowsFiles().system_directory / "wpr.exe", "-profiledetails",
                                       str(profile)+"!ClrReuse", "-filemode"], timeout=30)
    for item in (b"CSwitch", b"ProcessThread", b"SampledProfile", b"Microsoft-Windows-DotNETRuntime",
                 b"0x10", aw.MARKER.encode("ascii")):
        assert item in details
    controls()
    code_controls()
    with tempfile.TemporaryDirectory(prefix="kn-clr-marker-test-") as temp:
        for i in range(3):
            private_run(args, Path(temp), i == 0)
            private_run(args, Path(temp), i == 0, with_code=True)
    public_schedule(args)
    assert pin(args.etl) == args.sha256.lower()


if __name__ == "__main__":
    main()
