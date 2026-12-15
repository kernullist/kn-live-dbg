"""Compare an owned ETW canary's producer receipts with Windows tracerpt on the closed file."""
import argparse
import ctypes
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import uuid
import xml.etree.ElementTree as ET


def command(exe, *args, expected=0):
    result = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=60)
    assert result.returncode == expected, (args, result.returncode, result.stdout[:240], result.stderr[:240])
    return result


def counter():
    tick = ctypes.c_longlong()
    assert ctypes.WinDLL("kernel32").QueryPerformanceCounter(ctypes.byref(tick))
    return tick.value


def check_lifetime(data):
    placement = data["canary_placement"]
    life = placement["writer_lifetime"]
    assert life["start_query_win32"] == life["exit_query_win32"] == 0
    assert life["owner_pid"] == placement["writer_pid"] and life["thread_id"] == data["writer_tid"]
    assert life["process_create_filetime"] == placement["process_create_filetime"]
    assert life["thread_create_filetime"] == placement["thread_create_filetime"] == life["thread_create_filetime_at_exit"]
    assert 0 < int(life["process_create_filetime"]) <= int(life["thread_create_filetime"]) <= int(life["thread_exit_filetime"])
    assert life["thread_exit_code"] == 0 and life["lifetime_matched"] is True
    low, high = int(life["writer_release_qpc"]), int(life["writer_exit_observed_qpc"])
    assert 0 < low <= high
    writes = [w for lane in data["processors"] for w in lane["writes"] if w["write_win32"] is not None]
    assert life["writes_enclosed"] is (True if writes else None)
    for write in writes:
        assert low <= int(write["canary_begin_qpc"]) <= int(write["canary_end_qpc"]) <= high
    return life


def capture(exe, folder, *args, expected=0, receipt=None):
    before = counter()
    with subprocess.Popen([exe, "--etl-canary", folder, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            out, err = proc.communicate(timeout=60)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
        after = counter()
        assert proc.returncode == expected and not err, (args, proc.returncode, err[:100])
        data = json.loads(out)
        if "--verify-placement" in args or "--verify-code" in args:
            code = "--verify-code" in args
            assert data["schema"] == ("kn.etl_canary.v3" if code else "kn.etl_canary.v2")
            assert ("canary_code" in data) == code
            placement = data["canary_placement"]
            assert placement["execution_observed"] is False
            if data["writer_tid"]:
                times = (ctypes.c_ulonglong * 4)()
                api = ctypes.WinDLL("kernel32", use_last_error=True)
                assert api.GetProcessTimes(ctypes.c_void_p(int(proc._handle)), *[ctypes.byref(times, n * 8) for n in range(4)])
                assert placement["writer_pid"] == proc.pid and int(placement["process_create_filetime"]) == times[0]
                life = check_lifetime(data)
                assert int(life["thread_exit_filetime"]) <= times[1]
                assert before <= int(life["writer_release_qpc"]) <= int(life["writer_exit_observed_qpc"]) <= after
            else:
                assert placement["writer_lifetime"] is None
        else:
            assert data["schema"] == "kn.etl_canary.v1" and "canary_placement" not in data
        if receipt is not None:
            receipt.write_bytes(out)
        return data


def file_window(exe, report):
    # Read section headers directly, independently of the native PE reader.
    raw = Path(exe).read_bytes()
    code = report["canary_code"]
    attempted = sum(w["write_win32"] is not None for p in report["processors"] for w in p["writes"])
    assert code["contexts_checked"] == attempted
    assert code["source"] == "writer_context" and code["reported_level"] == ("X1" if attempted else None)
    assert code["verified_level"] == "unqualified"
    assert code["collector_authenticated"] is code["continuous_mapping_verified"] is code["cpu_sample"] is False
    assert code["controller_code_before"] is code["controller_code_after"] is code["exe_rechecked"] is True
    assert code["expected_exe_sha256"] == code["exe_sha256"] == hashlib.sha256(raw).hexdigest()
    base, pc = int(code["image_base"]), int(code["canary_site_pc"])
    length = code["window_bytes"]
    assert base and length == 32 and pc - base == int(code["site_rva"])
    header, = struct.unpack_from("<I", raw, 60)
    signature, machine, count = struct.unpack_from("<4sHH", raw, header)
    assert signature == b"PE\0\0" and machine == 0x8664
    size, = struct.unpack_from("<H", raw, header + 20)
    image_size, = struct.unpack_from("<I", raw, header + 24 + 56)
    assert image_size == int(code["image_size"]) and 0 < pc - base <= image_size - length
    offsets = []
    for index in range(count):
        start = header + 24 + size + 40 * index
        virtual, rva, stored, offset = struct.unpack_from("<IIII", raw, start + 8)
        flags, = struct.unpack_from("<I", raw, start + 36)
        relative = pc - base - rva
        if 0 <= relative <= min(virtual, stored) - length:
            assert flags & 0x20000000 and not flags & 0x80000000
            offsets.append(offset + relative)
    position, = offsets
    assert position == int(code["file_offset"])
    window = raw[position:position + length]
    assert len(window) == length and hashlib.sha256(window).hexdigest() == code["canary_window_sha256"]
    return window


def context_ticks(report, row, previous):
    check = row["canary_context"]
    assert check["canary_site_pc"] == report["canary_code"]["canary_site_pc"]
    assert check["canary_code_before"] is check["canary_code_after"] is check["ordered_context"] is True
    ticks = tuple(int(check[key]) for key in ("context_read_begin_qpc", "context_capture_begin_qpc",
                                             "context_capture_end_qpc", "context_read_end_qpc"))
    assert int(report["canary_placement"]["writer_lifetime"]["writer_release_qpc"]) <= ticks[0]
    assert 0 < ticks[0] and previous <= ticks[0] <= ticks[1] <= ticks[2] <= ticks[3] <= int(row["canary_begin_qpc"])
    return ticks

def check_file(exe, folder, report, trace_event=None):
    session = uuid.UUID(report["session_id"])
    provider = uuid.UUID(report["provider_id"])
    path = folder / report["etl_name"]
    assert path.parent == folder and path.name.lower() == f"kn-etw-canary-{session}.etl"
    data = path.read_bytes()
    assert report["replay_complete"] is True
    assert report["etl_bytes"] == len(data) and report["etl_sha256"] == hashlib.sha256(data).hexdigest()
    saved = json.loads(command(exe, "--etl-profile", path, "--sha256", report["etl_sha256"]).stdout)
    assert saved["status"] == "read" and saved["decoded_samples"] == 0 and not saved["samples"]
    assert saved["log_header"]["events_lost"] == report["final_loss"]["events_lost"]
    details = report.get("canary_placement")
    timed = details is not None
    version = 3 if report["schema"] == "kn.etl_canary.v3" else 2 if timed else 1
    if version == 3:
        window = file_window(exe, report)
    if timed:
        check_lifetime(report)
        audit = details["etl_accounting"]
        assert audit["qpc_clock_matched"] and audit["processor_map_matched"] and audit["file_counts_matched"]
        assert audit["clock_type"] == saved["clock"]["raw_type"] == 1
        assert details["qpc_frequency"] == audit["perf_frequency"] == saved["clock"]["header_perf_frequency"]
        for key in ("processors", "log_mode", "events_lost", "buffers_lost", "buffers_written"):
            assert audit[key] == saved["log_header"][key]
        assert audit["buffers_written"] == audit["buffers_processed"] > 0
        assert details["cpu_masks_before"] == details["cpu_masks_after"] == [str(2**audit["processors"] - 1)]
    xml = path.with_suffix(".xml")
    subprocess.run(["tracerpt", str(path), "-of", "XML", "-o", str(xml),
                    "-summary", str(path.with_suffix(".txt")), "-y"], cwd=folder, capture_output=True, check=True, timeout=60)
    receipts = {}
    foreign = 0
    independently_read = []
    for record, event in enumerate(ET.parse(xml).iterfind(".//{*}Event"), 1):
        system = event.find("{*}System")
        if uuid.UUID(system.find("{*}Provider").get("Guid")) != provider:
            foreign += 1
            continue
        event_id = int(system.findtext("{*}EventID"))
        assert event_id not in receipts
        execution = system.find("{*}Execution")
        assert int(execution.get("ThreadID")) == report["writer_tid"]
        assert int(system.findtext("{*}Version")) == version
        binary = bytes.fromhex(event.findtext(".//{*}BinaryEventData"))
        run, ordinal, group, number, marker_version = struct.unpack("<16sIHBB", binary[:24])
        assert uuid.UUID(bytes_le=run) == session and ordinal == event_id and marker_version == version
        if timed:
            pid = int(execution.get("ProcessID"))
            assert pid == details["writer_pid"]
            born, created, begin = struct.unpack("<QQq", binary[24:48])
            assert born == int(details["process_create_filetime"]) and created == int(details["thread_create_filetime"])
            lane, slot = divmod(ordinal - 1, 5)
            write = report["processors"][lane]["writes"][slot]
            header = write["etl_header"]
            assert int(write["canary_begin_qpc"]) == begin and header["record_ordinal"] == record
            assert begin <= int(header["canary_raw_timestamp"]) <= int(write["canary_end_qpc"])
            assert header["etl_cpu_matched"] and header["etl_time_enclosed"]
            if version == 3:
                code = report["canary_code"]
                values = struct.unpack("<qqqqQQ32s64s", binary[48:])
                assert values[:4] == context_ticks(report, write, 0)
                assert values[4:6] == (int(code["image_base"]), int(code["canary_site_pc"]))
                assert values[6] == window and values[7] == code["exe_sha256"].encode("ascii")
            else:
                assert len(binary) == 48
            assert group == 0 and int(execution.get("ProcessorID")) == number
            independently_read.append(dict(event_id=ordinal, pid=pid, tid=report["writer_tid"], cpu=number,
                                            canary_raw_timestamp=header["canary_raw_timestamp"],
                                            marker_sha256=hashlib.sha256(binary).hexdigest()))
        receipts[event_id] = (group, number, int(execution.get("ProcessorID")), len(binary))
    assert report["other_provider_records"] == foreign and report["invalid_canary_records"] == 0
    if timed:
        assert audit["records"] == foreign + len(receipts)
        if trace_event:
            raw = command(trace_event, path, "--canary", provider).stdout
            assert json.loads(raw) == independently_read
    return receipts


def check_run(exe, folder, report, trace_event=None):
    code = report["schema"] == "kn.etl_canary.v3"
    timed = code or report["schema"] == "kn.etl_canary.v2"
    assert (timed or report["schema"] == "kn.etl_canary.v1") and report["status"] == "matched"
    assert report["stage"] is None and report["win32"] is None
    assert all(report[field] == 0 for field in ("start_win32", "enable_win32", "stop_win32", "unregister_win32"))
    assert report["cleanup_query_win32"] == 4201
    receipts = check_file(exe, folder, report, trace_event)
    previous = 0
    rejected = 0
    consumed = set()
    for i, lane in enumerate(report["processors"]):
        target = lane["requested_cpu"]
        assert lane["pin_win32"] == lane["unplaced_rejections"] == lane["accepted_unseen"] == 0
        codes = Counter()
        assert len(lane["writes"]) == 5
        for j, row in enumerate(lane["writes"]):
            ordinal = i * 5 + j + 1
            assert row["event_id"] == ordinal and row["cpu_before"] == row["cpu_after"] == target
            oversized = report["probe_loss"] and (j == 1 or (i % 2 and j == 2))
            assert row["payload_bytes"] == (192 if code else 48 if timed else 24) + (16384 if oversized else 0)
            if code:
                context_ticks(report, row, previous)
            else:
                assert "canary_context" not in row
            if timed:
                assert lane["pin_policy"] == "permitted" and row["ordered_bracket"] is True
                assert 0 < int(row["canary_begin_qpc"]) <= int(row["canary_end_qpc"])
                assert previous <= int(row["canary_begin_qpc"])
                previous = int(row["canary_end_qpc"])
            assert row["write_win32"] == (234 if oversized else 0)
            codes[row["write_win32"]] += 1
            if oversized:
                assert ordinal not in receipts and row["deliveries"] == 0 and row["etl_header"] is None
            else:
                group, number, cpu, size = receipts[ordinal]
                assert (group, number, size) == (target["group"], target["number"], row["payload_bytes"])
                assert row["deliveries"] == 1 and row["etl_header"]["logger_id"] is not None
                recorded = [row["etl_header"][f] for f in ("processor_number", "processor_index")]
                assert [n for n in recorded if n is not None] == [cpu]
                consumed.add(ordinal)
        assert lane["write_success"] == codes[0] and lane["rejected_on_cpu"] == codes[234]
        rejected += codes[234]
    assert consumed == set(receipts)
    first, final = report["initial_loss"], report["final_loss"]
    assert final["events_lost"] - first["events_lost"] == rejected
    assert all(first[f] == final[f] for f in ("log_buffers_lost", "realtime_buffers_lost"))
    return len(consumed), rejected


def inherited_mask(exe, trace_event):
    # Run in an isolated parent. Its children inherit the one-bit process mask.
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.GetCurrentProcess.restype = ctypes.c_void_p
    k.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    k.GetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_size_t)]
    process = k.GetCurrentProcess()

    def allowed():
        mask, system = ctypes.c_size_t(), ctypes.c_size_t()
        assert k.GetProcessAffinityMask(process, ctypes.byref(mask), ctypes.byref(system))
        return mask.value

    original = allowed()
    if k.GetActiveProcessorGroupCount() != 1 or original.bit_count() < 2:
        print("Inherited mask controls need two allowed processors in a single group")
        return
    bit = original & -original
    good, denied = bit.bit_length() - 1, original.bit_length() - 1
    assert k.SetProcessAffinityMask(process, bit) and allowed() == bit
    with tempfile.TemporaryDirectory(prefix="kn-etw-inherited-") as temp:
        folder = Path(temp).resolve()
        pin = hashlib.sha256(Path(exe).read_bytes()).hexdigest()
        for mode in ([], ["--verify-placement"], ["--verify-code", pin]):
            for sequence in ((denied, good), (good, denied), (denied,)):
                targets = [arg for number in sequence for arg in ("--cpu", f"0:{number}")]
                report = capture(exe, folder, *mode, *targets, expected=1)
                assert report["status"] == "unavailable" and report["stage"] == "pin_writer"
                assert report["win32"] == 5 and report["cleanup_query_win32"] == 4201
                assert report["stop_win32"] == report["unregister_win32"] == 0
                assert report["initial_loss"] == report["final_loss"]
                receipts = check_file(exe, folder, report, trace_event)
                expected = set()
                for i, (number, lane) in enumerate(zip(sequence, report["processors"], strict=True)):
                    assert lane["requested_cpu"] == {"group": 0, "number": number}
                    if number == denied:
                        assert lane["pin_win32"] == 5 and lane["pin_policy"] == "outside_affinity"
                        assert lane["write_success"] == lane["rejected_on_cpu"] == lane["unplaced_rejections"] == 0
                        for write in lane["writes"]:
                            assert write["write_win32"] is write["cpu_before"] is write["cpu_after"] is None
                            assert write["deliveries"] == 0 and write["etl_header"] is None
                            assert write.get("canary_context") is None
                            assert write.get("canary_begin_qpc") is write.get("canary_end_qpc") is None
                    else:
                        assert lane["pin_win32"] == 0 and lane["write_success"] == 5
                        expected.update(range(i * 5 + 1, i * 5 + 6))
                assert set(receipts) == expected and all(cpu == good for _, _, cpu, _ in receipts.values())
                assert allowed() == bit
            default = capture(exe, folder, *mode)
            assert len(default["processors"]) == 1 and default["processors"][0]["requested_cpu"]["number"] == good
            assert check_run(exe, folder, default, trace_event) == (5, 0)
    print("Nine mixed or denied requests and three default requests preserved inherited CPU limits")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--trace-event", type=Path, help="TraceEventSwitchTest.exe for independent raw QPC checks")
    options = parser.parse_args()
    exe = options.exe.resolve(strict=True)
    reader = options.trace_event.resolve(strict=True) if options.trace_event else None
    with tempfile.TemporaryDirectory(prefix="kn-etw-canary-") as temp:
        folder = Path(temp).resolve()
        pin = hashlib.sha256(exe.read_bytes()).hexdigest()
        control = capture(exe, folder)
        cpus = [f"{p['requested_cpu']['group']}:{p['requested_cpu']['number']}" for p in control["processors"]]
        assert 1 <= len(cpus) <= 2 and len(set(cpus)) == len(cpus)
        runs = [check_run(exe, folder, control)]
        targets = [arg for cpu in reversed(cpus) for arg in ("--cpu", cpu)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            loss = pool.submit(capture, exe, folder, "--probe-loss", *targets)
            one = pool.submit(capture, exe, folder, "--cpu", cpus[0])
            siblings = [loss.result(), one.result()]
        for report in siblings:
            runs.append(check_run(exe, folder, report))
        assert len({r["session_id"] for r in (control, *siblings)}) == len({r["provider_id"] for r in (control, *siblings)}) == 3
        assert [p["requested_cpu"] for p in siblings[0]["processors"]] == [p["requested_cpu"] for p in reversed(control["processors"])]
        bad = capture(exe, folder, "--cpu", "65535:0", "--cpu", cpus[0], expected=1)
        assert bad["status"] == "unavailable" and bad["stage"] == "pin_writer"
        skipped, ran = bad["processors"]
        assert skipped["pin_win32"] == bad["win32"] != 0 and all(r["write_win32"] is None for r in skipped["writes"])
        assert ran["pin_win32"] == 0 and ran["write_success"] == 5 and bad["cleanup_query_win32"] == 4201
        assert set(check_file(exe, folder, bad)) == set(range(6, 11))
        output = folder / "redirected.json"
        with output.open("xb") as sink:
            subprocess.run([exe, "--etl-canary", folder, "--cpu", cpus[0]], stdout=sink, stderr=subprocess.PIPE,
                           check=True, timeout=60)
        assert check_run(exe, folder, json.loads(output.read_bytes())) == (5, 0)

        if ctypes.WinDLL("kernel32").GetActiveProcessorGroupCount() == 1:
            with ThreadPoolExecutor(max_workers=2) as pool:
                plain = pool.submit(capture, exe, folder, "--verify-placement")
                gaps = pool.submit(capture, exe, folder, "--verify-placement", "--probe-loss", *targets)
                placed = [plain.result(), gaps.result()]
            assert placed[0]["session_id"] != placed[1]["session_id"]
            verified = [check_run(exe, folder, run, reader) for run in placed]
            assert verified == runs[:2]
            if reader:
                path = folder / placed[0]["etl_name"]
                assert json.loads(command(reader, path, "--canary", placed[1]["provider_id"]).stdout) == []
                assert not command(reader, path, "--canary", "invalid", expected=2).stdout
                assert not command(reader, folder / control["etl_name"], "--canary", control["provider_id"], expected=1).stdout
            print("Verified v2 marker clocks, identities and closed-file totals:", verified, "TraceEvent:", bool(reader))
            print("Verified controller thread receipts and write bounds inside the child process lifetime")
            with ThreadPoolExecutor(max_workers=2) as pool:
                normal = pool.submit(capture, exe, folder, "--verify-code", pin.upper())
                loss = pool.submit(capture, exe, folder, "--verify-code", pin, "--verify-placement", "--probe-loss", *targets)
                contexts = [normal.result(), loss.result()]
            assert len({r["session_id"] for r in contexts + placed}) == 4
            assert len({r["provider_id"] for r in contexts + placed}) == 4
            checked = [check_run(exe, folder, r, reader) for r in contexts]
            assert checked == runs[:2]
            for field in ("site_rva", "file_offset", "canary_window_sha256"):
                assert contexts[0]["canary_code"][field] == contexts[1]["canary_code"][field]
            print("Verified v3 writer contexts, image windows and ETL markers:", checked, "TraceEvent:", bool(reader))
        else:
            mapped = capture(exe, folder, "--verify-placement", expected=1)
            assert mapped["stage"] == "processor_mapping" and mapped["status"] == "unavailable"
            assert not mapped["canary_placement"]["etl_accounting"]["processor_map_matched"]

        before = set(folder.iterdir())
        wrong = capture(exe, folder, "--verify-code", "0" * 64, expected=1)
        assert wrong["status"] == "unavailable" and wrong["stage"] == "executable_digest_mismatch"
        assert wrong["canary_code"]["exe_sha256"] == pin and wrong["canary_code"]["expected_exe_sha256"] == "0" * 64
        assert wrong["canary_code"]["reported_level"] is wrong["canary_code"]["canary_window_sha256"] is None
        assert wrong["canary_code"]["contexts_checked"] == 0 and wrong["canary_code"]["window_bytes"] is None
        assert wrong["session_id"] is wrong["start_win32"] is wrong["etl_name"] is None
        for args in (("--cpu", cpus[0], "--cpu", cpus[0]), ("--cpu", "0:64"), ("--cpu", "0x0:0"),
                     ("--cpu", "65536:0"), ("--probe-loss", "--probe-loss"), ("--cpu",), ("--other",),
                     ("--verify-placement", "--verify-placement"), ("--verify-code",),
                     ("--verify-code", "x" * 64), ("--verify-code", pin, "--verify-code", pin)):
            command(exe, "--etl-canary", folder, *args, expected=2)
        too_many = [arg for n in range(65) for arg in ("--cpu", f"{n // 64}:{n % 64}")]
        command(exe, "--etl-canary", folder, *too_many, expected=2)
        missing = capture(exe, folder / "absent", expected=1)
        assert missing["status"] == "unavailable" and missing["stage"] == "open_directory" and missing["etl_name"] is None
        assert missing["replay_complete"] is False
        assert all(missing[f] is None for f in ("start_win32", "final_loss", "etl_sha256", "invalid_canary_records"))
        no_start = capture(exe, folder / "absent", "--verify-placement", "--cpu", cpus[0], expected=1)
        assert no_start["canary_placement"]["etl_accounting"] is None and no_start["start_win32"] is None
        assert no_start["processors"][0]["pin_policy"] == "not_checked" and no_start["writer_tid"] is None
        assert all(row["ordered_bracket"] is None for row in no_start["processors"][0]["writes"])
        for args in (("--mode", "offline", "--etl-canary", folder), ("--etl-canary", folder, "--mode", "observe"),
                     ("--mode", "offline", "--etl-canary", folder, "--verify-code", pin),
                     ("--etl-canary", folder, "--verify-code", pin, "--mode", "observe")):
            result = subprocess.run([exe, *map(str, args)], capture_output=True, timeout=30)
            assert result.returncode and json.loads(result.stdout)["schema"] == "kn.launch_authority.v1"
        assert set(folder.iterdir()) == before
        target, junction = folder / "target", folder / "redirect"
        target.mkdir()
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", "redirect", "target"],
                       cwd=folder, capture_output=True, check=True, timeout=10)
        redirected = capture(exe, junction, expected=1)
        assert redirected["stage"] == "open_directory" and redirected["etl_name"] is None and not any(target.iterdir())
        original = folder / "existing.bin"
        alias = folder / "alias.bin"
        content = b"owned ETW canary output guard\n"
        original.write_bytes(content)
        os.link(original, alias)
        for stream, args in (("stdout", ["--etl-canary", original]), ("stderr", ["--etl-canary", original, "--bad"]),
                             ("stdout", ["--mode", "offline", "--etl-canary", original])):
            with alias.open("r+b") as sink:
                io = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                result = subprocess.run([exe, *map(str, args)], **io, timeout=30)
                assert result.returncode and not result.stderr and not result.stdout
            assert alias.read_bytes() == original.read_bytes() == content
        print("Verified clean, loss-probe and single-CPU runs (delivered, rejected):", runs)
        print("Verified per-write payloads and CPUs, partial affinity failure, argument rejection, restricted launch and aliased outputs")

    subprocess.run([sys.executable, "-I", "-B", "-c",
                    "import runpy,sys; runpy.run_path(sys.argv[1])['inherited_mask'](sys.argv[2], sys.argv[3] or None)",
                    str(Path(__file__).resolve()), exe, reader or ""], check=True, timeout=240)


if __name__ == "__main__":
    main()
