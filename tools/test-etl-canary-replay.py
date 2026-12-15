"""Check replay of private v3 markers after their writer and original paths are gone."""
import argparse
from copy import deepcopy
import ctypes
from ctypes import wintypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
from threading import Timer
import uuid


canary = runpy.run_path(str(Path(__file__).with_name("test-etl-canary.py")))
command = canary["command"]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native(report):
    return (json.dumps(report, separators=(",", ":")) + "\n").encode("ascii")


def arguments(etl, report, image):
    return ["--etl-canary-replay", etl, "--sha256", digest(etl), "--report", report, digest(report),
            "--reference-image", image, digest(image)]


def replay(reader, args, *failures):
    result = command(reader, *args, expected=1 if failures else 0)
    assert b"AddressSanitizer:" not in result.stderr
    data = json.loads(result.stdout)
    assert data["schema"] == "kn.etl_canary_replay.v1"
    if failures:
        assert data["stage"] in failures, (failures, data["stage"])
        assert data == dict(schema=data["schema"], status="unavailable", stage=data["stage"])
    else:
        assert data["status"] == "matched" and data["stage"] is None
    return data


def compare(data, original, image, receipt, counts):
    # check_run has already checked the original with tracerpt, the raw PE
    # section table and optionally TraceEvent. Only delivered rows may recur.
    placement = original["canary_placement"]
    code = original["canary_code"]
    for key in ("session_id", "provider_id", "writer_tid", "etl_sha256"):
        assert data[key] == original[key]
    for key in ("writer_pid", "process_create_filetime", "thread_create_filetime", "qpc_frequency"):
        assert data[key] == placement[key]
    for key in ("site_rva", "file_offset", "window_bytes", "canary_window_sha256"):
        assert data[key] == code[key]
    assert data["exe_sha256"] == digest(image)
    assert data["canary_report_sha256"] == digest(receipt)
    assert data["source"] == "writer_context" and data["reported_level"] == "X1"
    assert data["verified_level"] == "unqualified"
    for key in ("execution_observed", "collector_authenticated", "continuous_mapping_verified",
                "cpu_sample", "writer_lifetime_independently_verified"):
        assert data[key] is False
    assert (data["contexts_replayed"], data["rejected_writes_reported"]) == counts
    assert data["events_lost"] == counts[1]
    expected = []
    for lane in original["processors"]:
        for row in lane["writes"]:
            header = row["etl_header"]
            if header is None:
                continue
            entry = dict(event_id=row["event_id"])
            entry.update({k: header[k] for k in ("record_ordinal", "logger_id", "processor_index",
                                                 "processor_number", "canary_raw_timestamp") if header[k] is not None})
            for key in ("context_capture_begin_qpc", "context_capture_end_qpc"):
                entry[key] = row["canary_context"][key]
            expected.append(entry)
    assert data["delivered_markers"] == expected
    assert len(expected) == counts[0] and not any(k in data for k in ("etl_name", "image_base", "canary_site_pc"))


def report_variants(original):
    for field, value in (("status", "unavailable"), ("schema", "kn.etl_canary.v2"), ("writer_tid", 0),
                         ("start_win32", 1), ("probe_loss", False), ("cleanup_query_win32", 0),
                         ("other_provider_records", 500), ("replay_complete", False), ("etl_name", "other.etl"),
                         ("provider_id", original["session_id"]), ("session_id", "invalid"), ("extra", None)):
        yield native({**original, field: value})
    for field, value in (("image_base", str(2**64 - 1)), ("canary_site_pc", "0"), ("site_rva", "1"),
                         ("window_bytes", 31), ("canary_window_sha256", "b" * 64), ("controller_code_before", False),
                         ("contexts_checked", 0), ("collector_authenticated", True), ("verified_level", "X1")):
        yield native({**original, "canary_code": {**original["canary_code"], field: value}})
    for path, value in (
        (("canary_placement", "writer_pid"), 0),
        (("canary_placement", "qpc_frequency"), str(2**63)),
        (("canary_placement", "cpu_masks_after"), ["0"]),
        (("canary_placement", "writer_lifetime", "thread_create_filetime_at_exit"), "1"),
        (("canary_placement", "writer_lifetime", "thread_exit_code"), 1),
        (("canary_placement", "writer_lifetime", "writer_release_qpc"), str(2**63 - 1)),
        (("canary_placement", "etl_accounting", "buffers_processed"), 0),
        (("final_loss", "events_lost"), 0),
        (("initial_loss", "buffer_kb"), 8),
        (("processors", 0, "requested_cpu", "number"), 64),
        (("processors", 0, "writes", 0, "etl_header", "record_ordinal"), 0),
        (("processors", 0, "writes", 0, "etl_header", "canary_raw_timestamp"), "1"),
        (("processors", 0, "writes", 0, "canary_context", "context_read_end_qpc"), "1"),
        (("processors", 0, "writes", 0, "canary_end_qpc"), "1"),
        (("processors", 0, "writes", 1, "write_win32"), 0),
        (("processors", 0, "writes", 1, "deliveries"), 1),
        (("processors", 0, "writes", 1, "canary_context", "context_capture_begin_qpc"), "1"),
    ):
        obj = changed = deepcopy(original)
        for part in path[:-1]:
            obj = obj[part]
        assert obj[path[-1]] != value
        obj[path[-1]] = value
        yield native(changed)
    shortened = deepcopy(original)
    shortened["processors"][0]["writes"].pop()
    yield native(shortened)
    yield native({**original, "processors": original["processors"] * 2})
    raw = native(original)
    yield b'{"status":"matched",' + raw[1:]
    yield raw.replace(b'{"schema"', b'{ "schema"')
    yield raw[:-1]
    yield raw[:-2] + b"\n"
    yield raw + b"\x00\n"
    yield raw + raw
    yield b"[" * 100 + b"]" * 100 + b"\n"


def check_mutations(reader, etl, receipt, image):
    args = arguments(etl, receipt, image)
    original = json.loads(receipt.read_bytes())
    raw = etl.read_bytes()
    folder = etl.parent
    test_report, test_etl, test_image = (folder / name for name in ("changed.json", "changed.etl", "changed.bin"))
    for n, variant in enumerate(report_variants(original), 1):
        test_report.write_bytes(variant)
        replay(reader, [*args[:5], test_report, digest(test_report), *args[7:]],
               "report_format", "report_inputs", "report_mismatch")
    print(f"Rejected {n} changed reports with fresh SHA-256 values")
    test_report.write_bytes(b"x" * (512 * 1024 + 1))
    replay(reader, arguments(etl, test_report, image), "report_input")

    # Change one field at a time in the owned, uncompressed first marker.
    lane = original["processors"][0]
    prefix = uuid.UUID(original["session_id"]).bytes_le + struct.pack("<IHBB", 1, 0, lane["requested_cpu"]["number"], 3)
    assert raw.count(prefix) == 1
    start = raw.index(prefix)
    assert raw[start + 96:start + 128] == canary["file_window"](image, original)
    offsets = (0, 16, 22, 23, 24, 32, 40, 48, 56, 64, 72, 80, 88, 96, 127, 128, 191)
    for offset in offsets:
        changed = bytearray(raw)
        changed[start + offset] ^= 1
        test_etl.write_bytes(changed)
        test_report.write_bytes(native({**original, "etl_sha256": digest(test_etl)}))
        replay(reader, arguments(test_etl, test_report, image), "report_mismatch")
    test_etl.write_bytes(raw[:len(raw) // 2])
    test_report.write_bytes(native({**original, "etl_sha256": digest(test_etl), "etl_bytes": test_etl.stat().st_size}))
    replay(reader, arguments(test_etl, test_report, image), "etl_decode", "report_mismatch")
    print(f"Rejected {len(offsets)} changed ETW payloads and a truncated file with refreshed report and pins")

    changed = bytearray(image.read_bytes())
    code = original["canary_code"].copy()
    offset = int(code["file_offset"])
    changed[offset] ^= 1
    test_image.write_bytes(changed)
    code["exe_sha256"] = code["expected_exe_sha256"] = digest(test_image)
    code["canary_window_sha256"] = hashlib.sha256(changed[offset:offset + 32]).hexdigest()
    test_report.write_bytes(native({**original, "canary_code": code}))
    replay(reader, arguments(etl, test_report, test_image), "report_mismatch")
    test_image.write_bytes(b"invalid")
    code["exe_sha256"] = code["expected_exe_sha256"] = digest(test_image)
    test_report.write_bytes(native({**original, "canary_code": code}))
    replay(reader, arguments(etl, test_report, test_image), "report_inputs")
    assert arguments(etl, receipt, image) == args

    # The ETL has no thread exit observation. A new authority supplying a
    # different but ordered exit time can only establish consistency.
    later = deepcopy(original)
    life = later["canary_placement"]["writer_lifetime"]
    life["thread_exit_filetime"] = str(int(life["thread_exit_filetime"]) + 1)
    test_report.write_bytes(native(later))
    replay(reader, [*args[:5], test_report, *args[6:]], "report_input")
    reported = replay(reader, arguments(etl, test_report, image))
    assert reported["writer_lifetime_independently_verified"] is False
    assert reported == {**replay(reader, args), "canary_report_sha256": digest(test_report)}
    print("Confirmed the boundary of the controller-only exit time and the original receipt pin")


def publication(command_line, expected, paths, disconnect):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreatePipe.argtypes = [ctypes.POINTER(wintypes.HANDLE), ctypes.POINTER(wintypes.HANDLE),
                                  ctypes.c_void_p, wintypes.DWORD]
    kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                   wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]

    def write_access(path):
        handle = kernel.CreateFileW(str(path), 0x40000000, 7, None, 3, 0, None)
        if handle == ctypes.c_void_p(-1).value:
            return ctypes.get_last_error()
        assert kernel.CloseHandle(handle)
        return 0

    def adopt(handle, flags, mode):
        fd = msvcrt.open_osfhandle(handle.value, flags | os.O_BINARY)
        handle.value = None
        return os.fdopen(fd, mode, buffering=0)

    assert all(write_access(path) == 0 for path in paths)
    left, right = wintypes.HANDLE(), wintypes.HANDLE()
    assert kernel.CreatePipe(ctypes.byref(left), ctypes.byref(right), None, 1)
    try:
        with adopt(left, os.O_RDONLY, "rb") as src, adopt(right, os.O_WRONLY, "wb") as sink:
            with subprocess.Popen(command_line, stdout=sink, stderr=subprocess.PIPE) as proc:
                sink.close()
                timer = Timer(30, proc.kill)
                timer.start()
                try:
                    # The first output byte proves decoding finished. The
                    # unread remainder holds the child inside WriteFile.
                    assert src.read(1) == b"{" and proc.poll() is None
                    assert all(write_access(path) == 32 for path in paths)
                    if disconnect:
                        src.close()
                    else:
                        assert json.loads(b"{" + src.read()) == expected
                    assert proc.wait(timeout=30) == (3 if disconnect else 0)
                finally:
                    timer.cancel()
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=10)
    finally:
        for handle in (left, right):
            if handle.value:
                kernel.CloseHandle(handle)
    assert all(write_access(path) == 0 for path in paths)


def boundaries(reader, etl, receipt, image, harness):
    args = arguments(etl, receipt, image)
    original = replay(reader, args)
    for disconnect in (False, True):
        publication([reader, *args], original, (etl, receipt, image), disconnect)
    print("Verified three read leases during publication and release on success and disconnect")
    for index, reason in ((1, "etl_input"), (5, "report_input"), (8, "exe_input")):
        changed = args.copy()
        pin = 3 if index == 1 else index + 1
        changed[pin] = "0" * 64
        replay(reader, changed, reason)
        changed[pin] = "a" * 63
        assert not command(reader, *changed, expected=2).stdout
        changed = args.copy()
        changed[index] = etl.parent / "absent"
        replay(reader, changed, reason)
        with args[index].open("r+b"):
            replay(reader, args, reason)
        if not harness:
            alias = etl.parent / f"alias-{index}"
            os.link(args[index], alias)
            for stream, extra in (("stdout", []), ("stderr", ["--invalid"])):
                with alias.open("r+b") as sink:
                    io = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                    run = subprocess.run([reader, *args, *extra], **io, timeout=30)
                    assert run.returncode == 2 and not run.stdout and not run.stderr
                assert digest(alias) == args[pin]
    for bad in (args[:-1], args + ["--extra"], [*args[:4], *args[7:], *args[4:7]]):
        assert not command(reader, *bad, expected=2).stdout
    assert replay(reader, [x.upper() if i in (3, 6, 9) else x for i, x in enumerate(args)]) == original
    if not harness:
        for bad in (["--mode", "offline", *args], ["--mode", "observe", *args], [*args, "--mode", "offline"]):
            result = subprocess.run([reader, *bad], capture_output=True, timeout=30)
            assert result.returncode and json.loads(result.stdout)["schema"] == "kn.launch_authority.v1"
        subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", "redirect", "retained"], cwd=etl.parent.parent,
                       check=True, capture_output=True, timeout=10)
        for pos, stage in ((1, "etl_input"), (5, "report_input"), (8, "exe_input")):
            changed = args.copy()
            changed[pos] = etl.parent.parent / "redirect" / args[pos].name
            replay(reader, changed, stage)
        print("Checked all three junctions, aliased outputs and restricted launches")
    assert args == arguments(etl, receipt, image) and replay(reader, args) == original


def exercise(root, reader, producer, typed, harness):
    saved = root / "retained"
    saved.mkdir()
    image = saved / "retained image.bin"
    cases = []
    with tempfile.TemporaryDirectory(prefix="original-", dir=root) as name:
        src = Path(name).resolve()
        writer = src / "writer.exe"
        shutil.copyfile(producer, writer)
        shutil.copyfile(writer, image)
        pin = digest(writer)
        targets = []
        for i in range(2):
            # Also compare the live producer PID, creation time and QPC
            # interval against its parent-held process handle and clock.
            receipt = saved / f"receipt {i}.json"
            data = canary["capture"](writer, src, "--verify-code", pin, *targets, receipt=receipt)
            assert receipt.read_bytes() == native(data)
            counts = canary["check_run"](writer, src, data, typed)
            targets = ["--probe-loss"]
            for lane in reversed(data["processors"]):
                targets.extend(["--cpu", f"0:{lane['requested_cpu']['number']}"])
            etl = saved / f"closed {i}.etl"
            shutil.copyfile(src / data["etl_name"], etl)
            cases.append((etl, receipt, data, counts))
        for i, options in enumerate(([], ["--verify-placement"], ["--verify-code", pin, "--cpu", "65535:0"])):
            raw = command(writer, "--etl-canary", src, *options, expected=int(i == 2)).stdout
            other = json.loads(raw)
            assert other["schema"] == f"kn.etl_canary.v{i + 1}" and (i != 2 or other["status"] != "matched")
            receipt = src / f"other-{i}.json"
            receipt.write_bytes(raw)
            replay(reader, arguments(src / other["etl_name"], receipt, image), "report_inputs")
    assert not src.exists()
    for etl, receipt, data, counts in cases:
        args = arguments(etl, receipt, image)
        compare(replay(reader, args), data, image, receipt, counts)
        windows = saved / "windows.json"
        windows.write_bytes(native(data).replace(b"\n", b"\r\n"))
        compare(replay(reader, arguments(etl, windows, image)), data, image, windows, counts)
    print("Verified relocated ETL, receipt and image after writer exit:", [item[3] for item in cases],
          "TraceEvent:", bool(typed))
    normal, loss = cases
    replay(reader, arguments(loss[0], normal[1], image), "report_inputs")
    mixed = saved / "mixed.json"
    mixed.write_bytes(native({**normal[2], "etl_sha256": digest(loss[0]), "etl_bytes": loss[0].stat().st_size}))
    replay(reader, arguments(loss[0], mixed, image), "report_mismatch")
    check_mutations(reader, loss[0], loss[1], image)
    boundaries(reader, normal[0], normal[1], image, harness)
    print("Verified missing, busy, malformed and mismatched inputs, then reopened original evidence")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--producer", type=Path, help="An earlier compatible full CLI that writes v3 reports")
    parser.add_argument("--trace-event", type=Path)
    parser.add_argument("--reader-harness", action="store_true", help="Reader harness lacks launch routing and clean stderr")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-etw-replay-") as temp:
        exercise(Path(temp).resolve(), args.exe.resolve(), (args.producer or args.exe).resolve(),
                 args.trace_event.resolve() if args.trace_event else None, args.reader_harness)


if __name__ == "__main__":
    main()
