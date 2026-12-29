"""Exercise the one-shot operating modes through the shipped Windows executable."""

import argparse
import ctypes
import hashlib
import json
import msvcrt
import os
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile


def check_outputs(exe, root, trace, legacy_page, legacy_caps):
    """Use inherited handles so the shell never truncates an artifact first."""
    checks = 0

    def execute(argv, code, **streams):
        nonlocal checks
        handles = dict(stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        result = subprocess.run([exe, *argv], cwd=root, timeout=30, **(handles | streams))
        assert result.returncode == code, (argv[:4], result.returncode, result.stderr)
        checks += 1
        return result

    v8 = runpy.run_path(str(Path(__file__).with_name("test-v8-profile.py")))
    with tempfile.TemporaryDirectory(dir=root, prefix="output 검증 ") as tmp:
        work = Path(tmp)
        profile = work / "example.log"
        v8["write_log"](profile, [*v8["HEADER"], v8["decl"](), v8["tick"](), "profiler,end"])
        pin = hashlib.sha256(profile.read_bytes()).hexdigest()
        sample = execute(["--offline", "!kmon", "trace", profile, "/v8", pin], 0)
        v8_page = json.loads(sample.stdout)
        assert v8_page["samples_total"] == 1
        original = trace.read_bytes()
        alias = work / "secondary name"
        os.link(trace, alias)
        saved = work / "report.json"
        api = ctypes.windll.kernel32
        mark = api.SetFileAttributesW
        mark.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        mark.restype = ctypes.c_int

        for mode in ("offline", "observe", "collect", "lab"):
            start = ["--mode", mode]
            saved.touch(exist_ok=False)
            # No list of recognized filenames can cover every rejected or
            # future command. Test both a recognized and an opaque grammar.
            diagnostics = [
                ("stdout", [*start, "--offline", "!kmon", "trace", trace], 5),
                ("stdout", [*start, "--offline", "!diff", trace, trace, "/summary", "/json"], 5),
                ("stdout", [*start, "trace", trace], 5),
                ("stdout", [*start, "unknown", "/source", trace], 5),
                ("stdout", ["--offline", "!kmon", "trace", trace, *start], 2),
                ("stdout", ["unknown", trace, "--mode=" + mode], 2),
                ("stdout", [*start, "trace", "-", *start], 2),
                ("stderr", [*start, "trace", "-", "/unknown", trace], 2),
                ("stderr", [*start, "trace", "-", "/v8", pin, "/unknown", trace], 2),
            ]
            for channel, argv, code in diagnostics:
                if mode in ("collect", "lab") and channel == "stderr":
                    channel, code = "stdout", 5  # trace is outside this mode
                message = getattr(execute(argv, code), channel)
                assert message and b"saved trace.kntrace" not in message
                for destination in (alias, saved):
                    with destination.open("ab") as sink:
                        result = execute(argv, code, **{channel: sink})
                    assert not result.stdout and not result.stderr
                    assert trace.read_bytes() == original and not saved.read_bytes()

            menu = json.loads(execute([*start, "--help"], 0).stdout)
            cases = [(["--help"], trace, menu, 3),
                     (["--capabilities"], trace, legacy_caps, 3)]
            if mode in ("observe", "offline"):
                cases.extend([(["trace", "-", "/limit", "2"], trace, legacy_page, 2),
                              (["trace", "-", "/v8", pin], profile, v8_page, 2)])
            if mode == "observe":
                cases.append((["--capabilities", "--probe", "--allow-residency"], trace, None, 3))
            for tail, input_file, expected, blocked in cases:
                argv = [*start, *tail]
                before = input_file.read_bytes()
                same = work / "same file"
                os.link(input_file, same)
                try:
                    with input_file.open("rb") as source, same.open("ab") as sink:
                        result = execute(argv, blocked, stdin=source, stdout=sink)
                        assert not result.stderr and source.tell() == 0
                    assert input_file.read_bytes() == before
                finally:
                    same.unlink()
                alternate = Path(str(saved) + ":secondary")
                with input_file.open("rb") as source, alternate.open("wb") as sink:
                    assert not execute(argv, blocked, stdin=source, stdout=sink).stderr
                assert not alternate.read_bytes()
                with input_file.open("rb") as source, saved.open("wb") as sink:
                    flags = saved.stat().st_file_attributes
                    assert mark(str(saved), flags | 0x1000)
                    try:
                        assert saved.stat().st_file_attributes & 0x1000
                        assert not execute(argv, blocked, stdin=source, stdout=sink).stderr
                    finally:
                        assert mark(str(saved), flags)
                assert not saved.read_bytes()
                with input_file.open("rb") as source, saved.open("ab") as sink:
                    source.seek(1)
                    assert not execute(argv, 0, stdin=source, stdout=sink).stderr
                    assert source.tell() == 1
                result = json.loads(saved.read_bytes())
                if expected is None:
                    assert result["probe"]["sample_bytes_matched"] and not result["probe"]["native_probe_attempted"]
                else:
                    assert result == expected
                saved.unlink()
            if mode in ("collect", "lab"):
                continue
            for tail in (["trace", "-"], ["trace", "-", "/v8", pin]):
                corrupt = work / "unavailable"
                corrupt.write_bytes(b"{}")
                with corrupt.open("rb") as source, saved.open("xb") as sink:
                    assert not execute([*start, *tail], 1, stdin=source, stdout=sink).stderr
                assert json.loads(saved.read_bytes())["status"] == "unavailable"
                saved.unlink()
        assert trace.read_bytes() == original and hashlib.sha256(profile.read_bytes()).hexdigest() == pin
    return checks


def check_listener(listener):
    try:
        connection, _ = listener.accept()
    except BlockingIOError:
        return
    connection.close()
    raise AssertionError("restricted command contacted the remote endpoint")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    exe = str(parser.parse_args().exe.resolve(strict=True))
    checks = 0

    with tempfile.TemporaryDirectory(prefix="kn-launch-") as folder:
        root = Path(folder)
        trace = root / "saved trace.kntrace"
        fixture = runpy.run_path(str(Path(__file__).with_name("test-execution-trace.py")))["fixture"]()
        trace.write_bytes(json.dumps(fixture, separators=(",", ":")).encode())
        digest = hashlib.sha256(trace.read_bytes()).hexdigest()

        def call(args, code=0, source=subprocess.DEVNULL):
            nonlocal checks
            with subprocess.Popen([exe, *args], cwd=root, stdin=source,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    out, err = proc.communicate(timeout=30)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.communicate()
                    raise
                assert proc.returncode == code, (args, proc.returncode, err[:300])
                row = json.loads(out)
                if "probe" in row:
                    assert row["probe"]["process_id"] == proc.pid
            checks += 1
            return row

        def denied(args, mode, code=5):
            row = call(args, code)
            assert row["schema"] == "kn.launch_authority.v1" and row["mode"] == mode
            assert row["status"] == ("blocked_by_policy" if code == 5 else "invalid_request")
            assert "PRIVATE-SENTINEL" not in json.dumps(row)

        legacy_caps = call(["--capabilities"])
        launch = next(c for c in legacy_caps["capabilities"]
                      if (c["domain"], c["operation"], c["backend"]) == ("session", "restricted_launch", "local_cli"))
        assert launch["availability"] == "not_probed" and launch["consistency"] == "one_shot"
        assert {"inherited_trace_input_reads_optional", "inherited_trace_json_2_mib",
                "inherited_v8_log_64_mib"}.issubset(launch["limits"].split(";"))
        assert "offline_inherited_pinned_crash_dump" in launch["requirements"]
        assert "offline_inherited_pinned_crash_events" in launch["requirements"]
        assert "offline_inherited_wer_pair" in launch["requirements"]
        assert "offline_crash_two_distinct_event_files_max" in launch["limits"]
        assert "offline_crash_single_dump_no_named_inputs" in launch["limits"]
        assert "collect_only_approved_inherited_wait_samples" in launch["limits"]
        assert "lab_only_confirmed_inherited_wait" in launch["limits"]
        legacy_page = call(["--offline", "!kmon", "trace", str(trace), "/limit", "2"])
        output_checks = check_outputs(exe, root, trace, legacy_page, legacy_caps)
        checks += output_checks
        print(f"restricted output: {output_checks} file, pipe, syntax and alias results checked")
        env = os.environ.copy()
        env["PATH"] = str(Path(exe).parent) + os.pathsep + env["PATH"]
        example = subprocess.run('cmd.exe /d /c KnLiveDbg.exe --mode offline trace - /limit 2 < "saved trace.kntrace"',
                                 executable=env["COMSPEC"], cwd=root, env=env, capture_output=True, check=True, timeout=30)
        assert json.loads(example.stdout) == legacy_page
        checks += 1
        allowed = ["--help", "--capabilities", "trace -"]
        probe_args = ["--capabilities", "--probe", "--allow-residency"]
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            listener.setblocking(False)
            address = f"127.0.0.1:{listener.getsockname()[1]}"
            for mode in ("offline", "observe", "collect", "lab"):
                prefix = ["--mode", mode]
                menu = call([*prefix, "--help"])
                expected = allowed + ([" ".join(probe_args)] if mode == "observe" else [])
                if mode == "offline":
                    expected += ["--capabilities --probe-crash - --sha256 <digest>",
                                 "--crash-diagnose - --sha256 <digest> [--fault-site | --exception-context | --whea | --whea-driver]",
                                 "--crash-diagnose - --sha256 <digest> --whea --event-xml-handle <handle> --event-sha256 <digest>",
                                 "--crash-diagnose - --sha256 <digest> --whea --event-log-handle <handle> --event-sha256 <digest> --event-record-id <id>",
                                 "--crash-diagnose - --sha256 <digest> [--fault-site | --exception-context | --whea] --reboot-log-handle <handle> --log-sha256 <digest> --record-id <id> [--compare-time [--clock-history-from <first> [--boot-window [--whea-record-id <id> | --storage-record-id <id>]]]]",
                                 "--crash-diagnose - --sha256 <digest> --wer-system-log-handle <handle> --system-sha256 <digest> --system-record <id> --application-log-handle <handle> --application-sha256 <digest> --application-record <id> [--restart-record <id>]"]
                if mode == "lab":
                    expected = ["--help", "--capabilities", "--wait-objects any|all <timeout-ms> --allow-capture --allow-consume "
                                "--max-satisfied <count> (--inherited-event|--inherited-semaphore <handle>)..."]
                if mode == "collect":
                    expected = ["--help", "--capabilities", "--wait-objects sample <samples> <spacing-ms> --allow-capture "
                                "--max-observations <count> (--inherited-event|--inherited-semaphore <handle>)..."]
                assert menu["status"] == "ready" and menu["mode"] == mode and menu["allowed_operations"] == expected
                assert call([*prefix, "--capabilities"]) == legacy_caps
                denied(prefix, mode, 2)
                for operation in (
                    ["--connect", address], ["remote", "on"], ["mcp", "on"], ["--cloak"],
                    ["--schema-worker"], ["--symbol-index-worker"], ["--self-test", "all"],
                    ["--offline", "!kmon", "init-store", str(root / "denied-store"), "/acl-only"],
                    ["--offline", "!kmon", "journal-image-source", "PRIVATE-SENTINEL", "a" * 64, str(root / "denied-store"), "7"],
                    ["--offline", "!kmon", "inventory", str(root), str(root / "denied-index"), "/resume", "/chunks", "1"],
                    ["--offline", "!kmon", "inventory", str(root), str(root / "denied-index"), "/resume", "/verify-entries", "1"],
                    ["--offline", "!kmon", "evidence", str(root), "/inventory", str(root / "denied-index"), "/closure"],
                    ["--offline", "!kmon", "gc", str(root), "PRIVATE-SENTINEL", "/apply", "1"],
                    ["--crash-diagnose", str(trace), "--sha256", digest],
                    ["--crash-diagnose", str(trace), "--sha256", digest, "--whea"],
                    ["--crash-diagnose", str(trace), "--sha256", digest, "--whea", "--event-xml", str(trace), "--event-sha256", digest],
                    ["--crash-diagnose", str(trace), "--sha256", digest, "--reboot-log", str(trace), "--log-sha256", digest, "--record-id", "1"],
                    ["--crash-diagnose", str(trace), "--sha256", digest, "--reboot-log", str(trace), "--log-sha256", digest, "--record-id", "1", "--compare-time"],
                    ["--crash-diagnose", str(trace), "--sha256", digest, "--reboot-log", str(trace), "--log-sha256", digest, "--record-id", "2", "--compare-time", "--clock-history-from", "1"],
                    ["--crash-diagnose", str(trace), "--sha256", digest, "--reboot-log", str(trace), "--log-sha256", digest, "--record-id", "2", "--compare-time", "--clock-history-from", "1", "--boot-window"],
                    ["--wer-reports", str(trace), "--sha256", digest, "--system-record", "2", "--application-log", str(trace),
                     "--application-sha256", digest, "--application-record", "3", "--restart-record", "1"],
                    ["--io-lifecycle", "50", str(root)],
                    ["--io-lifecycle", "--wait-all", "50", str(root), str(root)],
                    ["--wait-objects", "any", "0", "--event", "PRIVATE-SENTINEL"],
                    ["--wait-chain", "1", "1", "1", "1", "--corroborate", "2", "2", "2", "10"],
                    ["--wait-chain", "1", "1", "1", "1", "--corroborate-process", "2", "2", "3", "3", "2", "10"],
                    ["--wait-chain", "1", "1", "1", "1", "--corroborate-process", "2", "2", "3", "3", "2", "10",
                     "--witness-id", "1"*32],
                    ["--wait-chain", "1", "1", "1", "1"], ["--verify-process-image"], ["write", "on"], ["!kmon", "on"], ["kdinit"],
                    ["--capabilities", "--probe"], ["trace", str(trace)], ["PRIVATE-SENTINEL"],
                ):
                    denied([*prefix, *operation], mode)
                assert not (root / "denied-store").exists()
                assert not (root / "denied-index").exists()
                if mode != "lab":
                    denied([*prefix, "--wait-objects", "any", "0", "--allow-capture", "--allow-consume",
                            "--max-satisfied", "1", "--inherited-event", "4"], mode)
                if mode != "collect":
                    denied([*prefix, "--wait-objects", "sample", "1", "0", "--allow-capture",
                            "--max-observations", "1", "--inherited-event", "4"], mode)
                if mode in ("collect", "lab"):
                    denied([*prefix, *probe_args], mode)
                    denied([*prefix, "trace", "-"], mode)
                    check_listener(listener)
                    continue
                with trace.open("rb") as stream:
                    stream.seek(7)
                    first = call([*prefix, "trace", "-", "/limit", "2"], source=stream)
                    assert first == legacy_page and stream.tell() == 7
                    assert first["file_sha256"] == digest and first["samples_total"] == 5
                    assert len(first["samples"]) == 2 and not first["live_backend_opened"]
                    second = call([*prefix, "trace", "-", "/limit", "2", "/cursor", first["next_cursor"]], source=stream)
                    assert [x["sequence"] for x in second["samples"]] == ["3", "4"]
                    assert not second["execution_independently_verified"] and stream.tell() == 7
                    mismatch = call([*prefix, "trace", "-", "/limit", "1", "/cursor", first["next_cursor"]], 1, stream)
                    assert mismatch["status"] == "unavailable" and "cursor" in mismatch["error"]
                check_listener(listener)

        denied(["--mode", "offline", *probe_args], "offline")
        denied(["--mode", "observe", *probe_args, "extra"], "observe")
        denied(["--mode", "offline", "--mode", "observe", *probe_args], None, 2)
        denied(["--help", "--mode", "offline"], None, 2)
        denied(["--capabilities", "--mode=observe"], None, 2)
        denied(["--self-test", "connect-argv", "--Mode", "offline"], None, 2)
        denied(["--mode"], None, 2)
        for value in ("laboratory", "", "PRIVATE-SENTINEL"):
            denied(["--mode", value, "--capabilities"], None)

        report = call(["--MODE", "Observe", *probe_args])
        probe = report["probe"]
        assert probe["scope"] == "owned_process_range_only" and probe["sample_bytes_matched"]
        assert probe["observer_actions"] == ["owned_process_handle_and_read"]
        assert probe["process_handle_attempted"] and probe["process_read_attempted"] and probe["process_read_may_change_residency"]
        assert not any(probe[k] for k in ("native_probe_attempted", "native_source_opened", "native_contract_passed",
                                          "driver_load_requested", "symbol_network_requested", "mutation_requested"))
        assert probe["probe_handles_closed"] and probe["process_id"] > 0
        read = probe["process_read"]
        assert read["requested_bytes"] == 32 and bytes.fromhex(read["spans"][0]["bytes_hex"]) == bytes(range(0x51, 0x71))
        assert probe["process_read_set"]["charged_source_calls"] == "1" and read["identity_revalidated"]
        assert read["side_effects_possible"]
        for entry in report["capabilities"]:
            if entry["backend"] == "native":
                expected = "unsupported" if entry["implementation"] == "unsupported" else "blocked_by_policy"
                assert entry["availability"] == expected and entry["availability_scope"] == "launch_policy"
                assert set(entry["probe_stages"].values()) == {"not_probed", "not_performed"}

        trace_args = ["--mode", "offline", "trace", "-"]
        assert call(trace_args, 1)["status"] == "unavailable"  # NUL device
        # Keep the writer open and silent. Inspecting a pipe as a regular file
        # would block before a parser could return a useful error.
        process = subprocess.Popen([exe, *trace_args], cwd=root, stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            assert process.wait(timeout=10) == 1
            assert json.loads(process.stdout.read())["status"] == "unavailable"
            checks += 1
        finally:
            if process.poll() is None:
                process.kill()
            process.communicate()
        create_file = ctypes.windll.kernel32.CreateFileW
        create_file.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
        create_file.restype = ctypes.c_void_p
        handle = create_file(str(trace), 0x80, 7, None, 3, 0, None)  # FILE_READ_ATTRIBUTES only
        assert handle != ctypes.c_void_p(-1).value
        with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb") as metadata:
            assert call(trace_args, 1, metadata)["status"] == "unavailable"
        moved = root / "original.kntrace"
        handle = create_file(str(trace), 0x80000000, 7, None, 3, 0, None)  # GENERIC_READ, share delete
        assert handle != ctypes.c_void_p(-1).value
        with os.fdopen(msvcrt.open_osfhandle(handle, os.O_RDONLY), "rb") as original:
            trace.rename(moved)
            trace.write_bytes(b"replacement")
            assert call(trace_args, source=original)["file_sha256"] == digest
        moved.replace(trace)
        with trace.open("r+b") as writable:
            assert call(trace_args, 1, writable)["status"] == "unavailable"
        set_attributes = ctypes.windll.kernel32.SetFileAttributesW
        set_attributes.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32]
        set_attributes.restype = ctypes.c_int
        assert set_attributes(str(trace), 0x1000)  # FILE_ATTRIBUTE_OFFLINE
        try:
            assert trace.stat().st_file_attributes & 0x1000
            with trace.open("rb") as stream:
                assert call(trace_args, 1, stream)["status"] == "unavailable"
        finally:
            assert set_attributes(str(trace), 0x80)
        assert hashlib.sha256(trace.read_bytes()).hexdigest() == digest
        with Path(str(trace) + ":alternate").open("wb") as alternate:
            alternate.write(trace.read_bytes())
        with Path(str(trace) + ":alternate").open("rb") as alternate:
            assert call(trace_args, 1, alternate)["status"] == "unavailable"
        exact = trace.read_bytes().ljust(2 * 1024 * 1024, b" ")
        trace.write_bytes(exact)
        with trace.open("rb") as stream:
            assert call(trace_args, source=stream)["file_sha256"] == hashlib.sha256(exact).hexdigest()
        for content in (b"", b"\xff", exact + b" "):
            trace.write_bytes(content)
            with trace.open("rb") as stream:
                assert call(trace_args, 1, stream)["status"] == "unavailable"
        assert set(root.iterdir()) == {trace}
    print(f"restricted launch: {checks} CLI results checked; zero remote accepts; owned fixtures removed")
    runpy.run_path(str(Path(__file__).with_name("test-inherited-trace-inputs.py")))["exercise"](exe)


if __name__ == "__main__":
    main()
