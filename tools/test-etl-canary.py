"""Compare an owned ETW canary's producer receipts with Windows tracerpt on the closed file."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import uuid
import xml.etree.ElementTree as ET


def command(exe, *args, expected=0):
    result = subprocess.run([str(exe), *map(str, args)], capture_output=True, timeout=60)
    assert result.returncode == expected, (args, result.returncode, result.stdout[:240], result.stderr[:240])
    return result


def capture(exe, folder, *args, expected=0):
    return json.loads(command(exe, "--etl-canary", folder, *args, expected=expected).stdout)


def check_file(exe, folder, report):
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
    xml = path.with_suffix(".xml")
    subprocess.run(["tracerpt", str(path), "-of", "XML", "-o", str(xml),
                    "-summary", str(path.with_suffix(".txt")), "-y"], cwd=folder, capture_output=True, check=True, timeout=60)
    receipts = {}
    foreign = 0
    for event in ET.parse(xml).iterfind(".//{*}Event"):
        system = event.find("{*}System")
        if uuid.UUID(system.find("{*}Provider").get("Guid")) != provider:
            foreign += 1
            continue
        event_id = int(system.findtext("{*}EventID"))
        assert event_id not in receipts
        execution = system.find("{*}Execution")
        assert int(execution.get("ThreadID")) == report["writer_tid"]
        assert int(system.findtext("{*}Version")) == 1
        binary = bytes.fromhex(event.findtext(".//{*}BinaryEventData"))
        run, ordinal, group, number, version = struct.unpack("<16sIHBB", binary[:24])
        assert uuid.UUID(bytes_le=run) == session and ordinal == event_id and version == 1
        receipts[event_id] = (group, number, int(execution.get("ProcessorID")), len(binary))
    assert report["other_provider_records"] == foreign and report["invalid_canary_records"] == 0
    return receipts


def check_run(exe, folder, report):
    assert report["schema"] == "kn.etl_canary.v1" and report["status"] == "matched"
    assert report["stage"] is None and report["win32"] is None
    assert all(report[field] == 0 for field in ("start_win32", "enable_win32", "stop_win32", "unregister_win32"))
    assert report["cleanup_query_win32"] == 4201
    receipts = check_file(exe, folder, report)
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
            assert row["payload_bytes"] == 24 + (16384 if oversized else 0)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    exe = parser.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="kn-etw-canary-") as temp:
        folder = Path(temp).resolve()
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

        before = set(folder.iterdir())
        for args in (("--cpu", cpus[0], "--cpu", cpus[0]), ("--cpu", "0:64"), ("--cpu", "0x0:0"),
                     ("--cpu", "65536:0"), ("--probe-loss", "--probe-loss"), ("--cpu",), ("--other",)):
            command(exe, "--etl-canary", folder, *args, expected=2)
        too_many = [arg for n in range(65) for arg in ("--cpu", f"{n // 64}:{n % 64}")]
        command(exe, "--etl-canary", folder, *too_many, expected=2)
        missing = capture(exe, folder / "absent", expected=1)
        assert missing["status"] == "unavailable" and missing["stage"] == "open_directory" and missing["etl_name"] is None
        assert missing["replay_complete"] is False
        assert all(missing[f] is None for f in ("start_win32", "final_loss", "etl_sha256", "invalid_canary_records"))
        for args in (("--mode", "offline", "--etl-canary", folder), ("--etl-canary", folder, "--mode", "observe")):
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


if __name__ == "__main__":
    main()
