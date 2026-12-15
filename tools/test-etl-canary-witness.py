"""Cross-check external ETW writer observations, gate failures and retained replay."""
import argparse
from copy import deepcopy
import ctypes
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile
import uuid


HERE = Path(__file__).resolve().parent
RECORD = HERE / "record-etl-canary.py"
replay = runpy.run_path(str(HERE / "test-etl-canary-replay.py"))
canary = replay["canary"]
command, digest, native = replay["command"], replay["digest"], replay["native"]


def capture(exe, folder, *extra):
    before = canary["counter"]()
    with subprocess.Popen([sys.executable, "-B", RECORD, "--exe", exe, "--exe-sha256", digest(exe),
                           "--output", folder, *extra], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as parent:
        try:
            data, err = parent.communicate(timeout=100)
            assert parent.returncode == 0 and not err, (parent.returncode, err[:80], json.loads(data).get("stage"))
            times = (ctypes.c_ulonglong * 4)()
            assert ctypes.WinDLL("kernel32").GetProcessTimes(ctypes.c_void_p(int(parent._handle)),
                                                            *[ctypes.byref(times, n * 8) for n in range(4)])
        finally:
            if parent.poll() is None:
                parent.kill()
                parent.wait(timeout=10)
    after = canary["counter"]()
    receipt, witness = folder / "writer.json", folder / "writer-witness.json"
    summary = json.loads(data)
    assert summary["schema"] == "kn.etl_canary_observation.v1" and summary["status"] == "matched"
    etl = folder / summary["etl_name"]
    assert set(folder.iterdir()) == {etl, receipt, witness}
    for key, path in (("etl_sha256", etl), ("exe_sha256", exe), ("canary_report_sha256", receipt),
                      ("writer_witness_sha256", witness)):
        assert summary[key] == digest(path)
    row = json.loads(witness.read_bytes())
    assert row["observer_pid"] == parent.pid and int(row["observer_create_filetime"]) == times[0]
    report = json.loads(receipt.read_bytes())
    life = canary["check_lifetime"](report)
    assert row["thread_owner_pid"] == row["writer_pid"] == life["owner_pid"] != parent.pid
    assert row["writer_tid"] == life["thread_id"]
    assert row["process_create_filetime"] == row["process_create_filetime_at_exit"] == life["process_create_filetime"]
    assert row["thread_create_filetime"] == row["thread_create_filetime_at_exit"] == life["thread_create_filetime"]
    assert row["thread_exit_filetime"] == life["thread_exit_filetime"]
    assert times[0] <= int(row["process_create_filetime"]) <= int(row["thread_exit_filetime"]) <= int(row["process_exit_filetime"]) <= times[1]
    assert before <= int(row["witness_begin_qpc"]) <= int(row["witness_ready_qpc"]) <= int(life["writer_release_qpc"])
    assert int(life["writer_exit_observed_qpc"]) <= int(row["witness_end_qpc"]) <= after
    assert row["process_wait_before"] == row["thread_wait_before"] == 258
    assert row["process_wait_after"] == row["thread_wait_after"] == row["thread_exit_code"] == row["process_exit_code"] == 0
    assert row["image_identity_matched"] is True
    return replay["arguments"](etl, receipt, exe) + ["--writer-witness", witness, digest(witness)], summary


def witnessed(reader, args, stage=None):
    call = command(reader, *args, expected=int(stage is not None))
    assert b"AddressSanitizer:" not in call.stderr
    result = json.loads(call.stdout)
    assert result["schema"] == "kn.etl_canary_replay.v2"
    if stage:
        assert result == dict(schema=result["schema"], status="unavailable", stage=stage), result.get("stage")
    else:
        assert result["status"] == result["writer_witness"]["status"] == "matched"
        assert result["writer_witness"]["writer_witness_sha256"] == args[-1]
        assert result["verified_level"] == "unqualified" and result["execution_observed"] is False
        assert result["collector_authenticated"] is result["writer_witness"]["observer_authenticated"] is False
        assert result["writer_lifetime_independently_verified"] is False
    return result


def altered(reader, args, other, root):
    witness, report = json.loads(args[-2].read_bytes()), json.loads(args[5].read_bytes())
    file = root / "different.json"
    witnessed(reader, [*args[:-2], *other[-2:]], "witness_mismatch")
    witnessed(reader, [*args[:-1], "0" * 64], "witness_input")
    witnessed(reader, [*args[:-2], file, args[-1]], "witness_input")
    with args[-2].open("r+b"):
        witnessed(reader, args, "witness_input")

    def mismatch(data):
        file.write_bytes(data)
        witnessed(reader, [*args[:-2], file, digest(file)], "witness_mismatch")

    changed = dict(schema="kn.etl_canary_writer_witness.v2", status="partial", observer_pid=witness["writer_pid"],
                   observer_create_filetime=str(int(witness["process_create_filetime"]) + 1),
                   witness_begin_qpc=str(int(witness["witness_ready_qpc"]) + 1),
                   witness_ready_qpc=str(int(report["canary_placement"]["writer_lifetime"]["writer_release_qpc"]) + 1),
                   witness_end_qpc=str(int(report["canary_placement"]["writer_lifetime"]["writer_exit_observed_qpc"]) - 1),
                   qpc_frequency="1", writer_pid=0, writer_tid=0, thread_owner_pid=0, process_create_filetime="1",
                   process_create_filetime_at_exit="1", process_exit_filetime="1", thread_create_filetime="1",
                   thread_create_filetime_at_exit="1", thread_exit_filetime="1", process_exit_code=1,
                   thread_exit_code=1, image_identity_matched=False, process_wait_before=0, thread_wait_before=0,
                   process_wait_after=258, thread_wait_after=258, exe_sha256="0" * 64, canary_report_sha256="0" * 64,
                   etl_sha256="0" * 64, session_id=witness["provider_id"], provider_id=witness["session_id"])
    assert witness.keys() == changed.keys()
    for key, value in changed.items():
        assert witness[key] != value
        mismatch(native({**witness, key: value}))
    mismatch(native({**witness, "extra": False}))
    mismatch(native({k: v for k, v in witness.items() if k != "process_exit_filetime"}))
    mismatch(b'{"status":"observed",' + native(witness)[1:])
    mismatch(native(witness)[:-2])
    mismatch(native({**witness, "witness_end_qpc": str(2**63)}))
    mismatch(b"\x00" + native(witness))
    file.write_bytes(b"x" * 8193)
    witnessed(reader, [*args[:-2], file, digest(file)], "witness_input")
    print(f"Refused edits to all {len(changed)} observation fields, malformed reports, missing, busy and mixed inputs")

    # A fresh pin for an edited controller report used to be enough. Even
    # updating that digest inside the witness must not repair the conflict.
    later = deepcopy(report)
    life = later["canary_placement"]["writer_lifetime"]
    life["thread_exit_filetime"] = str(int(life["thread_exit_filetime"]) + 1)
    modified = root / "later.json"
    modified.write_bytes(native(later))
    retry = [*args[:5], modified, digest(modified), *args[7:]]
    assert replay["replay"](reader, retry[:10])["writer_lifetime_independently_verified"] is False
    witnessed(reader, retry, "witness_mismatch")
    file.write_bytes(native({**witness, "canary_report_sha256": digest(modified)}))
    witnessed(reader, [*retry[:-2], file, digest(file)], "witness_mismatch")
    print("An edited exit time still passes three-file replay but fails with the parent's original exit observation")


def gate_failures(exe, folder, session):
    folder.mkdir()
    start = [exe, "--etl-canary", folder, "--verify-code", digest(exe), "--witness-writer"]
    assert not command(exe, "--etl-canary", folder, "--witness-writer", expected=2).stdout
    assert not command(*start, "--witness-writer", expected=2).stdout
    assert not list(folder.iterdir())
    for reply in (b"G", session.bytes_le, b"", None):
        with subprocess.Popen(start, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
            try:
                if reply is None:
                    child.wait(timeout=25)  # Leave stdin open to exercise the native deadline.
                out, hello = child.communicate(input=reply, timeout=20)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=10)
            assert child.returncode == 1
            magic, pid, tid, reserved, handle, challenge = struct.unpack("<4sIIIQ16s", hello)
            assert magic == b"KNW1" and pid == child.pid and tid and handle and not reserved
            data = json.loads(out)
            assert challenge == uuid.UUID(data["session_id"]).bytes_le != session.bytes_le
            assert data["stage"] == "writer_witness_gate" and data["status"] == "unavailable"
            if reply is None:
                assert data["win32"] == 1460
            assert data["canary_code"]["contexts_checked"] == 0 and data["writer_tid"] is None
            assert data["cleanup_query_win32"] == 4201 and data["stop_win32"] == data["unregister_win32"] == 0
            assert data["initial_loss"]["events_lost"] == data["final_loss"]["events_lost"] == 0
            assert data["invalid_canary_records"] == 0 and data["replay_complete"] is True
    print("Verified four gated aborts including stale response, disconnection and timeout, zero writes and session cleanup")


def guards(exe, root, args):
    folder = args[5].parent
    argv = [sys.executable, "-B", RECORD, "--output", folder, "--exe", exe, "--exe-sha256", digest(exe)]
    assert json.loads(command(*argv, expected=1).stdout)["stage"] == "output_directory"
    for index in (1, 5, 11):
        alias = root / f"alias-{index}"
        os.link(args[index], alias)
        pin = digest(alias)
        for stream, launch in (("stdout", argv), ("stderr", [*argv, "--bad"]), ("stdout", [exe, *args]),
                               ("stderr", [exe, *args[:-1]])):
            with alias.open("r+b") as sink:
                io = {"stdout": subprocess.PIPE, "stderr": subprocess.PIPE, stream: sink}
                proc = subprocess.run(launch, timeout=30, **io)
                assert proc.returncode == 2 and not proc.stdout and not proc.stderr
            assert digest(alias) == pin
    bad = root / "bad"
    invalid = [*argv[:4], bad, *argv[5:-1], "0" * 64]
    assert json.loads(command(*invalid, expected=1).stdout)["stage"] == "inputs" and not bad.exists()
    assert not command(exe, *args[:-1], expected=2).stdout
    assert not command(exe, *args, *args[-3:], expected=2).stdout
    assert not command(exe, *args[:-1], "x", expected=2).stdout
    for mode in ("offline", "observe"):
        result = command(exe, "--mode", mode, *args, expected=5)
        assert json.loads(result.stdout)["schema"] == "kn.launch_authority.v1"
    print("Preserved prior capture on retry and refused hard-linked output, malformed options and restricted launches")


def exercise(root, exe, reader, typed):
    normal, summary = capture(exe, root / "normal capture")
    lanes = json.loads(normal[5].read_bytes())["processors"]
    extra = [item for lane in reversed(lanes) for item in ("--cpu", f"0:{lane['requested_cpu']['number']}")]
    loss, probed = capture(exe, root / "loss", "--probe-loss", *extra)
    counts = []
    for args, observed in ((normal, summary), (loss, probed)):
        original = json.loads(args[5].read_bytes())
        count = canary["check_run"](exe, args[5].parent, original, typed)
        assert count == (observed["contexts_replayed"], observed["rejected_writes_reported"])
        result = witnessed(reader, args)
        replay["compare"](result, original, exe, args[5], count)
        witness = json.loads(args[-2].read_bytes())
        for key in ("observer_pid", "observer_create_filetime", "witness_begin_qpc", "witness_ready_qpc",
                    "witness_end_qpc", "thread_exit_filetime", "process_exit_filetime"):
            assert result["writer_witness"][key] == witness[key]
        counts.append(count)
    print("Verified parent-observed normal and loss runs with original ETW markers:", counts, "TraceEvent:", bool(typed))
    altered(reader, loss, normal, root)
    expected = witnessed(reader, normal)
    for disconnect in (False, True):
        replay["publication"]([reader, *normal], expected, [normal[i] for i in (1, 5, 8, 11)], disconnect)
    print("Verified all four leases during output and release after success and pipe closure")
    if exe == reader:
        guards(exe, root, normal)
        gate_failures(exe, root / "gate", uuid.UUID(expected["session_id"]))
    assert witnessed(reader, normal) == expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", type=Path, required=True)
    parser.add_argument("--trace-event", type=Path)
    parser.add_argument("--reader-harness", type=Path, help="Separate replay harness without CLI launch and gate tests")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kn-etw-witness-") as name:
        exercise(Path(name).resolve(), args.exe.resolve(), (args.reader_harness or args.exe).resolve(),
                 args.trace_event.resolve() if args.trace_event else None)


if __name__ == "__main__":
    main()
