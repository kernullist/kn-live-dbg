"""Exercise independent publication recovery at the real paired CLR controller boundary on Windows."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
TEST = runpy.run_path(str(HERE / "test-hunt-clr-checkpoints.py"))
CLI, BATCH, run, pin, save, read = (TEST[k] for k in ("CLI", "BATCH", "run", "pin", "save", "read"))
command, replay, receipts = (TEST[k] for k in ("command", "replay", "receipts"))
DESC = "hunt.json.publication.json"

# Hold the controller after native exit, before it reads the small bounded receipt.
# The real native writer and the job that owns the worker remain unchanged.
BARRIER = """
import ctypes as c
import runpy
import subprocess
import sys
from ctypes import wintypes as w
original = subprocess.Popen.communicate
def communicate(proc, *args, **kwargs):
    if "--witness-publication" in proc.args:
        assert proc.wait(25) in (0, 1)
        times = [w.FILETIME() for _ in range(4)]
        assert c.windll.kernel32.GetProcessTimes(w.HANDLE(int(proc._handle)), *(c.byref(t) for t in times))
        birth = (times[0].dwHighDateTime << 32) | times[0].dwLowDateTime
        print("published", proc.pid, birth, flush=True)
        assert sys.stdin.buffer.readline().strip() == b"continue"
    return original(proc, *args, **kwargs)
subprocess.Popen.communicate = communicate
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


def proof(external, arm, admission):
    notice = external / (admission + ".hunt-witness")
    start = external / (admission + ".clr-start.json")
    descriptor = arm / DESC
    assert notice.read_bytes() == f"hunt-native-publication {admission} {pin(descriptor)}\n".encode()
    record, launch = read(descriptor), read(start)
    assert launch["schema"] == "kn.hunt_clr_reader_start.v1" and record["schema"] == "kn.hunt_native_publication.v1"
    assert launch["clr_checkpoint_sha256"] == record["admission_sha256"] == admission
    assert all(launch[k] == record[k] for k in ("reader_pid", "reader_creation_filetime"))
    raw = record["receipt_utf8"].encode("ascii")
    assert raw.endswith(b"\r\n") and json.loads(raw)["source_sha256"] == pin(arm / "hunt.json")
    return ["--native-publication", pin(descriptor), "--reader-start", start, pin(start)]


def stop(exe, folder, log, external, damage):
    helpers = runpy.run_path(str(HERE / "test-hunt-observation-recovery.py"))
    kernel, live = helpers["kernel"], helpers["TEST"]["live_child_of"]
    cmd = command(exe, folder, log, 2200)
    cmd = [*CLI[:-1], "-c", BARRIER, *cmd[len(CLI) - 1:], "--native-witness-dir", external]
    arm = folder / "01-observe"
    with ThreadPoolExecutor(1) as io, subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                                       stderr=subprocess.PIPE) as parent:
        worker = None
        try:
            marker = io.submit(parent.stdout.readline).result(45).decode().split()
            assert len(marker) == 3 and marker[0] == "published" and parent.poll() is None
            worker = live(parent.pid, folder / "KnArithmetic.exe")
            assert worker and kernel.WaitForSingleObject(worker, 0) == 258
            assert read(folder / "checkpoint-003.json")["clr_ready_worker"]["pid"] == kernel.GetProcessId(worker)
            admission = receipts(folder, log, 3)[3]
            extra = proof(external, arm, admission)
            record = read(arm / DESC)
            assert marker[1:] == [str(record["reader_pid"]), record["reader_creation_filetime"]]
            if damage:
                (external / (admission + ".hunt-witness")).write_bytes(b"wrong\n")
                out, err = parent.communicate(b"continue\n", timeout=30)
                assert parent.returncode == 2 and not out and b"different CLR native witness" in err
            else:
                parent.kill()
                parent.wait(10)
            assert kernel.WaitForSingleObject(worker, 10000) == 0
            assert not any(p.exists() for p in (folder / "study.json", folder / "checkpoint-004.json",
                                                arm / "arm.json", arm / "receipt.json"))
            return admission, extra
        finally:
            if parent.poll() is None:
                parent.kill()
            if worker:
                kernel.CloseHandle(worker)


def interrupted(exe, root):
    external = root / "separate"
    external.mkdir()
    folder, log = root / "interrupted", root / "interrupted.jsonl"
    admission, extra = stop(exe, folder, log, external, False)
    arm = folder / "01-observe"
    (arm / "source.etl").unlink(missing_ok=True)
    prefix = replay(exe, folder, admission, 3)
    standard = run(prefix, 1)
    report = run([*prefix, *extra], 1)
    assert report["schema"] == "kn.hunt_clr_publication_replay.v1" and report["complete"] is False
    assert report["clr_checkpoint_replay"] == standard
    assert standard["sealed_clr_arms"] == 1 and standard["sealed_clr_requests"] == 3
    assert standard["unsealed_clr_requests"] == 9 and standard["matched_clr_comparisons"] == 0
    assert [a["clr_arm_state"] for a in standard["arms"]] == ["sealed", "worker_ready", "not_started", "not_started"]
    ev = report["clr_native_publication"]
    assert ev["publisher_generation_confirmed"] and ev["clr_reader_start_sha256"] == extra[-1]
    assert ev["native_publication_sha256"] == extra[1] and ev["clr_checkpoint_sha256"] == admission
    source, record = read(arm / "hunt.json"), read(arm / DESC)
    assert ev["receipt_sha256"] == sha256(record["receipt_utf8"].encode()).hexdigest()
    assert ev["publication"] == json.loads(record["receipt_utf8"])["publication"]
    obs = ev["clr_native_observation"]
    assert obs["source_sha256"] == pin(arm / "hunt.json") and obs["report_publication_witnessed"]
    assert obs["recorded_rounds"] == obs["planned_rounds"] == len(source["rounds"]) == 2
    worker = read(folder / "checkpoint-003.json")["clr_ready_worker"]
    target, = obs["targets"]
    assert (target["pid"], target["creation_filetime"]) == (worker["pid"], worker["created"])
    batch = run([*BATCH, "--reader-costs", *TEST["batch"](exe, folder, admission, 3)], 1)
    row, = batch["workload_studies"]
    assert row["workload_status"] == "incomplete"
    costs = row["reader_costs"]
    assert costs["registered_reader_slots"] == 2 and costs["published_reader_slots"] == costs["recorded_scans"] == 0
    assert all(r["terminal_counters"] is None for r in costs["reader_slots"])
    conflicts(arm, prefix, extra, worker, report)
    print("Interrupted before stdout, job drained, 2 native rounds, 1/4 sealed arms, 3/12 sealed requests, 0/2 terminal readers.")
    damaged = root / "damaged"
    damaged.mkdir()
    stop(exe, root / "conflict", root / "conflict.jsonl", damaged, True)
    print("Changed external notice blocked normal capture before seal.")


def conflicts(arm, prefix, extra, worker, expected):
    cmd = [*prefix, *extra[:2]]
    start, descriptor, source = extra[3], arm / DESC, arm / "hunt.json"
    original = [p.read_bytes() for p in (start, descriptor, source)]
    launch, record, doc = map(json.loads, original)
    run([*prefix, *extra[2:]], 2, "requires")
    run([*prefix, extra[0], extra[-1]], 2, "publication digest")
    run([*cmd, *extra[:2]], 2, "repeated")
    run([*cmd, *extra[2:-1], extra[1]], 2, "digest")
    for key, value, reason in (("reader_creation_filetime", "1", "observed start"),
                               ("clr_checkpoint_sha256", extra[1], "observed start"),
                               ("clr_launch_qpc", "1", "overlaps sealed"),
                               ("clr_launch_100ns", doc["end_100ns"], "clocks conflict"),
                               ("clr_launch_qpc", str(1 << 63), "overlaps sealed")):
        bad = save(start, dict(launch, **{key: value}))
        run([*cmd, "--reader-start", start, bad], 2, reason)
    start.unlink()
    run([*prefix, *extra], 2, "failed")
    partial = run(cmd, 1)
    assert partial["clr_native_publication"] == dict(expected["clr_native_publication"],
                                                     publisher_generation_confirmed=False, clr_reader_start_sha256=None)
    start.write_bytes(original[0])
    for key, value, reason in (("reader_pid", worker["pid"], "active worker"),
                               ("reader_creation_filetime", "1", "observed start"),
                               ("admission_sha256", extra[1], "another admission"),
                               ("receipt_utf8", record["receipt_utf8"].rstrip(), "original native receipt")):
        bad = save(descriptor, dict(record, **{key: value}))
        run([*prefix, extra[0], bad, *extra[2:]], 2, reason)
    descriptor.write_bytes(original[1])
    source.write_bytes(original[2] + b" ")
    run(cmd, 2, "digest")
    # Even a new, internally consistent set of digests must match the independently pinned plan and worker.
    target, = doc["targets"]
    for changed, reason in ((dict(doc, targets=[dict(target, creation_filetime="1")]), "registered observation"),
                            (dict(doc, boot_id="f" * 32), "registered observation"),
                            (dict(doc, pause_ms=1), "registered observation"),
                            (dict(doc, qpc_clock=dict(doc["qpc_clock"], frequency="1")), "clocks conflict")):
        bad = save(source, changed)
        receipt = json.loads(record["receipt_utf8"])
        receipt["source_sha256"] = receipt["publication"]["source_sha256"] = bad
        raw = json.dumps(receipt) + "\r\n"
        other = save(descriptor, dict(record, receipt_utf8=raw))
        run([*prefix, extra[0], other, *extra[2:]], 2, reason)
    descriptor.write_bytes(original[1])
    source.write_bytes(original[2])
    for clock in ("100ns", "tick_100ns"):
        receipt = json.loads(record["receipt_utf8"])
        publication = receipt["publication"]
        publication["begin_" + clock] = "0"
        publication["end_" + clock] = "1"
        bad = save(descriptor, dict(record, receipt_utf8=json.dumps(receipt) + "\r\n"))
        run([*prefix, extra[0], bad, *extra[2:]], 2, "publication clock")
        publication["end_" + clock] = "0"
        unknown = save(descriptor, dict(record, receipt_utf8=json.dumps(receipt) + "\r\n"))
        partial = run([*prefix, extra[0], unknown, *extra[2:]], 1)
        assert partial["clr_native_publication"]["clr_native_observation"]["complete"] is False
    descriptor.write_bytes(original[1])
    assert run([*prefix, *extra], 1) == expected


def completed(exe, root):
    folder, log, external = root / "paired", root / "paired.jsonl", root / "witness"
    external.mkdir()
    args = command(exe, folder, log, 2500)
    option = ["--native-witness-dir", external]
    run([*args[:args.index("--checkpoint-log")], *option], 2, "require --checkpoint-log")
    run([*args, "--native-witness-dir", root], 2, "separate empty")
    assert not folder.exists() and not log.exists()
    ticket = run([*args, *option, "--worker-timing"], 0)
    pins = receipts(folder, log, 8)
    assert pin(folder / "study.json") == ticket["study_sha256"] and len(list(external.iterdir())) == 4
    for pair, index in ((1, 3), (2, 5)):
        arm = folder / f"{pair:02}-observe"
        extra = proof(external, arm, pins[index])
        assert read(arm / DESC)["receipt_utf8"].encode() == (arm / "receipt.json").read_bytes()
        prefix = replay(exe, folder, pins[index], index, "--dispatch-timing")
        result = run([*prefix, *extra], 1)
        assert result["clr_checkpoint_replay"] == run(prefix, 1)
        assert result["clr_native_publication"]["publisher_generation_confirmed"]
        assert not (folder / f"{pair:02}-baseline" / DESC).exists()
    for index in (1, 4, 8):
        run(replay(exe, folder, pins[index], index, *extra), 2, "open observation")
    run(replay(exe, folder, pins[3], 3, *extra), 2, "publication digest")
    run(replay(exe, folder, pins[3], 3, *extra[:1], pin(folder / "01-observe" / DESC), *extra[2:]), 2, "observed start")
    final = [*CLI, "replay-pairs", "--exe", exe, "--directory", folder, "--sha256", ticket["study_sha256"]]
    run([*final, *extra], 2, "open observation")
    report = run(final, 0)
    assert report["complete"] and report["schema"] == "kn.hunt_clr_pairs_replay.v2"
    for i, (file, argv, sink) in enumerate(((arm / DESC, [*prefix, "--help"], "stdout"),
                                             (arm / DESC, [*BATCH, "--clr-checkpoint=" + str(folder)], "stderr"),
                                             (extra[3], [*prefix, *extra, "--help"], "stdout"),
                                             (external / (pins[5] + ".hunt-witness"), [*args, *option, "--bad"], "stderr"))):
        alias = root / f"alias-{i}"
        os.link(file, alias)
        before = pin(file)
        with alias.open("ab") as out:
            proc = subprocess.run(argv, timeout=30, **{sink: out})
        assert proc.returncode == 2 and pin(file) == before
    print("Completed timed pairs, 9 checkpoints, 2 notices and 2 starts, role, cross-arm, alias and final replay controls passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exe", required=True, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        interrupted(args.exe.resolve(), Path(tmp))
        completed(args.exe.resolve(), Path(tmp))
