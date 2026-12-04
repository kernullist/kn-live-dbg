"""Compare real process births, original hunt findings and independently witnessed publication times."""
import argparse
from contextlib import ExitStack
from copy import deepcopy
import ctypes as c
from ctypes import wintypes as w
import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
T = runpy.run_path(str(HERE / "test-hunt-process-burden.py"))
REPLAY = T["REPLAY"]
STUDY = [sys.executable, "-I", "-B", HERE / "measure-hunt-observation-latency.py"]
run, now = T["run"], T["now"]
kernel = c.WinDLL("kernel32", use_last_error=True)
coarse = kernel.QueryUnbiasedInterruptTime
coarse.argtypes = [c.POINTER(c.c_ulonglong)]


def tick():
    n = c.c_ulonglong()
    assert coarse(c.byref(n))
    return n.value


def pin(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(path, document):
    path.write_bytes(json.dumps(document, ensure_ascii=True).encode())
    return pin(path)


def operator_checks(exe, tmp, processes, births):
    pairs = [v for p in processes for v in T["identity"](p)]
    source, receipt_file = tmp / "source.json", tmp / "receipt.json"
    before, before_tick = now(), tick()
    receipt = run([exe, "--hunt-process-burden", "3", "100", *pairs, "--latency", "--output", source], 0)
    after_tick, after = tick(), now()
    assert receipt["source_sha256"] == pin(source)
    saved_receipt = save(receipt_file, receipt)
    receipt_args = ["--publication", receipt_file, "--publication-sha256", saved_receipt]
    raw = json.loads(source.read_bytes())
    report = run([*REPLAY, source, "--sha256", pin(source), "--latency", *receipt_args], 0)
    assert report["targets_with_finding"] == 1 and report["report_publication_witnessed"]
    assert [r["origin_status"] for r in report["targets"]] == ["matched", "matched"]
    positive, negative = report["targets"]
    assert negative["state"] == "no_finding_in_sampled_rounds" and negative["first_finding"] is None
    assert negative["last_negative_sample"]["round"] == 3 and negative["finding_report_publication"] is None
    first = positive["first_finding"]
    assert first["round"] == 1 and first["earlier_unresolved_rounds"] == [] and len(first["original_rows"]) == 2
    assert all(raw["rounds"][0]["findings"][i]["pid"] == processes[0].pid for i in first["original_rows"])
    begin = int(raw["begin_100ns"])
    sample = raw["rounds"][0]["observation_window"]
    end = int(raw["rounds"][0]["before_fence_100ns"])
    publication = receipt["publication"]
    assert before <= begin <= int(sample["begin_100ns"]) <= end <= int(raw["end_100ns"])
    assert int(raw["end_100ns"]) <= int(publication["begin_100ns"]) <= int(publication["end_100ns"]) <= after
    assert before_tick <= int(sample["begin_tick_100ns"]) <= int(sample["end_tick_100ns"])
    assert int(sample["end_tick_100ns"]) <= int(publication["begin_tick_100ns"]) <= int(publication["end_tick_100ns"]) <= after_tick
    for target, bounds in zip(raw["targets"], births):
        assert bounds[0] <= int(target["process_birth"]["creation_tick_100ns"]) <= bounds[1]
    born = int(raw["targets"][0]["process_birth"]["creation_tick_100ns"])
    ages = first["since_process_creation_ticks"]
    assert int(ages["lower_100ns"]) == int(sample["begin_tick_100ns"]) - born
    assert int(ages["upper_100ns"]) == int(sample["end_tick_100ns"]) - born
    assert int(ages["lower_100ns"]) >= 1_500_000  # Deliberately late enrollment, independently witnessed below.
    assert first["since_enrollment"] == dict(lower_100ns=str(int(sample["begin_100ns"]) - begin), upper_100ns=str(end - begin))
    assert int(positive["finding_report_publication"]["since_process_creation_ticks"]["lower_100ns"]) == int(publication["begin_tick_100ns"]) - born
    print("Process age and observation/publication clocks matched independent birth and file bounds."
          f" First finding after creation in clock ticks: {ages['lower_100ns']}..{ages['upper_100ns']};"
          f" after enrollment: {first['since_enrollment']['lower_100ns']}..{first['since_enrollment']['upper_100ns']} (100 ns units).",
          flush=True)
    assert not run([*REPLAY, source, "--sha256", pin(source), "--latency"], 0)["report_publication_witnessed"]
    other = tmp / "modified.json"
    altered = deepcopy(raw)
    altered["targets"][0]["process_birth"]["pid"] += 1
    mismatch = run([*REPLAY, other, "--sha256", save(other, altered), "--latency"], 1)["targets"][0]
    assert mismatch["origin_status"] == "generation_mismatch" and mismatch["first_finding"]["since_process_creation_ticks"] is None
    assert mismatch["first_finding"]["since_enrollment"]
    run([*REPLAY, other, "--sha256", pin(other), "--latency", *receipt_args], 2)
    altered = deepcopy(raw)
    altered["rounds"][1]["observation_window"]["begin_100ns"] = str(begin)
    run([*REPLAY, other, "--sha256", save(other, altered), "--latency"], 2)
    altered = deepcopy(receipt)
    altered["publication"]["begin_100ns"] = str(begin)
    run([*REPLAY, source, "--sha256", pin(source), "--latency", "--publication", other, "--publication-sha256", save(other, altered)], 2)
    stale = run([exe, "--hunt-process-burden", "1", "0", pairs[0], str(int(pairs[1])+1), *pairs[2:], "--latency"], 1)
    partial = run([*REPLAY, other, "--sha256", save(other, stale), "--latency"], 1)
    assert partial["targets"][0]["state"] == "incomplete_observation" and partial["targets"][0]["origin_status"] == "not_enrolled"
    for flags in ([], ["--latency"]):
        full = run([exe, "--self-test", "hunt-process-burden", *flags], 0)
        view = run([*REPLAY, other, "--sha256", save(other, full), "--latency"], 0 if flags else 1)
        assert view["hunt_mode"] == "self_test" and view["targets"][0]["first_finding"]["original_rows"] == [0, 1, 2]
        assert (view["targets"][0]["origin_status"] == "matched") == bool(flags)
    return pairs


def live_child_of(parent, exe):
    # Toolhelp observes the actual reader before the supervisor is interrupted.
    class Entry(c.Structure):
        _fields_ = [("size", w.DWORD), ("uses", w.DWORD), ("pid", w.DWORD), ("heap", c.c_size_t), ("module", w.DWORD),
                    ("threads", w.DWORD), ("parent", w.DWORD), ("priority", w.LONG), ("flags", w.DWORD), ("name", w.WCHAR * 260)]
    snapshot = kernel.CreateToolhelp32Snapshot
    snapshot.argtypes, snapshot.restype = [w.DWORD, w.DWORD], w.HANDLE
    first, following = kernel.Process32FirstW, kernel.Process32NextW
    first.argtypes = following.argtypes = [w.HANDLE, c.POINTER(Entry)]
    op = kernel.OpenProcess
    op.argtypes, op.restype = [w.DWORD, w.BOOL, w.DWORD], w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    query = kernel.QueryFullProcessImageNameW
    query.argtypes = [w.HANDLE, w.DWORD, w.LPWSTR, c.POINTER(w.DWORD)]
    snap = snapshot(2, 0)
    assert snap != c.c_void_p(-1).value
    try:
        item = Entry(); item.size = c.sizeof(item)
        valid = first(snap, c.byref(item))
        while valid:
            if item.parent == parent and item.name.casefold() == exe.name.casefold():
                handle = op(0x101000, False, item.pid)
                if handle:
                    buf, size = c.create_unicode_buffer(32768), w.DWORD(32768)
                    if query(handle, 0, buf, c.byref(size)) and os.path.samefile(buf.value, exe):
                        return handle
                    kernel.CloseHandle(handle)
            valid = following(snap, c.byref(item))
    finally:
        kernel.CloseHandle(snap)
    return None


def campaign(exe, tmp, pairs):
    plan, package = tmp/"plan.json", tmp/"study.json"
    args = [*STUDY, "register", "--reader-sha256", pin(exe), "--target", *pairs[:2], "--target", *pairs[2:],
            "--rounds", "2", "--pause-ms", "1500", "--attempt-timeout-ms", "500", "--attempt-timeout-ms", "15000",
            "--attempt-timeout-ms", "200", "--output", plan]
    plan_pin = run(args, 0)["plan_sha256"]
    assert plan_pin == pin(plan)
    capture = [*STUDY, "capture", "--plan", plan, "--plan-sha256", plan_pin, "--exe", exe, "--output", package]
    interrupt_plan = tmp/"interrupt-plan.json"
    interrupt_registration = run([*STUDY, "register", "--reader-sha256", pin(exe), "--target", *pairs[:2],
                                  "--rounds", "2", "--pause-ms", "1000", "--attempt-timeout-ms", "8000",
                                  "--attempt-timeout-ms", "8000", "--output", interrupt_plan], 0)
    interrupt = [*STUDY, "capture", "--plan", interrupt_plan, "--plan-sha256", interrupt_registration["plan_sha256"],
                 "--exe", exe, "--output", package, "--notify-attempt"]
    scratch_env = dict(os.environ, TEMP=str(tmp), TMP=str(tmp))
    with subprocess.Popen(interrupt, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=scratch_env) as observer:
        assert observer.stderr.readline().strip() == b"hunt-latency-attempt 1"
        limit = time.monotonic() + 10
        handle = live_child_of(observer.pid, exe)
        while not handle and time.monotonic() < limit and observer.poll() is None:
            time.sleep(.01)
            handle = live_child_of(observer.pid, exe)
        assert handle
        try:
            observer.kill()
            observer.communicate(timeout=8)
            kernel.WaitForSingleObject.argtypes = [w.HANDLE, w.DWORD]
            assert kernel.WaitForSingleObject(handle, 5000) == 0
        finally:
            kernel.CloseHandle(handle)
    assert not package.exists()
    retained, = tmp.glob("kn-hunt-latency-*/hunt-1.json")
    assert run([*REPLAY, retained, "--sha256", pin(retained), "--latency"], 0)["targets_with_finding"] == 1
    with ExitStack() as stack:
        racers = [stack.enter_context(subprocess.Popen([*capture, "--notify-attempt"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)) for _ in range(2)]
        for proc in racers:
            assert proc.stderr.readline().strip() == b"hunt-latency-attempt 1"
        replies = [proc.communicate(timeout=35) for proc in racers]
        assert sorted(p.returncode for p in racers) == [1, 2]
        winner = next(i for i, p in enumerate(racers) if p.returncode == 1)
        capture_receipt = json.loads(replies[winner][0])
    assert pin(package) == capture_receipt["package_sha256"]
    read = [*STUDY, "replay", "--package", package, "--plan-sha256", plan_pin, "--sha256", pin(package)]
    result = run(read, 1)
    assert [e["status"] for e in result["attempts"]] == ["timed_out", "recorded", "timed_out"]
    assert len(result["targets"]) == 2 and result["targets_with_finding"] == 1
    hit, other = result["targets"]
    assert hit["first_finding"]["attempt"] == 2 and hit["first_finding"]["earlier_unresolved_attempts"] == [1]
    assert hit["unresolved_attempts"] == [1, 3] and other["attempts"] == ["timed_out", "no_finding_in_sampled_rounds", "timed_out"]
    assert other["first_finding"] is None and other["state"] == "incomplete_observation"
    assert int(hit["first_finding"]["since_study_start"]["lower_100ns"]) >= 4_900_000
    assert int(hit["first_timed_publication"]["since_study_start"]["lower_100ns"]) >= int(hit["first_finding"]["since_study_start"]["upper_100ns"])
    assert int(hit["first_reopened_capture"]["since_study_start"]["upper_100ns"]) >= int(hit["first_timed_publication"]["since_study_start"]["upper_100ns"])
    recovered = tmp/"recovered.json"
    assert run([*read, "--get-source", "2", "--destination", recovered], 0)["source_sha256"] == pin(recovered)
    assert hit["first_finding"]["source_sha256"] == pin(recovered)
    run([*read, "--get-source", "1", "--destination", tmp/"absent"], 2)
    assert not (tmp/"absent").exists()
    run(capture, 2)
    original = json.loads(package.read_bytes())
    altered = tmp/"changed-study.json"
    for action in ("omit", "reuse-source", "clocks", "deadline"):
        bad = deepcopy(original)
        if action == "omit": del bad["attempts"][0]
        if action == "reuse-source": bad["attempts"][1]["source"] = None
        if action == "clocks": bad["attempts"][1]["after"] = bad["attempts"][1]["before"]
        if action == "deadline": bad["attempts"][0]["timeout_ms"] += 100
        run([*STUDY, "replay", "--package", altered, "--plan-sha256", plan_pin, "--sha256", save(altered, bad)], 2)
    helper = runpy.run_path(str(HERE/"measure-hunt-observation-latency.py"))
    late = deepcopy(original)
    cfg = json.loads(plan.read_bytes())
    cfg["attempt_timeouts_ms"][1] = late["attempts"][1]["timeout_ms"] = 1
    encoded_plan = helper["encoded"](cfg)
    late["plan"] = helper["record_bytes"](io.BytesIO(encoded_plan), helper["PLAN_LIMIT"])
    result = run([*STUDY, "replay", "--package", altered, "--plan-sha256", hashlib.sha256(encoded_plan).hexdigest(),
                  "--sha256", save(altered, late)], 1)
    assert result["attempts"][1]["status"] == "late_publication" and result["attempts"][1]["reader_state"] == "exited"
    assert result["targets"][0]["first_timed_publication"]["deadline_relation"] == "after_deadline"
    print("Two timed-out product runs bracketed a verified capture. Both targets and all three attempts survived replay."
          " An interrupted supervisor released its actual reader; one concurrent retry published.", flush=True)
    print("An earlier native original survived interruption during the next reader and reopened with its finding.", flush=True)

    fast_plan, fast_package = tmp/"completed-plan.json", tmp/"completed-study.json"
    success_args = [*STUDY, "register", "--reader-sha256", pin(exe), "--target", *pairs[:2], "--target", *pairs[2:],
                    "--rounds", "1", "--pause-ms", "0", "--attempt-timeout-ms", "8000", "--attempt-timeout-ms", "8000",
                    "--output", fast_plan]
    plan_pin = run(success_args, 0)["plan_sha256"]
    run([*STUDY, "capture", "--plan", fast_plan, "--plan-sha256", plan_pin, "--exe", exe, "--output", fast_package], 0)
    result = run([*STUDY, "replay", "--package", fast_package, "--plan-sha256", plan_pin, "--sha256", pin(fast_package)], 0)
    assert result["complete"] and result["targets"][1]["state"] == "no_finding_in_sampled_rounds"
    # The first reader published its source, then lost its acknowledgement. The later
    # successful reader supplies the first measured publication, independently of discovery.
    model = json.loads(fast_package.read_bytes())
    process = model["attempts"][0]["process"]
    process["exit_code"] = 2
    process["stdout"] = helper["record_bytes"](io.BytesIO(), helper["RECEIPT_LIMIT"])
    result = run([*STUDY, "replay", "--package", altered, "--plan-sha256", plan_pin, "--sha256", save(altered, model)], 1)
    hit = result["targets"][0]
    assert hit["first_finding"]["attempt"] == hit["first_reopened_capture"]["attempt"] == 1
    assert hit["first_timed_publication"]["attempt"] == 2
    print("A reopened original without its acknowledgement kept its first finding. The next receipt supplied the publication timing.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--exe", required=True, type=Path)
    exe = p.parse_args().exe.resolve(strict=True)
    with tempfile.TemporaryDirectory() as name, ExitStack() as stack:
        tmp = Path(name)
        system = Path(os.environ["SystemRoot"])/"System32/RuntimeBroker.exe"
        local = tmp/system.name
        shutil.copyfile(system, local)
        assert pin(local) == pin(system)
        births, processes = [], []
        for image in (local, system):
            lower = tick()
            processes.append(stack.enter_context(T["child"](image)))
            births.append((lower, tick()))
        time.sleep(.2)
        pairs = operator_checks(exe, tmp, processes, births)
        campaign(exe, tmp, pairs)
