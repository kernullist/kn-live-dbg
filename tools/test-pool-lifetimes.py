"""Record a normal file-reading workload and check its kernel pool study on Windows."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stdout
import ctypes as ct
from ctypes import wintypes as w
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from owned_module_benchmark import check
from etl_reader_process import WindowsFiles
import etl_traceprocessor as sdk
from saved_etl_comparison import outputs_safe
from test_pool_diagnosis import check_original, controlled_cases, guide_check
from test_pool_age import age_controls, check_age_table, guide_age

PROFILE = HERE/"TraceProcessorPool"/"PoolWorkload.wprp"
PROVIDER = uuid.UUID("5e4181bc-8b62-4dfc-aebb-d598a186fa0a")
PYTHON = [sys.executable, "-I", "-B"]
MODES = ("transient", "cache", "late", "changed", "mixed_actor", "incomplete", "preexisting", "retained")


class Descriptor(ct.Structure):
    _fields_ = [("id", w.WORD), ("version", ct.c_ubyte), ("channel", ct.c_ubyte),
                ("level", ct.c_ubyte), ("opcode", ct.c_ubyte), ("task", w.WORD), ("keyword", ct.c_uint64)]


def markers(stack, activity, require_enabled):
    dll = ct.WinDLL("advapi32", use_last_error=True)
    reg = ct.c_uint64()
    dll.EventRegister.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.POINTER(ct.c_uint64)]
    dll.EventUnregister.argtypes = [ct.c_uint64]
    dll.EventProviderEnabled.argtypes = [ct.c_uint64, ct.c_ubyte, ct.c_uint64]
    dll.EventProviderEnabled.restype = ct.c_ubyte
    dll.EventWriteTransfer.argtypes = [ct.c_uint64, ct.POINTER(Descriptor), ct.c_void_p, ct.c_void_p, w.ULONG, ct.c_void_p]
    check(dll.EventRegister(PROVIDER.bytes_le, None, None, ct.byref(reg)) == 0, "cannot register workload markers")
    stack.callback(dll.EventUnregister, reg)
    if require_enabled:
        check(dll.EventProviderEnabled(reg, 4, 1), "workload provider is disabled")

    def mark(event, unit=None):
        desc = Descriptor(event, 1, 0, 4, 0, 1, 1)
        check(dll.EventWriteTransfer(reg, ct.byref(desc), activity.bytes_le, unit.bytes_le if unit else None, 0, None) == 0,
              "workload marker failed")
    return mark


def worker(root, mode, activity, traced):
    files = sorted(root.glob("unit-*.txt"))
    check(len(files) == 12, "unexpected file set")
    held_at_cut = []
    with ExitStack() as lifetime, ExitStack() as retained:
        mark = markers(lifetime, activity, traced)
        held = []
        mark(1)
        for round_number in range(5):
            sequence = reversed(files) if mode == "changed" and round_number == 2 else files
            for path in sequence:
                stream = path.open("rb")
                try:
                    contents = stream.read()
                    canonical = path.name.encode("ascii") + b"\0" + contents
                    unit = uuid.UUID(bytes=hashlib.sha256(canonical).digest()[:16])
                    if mode in ("retained", "late") or (mode == "cache" and round_number == 0):
                        retained.enter_context(stream)
                        held.append(stream)
                    else:
                        stream.close()
                    if mode == "mixed_actor" and round_number == 1 and path == files[0]:
                        with ThreadPoolExecutor(max_workers=1) as pool:
                            pool.submit(mark, 2, unit).result(timeout=15)
                    else:
                        mark(2, unit)
                finally:
                    if stream not in held:
                        stream.close()
            time.sleep(0.05)
            held_at_cut.append(sum(not f.closed for f in held))
            mark(3 if round_number == 0 else 4)
        if mode not in ("retained", "late"):
            retained.close()
        mark(5)
        time.sleep(0.15)
        if mode != "incomplete":
            mark(6)
        held_at_end = sum(not f.closed for f in held)
        if mode == "late":
            retained.close()
        print(json.dumps(dict(round_handles=held_at_cut, at_end=held_at_end, pid=os.getpid(), tid=threading.get_native_id())), flush=True)
        # The parent stops the trace before allowing this process to close its retained handles.
        if mode == "retained" and traced:
            check(sys.stdin.buffer.read(1) == b"x", "capture parent disconnected")


def pin(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def run(args, codes=(0,), timeout=150):
    child = subprocess.run(args, capture_output=True, timeout=timeout)
    check(child.returncode in codes, f"{Path(args[0]).name} returned {child.returncode}")
    return child.stdout


def ledger(stdout, mode):
    row = json.loads(stdout)
    actor = row.pop("pid"), row.pop("tid")
    check(all(type(x) is int and x > 0 for x in actor), "invalid workload actor")
    handles = [12, 24, 36, 48, 60] if mode in ("late", "retained") else [12]*5 if mode == "cache" else [0]*5
    check(row == dict(round_handles=handles, at_end=60 if mode in ("retained","late") else 0), "file lifetime control failed")
    return actor


def record(root, wpr, activities, denied):
    folder = root/"files"
    folder.mkdir()
    for n in range(12):
        (folder/f"unit-{n:02d}.txt").write_text(f"file index entry {n}\n", encoding="ascii")
    source = root/"original.etl"
    instance = "KnPool-" + uuid.uuid4().hex
    suffix = ["-instancename", instance]
    def status():
        return run([wpr, "-status", *suffix], timeout=30)
    idle = status()
    start = subprocess.run([wpr, "-start", str(PROFILE)+"!PoolWorkload", "-filemode", *suffix], capture_output=True, timeout=40)
    if start.returncode:
        check(denied and (start.returncode & 0xffffffff) in (5, 0x80070005, 0x80070522),
              f"WPR start returned {start.returncode & 0xffffffff:#x}")
    active = start.returncode == 0
    held = None
    actors = {}
    try:
        check(active != denied, "unexpected WPR admission")
        if active:
            check(status() != idle, "named WPR instance did not become active")
        for mode in MODES:
            args = [*PYTHON, __file__, "--worker", folder, mode, str(activities[mode]), "live" if active else "untraced"]
            if mode == "preexisting":
                with redirect_stdout(io.StringIO()) as output:
                    worker(folder, mode, activities[mode], active)
                actors[mode] = ledger(output.getvalue(), mode)
            elif mode == "retained" and active:
                held = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                # A flushed ledger is positive evidence that the final marker has been issued.
                executor = ThreadPoolExecutor(max_workers=1)
                try:
                    actors[mode] = ledger(executor.submit(held.stdout.readline).result(timeout=45), mode)
                    check(actors[mode][0] == held.pid, "wrong retained worker")
                finally:
                    executor.shutdown(wait=False)
            else:
                actors[mode] = ledger(run(args, timeout=45), mode)
        if active:
            run([wpr, "-stop", source, *suffix], timeout=160)
            active = False
            held.communicate(b"x", timeout=25)
            check(held.returncode == 0, "retained worker failed after trace stop")
    finally:
        if held is not None and held.poll() is None:
            held.kill()
            held.communicate(timeout=20)
        if active and status() != idle:
            run([wpr, "-cancel", *suffix], timeout=60)
        check(status() == idle, "named WPR instance remains after the workload")
    print("Workload file handles verified for warmup, four steady rounds and followup. WPR start", hex(start.returncode & 0xffffffff), flush=True)
    return source, actors


def study(root, source, activity, adapter, label, steady=100, followup=75, group=None, age=None):
    args = [*PYTHON, HERE/"measure-pool-lifetimes.py", "--etl", source, "--sha256", pin(source), "--activity", str(activity),
            "--adapter", adapter, pin(adapter), "--min-steady-ms", str(steady), "--min-followup-ms", str(followup)]
    if group is not None:
        args.extend(["--diagnose-group", str(group)])
    if age is not None:
        args.extend(["--age-ms", str(age)])
    target = root/(label+".json")
    receipt = json.loads(run([*args, "--output", target], (0, 1)))
    check(receipt["report_sha256"] == pin(target), "pool report pin mismatch")
    report = json.loads(target.read_bytes())
    print(label, report["status"], (report["pool_projection"] or {}).get("reason"), flush=True)
    return report, args, receipt


def oracle_check(compiler, source, adapter, projections, diagnoses, ages):
    outcomes = {}
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        image, _, _ = sdk.admit((adapter, pin(adapter)), Path(temp), WindowsFiles(), stack, set(), pool=True)
        folder = image.parent
        oracle = folder/"PoolRowOracle.exe"
        references = [compiler.parent/"netstandard.dll", *folder.glob("Microsoft.Windows.EventTracing.*.dll")]
        run([compiler, "/nologo", "/warnaserror", "/target:exe", "/platform:x64", "/out:"+str(oracle),
             "/r:System.Web.Extensions.dll", "/r:System.Numerics.dll", *("/r:"+str(p) for p in references),
             HERE/"TraceProcessorPool/PoolRowOracle.cs"])
        shutil.copyfile(str(image)+".config", str(oracle)+".config")
        for mode, projection in projections.items():
            w = projection["work_window"]
            times = [w["begin_qpc"], *w["round_end_qpc"], w["cleanup_complete_qpc"], w["observation_end_qpc"]]
            report = diagnoses[mode]
            data = json.loads(run([oracle, source, str(w["process_id"]), str(w["thread_id"]), ",".join(map(str, times)),
                                   str(report["group_index"]), "25"]))
            check(data["schema"] == "kn.pool_lifetime_age_oracle.v1" and
                  data["times"] == [w["begin_ns"], *w["round_end_ns"], w["cleanup_complete_ns"], w["observation_end_ns"]],
                  "original counter conversion differs")
            indexed = {(r["tag"], r["pool_type"]):r for r in data["sums"]}
            groups = projection["pool_groups"]
            check(len(groups) == len(indexed) == len(data["sums"]), "original pool tag or type denominator differs")
            for group in groups:
                raw = indexed[group["tag"], group["pool_type"]]
                for report_field, source_field in (("born_by_round","born"), ("outstanding_at_round_end","live"),
                                                   ("no_observed_free_by_birth_round","open_by_birth")):
                    check([[r["count"], r["bytes"]] for r in group[report_field]] == raw[source_field],
                          "original per-round pool count or bytes differ")
                for report_field, source_field in (("freed_by_last_round","free_work"), ("freed_during_cleanup","cleanup"),
                       ("freed_during_followup","followup"), ("freed_later_in_trace","late"), ("no_observed_free","open")):
                    value = group[report_field]
                    check([value["count"], value["bytes"]] == raw[source_field], "original release totals differ")
            selected, = data["diagnosed"]
            outcomes[mode] = check_original(report, projection, indexed[selected["tag"], selected["pool_type"]], selected)
            count, size, area = check_age_table(ages[mode], report, data["age_oracle"])
            print(mode, "steady births live at 25 ms", count, "bytes", size, "byte-ns through age", area, flush=True)
            print(mode, "diagnosis group", report["group_index"], "of", len(groups), "steady late/censored", *outcomes[mode],
                  "states", [h["state"] for h in report["diagnosis"]["hypotheses"]], flush=True)
    return outcomes


def reference_check(root, reference, source, activity, args, label, candidate):
    directory, archive = reference
    settings = list(args[4:])
    position = settings.index("--adapter") + 1
    settings[position:position+2] = [archive, pin(archive)]
    outputs = []
    for tools in (directory, HERE):
        cmd = [*PYTHON, tools/"measure-pool-lifetimes.py", *settings]
        file = root/f"v1-{label}-{len(outputs)}.json"
        receipt = run([*cmd, "--output", file], (0, 1))
        replay = run([*cmd, "--check-report", pin(file)], (0, 1))
        outputs.append((file.read_bytes(), receipt, replay))
    check(outputs[0] == outputs[1], "v1 report, writing receipt or replay changed")
    prior = json.loads(outputs[0][0])
    check(prior["source_sha256"] == pin(source) and prior["activity_id"] == str(activity) and
          prior["pool_projection"] == candidate["pool_projection"] and prior["status"] == candidate["status"],
          "candidate adapter changed the v1 projection")
    print(label, "published v1 report and both receipts byte-identical; candidate reader projection matched", flush=True)


def diagnosis_index(mode, groups):
    def weight(group):
        if mode == "late":
            return (group["freed_later_in_trace"]["count"] - group["warmup_still_live_at_last_round"]["count"],
                    group["freed_later_in_trace"]["bytes"])
        if mode == "retained":
            return (group["finding"] == "repeated_retention_candidate", sum(v["bytes"] for v in group["no_observed_free_by_birth_round"][1:]))
        if mode == "cache":
            return group["finding"] == "warmup_plateau", group["warmup_still_live_at_last_round"]["bytes"]
        return group["finding"] == "all_observed_freed", group["freed_by_last_round"]["bytes"]
    return max(range(len(groups)), key=lambda i: weight(groups[i]))


def exercise(root, adapter, denied, reference):
    system = Path(os.environ["SystemRoot"])
    compiler = system/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    tests = root/"pool-tests.exe"
    run([compiler, "/nologo", "/warnaserror", "/target:exe", "/r:System.Web.Extensions.dll", "/out:"+str(tests),
         "/r:System.Numerics.dll", HERE/"TraceProcessorPool/PoolWindow.cs", HERE/"TraceProcessorPool/PoolAgeRound.cs",
         HERE/"TraceProcessorPool/PoolWindowTest.cs"])
    print(run([tests]).decode("ascii").strip(), flush=True)
    controlled_cases(tests)
    age_controls(tests)
    activities = {mode:uuid.uuid4() for mode in MODES}
    source, actors = record(root, system/"System32/wpr.exe", activities, denied)
    if denied:
        check(not source.exists(), "denied WPR start produced a trace")
        oracle_check(compiler, source, adapter, {}, {}, {})
    else:
        print("Original WPR pool ETL bytes", source.stat().st_size, flush=True)
        eligible, diagnoses, ages = {}, {}, {}
        for mode in MODES:
            report, args, receipt = study(root, source, activities[mode], adapter, mode)
            projection = report["pool_projection"]
            check(projection is not None, "typed pool reader failed")
            reasons = {"changed": ("different_workload",), "incomplete": ("incomplete_markers",),
                       "mixed_actor": ("marker_actor_changed",), "preexisting": ("process_generation_not_bracketed",)}
            if mode in reasons:
                check(projection["reason"] in reasons[mode] and not projection["pool_groups"], "ineligible work was used")
            else:
                print(mode, "lifecycle rows", projection.get("actor_lifecycle_rows"), "pool table", projection["pool_table_rows"],
                      "interval coverage", projection.get("pool_row_counts"), "clock rows", projection.get("pool_clock_rows"), flush=True)
                check(projection["status"] == "measured" and len(projection["work_window"]["round_end_qpc"]) == 5,
                      "expected measured intervals for the actor")
                eligible[mode] = projection
            if mode == "retained":
                check(json.loads(run([*args, "--check-report", receipt["report_sha256"]]))["verification"] == "matched",
                      "same original did not reproduce")
            if reference and mode in ("retained", "incomplete"):
                reference_check(root, reference, source, activities[mode], args, mode, report)
        for mode, projection in eligible.items():
            counts = projection["pool_row_counts"]
            check(sum(v for k,v in counts.items() if k != "total") == counts["total"] and
                  sum(x["count"] for g in projection["pool_groups"] for x in g["born_by_round"]) == counts["selected"],
                  "pool interval denominator changed")
            window = projection["work_window"]
            expected_units = [str(uuid.UUID(bytes=hashlib.sha256(p.name.encode("ascii")+b"\0"+p.read_bytes()).digest()[:16]))
                              for p in sorted((root/"files").glob("unit-*.txt"))]
            check((window["process_id"], window["thread_id"]) == actors[mode] and window["ordered_unit_ids"] == expected_units,
                  "pool study selected a different worker or input sequence")
            groups = projection["pool_groups"]
            print(mode, "findings", sorted({g["finding"] for g in groups}), "later frees", sum(g["freed_later_in_trace"]["count"] for g in groups),
                  "without observed free", sum(g["no_observed_free"]["count"] for g in groups), flush=True)
            index = diagnosis_index(mode, groups)
            report, cmd, receipt = study(root, source, activities[mode], adapter, "diagnose-"+mode, group=index)
            check(receipt["schema"] == "kn.pool_lifetime_diagnosis_receipt.v1" and
                  json.loads(run([*cmd, "--check-report", receipt["report_sha256"]]))["verification"] == "matched",
                  "same ETL did not reproduce its diagnosis")
            diagnoses[mode] = report
            age_report, age_cmd, age_receipt = study(root, source, activities[mode], adapter, "age-"+mode, group=index, age=25)
            check(age_receipt["schema"] == "kn.pool_lifetime_age_receipt.v1" and
                  json.loads(run([*age_cmd, "--check-report", age_receipt["report_sha256"]]))["verification"] == "matched",
                  "same ETL did not reproduce the age comparison")
            ages[mode] = age_report
        outcomes = oracle_check(compiler, source, adapter, eligible, diagnoses, ages)
        check(outcomes["late"][0] > 0 and outcomes["retained"][1] > 0, "original steady cohorts did not exercise late and censored lifetimes")
        guide_check(root, source, activities["retained"], adapter, root/"retained.json", "measured")
        guide_age(root, source, activities["retained"], adapter, root/"retained.json", "measured")
        idx = diagnoses["retained"]["group_index"]
        limited, cmd, receipt = study(root, source, activities["retained"], adapter, "age-long", group=idx, age=2**31-1)
        comparison = limited["pool_age_comparison"]
        possible = comparison["steady"]["survivors_at_age"]
        check(limited["status"] == "partial" and comparison["reason"] == "age_followup_incomplete" and
              possible["lower"]["count"] == 0 and possible["upper"]["count"] == outcomes["retained"][1] and
              json.loads(run([*cmd, "--check-report", receipt["report_sha256"]], (1,)))["verification"] == "matched",
              "long-horizon comparison lost unresolved steady allocations")
        print("Age beyond observation retained", possible["upper"]["count"], "unresolved steady allocations.", flush=True)
        print("All per-round counts and bytes and all five free outcomes match a direct SDK table query for four workers.", flush=True)
        late = sum(g["freed_later_in_trace"]["bytes"] for g in eligible["late"]["pool_groups"])
        retained = sum(g["no_observed_free"]["bytes"] for g in eligible["retained"]["pool_groups"])
        check(late > 0 and retained > 0, "expected later observed frees and outstanding allocation bytes")
        print("Matched file inputs in four activities. Late frees and outstanding bytes both observed.", flush=True)
        short = study(root, source, activities["retained"], adapter, "short", followup=60000)[0]["pool_projection"]
        check(short["reason"] == "followup_too_short" and all(g["finding"] == "insufficient_coverage" for g in short["pool_groups"]),
              "short followup generated a finding")
        missing = study(root, source, uuid.uuid4(), adapter, "wrong-activity")[0]["pool_projection"]
        check(missing["reason"] == "activity_not_observed" and not missing["pool_groups"], "foreign activity matched")
        # On this x64 WPR trace, verify the first system Trace/Header before altering a private copy.
        damaged = bytearray(source.read_bytes())
        header = 104
        check(damaged[54:56] == b"\x04\0" and damaged[74:76] in (b"\x01\xc0", b"\x02\xc0") and damaged[78:80] == b"\0\0" and
              struct.unpack_from("<II", damaged, header+44) == (8, 0), "unexpected or already lossy original trace header")
        struct.pack_into("<I", damaged, header+48, 1)
        altered = root/"declared-loss.etl"
        altered.write_bytes(damaged)
        lost = study(root, altered, activities["retained"], adapter, "declared-loss")[0]["pool_projection"]
        check(lost is not None and lost["reason"] == "trace_loss" and lost["lost_events"] >= 1 and not lost["pool_groups"],
              "a source with declared event loss contributed a pool finding")
        for label, etl, activity, index, followup, reason in (
                ("lost", altered, activities["retained"], 0, 75, "trace_loss"),
                ("short", source, activities["retained"], 0, 60000, "followup_too_short"),
                ("unknown-group", source, activities["cache"], len(eligible["cache"]["pool_groups"]), 75, "group_not_observed"),
                ("wrong-actor", source, activities["mixed_actor"], 0, 75, "marker_actor_changed")):
            report = study(root, etl, activity, adapter, "diagnose-"+label, group=index, followup=followup)[0]
            check(report["status"] == "partial" and report["diagnosis"]["reason"] == reason and
                  not report["diagnosis"]["facts"] and not report["diagnosis"]["hypotheses"], "partial source supplied a claim")
            aged = study(root, etl, activity, adapter, "age-"+label, group=index, followup=followup, age=25)[0]
            comparison = aged["pool_age_comparison"]
            check(aged["status"] == "partial" and comparison["reason"] == reason and comparison["steady"] is None and
                  comparison["hypothesis"] is None and not comparison["by_birth_round"], "partial source supplied age data")

    # A pinned ordinary file is admissible to the wrapper but cannot yield a measured ETL.
    invalid = root/"invalid.etl"
    invalid.write_bytes(b"not an ETL")
    failed, command, receipt = study(root, invalid, activities["cache"], adapter, "invalid")
    check(failed["status"] == "reader_unavailable" and failed["pool_projection"] is None, "invalid ETL produced a measurement")
    check(json.loads(run([*command, "--check-report", receipt["report_sha256"]], (1,)))["verification"] == "matched",
          "failed reader receipt did not reproduce")
    if reference:
        reference_check(root, reference, invalid, activities["cache"], command, "invalid", failed)
        old_report = study(root, invalid, activities["cache"], reference[1], "unsupported-diagnosis", group=0)[0]
        check(old_report["status"] == "reader_unavailable" and old_report["reader"]["exit_code"] == 2 and
              not old_report["diagnosis"]["hypotheses"], "v1 adapter appeared to support diagnosis")
    if denied:
        guide_check(root, invalid, activities["cache"], adapter, root/"invalid.json", "reader_unavailable")
        guide_age(root, invalid, activities["cache"], adapter, root/"invalid.json", "reader_unavailable")
    invalid_detail, detail_cmd, detail_receipt = study(root, invalid, activities["cache"], adapter, "invalid-diagnosis", group=0)
    check(invalid_detail["diagnosis"]["reason"] == "reader_unavailable" and not invalid_detail["diagnosis"]["hypotheses"] and
          json.loads(run([*detail_cmd, "--check-report", detail_receipt["report_sha256"]], (1,)))["verification"] == "matched",
          "unavailable diagnosis changed on replay")
    check(json.loads(run([*detail_cmd, "--check-report", "0"*64], (1,)))["verification"] == "mismatch", "bad digest matched")
    aged, aged_cmd, receipt = study(root, invalid, activities["cache"], adapter, "invalid-age", group=0, age=25)
    check(aged["status"] == "reader_unavailable" and aged["pool_age_comparison"]["hypothesis"] is None and
          json.loads(run([*aged_cmd, "--check-report", receipt["report_sha256"]], (1,)))["verification"] == "matched",
          "failed age reader did not reproduce")
    check(json.loads(run([*detail_cmd, "--age-ms", "26", "--check-report", receipt["report_sha256"]], (1,)))["verification"]
          == "mismatch", "failed receipt not bound to the requested age")
    for cli, value in ((command, "25"), (detail_cmd, "0"), (detail_cmd, "-1"), (detail_cmd, "2147483648")):
        rejected = root/("rejected-age-"+value+".json")
        run([*cli, "--age-ms", value, "--output", rejected], (2,))
        check(not rejected.exists(), "invalid age request published output")
    for invalid_index in ("-1", "256"):
        rejected = root/("group-" + invalid_index + ".json")
        run([*command, "--diagnose-group", invalid_index, "--output", rejected], (2,))
        check(not rejected.exists(), "invalid index published a diagnosis")
    wrong = list(command)
    wrong[wrong.index("--sha256")+1] = "0"*64
    destination = root/"invalid-pin.json"
    run([*wrong, "--output", destination], (2,))
    check(not destination.exists(), "incorrect source pin published a report")


def main():
    if sys.argv[1:2] == ["--worker"]:
        worker(Path(sys.argv[2]), sys.argv[3], uuid.UUID(sys.argv[4]), sys.argv[5] == "live")
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--expect-denied", action="store_true")
    parser.add_argument("--keep", type=Path, help="retain private originals in a new directory")
    parser.add_argument("--v1-reference", nargs=2, type=Path, metavar=("TOOLS", "ZIP"), help="verify reports from the published v1 reader")
    args = parser.parse_args()
    adapter = args.adapter.resolve(strict=True)
    reference = [p.resolve(strict=True) for p in args.v1_reference] if args.v1_reference else None
    if args.keep:
        folder = args.keep.absolute()
        folder.mkdir()
        exercise(folder, adapter, args.expect_denied, reference)
    else:
        with tempfile.TemporaryDirectory() as temp:
            exercise(Path(temp), adapter, args.expect_denied, reference)


if __name__ == "__main__":
    if not outputs_safe(sys.argv[1:]):
        raise SystemExit(2)
    main()
