"""Compare the cost of collecting a Windows scheduler trace during two controlled pipe READs."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import platform
import runpy
import subprocess
import sys
import tempfile
import uuid

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pipe_read_control as pipe
import pipe_scheduler_clock as clock
import pipe_scheduler_cost as cost
from claim_cost_capture import environment, measure
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from mutex_wait_capture import Windows
from mutex_wait_evidence import decode
from owned_module_benchmark import check, encoded, fields, publish_new, sha
from saved_etl_comparison import digest, local_path, write_result

COLLECT = runpy.run_path(str(HERE / "capture-pipe-read-scheduler.py"))
MEASURE = runpy.run_path(str(HERE / "measure-scheduler-waits.py"))
PYTHON = Path(sys._base_executable).resolve(strict=True)
PLAN = "plan.knioschedule"
STUDY = "study.knioschedule"
RECORD = "reads.knpipecontrol"
SESSION = "session.knioschedule"
SOURCES = (
    "measure-pipe-scheduler-cost", "pipe_scheduler_cost", "claim_cost_capture", "claim_costs", "mutex_wait_capture",
    "capture-pipe-read-scheduler", "mutex_scheduler_session", "pipe_scheduler_clock", "run-pipe-read-control",
    "pipe_read_control", "run-pending-io-trace-e2e", "run-pending-io-race-e2e", "run-pending-io-e2e",
    "run-managed-callback-e2e", "replay-pending-io-trace", "io_wait_sampler", "io_port_waits", "io_wait_study",
    "etl_reader_process", "mutex_wait_evidence", "owned_module_benchmark", "saved_etl_comparison",
    "measure-scheduler-waits", "scheduler_pending_reads", "mutex_scheduler_evidence", "scheduler_phases",
)


def fingerprint(files, stack):
    files.parents(stack, HERE, set())
    files.parents(stack, PYTHON.parent, set())
    interpreter = file_hash(stack.enter_context(files.hold(PYTHON)))
    hashes = {name: file_hash(stack.enter_context(files.hold(HERE / (name + ".py")))) for name in SOURCES}
    return dict(python_sha256=interpreter, sources_sha256=sha(encoded(hashes)))


def plain(folder):
    read = runpy.run_path(str(HERE / "run-pipe-read-control.py"))
    folder.mkdir()
    raw = read["capture"]()
    pin = publish_new(folder / RECORD, lambda out: out.write(raw))
    pipe.replay(raw, pin)
    return dict(trace_pipe_sha256=pin, session_sha256=None, etl_sha256=None)


def worker():
    # One new process and job per arm. Import and plan checks precede both measured intervals.
    folder, index = local_path(sys.argv[2]), int(sys.argv[3])
    plan = decode(sys.stdin.buffer.read(4097))
    _, _, traced = list(cost.schedule(plan))[index]
    windows = Windows()
    with ExitStack() as stack:
        files = WindowsFiles()
        files.parents(stack, folder.parent, set())
        check(environment(plan["trace_pipe_study_id"]) == plan["environment"]
              and int(windows.tick(hz=True)) == plan["trace_control_hz"]
              and all(plan[k] == v for k, v in fingerprint(files, stack).items()), "worker environment changed")
        # The first platform.machine() call in ReadWorkers can start a
        # Windows version helper. Resolve it before creating the measured job.
        check(platform.machine().lower() in ("amd64", "x86_64"), "x64 Windows required")
        job, limits = own_reader_lifetime()
        accounting = {}
        with measure(job, limits, accounting):
            start = windows.tick()
            if traced:
                receipt, status = COLLECT["acquire"](folder)
                check(status == 0, "incomplete scheduler acquisition")
            else:
                receipt = plain(folder)
            end = windows.tick()
    result = dict(index=index, traced=traced, trace_pipe_plan_sha256=sha(encoded(plan)),
                  trace_pipe_cost_qpc=[start, end], trace_pipe_job=accounting,
                  trace_pipe_sha256=receipt["trace_pipe_sha256"], trace_pipe_clock_sha256=receipt["session_sha256"],
                  etl_sha256=receipt["etl_sha256"])
    return write_result(encoded(result))


def attempt(windows, files, folder, index, plan):
    args = [PYTHON, "-I", "-B", "-c", "import runpy,sys;sys.exit(runpy.run_path(sys.argv[1])['worker']())",
            HERE / "measure-pipe-scheduler-cost.py", folder / str(index), str(index)]
    start = windows.tick()
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            output, errors = child.communicate(encoded(plan), timeout=120)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            output, errors = b"", b"timeout"
        process = files.final_process_times(child)
    stop = windows.tick()
    result = None
    if child.returncode == 0 and not errors and not process["win32"] and 0 < len(output) <= 4096:
        result = decode(output)
    return dict(begin_qpc=start, end_qpc=stop, controller=[child.pid, process["created_100ns"]], result=result)


def capture(files, stack, folder, count, control, reader_pin):
    windows = Windows()
    run = uuid.uuid4().hex
    plan = dict(schema=cost.PREFIX + "_plan.v1", trace_pipe_study_id=run, pairs=count, control=control,
                environment=environment(run), trace_control_hz=int(windows.tick(hz=True)),
                **fingerprint(files, stack), reader_sha256=reader_pin)
    order = list(cost.schedule(plan))
    folder.mkdir()
    files.parents(stack, folder, set())
    plan_pin = publish_new(folder / PLAN, lambda out: out.write(encoded(plan)))
    entries = [None] * len(order)
    try:
        for index in range(len(order)):
            entries[index] = attempt(windows, files, folder, index, plan)
            if entries[index]["result"] is None:
                break
    finally:
        study = dict(schema=cost.PREFIX + "_study.v1", trace_pipe_plan_sha256=plan_pin, trace_pipe_trials=entries)
        pin = publish_new(folder / STUDY, lambda out: out.write(encoded(study)))
    return pin


def load_file(files, path, pin, limit):
    with files.hold(path) as stream:
        raw = stream.read(limit + 1)
    check(0 < len(raw) <= limit and sha(raw) == digest(pin), "missing or changed acquisition record")
    return raw


def source(files, root, reader, reader_pin, index, record):
    folder = root / str(index)
    with ExitStack() as stack:
        files.parents(stack, folder, set())
        pin = record["trace_pipe_sha256"]
        raw = load_file(files, folder / RECORD, pin, pipe.LIMIT)
        control = pipe.load(raw, pin)
        check(control["launch"]["schema"] == "kn.pipe_read_control.v1", "unexpected observer in pipe cost study")
        if not record["traced"]:
            return control, None, None, 0
        session_pin, etl_pin = record["trace_pipe_clock_sha256"], record["etl_sha256"]
        raw = load_file(files, folder / SESSION, session_pin, clock.LIMIT)
        note, _ = clock.load(raw, session_pin, control, etl_pin)
        etl = folder / note["etl_file"]
        with files.hold(etl) as stream, tempfile.TemporaryDirectory() as tmp:
            size = os.fstat(stream.fileno()).st_size
            report = Path(tmp) / "comparison.json"
            args = [PYTHON, "-I", "-B", HERE / "measure-scheduler-waits.py", "--exe", reader,
                    "--exe-sha256", reader_pin, "--etl", etl, "--etl-sha256", etl_pin,
                    "--pipe-reads", folder / RECORD, pin, "--pipe-clock", folder / SESSION, session_pin,
                    "--output", report]
            p = subprocess.run(args, capture_output=True, timeout=300)
            check(p.returncode in (0, 1) and not p.stderr, "scheduler replay failed")
            receipt = decode(p.stdout)
            with files.hold(report) as out:
                check(receipt["schema"] == "kn.scheduler_wait_receipt.v26"
                      and type(receipt["trace_pipe_clock_matched"]) is bool
                      and receipt["report_sha256"] == file_hash(out), "different scheduler replay")
        return control, note, receipt, size


def replay(files, folder, study_pin, reader, reader_pin):
    study = decode(load_file(files, folder / STUDY, study_pin, 128 << 10))
    fields(study, "schema trace_pipe_plan_sha256 trace_pipe_trials", "pipe study")
    check(study["schema"] == cost.PREFIX + "_study.v1", "expected pipe study")
    plan_pin = study["trace_pipe_plan_sha256"]
    plan = decode(load_file(files, folder / PLAN, plan_pin, 4096))
    check(sha(encoded(plan)) == plan_pin and plan["reader_sha256"] == reader_pin, "different plan or reader")
    report = cost.evaluate(plan, study["trace_pipe_trials"],
                           lambda i, entry: source(files, folder, reader, reader_pin, i, entry))
    report["trace_pipe_study_sha256"] = study_pin
    return report


def main():
    if not COLLECT["safe"]():
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    once = MEASURE["Once"]
    mode.add_argument("--capture", action=once, metavar="NEW_DIRECTORY")
    mode.add_argument("--replay", action=once, nargs=2, metavar=("DIRECTORY", "STUDY_SHA256"))
    parser.add_argument("--pairs", action=once, type=int, choices=cost.COUNTS, help="capture only, default 4")
    parser.add_argument("--control", action="count", help="capture both arms with the logger off")
    parser.add_argument("--exe", action=once, help="local x64 KnLiveDbg reader for off/on comparisons")
    parser.add_argument("--exe-sha256", action=once)
    parser.add_argument("--details", action="store_true", help="include original references and per-pair metrics")
    parser.add_argument("--check-report", action=once, metavar="SHA256", help="compare on replay")
    args = parser.parse_args()
    acquiring = args.capture is not None
    check(acquiring or (args.pairs is None and not args.control), "capture options on replay")
    check(not acquiring or args.check_report is None, "can only check an existing report")
    check(args.control in (None, 1) and (args.exe is None) == (args.exe_sha256 is None), "invalid reader options")
    check(not acquiring or bool(args.control) == (args.exe is None), "select a reader or the control")
    expected = digest(args.check_report.lower()) if args.check_report is not None else None
    folder = local_path(args.capture if acquiring else args.replay[0])
    files = WindowsFiles()
    with ExitStack() as stack:
        files.parents(stack, folder.parent if acquiring else folder, set())
        reader = reader_pin = None
        if args.exe is not None:
            reader, reader_pin = local_path(args.exe), digest(args.exe_sha256.lower())
            files.parents(stack, reader.parent, set())
            image = stack.enter_context(files.hold(reader))
            check(file_hash(image) == reader_pin, "reader digest mismatch")
        own_reader_lifetime()
        if acquiring:
            pin = capture(files, stack, folder, args.pairs or 4, bool(args.control), reader_pin)
        else:
            pin = digest(args.replay[1].lower())
        result = replay(files, folder, pin, reader, reader_pin)
        receipt = dict(schema=cost.PREFIX + "_receipt.v1", status=result["status"], control=result["plan"]["control"],
                       trace_pipe_study_sha256=pin, trace_pipe_cost_sha256=sha(encoded(result)),
                       trace_control_hz=result["plan"]["trace_control_hz"], overall=result["overall"])
        if args.details:
            receipt["report"] = result
        if expected is not None:
            receipt["matched"] = expected == receipt["trace_pipe_cost_sha256"]
        return write_result(encoded(receipt)) or int(result["status"] != "evaluated" or not receipt.get("matched", True))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, AssertionError, subprocess.TimeoutExpired,
            RecursionError) as error:
        if COLLECT["safe"]():
            print("pipe cost measurement failed:", type(error).__name__, file=sys.stderr)
        raise SystemExit(2)
