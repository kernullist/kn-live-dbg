"""Record an owned .NET Framework JIT workload or replay its private ETL against the original image-path hunt."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import ctypes
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from xml.etree.ElementTree import ParseError

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, check_running_image, clock_reader, file_hash, own_reader_lifetime
from hunt_clr_dispatch import worker_bounds
import hunt_clr_checkpoints as checkpoints
import hunt_clr_pairs as pairs
import hunt_clr_overhead as overhead
import hunt_clr_publication as publication
import hunt_clr_progress as progress
from hunt_clr_workload import adjudicate, reader_cost, settings, PRIVATE_FILE, RESULTS, STUDY
from hunt_workload_process import BURDEN, ProcessSamples
from owned_module_benchmark import check, decimal, encoded, fields, publish_new, sha, uint
from saved_etl_comparison import digest, local_path, outputs_safe, write_result

SOURCE = HERE / "HuntClrWorkload.cs"
WORKER, TRACE, HUNT, RECEIPT, MANIFEST = "KnArithmetic.exe", "source.etl", "hunt.json", "receipt.json", "study.json"
PLAN, ARM = "plan.json", "arm.json"
MEMBERS = (WORKER, SOURCE.name, TRACE, HUNT, RECEIPT, MANIFEST)


def safe_output(arguments):
    # External notice filenames depend on a freshly published checkpoint, even on malformed invocations.
    if any(arg.partition("=")[0] in ("--native-witness-dir", "--native-publication", "--reader-start") for arg in arguments):
        if any(stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s is not None):
            return False
    paths = [*arguments, str(SOURCE)]
    for i, arg in enumerate(arguments):
        if arg == "--directory" and i + 1 < len(arguments):
            directory = arguments[i + 1]
        elif arg.startswith("--directory="):
            directory = arg.partition("=")[2]
        else:
            continue
        paths.extend(str(Path(directory) / name) for name in MEMBERS)
        paths.append(str(Path(directory) / PLAN))
        paths.extend(str(Path(directory) / checkpoints.filename(n)) for n in range(4 * pairs.MAX_PAIRS + 1))
        for pair, role in pairs.order(pairs.MAX_PAIRS):
            paths.extend(str(Path(directory) / f"{pair:02}-{role}" / name)
                         for name in (ARM, TRACE, HUNT, RECEIPT, publication.DESCRIPTOR, progress.FILE))
    return outputs_safe(paths)


@contextmanager
def child(argv):
    proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    try:
        yield proc
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait(15)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            stream.close()


def prepare(directory, files, stack):
    own_reader_lifetime()
    directory.mkdir()
    stack.enter_context(files.hold(directory, directory=True))
    with files.hold(SOURCE) as source:
        text = source.read((1 << 20) + 1)
    check(0 < len(text) <= 1 << 20, "unexpected workload source size")
    compiled_source = directory / SOURCE.name
    source_pin = publish_new(compiled_source, lambda f: f.write(text))
    held_source = stack.enter_context(files.hold(compiled_source))
    check(file_hash(held_source) == source_pin, "workload source changed before compilation")
    worker = directory / WORKER
    csc = files.system_directory.parent / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    comp = subprocess.run([csc, "/nologo", "/platform:x64", "/optimize+", "/r:System.Core.dll", "/out:" + str(worker), compiled_source],
                          capture_output=True, timeout=45)
    check(comp.returncode == 0, "x64 .NET Framework workload compilation failed")
    binary = stack.enter_context(files.hold(worker))
    return worker, binary, source_pin


def run_arm(args, directory, exe, files, worker, binary, samples, session, role, *, on_ready=None, external=None, writer=None):
    paired = role is not None
    observe = role != "baseline"
    awake = clock_reader(ctypes.WinDLL("api-ms-win-core-realtime-l1-1-1"), "QueryUnbiasedInterruptTimePrecise", False)
    qpc, frequency = samples.qpc, samples.hz
    requests, stamps = [], []
    timed = paired and args.worker_timing
    compare = paired and args.compare_progress
    spans = []
    mode = "no-provider" if not paired and args.no_clr_events else "jit"
    if timed:
        mode = "jit-clock"
    with ThreadPoolExecutor(1) as io, child([worker, directory / TRACE, session, mode]) as work:
        def line(pipe, timeout=15):
            raw = io.submit(pipe.readline, 256).result(timeout)
            if (timed or compare or writer is not None) and pipe is work.stdout:
                check(raw.endswith(b"\r\n"), "truncated CLR worker line")
                return raw[:-2]
            return raw.strip()

        def calculate():
            i = len(requests) + 1
            a, lo = awake(), qpc()
            work.stdin.write(b"next\n")
            response = line(work.stdout)
            hi, b = qpc(), awake()
            expected = 7 * i * (i + 1) // 2 + 9 * i
            call = dict(serial=i, sum=expected, begin_100ns=str(a), end_100ns=str(b), begin_qpc=str(lo), end_qpc=str(hi))
            if timed:
                serial, total, received, ready = response.decode("ascii").split(" ")
                check((serial, total) == (str(i), str(expected)), "unexpected timed arithmetic result")
                stamp = dict(serial=i, worker_received_qpc=received, worker_ready_qpc=ready)
                worker_bounds(call, stamp)
                stamps.append(stamp)
            else:
                serial, total = map(int, response.split())
                check((serial, total) == (i, expected), "unexpected arithmetic result")
            if compare:
                started = qpc()
            if writer is not None:
                event = dict(clr_call=call, clr_worker_reply=response.decode("ascii"))
                progress.verify_reply(event, timed)
                writer.record(admission, **event)
            if compare:
                ended = qpc()
                spans.append([str(started), str(ended)])
            requests.append(call)

        hello = line(work.stdout)
        if timed:
            check(hello == f"ready {frequency}".encode("ascii"), "unexpected CLR worker clock")
        elif hello != b"ready":
            _, error = work.communicate(timeout=5)
            detail = error.strip().decode("ascii", errors="replace")[:80]
            raise ValueError("private CLR trace did not start (" + detail + ")")
        identity = files.process_identity(work.pid, process_handle=int(work._handle))
        check(identity and identity["process_created"] != "0", "cannot read workload process creation time")
        check_running_image(files, work, binary)
        if on_ready is not None:
            admission = on_ready(dict(run=session, pid=identity["pid"], created=identity["process_created"]))
        calculate()

        def pace():
            def wait_until(offset):
                while True:
                    remaining = epoch + offset - qpc()
                    if remaining <= 0:
                        break
                    time.sleep(remaining / frequency)

            slots = pairs.deadlines(args.rounds, args.pause_ms, args.per_gap, frequency)
            epoch = qpc()
            for due, _ in slots:
                wait_until(due)
                calculate()
            wait_until(slots[-1][1])
            return str(epoch)

        epoch_qpc = None
        if not observe:
            epoch_qpc = pace()
        else:
            command = [args.exe, "--hunt-process-burden", str(args.rounds), str(args.pause_ms), str(work.pid),
                       identity["process_created"], "--latency", "--qpc-windows", "--notify-round", "--output", directory / HUNT]
            if external is not None:
                command.extend(["--witness-publication", admission, external])
            before, launched = awake(), qpc()
            with child(command) as reader:
                check_running_image(files, reader, exe)
                live = files.process_identity(reader.pid, process_handle=int(reader._handle))
                check(live and live["process_created"] != "0", "cannot read CLR reader creation time")
                if external is not None:
                    start = publication.record_start(external, admission, live, before, launched)
                for n in range(1, args.rounds + 1):
                    check(line(reader.stderr, 20 + args.pause_ms/1000) == f"hunt-burden-round {n}".encode(), "missing native round notice")
                    if paired:
                        if n == 1:
                            epoch_qpc = pace()
                    elif n != args.rounds:
                        started = time.monotonic()
                        for slot in range(args.per_gap):
                            delay = started + slot * args.pause_ms / (1000 * args.per_gap) - time.monotonic()
                            if delay > 0:
                                time.sleep(delay)
                            calculate()
                if writer is None and not compare:
                    result, errors = reader.communicate(timeout=20)
                else:
                    # After all notices the pinned producer emits only a fixed-size receipt on stdout.
                    reader.wait(timeout=20)
                waited, after = qpc(), awake()
                terminal = dict(launch=[live["pid"], live["process_created"]], process=samples.terminal(files, reader),
                                qpc=[str(launched), str(waited)], exit_code=reader.returncode)
                if compare:
                    started = qpc()
                if writer is not None:
                    writer.record(admission, clr_reader=terminal, reader_bounds=[str(before), str(after)])
                if compare:
                    ended = qpc()
                    spans.append([str(started), str(ended)])
                if compare or writer is not None:
                    result, errors = reader.communicate(timeout=20)
                check(reader.returncode in (0, 1) and result and not errors, "native hunt failed")
        calculate()
        work.stdin.write(b"stop\n")
        stopped = line(work.stdout).split()
        tail, errors = work.communicate(timeout=15)
        check(work.returncode == 0 and stopped[:1] == [b"stopped"] and len(stopped) == 4 and not tail and not errors,
              "private worker did not close its trace")
        if compare:
            closed = qpc()
    with files.hold(directory / TRACE) as trace:
        row = dict(run=session, pid=identity["pid"], created=identity["process_created"], etl_sha256=file_hash(trace),
                   requests=requests, stop_loss=list(map(int, stopped[1:])))
    if paired:
        row["clr_epoch_qpc"] = epoch_qpc
        if compare:
            pin = writer.prefix.hexdigest() if writer is not None else None
            row["clr_recording_windows"] = dict(clr_progress_sha256=pin, spans=spans, closed_qpc=str(closed))
        if timed:
            row["clr_worker_clock"] = dict(qpc_frequency=str(frequency), samples=stamps)
    if observe:
        if external is not None:
            publication.confirm(files, directory, external, admission, start, live, result)
        receipt_pin = publish_new(directory / RECEIPT, lambda f: f.write(result))
        receipt = BURDEN["decode"](result)
        with files.hold(directory / HUNT) as hunt:
            hunt_pin = file_hash(hunt)
        check(hunt_pin == receipt["source_sha256"], "native hunt digest mismatch")
        row.update(hunt_sha256=hunt_pin, receipt_sha256=receipt_pin, reader_bounds=[str(before), str(after)], clr_reader=terminal)
        reader_cost(dict(row, qpc_frequency=str(frequency)), receipt, ())
    return row


def capture(args, directory, exe, files, stack):
    total = settings(args.rounds, args.pause_ms, args.per_gap)
    schedule = pairs.order(args.pairs) if args.command == "capture-pairs" else None
    journal = external = receipts = None
    if schedule is not None and args.compare_progress:
        check(args.progress_log is not None, "--compare-progress requires --progress-log")
        overhead.logged_pairs(args.pairs)
    if schedule is not None and args.native_witness_dir is not None:
        external = publication.prepare(args.native_witness_dir, args.checkpoint_log, directory, files, stack)
    if schedule is not None and args.progress_log is not None:
        check(args.checkpoint_log is not None, "--progress-log requires --checkpoint-log")
        path = local_path(args.progress_log)
        check(path != local_path(args.checkpoint_log) and not os.path.lexists(path) and not path.is_relative_to(directory)
              and (external is None or not path.is_relative_to(external)), "choose a separate new external CLR progress log")
        files.parents(stack, path.parent, set())
    if schedule is not None and args.checkpoint_log is not None:
        journal = checkpoints.open_log(args.checkpoint_log, directory, files, stack)
        if args.progress_log is not None:
            receipts = checkpoints.open_log(args.progress_log, directory, files, stack)
    worker, binary, source_pin = prepare(directory, files, stack)
    samples = ProcessSamples()
    common = dict(qpc_frequency=str(samples.hz), reader_sha256=file_hash(exe), worker_sha256=file_hash(binary),
                  workload_source_sha256=source_pin, rounds=args.rounds, pause_ms=args.pause_ms, per_gap=args.per_gap)
    if schedule is None:
        row = run_arm(args, directory, exe, files, worker, binary, samples, uuid.uuid4().hex, None)
        cfg = dict(common, schema=STUDY, provider_requested=not args.no_clr_events, **row)
    else:
        version = pairs.TIMED if args.worker_timing else pairs.LEGACY
        plan = dict(common, schema=version.plan, pairs=args.pairs, clr_pair_runs=[uuid.uuid4().hex for _ in schedule])
        if receipts is not None:
            profile = dict(worker_timing=args.worker_timing, native_witness=external is not None)
            if args.compare_progress:
                profile["logged_pairs"] = overhead.logged_pairs(args.pairs)
            plan.update(schema=overhead.PLAN if args.compare_progress else pairs.PROGRESS_PLAN, clr_progress_recording=profile)
        pairs.validate_plan(plan)
        pin = publish_new(directory / PLAN, lambda f: f.write(encoded(plan)))
        pins = []

        def record(worker=None):
            if journal is not None:
                return checkpoints.save(journal, directory, pin, pins, worker)

        record()
        for (pair, role), session in zip(schedule, plan["clr_pair_runs"]):
            folder = directory / f"{pair:02}-{role}"
            folder.mkdir()
            with files.hold(folder, directory=True):
                with ExitStack() as streams:
                    writer = None
                    if pairs.records_progress(plan, pair):
                        writer = progress.Writer(streams.enter_context((folder / progress.FILE).open("xb")), receipts)
                    row = run_arm(args, folder, exe, files, worker, binary, samples, session, role,
                                  on_ready=record if journal is not None else None, external=external, writer=writer)
                if writer is not None:
                    writer.verify(files, folder)
                row.update(schema=version.arm, plan_sha256=pin, pair=pair, arm=role)
                pins.append(publish_new(folder / ARM, lambda f: f.write(encoded(row))))
                record()
        cfg = dict(schema=version.study, plan_sha256=pin, arms=pins)
        total *= len(schedule)
    pin = publish_new(directory / MANIFEST, lambda f: f.write(encoded(cfg)))
    ticket = dict(study_sha256=pin, registered_requests=total)
    if schedule is not None:
        if receipts is not None:
            ticket["clr_progress_recording"] = plan["clr_progress_recording"]
        ticket.update(schema=version.capture, registered_pairs=args.pairs,
                      registered_clr_comparisons=args.pairs * (args.rounds - 1) * args.per_gap)
    return ticket, 0


def read_json(files, stack, directory, name, expected, maximum):
    opened = stack.enter_context(files.hold(directory / name))
    raw = opened.read(maximum + 1)
    check(0 < len(raw) <= maximum and sha(raw) == digest(expected), "invalid size or digest for " + name)
    return BURDEN["decode"](raw)


def verify_images(cfg, directory, exe, files):
    check(file_hash(exe) == digest(cfg["reader_sha256"]), "reader or study identity mismatch")
    for name, key in ((WORKER, "worker_sha256"), (SOURCE.name, "workload_source_sha256")):
        with files.hold(directory / name) as original:
            check(0 < os.fstat(original.fileno()).st_size <= 1 << 20 and file_hash(original) == digest(cfg[key]),
                  "workload source or binary digest mismatch")


@contextmanager
def trace_inputs(args, files, stack, directory, cfg):
    trace = directory / TRACE
    opened = stack.enter_context(files.hold(trace))
    check(0 < os.fstat(opened.fileno()).st_size <= 8 << 20 and file_hash(opened) == digest(cfg["etl_sha256"]),
          "private ETL size or digest mismatch")
    native = subprocess.run([args.exe, "--etl-profile", trace, "--sha256", cfg["etl_sha256"], "--clr-evidence", "--limit", "1"],
                            capture_output=True, timeout=45)
    check(native.returncode in (0, 1) and native.stdout, "native CLR reader failed")
    profile = BURDEN["decode"](native.stdout)
    check(profile["source_sha256"] == cfg["etl_sha256"] and 0 < profile["records_seen"] <= 65536 and
          profile["log_header"]["log_mode"] == PRIVATE_FILE, "unexpected private ETL mode or size")
    with tempfile.TemporaryDirectory() as scratch:
        xml = Path(scratch) / "events.xml"
        decoded = subprocess.run([files.tracerpt, trace, "-o", xml, "-of", "XML", "-rts", "-y"],
                                 cwd=scratch, capture_output=True, timeout=45)
        check(decoded.returncode == 0 and 0 < xml.stat().st_size <= 96 << 20, "Windows ETL decoding failed or exceeded the limit")
        yield profile, xml


def replay(args, directory, exe, files, stack):
    cfg = read_json(files, stack, directory, MANIFEST, args.sha256, 128 << 10)
    check(cfg["schema"] in RESULTS, "reader or study identity mismatch")
    verify_images(cfg, directory, exe, files)
    source = read_json(files, stack, directory, HUNT, cfg["hunt_sha256"], 8 << 20)
    receipt = read_json(files, stack, directory, RECEIPT, cfg["receipt_sha256"], 16384)
    with trace_inputs(args, files, stack, directory, cfg) as (profile, xml):
        report = adjudicate(cfg, source, receipt, BURDEN, profile, xml)
    report["study_sha256"] = args.sha256
    return report, int(not report["complete"])


def replay_pairs(args, directory, exe, files, stack):
    index = args.checkpoint
    native = args.native_publication
    if args.progress is not None:
        check(index is not None and index % 2, "CLR progress requires a worker-ready checkpoint")
    check(args.reader_start is None or native is not None, "--reader-start requires --native-publication")
    if native is not None:
        digest(native)
        check(index is not None and index % 2, "native CLR publication requires an open observation")
    name = MANIFEST if index is None else checkpoints.filename(uint(index, 4 * pairs.MAX_PAIRS))
    study = read_json(files, stack, directory, name, args.sha256, 16384)
    pin = digest(study["plan_sha256"])
    plan = read_json(files, stack, directory, PLAN, pin, 16384)
    schedule = pairs.validate_plan(plan)
    if native is not None and "clr_progress_recording" in plan:
        check(plan["clr_progress_recording"]["native_witness"], "native CLR witness was not registered")
    if index is None:
        fields(study, "schema plan_sha256 arms", "CLR pair study")
        check(study["schema"] == pairs.schemas(plan).study, "unknown or mixed paired study")
        sealed = len(schedule)
        check(type(study["arms"]) is list and len(study["arms"]) == sealed, "incomplete CLR pair list")
    else:
        sealed = checkpoints.validate(study, index, plan)
        if args.progress is not None:
            check(pairs.records_progress(plan, schedule[sealed][0]), "CLR progress was not registered for this pair")
        if native is not None:
            check(schedule[sealed][1] == "observe", "native CLR publication requires an open observation")
    verify_images(plan, directory, exe, files)
    arms, seen, prior, prior_awake, boot = [], set(), 0, 0, None

    def distinct(value):
        check(value not in seen, "reused CLR run evidence")
        seen.add(value)

    if index is not None and study["clr_ready_worker"] is not None:
        ready = study["clr_ready_worker"]
        distinct((ready["pid"], ready["created"]))
    for i, (pair, role) in enumerate(schedule[:sealed]):
        path = directory / f"{pair:02}-{role}"
        with ExitStack() as held:
            held.enter_context(files.hold(path, directory=True))
            row = read_json(files, held, path, ARM, study["arms"][i], 128 << 10)
            cfg = pairs.bind(plan, pin, i, row, pair, role)
            distinct((cfg["pid"], cfg["created"]))
            distinct(cfg["etl_sha256"])
            source = receipt = None
            if role == "observe":
                source = read_json(files, held, path, HUNT, cfg["hunt_sha256"], 8 << 20)
                receipt = read_json(files, held, path, RECEIPT, cfg["receipt_sha256"], 16384)
                distinct(cfg["hunt_sha256"])
            else:
                for name in (HUNT, RECEIPT, publication.DESCRIPTOR):
                    try:
                        os.lstat(path / name)
                    except FileNotFoundError:
                        continue
                    raise ValueError("reader artifact in CLR baseline")
            with trace_inputs(args, files, held, path, cfg) as (profile, xml):
                this_boot, result = pairs.evaluate_arm(cfg, row, profile, xml, source, receipt,
                                                        dispatch=args.dispatch_timing)
            if role == "observe":
                distinct(tuple(cfg["clr_reader"]["launch"]))
            calls = cfg["requests"]
            check((boot is None or this_boot == boot) and prior < decimal(calls[0]["begin_qpc"]) and
                  prior_awake < decimal(calls[0]["begin_100ns"]), "inconsistent CLR boot or execution order")
            boot, prior, prior_awake = this_boot, decimal(calls[-1]["end_qpc"]), decimal(calls[-1]["end_100ns"])
            if plan["schema"] == overhead.PLAN:
                result["clr_recording_cost"] = overhead.verify_arm(files, path, plan, row, study["arms"][:i])
                prior = decimal(row["clr_recording_windows"]["closed_qpc"])
            arms.append(result)
    report = pairs.summarize(plan, arms, args.sha256, pin, dispatch=args.dispatch_timing, checkpoint=index)
    if args.progress is not None or native is not None:
        pair, role = schedule[sealed]
        folder = directory / f"{pair:02}-{role}"
        active = evidence = None
        if args.progress is not None:
            active = progress.recover(files, folder, plan, ready, args.sha256, args.progress, role == "observe",
                                      pairs.schemas(plan) == pairs.TIMED, prior, prior_awake)
            if native is None and active["clr_reader_exit"] is not None:
                distinct(tuple(active["clr_reader_exit"]["launch"]))
        if native is not None:
            evidence = publication.recover(files, folder, plan, ready, args.sha256, native, args.reader_start,
                                           boot, prior, prior_awake, distinct, active)
        if active is not None:
            return dict(schema=progress.REPORT, complete=False, clr_checkpoint_replay=report,
                        clr_arm_progress=active, clr_native_publication=evidence), 1
        return dict(schema=publication.REPORT, complete=False, clr_checkpoint_replay=report, clr_native_publication=evidence), 1
    return report, int(not report["complete"])


class Once(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        if getattr(namespace, self.dest) is not None:
            parser.error("repeated " + option_string)
        setattr(namespace, self.dest, values)


def main():
    if not safe_output(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    actions = {"capture": capture, "replay": replay, "capture-pairs": capture, "replay-pairs": replay_pairs}
    for name in actions:
        p = commands.add_parser(name, allow_abbrev=False)
        p.add_argument("--exe", required=True, help="local x64 KnLiveDbg executable")
        p.add_argument("--directory", required=True, help="private study directory, new for capture")
        if name.startswith("capture"):
            p.add_argument("--rounds", type=int, default=3)
            p.add_argument("--pause-ms", type=int, default=1500)
            p.add_argument("--per-gap", type=int, default=4, help="arithmetic requests per interval between hunt rounds")
            if name == "capture-pairs":
                p.add_argument("--pairs", type=int, default=2, help="even number of baseline and reader pairs (2 to 8)")
                p.add_argument("--compare-progress", action="store_true",
                               help="compare recording off/on/on/off over 4 or 8 pairs with both external logs")
                p.add_argument("--progress-log", action=Once,
                               help="new external digest log for replies and reader exits, requires --checkpoint-log")
                p.add_argument("--native-witness-dir", action=Once,
                               help="separate empty local directory for CLR reader starts and native publication notices")
                p.add_argument("--checkpoint-log", action=Once, help="new external JSONL log for durable paired checkpoint digests")
                p.add_argument("--worker-timing", action="store_true",
                               help="record worker receipt and result-ready QPC ticks for every request in both arms")
            else:
                p.add_argument("--no-clr-events", action="store_true", help="negative control with the CLR provider left disabled")
        else:
            p.add_argument("--sha256", action=Once, required=True, help="separately retained study or selected checkpoint digest")
            if name == "replay-pairs":
                p.add_argument("--progress", nargs=2, action=Once, metavar=("COUNT", "SHA256"),
                               help="recover the selected response and exit prefix for a worker-ready checkpoint")
                p.add_argument("--native-publication", action=Once, metavar="SHA256",
                               help="independent native notice digest for the open observation")
                p.add_argument("--reader-start", nargs=2, action=Once, metavar=("FILE", "SHA256"),
                               help="also verify the externally retained CLR reader start and launch clocks")
                p.add_argument("--checkpoint", action=Once, type=decimal, help="replay only the numbered checkpoint using its receipt digest")
                p.add_argument("--dispatch-timing", action="store_true",
                               help="include overlapping request waits and activity at missed cutoffs")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows is required to read this private ETL")
        args.exe, directory = local_path(args.exe), local_path(args.directory)
        files = WindowsFiles()
        with ExitStack() as stack:
            held = set()
            files.parents(stack, args.exe.parent, held)
            files.parents(stack, directory.parent if args.command.startswith("capture") else directory, held)
            exe = stack.enter_context(files.hold(args.exe))
            result, status = actions[args.command](args, directory, exe, files, stack)
            return write_result(encoded(result)) or status
    except (OSError, ValueError, KeyError, TypeError, AttributeError, TimeoutError, subprocess.TimeoutExpired, ParseError,
            RecursionError, OverflowError) as error:
        if safe_output(sys.argv[1:]):
            print("CLR workload study failed: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
