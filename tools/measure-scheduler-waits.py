"""Measure when two selected Windows threads were both Waiting in an original scheduler ETL."""

import argparse
from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles, file_hash, reader_receipt, run_reader
import mutex_scheduler_evidence as scheduler
import mutex_wait_evidence as mutex
from owned_module_benchmark import check, decimal, encoded, publish_new, sha, uint
from saved_etl_comparison import MAX_ETL, MIB, digest, local_path, original, outputs_safe, write_result


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        check(getattr(namespace, self.dest, None) is None, "repeated measurement option")
        setattr(namespace, self.dest, value)


def lease(stack, files, path, pin, parents, limit=None):
    path = local_path(path)
    files.parents(stack, path.parent, parents)
    stream = stack.enter_context(files.hold(path))
    size = os.fstat(stream.fileno()).st_size
    check(outputs_safe(sys.argv[1:], stream) and (limit is None or 0 < size <= limit), "input size or output alias")
    check(file_hash(stream) == digest(pin.lower()), "input SHA-256 mismatch")
    stream.seek(0)
    return path, stream, size


def measure_thread(program, pinned, etl, pin, size, root, files, directory, page_size, max_pages, *,
                   dispatch=False, phases=False, lifetimes_only=False, disk_source=None, delay_rows=None):
    spans, queries, omitted = [], [], Counter()
    view = dict(pid=root[0], tid=root[1], lifetimes=None, spans=spans, pages=queries, gaps=[], qpc_hz=None, log_mode=None)
    if phases:
        view["episodes"] = []
    after = 0
    baseline = None
    for _ in range(max_pages):
        args = [
            "--etl-switches",
            str(etl),
            "--sha256",
            pin,
            "--thread-id",
            str(root[1]),
            "--wait-process",
            str(root[0]),
            "--after",
            str(after),
            "--limit",
            str(page_size),
        ]
        attempt = run_reader(program, args, directory, 30000, 2 * MIB, files, pinned)
        receipt = reader_receipt(attempt)
        queries.append(dict(after=after, limit=page_size, reader=receipt))
        data, intact = original(attempt["stdout"], 2 * MIB)
        if (
            receipt["state"] != "exited"
            or receipt["exit_code"] not in (0, 1)
            or not intact
            or not data
            or receipt["stderr_bytes"]
            or receipt["image_binding"] != dict(status="matched", win32_status=0)
        ):
            view["gaps"].append("scheduler_reader_unavailable")
            break
        page = mutex.decode(data)
        if page.get("schema") != "kn.etl_switches.v7" or page.get("status") not in ("read", "partial"):
            view["gaps"].append("scheduler_page_unavailable")
            break
        check(
            page["source_sha256"] == pin
            and page["source_bytes"] == size
            and uint(page["after"]) == after
            and receipt["exit_code"] == int(page["status"] == "partial"),
            "ETL page identity mismatch",
        )
        header = {
            k: page[k]
            for k in (
                "clock",
                "log_header",
                "wait_lifetimes",
                "interval_source",
                "records_seen",
                "decoded_switches",
                "buffers_processed",
                "unsupported_switch_records",
                "loss_marker_records",
            )
        }
        if baseline is None:
            baseline = header
            view.update(
                lifetimes=header["wait_lifetimes"],
                qpc_hz=header["interval_source"]["ticks_per_second"],
                log_mode=header["log_header"]["log_mode"],
            )
        check(header == baseline, "ETL changed between scheduler pages")
        if delay_rows is not None:
            counts = dict(switch_rows=uint(header["decoded_switches"]),
                          boundary_rows=uint(header["interval_source"]["thread_boundaries"]))
            check(all(delay_rows.setdefault(k, v) == v for k, v in counts.items()), "scheduler coverage changed")
        if disk_source is not None:
            for k in ("source_sha256", "source_bytes", "clock", "log_header", "records_seen", "buffers_processed",
                      "buffer_comparison", "loss_marker_records"):
                check(disk_source.setdefault(k, page[k]) == page[k], "scheduler sources differ for I/O comparison")
        rows = page["switches"]
        matches = uint(header["interval_source"]["matched_switches"])
        check(
            len(rows) == min(page_size, matches - after)
            and all(row["match_ordinal"] == n for n, row in enumerate(rows, after + 1)),
            "incomplete scheduler page",
        )
        gaps = scheduler.scheduler_spans(page, root, spans, omitted, dispatch=dispatch, episodes=view.get("episodes"))
        if gaps:
            view["gaps"].extend(gaps)
            break
        after += len(rows)
        if after == matches:
            check(page["next_after"] is None, "unexpected continuation")
            break
        check(rows and page["next_after"] == after < matches, "invalid scheduler cursor")
        if lifetimes_only:
            # wait_lifetimes covers the entire ETL on every page. Never use this switch prefix as a schedule.
            break
    else:
        view["gaps"].append("scheduler_page_budget")
    check(
        all(mutex.tick(a["qpc"][1]) < mutex.tick(b["qpc"][0]) for a, b in zip(spans, spans[1:])),
        "selected thread has overlapping scheduler intervals",
    )
    view["unqualified_switch_ins"] = dict(omitted)
    return view


def safe_outputs():
    args = sys.argv[1:]
    # Include the implicit siblings before argparse, help or any failing pin can emit diagnostics.
    if "--pending-reads" in args or "--read-run" in args:
        from scheduler_pending_reads import BATCHES
        extra = []
        for flag, value in zip(args, args[1:]):
            if flag in ("--pending-reads", "--read-run"):
                try:
                    folder = local_path(value).parent
                except (OSError, ValueError):
                    return False
                if flag == "--read-run":
                    extra.extend((str(folder / "launch.knioschedule"), str(folder / "scheduler" / "session.knioschedule")))
                for names in BATCHES:
                    extra.extend(str(folder / (name + ".kniotrace")) for name in names)
                    extra.append(str(folder / (names[-1] + ".kniocaller")))
        args += extra
    return outputs_safe(args)


def main():
    if not safe_outputs():
        return 2
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for source in ("etl", "exe"):
        p.add_argument("--" + source, required=True)
        p.add_argument("--" + source + "-sha256", required=True)
    p.add_argument("--capture", help="original cooperative mutex capture with launch witnesses")
    p.add_argument("--capture-sha256")
    p.add_argument("--pipe-clock", action=Once, nargs=2, metavar=("SESSION", "SHA256"),
                   help="narrow --pipe-reads clock bounds with the recorded activity markers from this ETL")
    p.add_argument("--pipe-reads", action=Once, nargs=2, metavar=("CONTROL", "SHA256"),
                   help="compare a driver-free pipe READ control with this ETL, including --phases")
    p.add_argument("--pipe-observer", action="count", default=0,
                   help="compare the event observer and issuers in a --pipe-reads recording made with --event-waits")
    p.add_argument("--pending-reads", action=Once, nargs=2, metavar=("LAUNCH", "SHA256"),
                   help="select both issuers from a pending READ launch, including --phases and recorded completion events")
    p.add_argument("--read-run", action=Once, nargs=2, metavar=("RESULT", "SHA256"),
                   help="verify the final fixture ledgers and replay the adjacent pending READ launch and clock")
    p.add_argument("--read-clock", action=Once, nargs=2, metavar=("SESSION", "SHA256"),
                   help="narrow --pending-reads clock bounds with activity markers recorded in this ETL")
    p.add_argument("--read-ready-stack", action="count", default=0,
                   help="check the saved ReadyThread stack for each matched --pending-reads episode (at most four)")
    p.add_argument("--read-queue", action="count", default=0,
                   help="compare the --pending-reads FIFO graphs with the two issuer scheduling episodes")
    p.add_argument("--read-resumption", action="store_true",
                   help="compare each observed layer result with Ready and dispatch and explain the API return gap "
                        "for --pending-reads")
    p.add_argument("--left", nargs=2, type=int, metavar=("PID", "TID"))
    p.add_argument("--right", nargs=2, type=int, metavar=("PID", "TID"))
    p.add_argument("--page-size", type=int, default=128)
    p.add_argument("--max-pages", type=int, default=32, help="maximum pages per thread and for the optional fault stream")
    p.add_argument("--phases", action="store_true", help="separate Waiting and Ready inside shared off-CPU intervals")
    p.add_argument("--at-qpc", action=Once, help="locate a tick in the phase windows")
    p.add_argument("--traceprocessor", action=Once, nargs=2, metavar=("CPU_ADAPTER_ZIP", "SHA256"),
                   help="require unique SDK ready and activity coordinates for each included episode")
    p.add_argument("--sdk-batches", action=Once, type=int, help="maximum SDK queries of 128 coordinates each (default 32)")
    p.add_argument("--memory", action=Once, nargs=2, metavar=("POOL_ADAPTER_ZIP", "SHA256"),
                   help="match system memory observations in the saved ETL to --phases windows")
    p.add_argument("--available-below-bytes", action=Once,
                   help="count sampled available bytes strictly below this positive threshold with --memory")
    p.add_argument("--fault-memory-ms", action=Once, metavar="MS",
                   help="compare memory before and after each hard fault within this positive distance on each side, "
                        "requires --phases, --memory and --available-below-bytes, includes --hard-faults")
    p.add_argument("--hard-faults", action="store_true",
                   help="intersect hard faults and --phases, also checking SDK fault rows with --memory")
    p.add_argument("--fault-limit", action=Once, type=int,
                   help="maximum --hard-faults schedule queries for both selected TIDs (1 to 256, default 32)")
    p.add_argument("--interrupts", action="store_true",
                   help="compare DPC/ISR activity on the next dispatch processors with --phases and --traceprocessor")
    p.add_argument("--interrupt-pages", action=Once, type=int,
                   help="maximum queries of 2048 interrupt activities each (1 to 32, default 8)")
    p.add_argument("--dispatch-activity", action="store_true",
                   help="measure scheduled contexts on the next dispatch CPU during Ready with --phases and --traceprocessor")
    p.add_argument("--dispatch-batches", action=Once, type=int,
                   help="maximum queries of 128 Ready episodes each (1 to 512, default 32)")
    p.add_argument("--process-generations", action="store_true",
                   help="bind --phases and optional --dispatch-activity to recorded thread and process lifetimes")
    p.add_argument("--process-limit", action=Once, type=int,
                   help="maximum extra PID/TID queries with --process-generations and --dispatch-activity (1 to 256, default 64)")
    p.add_argument("--disk-requests", action=Once, nargs=2, metavar=("DISK_ADAPTER_ZIP", "SHA256"),
                   help="compare observed disk request lifetimes with --phases, including --process-generations")
    p.add_argument("--disk-limit", action=Once, type=int,
                   help="maximum disk SDK queries across selected thread generations (1 to 32, default 8)")
    p.add_argument("--disk-peers", action="store_true",
                   help="compare simultaneous requests on each recorded disk with one extra all-issuer query "
                        "using --phases and --disk-requests")
    p.add_argument("--disk-service", action="store_true",
                   help="compare TraceProcessor queue counts and service durations with original disk histories "
                        "using --phases and --disk-requests, including --disk-peers")
    p.add_argument("--network-io", action=Once, nargs=2, metavar=("TRANSFER_READER", "SHA256"),
                   help="place saved TCP and UDP transfers in --phases by observed process generation")
    p.add_argument("--network-pages", action=Once, type=int,
                   help="maximum --network-io pages of 1024 activity marks (1 to 32, default 8)")
    p.add_argument("--file-operations", action="store_true",
                   help="compare enclosing file operations with --disk-requests on both selected threads")
    p.add_argument("--fault-io", action="store_true",
                   help="compare read fields with --disk-requests, including --file-operations and --hard-faults")
    p.add_argument("--file-pages", action=Once, type=int,
                   help="maximum original operation pages for --file-operations and --fault-io (1 to 64, default 32)")
    p.add_argument("--file-lifetimes", action="store_true",
                   help="compare file open intervals and recorded name keys, including --file-operations")
    p.add_argument("--lifetime-limit", action=Once, type=int,
                   help="maximum enclosing file contexts for --file-lifetimes (1 to 64, default 32)")
    p.add_argument("--io-wake", action="store_true",
                   help="place disk completions against issuer ReadyThread stacks and dispatch, including --file-operations")
    p.add_argument("--wake-path", action="store_true",
                   help="compare the full issuer Ready period on both CPUs with --traceprocessor, including --io-wake and --interrupts")
    p.add_argument("--delay-breakdown", action="store_true",
                   help="count shared wall time once with --phases, --traceprocessor and --disk-requests, "
                        "including --fault-io, --interrupts and --dispatch-activity")
    p.add_argument("--resume-order", action="store_true",
                   help="compare Ready and switch-in order after simultaneous Waiting with --phases and "
                        "--traceprocessor, including --interrupts and time after the first resumption")
    p.add_argument("--resume-batches", action=Once, type=int,
                   help="maximum extra CPU batches for --resume-order (1 to 512, default 32)")
    p.add_argument("--wake-limit", action=Once, type=int,
                   help="maximum ReadyThread queries and --wake-path episodes for --io-wake (1 to 64, default 32)")
    target = p.add_mutually_exclusive_group()
    target.add_argument("--output", help="publish the full report as a new private file")
    target.add_argument("--check-report", action=Once, help="verify the exact private report SHA-256 without writing a file")
    args = p.parse_args()
    check(not args.read_run or not (args.pending_reads or args.read_clock),
          "--read-run selects its own launch and clock")
    pending = args.pending_reads or args.read_run
    check(not args.read_ready_stack or (args.read_ready_stack == 1 and pending),
          "use --read-ready-stack once with --pending-reads")
    check(not args.read_queue or (args.read_queue == 1 and pending),
          "use --read-queue once with --pending-reads")
    check(not args.read_resumption or pending, "read resumption requires --pending-reads")
    check(not args.read_clock or args.pending_reads, "read clock requires --pending-reads")
    check(not args.pipe_clock or args.pipe_reads, "pipe clock requires --pipe-reads")
    check(not args.pipe_observer or (args.pipe_observer == 1 and args.pipe_reads),
          "use --pipe-observer once with --pipe-reads")
    if pending or args.pipe_reads:
        args.phases = True
    if args.fault_memory_ms is not None:
        check(args.phases and args.memory and args.available_below_bytes and decimal(args.fault_memory_ms) > 0,
              "positive --fault-memory-ms requires --phases, --memory and --available-below-bytes")
        args.hard_faults = True
    if args.resume_order:
        args.interrupts = True
    check(args.resume_batches is None or (args.resume_order and 1 <= args.resume_batches <= 512),
          "invalid resume batch limit")
    if args.delay_breakdown:
        args.fault_io = args.interrupts = args.dispatch_activity = True
    if args.wake_path:
        args.io_wake = args.interrupts = True
    if args.fault_io:
        args.hard_faults = args.file_operations = True
    if args.file_lifetimes or args.io_wake:
        args.file_operations = True
    check(args.wake_limit is None or (args.io_wake and 1 <= args.wake_limit <= 64), "invalid wake limit")
    check(args.lifetime_limit is None or (args.file_lifetimes and 1 <= args.lifetime_limit <= 64), "invalid lifetime limit")
    check(not args.file_operations or args.disk_requests, "file operations require --disk-requests")
    check(args.file_pages is None or (args.file_operations and 1 <= args.file_pages <= 64), "invalid file page limit")
    if args.disk_requests or args.network_io:
        args.process_generations = True
    check(args.network_pages is None or (args.network_io and 1 <= args.network_pages <= 32), "invalid transfer page budget")
    check(args.disk_limit is None or (args.disk_requests and 1 <= args.disk_limit <= 32), "invalid disk query limit")
    if args.disk_service:
        args.disk_peers = True
    check(not args.disk_peers or args.disk_requests, "disk peers require --disk-requests")
    check(args.phases or (args.at_qpc is None and not args.traceprocessor and not args.memory and not args.hard_faults),
          "phase options require --phases")
    check(args.fault_limit is None or (args.hard_faults and 1 <= args.fault_limit <= 256), "invalid fault limit")
    check(not args.interrupts or (args.phases and args.traceprocessor), "interrupts require --phases and --traceprocessor")
    check(args.interrupt_pages is None or (args.interrupts and 1 <= args.interrupt_pages <= 32), "invalid interrupt page limit")
    check(not args.dispatch_activity or (args.phases and args.traceprocessor), "dispatch requires --phases and --traceprocessor")
    check(args.dispatch_batches is None or (args.dispatch_activity and 1 <= args.dispatch_batches <= 512),
          "invalid dispatch query budget")
    check(not args.process_generations or args.phases, "process generations require --phases")
    check(args.process_limit is None or (args.process_generations and args.dispatch_activity and 1 <= args.process_limit <= 256),
          "invalid process query budget")
    check(args.available_below_bytes is None or (args.memory and decimal(args.available_below_bytes) > 0),
          "positive byte threshold and --memory required")
    check(args.sdk_batches is None or (args.traceprocessor and 1 <= args.sdk_batches <= 512), "invalid SDK batch limit")
    expected = digest(args.check_report.lower()) if args.check_report is not None else None
    if args.at_qpc is not None:
        mutex.tick(args.at_qpc)
    check(
        os.name == "nt" and 1 <= args.page_size <= 128 and 1 <= args.max_pages <= 256,
        "requires Windows and valid page limits",
    )
    check(
        (args.capture is None) == (args.capture_sha256 is None) and (args.left is None) == (args.right is None)
        and sum(v is not None for v in (args.capture, pending, args.pipe_reads, args.left)) == 1,
        "select an original capture, a pending READ launch, a pipe control or two PID/TID pairs",
    )
    files = WindowsFiles()
    with ExitStack() as stack:
        parents = set()
        etl, trace, size = lease(stack, files, args.etl, args.etl_sha256, parents, MAX_ETL)
        exe, image, _ = lease(stack, files, args.exe, args.exe_sha256, parents)
        app = output = None
        if args.output:
            output = local_path(args.output)
            files.parents(stack, output.parent, parents)
            check(not os.path.lexists(output), "a new scheduler report file is required")
        if args.capture:
            _, stream, _ = lease(stack, files, args.capture, args.capture_sha256, parents, mutex.PACKAGE_LIMIT)
            streams = mutex.unpack(mutex.decode(stream.read(mutex.PACKAGE_LIMIT + 1)))
            app = mutex.assess(streams["wct"], streams["journal"])
            roots = [(a["root"]["pid"], a["root"]["tid"]) for a in app["actors"]]
        elif args.pipe_reads:
            import pipe_read_control
            path, pin = args.pipe_reads
            _, stream, length = lease(stack, files, path, pin, parents, pipe_read_control.LIMIT)
            control = pipe_read_control.load(stream.read(length), pin.lower())
            check(not args.pipe_observer or control["launch"]["schema"] == "kn.pipe_read_control.v2",
                  "--pipe-observer requires a recording made with --event-waits")
            roots = control["roots"]
            if args.pipe_clock:
                import pipe_scheduler_clock
                path, pin = args.pipe_clock
                _, stream, length = lease(stack, files, path, pin, parents, pipe_scheduler_clock.LIMIT)
                witness = pipe_scheduler_clock.load(stream.read(length), pin.lower(), control, args.etl_sha256.lower())
        elif pending:
            import scheduler_pending_reads

            def acquire(path, pin, limit):
                source, stream, length = lease(stack, files, path, pin, parents, limit)
                return source, stream.read(length)

            if args.read_run:
                import pending_read_final
                path, pin = args.read_run
                result_path, raw = acquire(path, pin, pending_read_final.LIMIT)
                run_pin = pin.lower()
                run = pending_read_final.load(raw, run_pin, args.etl_sha256.lower())
                args.pending_reads = result_path.parent / "launch.knioschedule", run["trace_launch_sha256"]
                args.read_clock = result_path.parent / "scheduler" / "session.knioschedule", run["trace_read_clock_sha256"]
            reads = scheduler_pending_reads.load(*args.pending_reads, acquire)
            roots = reads["roots"]
            if args.read_clock:
                import pipe_scheduler_clock
                path, pin = args.read_clock
                _, raw = acquire(path, pin, pipe_scheduler_clock.LIMIT)
                witness = pipe_scheduler_clock.load_reads(raw, pin.lower(), reads, args.etl_sha256.lower())
            if args.read_run:
                final = pending_read_final.assess(run, run_pin, reads, witness, args.etl_sha256.lower())
        else:
            roots = [args.left, args.right]
        check(
            all(0 < uint(v, 0xFFFFFFFE) for root in roots for v in root) and roots[0][1] != roots[1][1],
            "two distinct selected thread IDs required",
        )
        private = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        runtime = memory = disk = None
        disk_source = {} if args.read_ready_stack or args.pipe_clock or args.pipe_observer or args.read_clock else None
        if args.network_io:
            net_pin = digest(args.network_io[1].lower())
            net_program, net_image, _ = lease(stack, files, args.network_io[0], net_pin, parents, MAX_ETL)
            disk_source = {}
        if args.traceprocessor:
            import etl_traceprocessor
            files.parents(stack, private, parents)
            runtime = etl_traceprocessor.admit(args.traceprocessor, private, files, stack, parents, cpu=True)
        if args.memory:
            import etl_traceprocessor
            files.parents(stack, private, parents)
            memory_dir = private / "memory"
            memory_dir.mkdir()
            files.parents(stack, memory_dir, parents)
            memory = etl_traceprocessor.admit(args.memory, memory_dir, files, stack, parents, pool=True)
        if args.disk_requests:
            import etl_traceprocessor
            files.parents(stack, private, parents)
            disk = etl_traceprocessor.admit(args.disk_requests, private, files, stack, parents, disk=True,
                                            file_records=args.file_operations)
            if args.file_operations:
                file_reader = disk[3], disk[2].pop("file_record_reader_sha256")
                disk = disk[:3]
            disk_source = {}
        etl_pin = args.etl_sha256.lower()
        delay_rows = {} if args.delay_breakdown or args.resume_order or args.read_ready_stack else None
        views = [
            measure_thread(exe, image, etl, etl_pin, size, root, files, private, args.page_size, args.max_pages,
                           phases=args.phases, disk_source=disk_source, delay_rows=delay_rows)
            for root in roots
        ]
        gaps = sorted({gap for view in views for gap in view["gaps"]})
        hz = views[0]["qpc_hz"]
        if not gaps:
            check(hz == views[1]["qpc_hz"] and mutex.tick(hz), "sources disagree on QPC rate")
        common = [] if gaps else scheduler.intersect(views[0]["spans"], views[1]["spans"])
        report = dict(
            schema="kn.scheduler_wait_overlap.v1",
            etl_sha256=etl_pin,
            etl_bytes=size,
            reader_sha256=args.exe_sha256.lower(),
            qpc_hz=hz,
            actors=views,
            scope_gaps=gaps,
            waiting_overlaps=common,
            mutex_comparison=None,
            absence_of_other_waits_established=False,
            deadlock_established=False,
        )
        if app is not None:
            report.update(
                capture_sha256=args.capture_sha256.lower(), wct_sha256=app["wct_sha256"], journal_sha256=app["journal_sha256"]
            )
            join = dict(status="partial", gaps=gaps, overlaps=[]) if gaps else scheduler.join_calls(app, views, common, hz)
            report["mutex_comparison"] = join
        partial = bool(gaps or (app is not None and report["mutex_comparison"]["status"] != "evaluated"))
        if args.phases:
            import scheduler_phases
            result = scheduler_phases.measure(report, args.at_qpc, runtime, etl, private, files, args.sdk_batches or 32)
            report.update(schema="kn.scheduler_wait_overlap.v2", scheduler_phases=result)
            partial |= result["status"] == "partial"
            if args.memory:
                import scheduler_memory
                sample = scheduler_memory.measure(report, args.available_below_bytes, memory, etl, private, files)
                report.update(schema="kn.scheduler_wait_overlap.v3", scheduler_memory=sample)
                partial |= sample["status"] == "partial"
            if args.hard_faults:
                import scheduler_faults
                faults = scheduler_faults.measure(report, (exe, image, etl, private, files), memory,
                                                  args.page_size, args.max_pages, args.fault_limit or 32)
                report.update(schema="kn.scheduler_wait_overlap.v4", scheduler_faults=faults)
                partial |= faults["status"] == "partial"
            if args.interrupts:
                import scheduler_interrupts
                interrupts = scheduler_interrupts.measure(report, runtime, etl, private, files, args.interrupt_pages or 8)
                report.update(schema="kn.scheduler_wait_overlap.v5", scheduler_interrupts=interrupts)
                partial |= interrupts["status"] == "partial"
            if args.dispatch_activity:
                import scheduler_dispatch
                dispatch = scheduler_dispatch.measure(report, runtime, etl, private, files, args.dispatch_batches or 32)
                report.update(schema="kn.scheduler_wait_overlap.v6", scheduler_dispatch=dispatch)
                partial |= dispatch["status"] == "partial"
            if args.process_generations:
                import scheduler_processes

                def peer(pair):
                    return measure_thread(exe, image, etl, etl_pin, size, pair, files, private, 1, 1, lifetimes_only=True,
                                          delay_rows=delay_rows)

                processes = scheduler_processes.measure(report, peer, args.process_limit or 64)
                report.update(schema="kn.scheduler_wait_overlap.v7", scheduler_processes=processes)
                partial |= processes["status"] == "partial"
            if args.disk_requests:
                import scheduler_disk
                requests = scheduler_disk.measure(report, (exe, image, etl, private, files), disk, disk_source,
                                                  args.disk_limit or 8)
                report.update(schema="kn.scheduler_wait_overlap.v8", scheduler_disk=requests)
                partial |= requests["status"] == "partial"
            if args.file_operations:
                import scheduler_files
                operations = scheduler_files.measure(report, disk, file_reader, etl, private, files,
                                                     args.fault_io, args.file_pages or 32)
                report.update(schema="kn.scheduler_wait_overlap.v9", scheduler_files=operations)
                partial |= operations["status"] == "partial"
            if args.file_lifetimes:
                import scheduler_file_lifetimes
                lifetimes = scheduler_file_lifetimes.measure(report, (exe, image, etl, private, files), file_reader[0],
                                                             args.lifetime_limit or 32)
                report.update(schema="kn.scheduler_wait_overlap.v10", scheduler_file_lifetimes=lifetimes)
                partial |= lifetimes["status"] == "partial"
            if args.io_wake:
                import scheduler_io_wake
                wake = scheduler_io_wake.measure(report, (exe, image, etl, private, files), args.wake_limit or 32)
                report.update(schema="kn.scheduler_wait_overlap.v11", scheduler_io_wake=wake)
                partial |= wake["status"] == "partial"
            if args.wake_path:
                import scheduler_wake_path
                path = scheduler_wake_path.measure(report, runtime, etl, private, files)
                report.update(schema="kn.scheduler_wait_overlap.v12", scheduler_wake_path=path)
                partial |= path["status"] == "partial"
            if args.delay_breakdown:
                import scheduler_delay
                scheduler_delay.corroborate(report, delay_rows)
                delay = scheduler_delay.measure(report)
                report.update(schema="kn.scheduler_wait_overlap.v13", scheduler_delay=delay)
                partial |= delay["status"] == "partial"
            if args.network_io:
                import etl_network_activity as network
                transfers = network.measure(report, (net_program, net_image, etl, private, files), net_pin,
                                            args.network_pages or 8, common=disk_source)
                check(file_hash(net_image) == net_pin, "transfer reader changed")
                report.update(schema="kn.scheduler_wait_overlap.v14", network_activity=transfers)
                partial |= transfers["status"] == "partial"
            if args.resume_order:
                import scheduler_resume
                resume = scheduler_resume.measure(report, runtime, etl, private, files, delay_rows,
                                                  args.resume_batches or 32)
                report.update(schema="kn.scheduler_wait_overlap.v15", scheduler_resume=resume)
                partial |= resume["status"] == "partial"
            if args.fault_memory_ms is not None:
                import scheduler_fault_memory
                surrounding = scheduler_fault_memory.measure(report, args.fault_memory_ms)
                report.update(schema="kn.scheduler_wait_overlap.v16", scheduler_fault_memory=surrounding)
                partial |= surrounding["status"] == "partial"
            if args.disk_peers:
                import scheduler_disk_peers
                peers = scheduler_disk_peers.measure(report, disk, etl, private, files)
                report.update(schema="kn.scheduler_wait_overlap.v17", scheduler_disk_peers=peers)
                partial |= peers["status"] == "partial"
            if args.disk_service:
                import scheduler_disk_service
                service = scheduler_disk_service.measure(report, disk, etl, private, files)
                report.update(schema="kn.scheduler_wait_overlap.v18", scheduler_disk_service=service)
                partial |= service["status"] == "partial"
            if args.pipe_reads:
                clock = (witness, disk_source, (exe, image, etl, private, files)) if args.pipe_clock else None
                pipe = pipe_read_control.compare(report, control, clock=clock)
                pipe_version = 26 if clock else 25
                if control["launch"]["schema"] == "kn.pipe_read_control.v2":
                    pipe_version = 30 if clock else 29
                report["pipe_read_comparison"] = pipe
                partial |= pipe["status"] == "partial"
                if args.pipe_observer:
                    import scheduler_pipe_observer

                    def observer_view(pair):
                        return measure_thread(exe, image, etl, etl_pin, size, pair, files, private, args.page_size,
                                              args.max_pages, phases=True, disk_source=disk_source)

                    def observer_sdk(actors, queries, missing):
                        remaining = (args.sdk_batches or 32) - len(result["sdk_queries"])
                        scheduler_phases.corroborate(actors, etl_pin, size, runtime, etl, private, files,
                                                     remaining, queries, missing)

                    observer = scheduler_pipe_observer.measure(report, control, observer_view, observer_sdk if runtime else None)
                    report["pipe_observer_comparison"] = observer
                    partial |= observer["status"] == "partial"
                    pipe_version = 32 if clock else 31
                report["schema"] = f"kn.scheduler_wait_overlap.v{pipe_version}"
            if args.pending_reads:
                clock = (witness, disk_source, (exe, image, etl, private, files)) if args.read_clock else None
                observations = scheduler_pending_reads.measure(report, reads, clock=clock)
                report.update(schema="kn.scheduler_wait_overlap.v19", pending_read_comparison=observations)
                partial |= observations["status"] == "partial"
                if args.read_resumption:
                    import scheduler_read_resumption
                    resumption = scheduler_read_resumption.measure(reads, observations)
                    report.update(schema="kn.scheduler_wait_overlap.v20", read_resumption=resumption)
                if args.read_queue:
                    queues = scheduler_pending_reads.queue_graphs(reads, observations)
                    queue_version = 22 if "trace_signal_timing" in queues["batches"][0] else 21
                    report.update(schema=f"kn.scheduler_wait_overlap.v{queue_version}", pending_read_graphs=queues)
                    partial |= queues["status"] == "partial"
                if args.read_ready_stack:
                    import scheduler_read_stacks
                    stacks = scheduler_read_stacks.measure(report, observations, (exe, image, etl, private, files),
                                                           disk_source, delay_rows)
                    report.update(schema="kn.scheduler_wait_overlap.v23", pending_read_stacks=stacks)
                    partial |= stacks["status"] == "partial"
                if "trace_event_evidence" in reads["batches"][0]:
                    events = scheduler_pending_reads.completion_events(reads, observations)
                    report.update(schema="kn.scheduler_wait_overlap.v24", pending_read_events=events)
                    partial |= events["status"] == "partial"
                if args.read_clock:
                    report["schema"] = "kn.scheduler_wait_overlap.v27"
                if args.read_run:
                    final_version = 33 if "trace_page_audit" in final else 28
                    report.update(schema=f"kn.scheduler_wait_overlap.v{final_version}", pending_read_final=final)
                    partial |= final["status"] == "partial"
        report["status"] = "partial" if partial else "evaluated"
        check(file_hash(trace) == etl_pin and safe_outputs(), "ETL or output path changed")
        raw = encoded(report)
        if output or expected:
            pin = publish_new(output, lambda f: f.write(raw)) if output else sha(raw)
            receipt = dict(schema="kn.scheduler_wait_receipt.v2" if args.phases else "kn.scheduler_wait_receipt.v1",
                           status=report["status"], report_sha256=pin, overlapping_waits=len(common))
            if args.phases:
                receipt["phase_windows"] = len(result["windows"])
            if args.memory:
                measured = len(sample["window_samples"]) if sample["unsampled_windows"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v3", sampled_windows=measured)
            if args.hard_faults:
                count = len(faults["fragments"]) if faults["totals"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v4", fault_fragments=count)
            if args.interrupts:
                count = len(interrupts["spans"]) if interrupts["totals"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v5", interrupt_spans=count)
            if args.dispatch_activity:
                count = len(dispatch["parts"]) if dispatch["totals"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v6", dispatch_parts=count)
            if args.process_generations:
                count = len(processes["generations"]) if processes["totals"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v7", observed_process_generations=count)
            if args.disk_requests:
                count = len(requests["fragments"]) if requests["totals"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v8", disk_fragments=count)
            if args.file_operations:
                count = len(operations["contexts"]) if operations["totals"] is not None else None
                receipt.update(schema="kn.scheduler_wait_receipt.v9", file_contexts=count)
                if args.fault_io:
                    matches = operations["fault_comparison"]
                    receipt["fault_disk_pairs"] = len(matches["pairs"]) if matches is not None else None
            if args.file_lifetimes:
                opens = lifetimes["observed_opens"]
                receipt.update(schema="kn.scheduler_wait_receipt.v10", observed_file_opens=len(opens) if opens is not None else None)
            if args.io_wake:
                totals = wake["totals"]
                receipt.update(schema="kn.scheduler_wait_receipt.v11",
                               wake_episodes=len(wake["episodes"]) if totals is not None else None,
                               matched_wake_stacks=totals["matched_wake_stacks"] if totals is not None else None)
            if args.wake_path:
                receipt.update(schema="kn.scheduler_wait_receipt.v12",
                               wake_paths=len(path["paths"]) if path["paths"] is not None else None,
                               wake_path_parts=len(path["parts"]) if path["parts"] is not None else None)
            if args.delay_breakdown:
                receipt.update(schema="kn.scheduler_wait_receipt.v13",
                               delay_parts=len(delay["parts"]) if delay["parts"] is not None else None)
            if args.network_io:
                receipt.update(schema="kn.scheduler_wait_receipt.v14", **network.counts(transfers))
            if args.resume_order:
                receipt.update(schema="kn.scheduler_wait_receipt.v15", **scheduler_resume.counts(resume))
            if args.fault_memory_ms is not None:
                receipt.update(schema="kn.scheduler_wait_receipt.v16", **scheduler_fault_memory.counts(surrounding))
            if args.disk_peers:
                receipt.update(schema="kn.scheduler_wait_receipt.v17", **scheduler_disk_peers.counts(peers))
            if args.disk_service:
                receipt.update(schema="kn.scheduler_wait_receipt.v18", **scheduler_disk_service.counts(service))
            if args.pipe_reads:
                receipt.update(schema=f"kn.scheduler_wait_receipt.v{pipe_version}", **pipe_read_control.counts(pipe))
                if args.pipe_observer:
                    receipt.update(scheduler_pipe_observer.counts(observer))
                if args.pipe_clock:
                    receipt["trace_pipe_clock_matched"] = pipe["offset_ticks"] is not None
            if args.pending_reads:
                receipt.update(schema="kn.scheduler_wait_receipt.v19", **scheduler_pending_reads.counts(observations))
                if args.read_resumption:
                    receipt.update(schema="kn.scheduler_wait_receipt.v20", **scheduler_read_resumption.counts(resumption))
                if args.read_queue:
                    receipt.update(schema=f"kn.scheduler_wait_receipt.v{queue_version}",
                                   **scheduler_pending_reads.queue_counts(queues))
                if args.read_ready_stack:
                    receipt.update(schema="kn.scheduler_wait_receipt.v23", **scheduler_read_stacks.counts(stacks))
                if "pending_read_events" in report:
                    receipt.update(schema="kn.scheduler_wait_receipt.v24", **scheduler_pending_reads.event_counts(events))
                if args.read_clock:
                    receipt.update(schema="kn.scheduler_wait_receipt.v27",
                                   trace_read_clock_matched=observations["offset_ticks"] is not None)
                if args.read_run:
                    receipt.update(schema=f"kn.scheduler_wait_receipt.v{final_version}",
                                   trace_run_ledger_verified=final["status"] == "evaluated")
                    if "trace_page_audit" in final:
                        pages = final["trace_page_audit"]
                        receipt.update(trace_page_audit_verified=pages["status"] == "evaluated",
                                       trace_page_replies_matched=pages["trace_page_replies_matched"],
                                       trace_page_rejections_matched=pages["trace_page_rejections_matched"])
            if expected:
                receipt["matched"] = expected == pin
                partial |= not receipt["matched"]
            raw = encoded(receipt)
        return write_result(raw) or int(partial)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError, UnicodeError, RecursionError) as exc:
        if safe_outputs():
            print(f"scheduler wait measurement failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
