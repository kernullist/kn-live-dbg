"""Capture and replay Windows kernel I/O and scheduler records for a controlled NTFS rename."""
import argparse
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import runpy
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, file_hash, reader_receipt, run_reader
import io_rename_evidence as rename
import io_rename_trace_evidence as proof
import io_wait_study as study
from io_wait_objects import CAPTURES as OBJECT_CAPTURES, selected_at_dispatch
from io_rename_event_stack import event_functions, recorded_wake
from owned_module_benchmark import check, encoded, publish_new, sha
from saved_etl_comparison import MAX_ETL, MIB, digest, local_path, original, outputs_safe, write_result
from io_rename_stack_builds import select_frames
from io_rename_stack_images import SYSTEM_IMAGES, WaitImage


def safe_sinks(*folders):
    operands = list(sys.argv[1:])
    if "campaign" in operands:
        from io_rename_wait_campaign import safe_sinks as campaign_sinks
        try:
            safe = campaign_sinks(folders)
        except (OSError, ValueError):
            safe = False
        if not safe:
            return False
    for folder in folders:
        if folder is None or not folder.is_dir():
            continue
        # Redirection can be a hard link to an internal input, including one
        # which cannot be decoded. Guard these before emitting diagnostics.
        operands.extend(str(folder/name) for name in ("session.json", "owner.json", "started.json", "rename.json"))
        for i, p in enumerate(folder.glob("scheduler-*.etl")):
            if i >= 64:
                return False
            operands.append(str(p))
    return outputs_safe(operands)


class MissingOriginal(FileNotFoundError):
    """Identify the specific original that a requested replay could not open."""

    def __init__(self, role, cause, note=None):
        super().__init__(cause.errno, cause.strerror, None, getattr(cause, "winerror", None))
        self.role = role
        self.note = note
        self.source_pins = {}


def hold_original(files, stack, path, note=None):
    try:
        return stack.enter_context(files.hold(path))
    except FileNotFoundError as exc:
        raise MissingOriginal("etl" if path.suffix == ".etl" else path.stem, exc, note) from exc


def read_document(files, stack, path, pin, limit, note=None):
    stream = hold_original(files, stack, path, note)
    check(outputs_safe(sys.argv[1:], stream), "output aliases a capture source")
    raw = stream.read(limit+1)
    check(len(raw) <= limit and sha(raw) == pin, "capture extent or SHA-256 mismatch")
    return study.decode(raw)


def original_trace(files, stack, folder, uid, note):
    path = folder/("scheduler-"+uid.hex+".etl")
    stream = hold_original(files, stack, path, note)
    size = os.fstat(stream.fileno()).st_size
    pin = note["etl_sha256"]
    check(outputs_safe(sys.argv[1:], stream) and 0 < size <= MAX_ETL and file_hash(stream) == pin, "trace extent, pin or alias invalid")
    return path, pin, stream, size


def stack_inputs(args, files, stack, parents):
    def held(pair, limit):
        path, pin = local_path(pair[0]), digest(pair[1].lower())
        files.parents(stack, path.parent, parents)
        stream = stack.enter_context(files.hold(path))
        size = os.fstat(stream.fileno()).st_size
        check(outputs_safe(sys.argv[1:], stream) and 0 < size <= limit and file_hash(stream) == pin, "invalid stack input or digest")
        stream.seek(0)
        return path, pin, stream, size
    etl = held(args.stack_build_etl, MAX_ETL)
    images, pdbs, pins = {}, {}, {}
    check(len(args.stack_image) <= 2 and len(args.stack_pdb) <= 2, "too many wait references")
    for pair in args.stack_image:
        path, pin, stream, size = held(pair, 64*MIB)
        leaf = path.name.lower()
        check(leaf in SYSTEM_IMAGES and leaf not in images, "unexpected or duplicate wait image")
        data = stream.read(size+1)
        check(len(data) == size and sha(data) == pin, "wait image changed")
        images[leaf] = WaitImage(data, leaf, pin)
        pins[leaf] = dict(image_sha256=pin, pdb_sha256=None)
    for pair in args.stack_pdb:
        from io_rename_stack_pdb import open_wait_pdb
        path, pin, stream, _ = held(pair, 128*MIB)
        leaf = next((key for key, name in SYSTEM_IMAGES.items() if name == path.name.lower()), None)
        check(leaf in images and leaf not in pdbs, "PDB requires its unique pinned wait image")
        pdbs[leaf] = stack.enter_context(open_wait_pdb(path, stream, images[leaf]))
        pins[leaf]["pdb_sha256"] = pin
    return etl, images, pdbs, dict(sorted(pins.items()))


def read_page(exe, image, etl, pin, args, files, work, mode):
    attempt = run_reader(exe, [mode, str(etl), "--sha256", pin, *args], work, 60000, 2*MIB, files, image)
    receipt = reader_receipt(attempt)
    data, intact = original(attempt["stdout"], 2*MIB)
    if (not intact or not data or receipt["stderr_bytes"] or receipt["image_binding"] != study.MATCHED or
            receipt["state"] != "exited" or receipt["exit_code"] not in (0, 1)):
        return None, receipt
    page = study.decode(data)
    check(page["source_sha256"] == pin, "reader opened a different trace")
    return page, receipt


def correlate(note, live, ctx, report, query, measure):
    if (not note["cleanup"] or note["cleanup"]["final_query_win32"] != 4201 or note["cleanup"]["stop_win32"] != 0 or
            note["cleanup"]["events_lost"] or note["cleanup"]["file_buffers_lost"] or not note["cleanup"]["buffers_written"]):
        return "trace_cleanup_or_loss_unqualified"
    pid, tid = ctx["issuer"]["pid"], ctx["issuer"]["tid"]
    index, report["index_reader"] = query(["--directory-threads", str(tid), str(note["actor_tid"])])
    if not index:
        return "directory_index_unavailable"
    check(index["schema"] == "kn.etl_directory_threads.v1" and (index["issuer_tid"], index["actor_tid"]) ==
          (tid, note["actor_tid"]), "directory index selected different threads")
    report["index_coverage"] = dict(source_status=index["source_status"], coverage=index["coverage"],
                                    matching_records=index["matching_records"], unplaced_records=index["unplaced_records"],
                                    classic_notifications=index["classic_notifications"], manifest_notifications=index["manifest_notifications"],
                                    manifest_matches=index["manifest_matches"], manifest_unplaced=index["manifest_unplaced"],
                                    issuer_manifest_notifications=sum(r["id"] == 25 for r in index["manifest_records"]))
    relation, binding = proof.anchor(note, ctx, index)
    report["run_relation"], report["run_evidence"] = relation, binding
    if binding is None:
        return relation
    if "rename_delay" in report:
        from io_rename_delay import match_markers
        match_markers(note, index, binding, report["rename_delay"])
    if note["schema"] in proof.DRIVER_SESSIONS:
        from io_rename_driver import compare
        report["driver_notifications"] = compare(note, ctx, binding, index, query, terminals="driver_terminals" in report)
    submissions = None
    if "submissions" in ctx:
        submissions = report["basic_submissions"] = proof.basic_submissions(note, ctx, binding, index)
    report["kernel_rename"] = proof.manifest_rename(note, ctx, binding, index)
    scheduling = measure((pid, tid))
    report["scheduler_readers"] = scheduling["pages"]
    report["kernel_wait"] = wake = proof.kernel_wait(binding, ctx, scheduling)
    first, last = binding["open_record"]["record_ordinal"], binding["close_record"]["record_ordinal"]
    starts = [r["event"] for r in index["records"] if r["event"]["opcode"] == 77 and
              r["event"]["issuing_tid"] == tid and first < r["event"]["record_ordinal"] < last]
    report["directory_notifications"] = starts
    pairs = []
    if len(starts) == 2:
        for row in starts:
            n = row["record_ordinal"]
            typed = "submissions" in ctx
            arguments = ["--typed-directory-record" if typed else "--directory-record", str(n)]
            schema = "kn.etl_typed_directory_request.v1" if typed else "kn.etl_directory_request.v1"
            if typed:
                matches = [c["manifest_record"] for c in submissions["calls"] if c["classic_record"] and
                           c["classic_record"]["record_ordinal"] == n and c["manifest_record"]]
                if len(matches) == 1:
                    arguments.extend(["--manifest-start", str(matches[0]["record_ordinal"])])
                    schema = "kn.etl_manifest_directory_request.v1"
            page, receipt = query(arguments)
            check(not page or (page["schema"] == schema and page["requested_file_start"] == n),
                  "directory reader selected a different record")
            report["directory_readers"].append(dict(record=n, reader=receipt,
                lifetime=page["lifetime_status"] if page else None, packet=page["io_completion"]["packet_status"] if page else None,
                open_packet=page["open_completion"]["packet_status"] if page else None,
                boundaries=page["boundary_status"] if page else None, open_path=page["open_path_status"] if page else None,
                unplaced_packets=page["unplaced_packet_records"] if page else None,
                opaque_records=page["opaque_file_records"] if page else None))
            if page:
                if typed:
                    report["directory_readers"][-1]["file_record_types"] = page["file_record_types"]
                    report["directory_readers"][-1]["manifest_directory_packet"] = page.get("manifest_directory_packet")
                pairs.append((row, page))
    if submissions is not None:
        report["kernel_manifest_request"] = proof.manifest_packets(note, ctx, binding, pairs, submissions)
    if note["schema"] in proof.READY_SESSIONS and note["ready_stack_win32"] == 0 and wake["span"]:
        ordinal = wake["span"]["ready"]
        page, report["wait_stack_reader"] = query(["--ready-stack", str(ordinal)], mode="--etl-switches")
        if page:
            check(page["schema"] == "kn.etl_ready_stack.v1" and page["requested_ready_record"] == ordinal,
                  "wrong ReadyThread stack page")
            report["wait_stack"] = proof.stack_at_wait(page, wake["span"], ctx, report.get("kernel_manifest_request"))
            if note["schema"] in proof.OBJECT_READY_SESSIONS:
                report["wait_stack"]["source_cpu_context"] = page["source_cpu_context"]
    status, packet = proof.packet_match(note, ctx, binding, pairs, submissions)
    report["kernel_request"] = dict(status=status, packet=packet)
    if packet and wake["span"]:
        dispatch = packet["dispatch"] or {}
        source = dispatch.get("completion_context") or {}
        ready = dispatch.get("last_ready") or {}
        if (dispatch.get("completion_before_issuer_ready") is True and source.get("same_scheduled_thread_context") is True and
                ready.get("record_ordinal") == wake["span"]["ready"]):
            report["completion_and_ready_context"] = dict(pid=source["completion_header_pid"], tid=source["completion_header_tid"],
                    processor=source["processor"], ready_record=ready["record_ordinal"],
                    also_rename_caller=(source["completion_header_pid"], source["completion_header_tid"]) ==
                                       (live["actor"]["pid"], live["actor"]["tid"]))
    if "driver_terminals" in report:
        from io_rename_terminals import compare_terminals
        report["driver_terminals"] = compare_terminals(note, ctx, report["driver_notifications"], report.get("kernel_manifest_request"))
    if (report.get("driver_notifications") or {}).get("status") in proof.OBSERVED_DRIVER_PACKETS:
        return "kernel_wait_and_driver_dispatch_observed" if wake["span"] else "driver_dispatch_observed"
    if packet and wake["span"]:
        return "kernel_wait_and_request_observed"
    if wake["span"] and (report.get("kernel_manifest_request") or {}).get("status") == "completed_directory_notification":
        return "kernel_wait_and_manifest_request_observed"
    return "kernel_evidence_partial"


@contextmanager
def observation(args, folder, file_pin, *, latency_runtime=None, source_stack=None):
    files = WindowsFiles()
    exe = local_path(args.exe)
    exe_pin = digest(args.exe_sha256.lower())
    with ExitStack() as stack:
        parents = set()
        originals = source_stack if source_stack is not None else stack
        try:
            files.parents(originals, folder, parents)
        except FileNotFoundError as exc:
            raise MissingOriginal("session", exc) from exc
        files.parents(stack, exe.parent, parents)
        image = stack.enter_context(files.hold(exe))
        check(file_hash(image) == exe_pin, "reader SHA-256 mismatch")
        note = read_document(files, originals, folder/"session.json", file_pin, 2*MIB)
        uid = proof.validate_note(note)
        owner = read_document(files, originals, folder/"owner.json", note["owner_sha256"], 4096, note)
        check(owner == dict(schema=proof.PREFIX+"_owner.v1", session_id=uid.hex), "foreign session owner")
        report = dict(schema=proof.PREFIX+"_comparison.v1", session_sha256=file_pin, reader_sha256=exe_pin,
                      capture_sha256=note["capture_sha256"], etl_sha256=note["etl_sha256"], start_win32=note["start_win32"],
                      cleanup=note["cleanup"], file_provider_win32=note["file_provider_win32"],
                      rename_relation=None, request_generation=None, native_wait_line=None, kernel_rename=None,
                      run_relation=None, run_evidence=None, index_reader=None, index_coverage=None, scheduler_readers=[],
                      kernel_wait=None, directory_notifications=[], directory_readers=[], kernel_request=None,
                      completion_and_ready_context=None, kernel_dispatcher_object=None, kernel_signaling_thread=None)
        joint = note["schema"] in proof.OBJECT_READY_SESSIONS
        if note["schema"] in proof.READY_SESSIONS:
            report.update(schema=proof.PREFIX+"_ready_stack_comparison.v1", ready_stack_win32=note["ready_stack_win32"],
                          wait_stack_reader=None, wait_stack=None)
        with_driver = note["schema"] in proof.DRIVER_SESSIONS
        with_results = note["schema"] in proof.RESULT_SESSIONS
        with_objects = note["schema"] in proof.OBJECT_SESSIONS
        if with_driver:
            report.update(schema=proof.PREFIX+"_driver_comparison.v1", notification_api=note["notification_api"], driver_notifications=None)
        if args.driver_terminals:
            check(with_driver, "driver terminal comparison requires a driver notification session")
            report.update(schema=proof.PREFIX+"_driver_terminals.v1", driver_terminals=None)
        if with_results:
            report.update(schema=proof.PREFIX+"_directory_results.v1", directory_results=None, terminal_source=note["terminal_source"],
                          driver_terminals=None, dispatch_result_pairs=None)
        if with_objects:
            report.update(schema=proof.PREFIX+"_held_objects.v1", held_wait_objects=None)
        if joint:
            report.update(schema=proof.PREFIX+"_held_ready.v1", event_ready_stack=None)
        check(args.stack_build_etl or not (args.stack_image or args.stack_pdb), "wait references require a build ETL")
        if args.stack_build_etl:
            check(note["schema"] in proof.READY_SESSIONS, "build ETL requires a ReadyThread stack capture")
            supplemental, references, symbols, pins = stack_inputs(args, files, stack, parents)
            check(supplemental[1] != note["etl_sha256"], "expected a separate image-ID merge of the original ETL")
            report.update(schema=proof.PREFIX+"_stack_functions.v1", merged_etl_sha256=supplemental[1],
                          stack_references=pins, stack_functions=None)
            if joint:
                report.update(schema=proof.PREFIX+"_held_ready_functions.v1", event_ready_functions=None)
        if args.wait_latency:
            import etl_traceprocessor
            check(with_objects, "wait latency requires both original directory events")
            runtime = latency_runtime
            if runtime is None:
                runtime_dir = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                runtime = etl_traceprocessor.admit(args.wait_latency, runtime_dir, files, stack, parents, cpu=True)
            report.update(schema=proof.PREFIX+"_held_wait_latency.v1", latency_adapter=runtime[2],
                          wait_latency=dict(status="original_capture_unavailable", native_reader=None, native_page=None, sdk_query=None, interval=None))
        delayed = note["schema"] in proof.DELAY_SESSIONS
        if delayed:
            from io_rename_delay import observation as delay_observation
            report.update(schema=proof.PREFIX+"_rename_delay.v1", rename_delay=delay_observation(note["rename_delay"]))
        reason = "rename_capture_missing"
        ctx = None
        admitted_trace = missing_trace = None
        if source_stack is not None and note["etl_sha256"]:
            try:
                admitted_trace = original_trace(files, originals, folder, uid, note)
            except MissingOriginal as error:
                # Keep checking the independent native capture when its ETL is absent.
                missing_trace = error
        if note["capture_sha256"]:
            package = read_document(files, originals, folder/"rename.json", note["capture_sha256"], rename.PACKAGE_LIMIT, note)
            live, ctx = proof.context(package, note["capture_sha256"], driver=with_driver)
            basic_capture = package["schema"] in ("kn.io_basic_rename_capture.v1", "kn.io_basic_result_rename_capture.v1", OBJECT_CAPTURES[0])
            check(with_objects == (package["schema"] in OBJECT_CAPTURES), "retained event capture plan differs")
            if with_driver:
                check(basic_capture == (note["notification_api"] == "basic") and with_results ==
                      (package["schema"] in ("kn.io_basic_result_rename_capture.v1", "kn.io_extended_result_rename_capture.v1", *OBJECT_CAPTURES)),
                      "notification API differs from driver capture plan")
            if with_results and ctx:
                check(ctx["directory_results"]["source"] == note["terminal_source"] and
                      note["exe_sha256"] == study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])["collector_sha256"],
                      "terminal result source differs from the capture plan")
                report["directory_results"] = ctx["directory_results"]
            if with_objects:
                report["held_wait_objects"] = live["held_wait_objects"]
            if basic_capture:
                if note["schema"] != proof.STACK_SESSION and not with_driver:
                    report["schema"] = "kn.io_basic_rename_trace_comparison.v1"
                report.update(notification_api="ReadDirectoryChangesW", basic_submissions=None, kernel_manifest_request=None)
            else:
                check(note["schema"] != proof.STACK_SESSION, "stack plan requires a basic notification capture")
                if with_driver:
                    report["notification_api"] = "ReadDirectoryChangesExW"
            report.update(rename_relation=live["relation"], request_generation=live["request_generation"], native_wait_line=live["native_wait_line"])
            reason = "rename_unqualified" if ctx is None else "kernel_trace_unavailable"
            if ctx is not None and note["etl_sha256"]:
                check(note["exe_sha256"] == study.decode(original(package["wait_capture"], study.PACKAGE_LIMIT)[0])["collector_sha256"],
                      "collector identity differs")
                if missing_trace is None:
                    admitted_trace = admitted_trace or original_trace(files, originals, folder, uid, note)
            if ctx is not None and admitted_trace is not None:
                etl, pin, trace, size = admitted_trace
                work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                measure_thread = runpy.run_path(str(HERE/"measure-scheduler-waits.py"))["measure_thread"]
                def compare(path, source_pin, length, target):
                    def query(arguments, mode="--etl-file-lifetime"):
                        return read_page(exe, image, path, source_pin, arguments, files, work, mode)
                    def measure(root):
                        return measure_thread(exe, image, path, source_pin, length, root, files, work, 64, 16, dispatch=True)
                    relation = correlate(note, live, ctx, target, query, measure)
                    if with_results:
                        from io_rename_terminals import dispatch_result_pairs
                        target["dispatch_result_pairs"] = dispatch_result_pairs(ctx, target["driver_notifications"], target["directory_results"],
                                                                               target["driver_terminals"])
                    if with_objects:
                        target["kernel_dispatcher_object"] = selected_at_dispatch(ctx, target)
                        if target["kernel_dispatcher_object"]:
                            relation = "kernel_wait_and_retained_event_observed"
                    if joint:
                        target["event_ready_stack"] = recorded_wake(target, ctx)
                        if target["event_ready_stack"]:
                            relation = "retained_event_and_ready_stack_observed"
                    if args.wait_latency and target is report:
                        from io_rename_wait_latency import measure as measure_latency
                        target["wait_latency"] = measure_latency(ctx, target, runtime, path, source_pin, length, query, work, files)
                        if delayed:
                            from io_rename_delay import locate
                            locate(note, ctx, target)
                    return relation
                reason = compare(etl, pin, size, report)
                if args.stack_build_etl and report["wait_stack"]:
                    path, merge_pin, merged_file, length = supplemental
                    other = dict(directory_readers=[], wait_stack=None, kernel_manifest_request=None)
                    if joint:
                        other.update(held_wait_objects=report["held_wait_objects"], directory_results=report["directory_results"],
                                     native_wait_line=report["native_wait_line"], kernel_wait=None, run_relation=None,
                                     driver_notifications=None, driver_terminals=None)
                    compare(path, merge_pin, length, other)
                    report["stack_functions"] = select_frames(report, other, references, symbols)
                    if joint:
                        report["event_ready_functions"] = event_functions(report)
                    check(file_hash(merged_file) == merge_pin, "merged trace changed during replay")
                check(file_hash(trace) == pin, "trace changed during replay")
        if missing_trace is not None:
            if ctx is not None:
                missing_trace.source_pins.update(journal_sha256=ctx["journal_sha256"],
                                                 held_source_sha256=(report["held_wait_objects"] or {}).get("source_sha256"))
            raise missing_trace
        report["relation"] = reason
        matched = reason == "kernel_wait_and_request_observed"
        if note["schema"] == proof.STACK_SESSION:
            witness = report["wait_stack"] or {}
            completion = witness.get("manifest_completion") or {}
            matched = (witness.get("status") == "matched_inline_stack" and
                       completion.get("order") in ("completion_before_ready", "completion_after_ready", "same_qpc"))
        if with_driver:
            matched = (report["driver_notifications"] or {}).get("status") in proof.OBSERVED_DRIVER_PACKETS
        if with_results:
            results = report["directory_results"] or {}
            matched = (matched and bool(report["dispatch_result_pairs"]) and results.get("status") == "both_original_results_observed" and
                       (note["terminal_source"] == "event" or results.get("port_status") == "both_kernel_completion_packets_observed"))
        if args.driver_terminals:
            matched = matched and (report["driver_terminals"] or {}).get("status") == "both_file_terminals_observed"
        if with_objects:
            matched = matched and report["kernel_dispatcher_object"] is not None
        if joint:
            matched = matched and report["event_ready_stack"] is not None
        if args.stack_build_etl:
            built = (report["stack_functions"] or {}).get("status") in ("bounded_function_names", "paired_image_builds")
            matched = matched and built if joint else built
            if joint and args.stack_image:
                matched = matched and report["event_ready_functions"] is not None
        if args.wait_latency:
            matched = matched and report["wait_latency"]["status"] == "measured"
        if delayed:
            expected_delay = "verified_in_blocked_interval" if args.wait_latency else "markers_matched"
            matched = matched and report["rename_delay"]["status"] == expected_delay
        yield report, matched, note, ctx


def write_comparison(args, report):
    data = encoded(report)
    pin = sha(data)
    if args.check_report:
        state = "matched" if digest(args.check_report.lower()) == pin else "mismatch"
    else:
        dst = local_path(args.output)
        with ExitStack() as stack:
            WindowsFiles().parents(stack, dst.parent, set())
            publish_new(dst, lambda f: f.write(data))
        state = "written"
    return state, pin


def replay(args, folder):
    check(args.output is None or not os.path.lexists(local_path(args.output)), "choose a new report")
    with observation(args, folder, digest(args.session_sha256.lower())) as (report, matched, note, _):
        state, pin = write_comparison(args, report)
    receipt = dict(schema=proof.PREFIX+"_replay.v1", status=state, relation=report["relation"], report_sha256=pin)
    if args.stack_build_etl:
        receipt["stack_function_status"] = (report["stack_functions"] or {}).get("status")
    if note["schema"] in proof.DRIVER_SESSIONS:
        receipt["driver_notification_status"] = (report["driver_notifications"] or {}).get("status")
    if args.driver_terminals:
        receipt["driver_terminal_status"] = (report["driver_terminals"] or {}).get("status")
    if note["schema"] in proof.RESULT_SESSIONS:
        receipt["directory_result_status"] = (report["directory_results"] or {}).get("status")
        receipt["completion_port_status"] = (report["directory_results"] or {}).get("port_status")
    if note["schema"] in proof.OBJECT_SESSIONS:
        receipt["held_wait_object_status"] = (report["held_wait_objects"] or {}).get("status")
    if note["schema"] in proof.OBJECT_READY_SESSIONS:
        receipt["event_ready_stack_observed"] = report["event_ready_stack"] is not None
    if "rename_delay" in report:
        receipt["rename_delay_status"] = report["rename_delay"]["status"]
    if args.wait_latency:
        receipt["wait_latency_status"] = report["wait_latency"]["status"]
    return receipt, int(not matched or state == "mismatch")


@contextmanager
def comparison_reader(args):
    import etl_traceprocessor
    import io_rename_wait_comparison as comparison
    exe, exe_pin = local_path(args.exe), digest(args.exe_sha256.lower())
    files = WindowsFiles()
    with ExitStack() as stack:
        parents = set()
        files.parents(stack, exe.parent, parents)
        check(file_hash(stack.enter_context(files.hold(exe))) == exe_pin, "reader SHA-256 mismatch")
        work = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        runtime = etl_traceprocessor.admit(args.wait_latency, work, files, stack, parents, cpu=True)

        def read(folder, pin, verify=None):
            try:
                with observation(args, folder, pin, latency_runtime=runtime, source_stack=stack) as observed:
                    if verify is not None:
                        verify(observed[2], observed[3])
                    return comparison.side(*observed)
            except MissingOriginal as error:
                unavailable = dict(status="original_unavailable", missing_original=error.role, session_sha256=pin)
                if error.note is not None:
                    if verify is not None:
                        verify(error.note, None)
                    unavailable.update({k: error.note[k] for k in ("owner_sha256", "etl_sha256", "capture_sha256", "start_win32")})
                    if error.note["schema"] in proof.DELAY_SESSIONS:
                        from io_rename_delay import observation as delay_observation
                        unavailable["rename_delay"] = delay_observation(error.note["rename_delay"])
                        unavailable["rename_delay"]["status"] = "original_unavailable"
                return dict(unavailable, **error.source_pins)

        yield exe_pin, runtime[2], read


def compare_runs(args):
    import io_rename_wait_comparison as comparison
    check(1 <= len(args.pair) <= comparison.MAX_PAIRS, "invalid number of directory wait pairs")
    delay_plan = getattr(args, "rename_delay_pair", None)
    builds = comparison.issuer_builds(getattr(args, "issuer_build_pair", None))
    if delay_plan is not None:
        from io_rename_delay import MAX_MS
        check(all(0 <= ms <= MAX_MS for ms in delay_plan), "invalid rename delay pair")
    check(args.output is None or not os.path.lexists(local_path(args.output)), "choose a new report")
    selections = [(local_path(b), digest(bp.lower()), local_path(c), digest(cp.lower())) for b, bp, c, cp in args.pair]
    with ExitStack() as stack:
        if args.output:
            output = local_path(args.output)
            WindowsFiles().parents(stack, output.parent, set())
            destination = output.parent.resolve(strict=True)/output.name
            name = destination.name.casefold()
            reserved = (name in ("session.json", "owner.json", "started.json", "rename.json") or
                        (name.startswith("scheduler-") and name.endswith(".etl")))
            for b, _, c, _ in selections:
                for folder in (b, c):
                    case = folder.resolve(strict=False)
                    check(destination != case and destination not in case.parents and not (destination.parent == case and reserved),
                          "comparison output occupies an original capture path")
        exe_pin, adapter, read_original = stack.enter_context(comparison_reader(args))
        sides = {}

        def read(folder, pin):
            selection = (str(folder), pin)
            if selection not in sides:
                sides[selection] = read_original(folder, pin)
            return sides[selection]

        pairs = [(read(b, bp), read(c, cp)) for b, bp, c, cp in selections]
        report = dict(schema=comparison.SCHEMA, reader_sha256=exe_pin, latency_adapter=adapter,
                      **comparison.summarize(pairs, delay_plan, builds=builds))
        marked = delay_plan is not None or any("rename_delay" in arm for pair in pairs for arm in pair)
        if builds is not None:
            report.update(schema=proof.PREFIX+"_issuer_build_comparison.v1", issuer_build_sha256=builds)
        elif marked:
            report.update(schema=proof.PREFIX+"_rename_delay_comparison.v1", rename_delay_pair_ms=delay_plan)
        state, pin = write_comparison(args, report)
    receipt = dict(schema=proof.PREFIX+"_wait_comparison_receipt.v1", status=state, report_sha256=pin,
                   planned_pairs=report["planned_pairs"], compared_pairs=report["compared_pairs"])
    if builds is not None:
        receipt.update(schema=proof.PREFIX+"_issuer_build_comparison_receipt.v1", issuer_build_sha256=builds)
    elif marked:
        receipt.update(schema=proof.PREFIX+"_rename_delay_comparison_receipt.v1", rename_delay_pair_ms=delay_plan)
    return receipt, int(state == "mismatch" or report["compared_pairs"] != report["planned_pairs"])


def failure_location(error):
    frame = error.__traceback__
    site = None
    while frame:
        path = Path(frame.tb_frame.f_code.co_filename)
        if path.parent == HERE and path.name in proof.TRACE_FAILURE_FILES:
            site = path.name, frame.tb_lineno
        frame = frame.tb_next
    if site is None:
        return "Trace failure."
    code = getattr(error, "winerror", None)
    win32 = " Win32 " + str(code) if type(code) is int and 0 <= code <= 0xffffffff else ""
    return f"Trace failure at {site[0]} line {site[1]}.{win32}"


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    # argparse can write help or an error before parsing the source directory.
    folders = []
    for i, word in enumerate(sys.argv[1:], 1):
        option, equals, inline = word.partition("=")
        if option not in ("--directory", "--pair"):
            continue
        values = ([inline] if equals else []) + sys.argv[i+1:i+4]
        for value in (values[:1] if option == "--directory" else values[:3:2]):
            try:
                folders.append(local_path(value))
            except (OSError, ValueError):
                return 2
    try:
        if not safe_sinks(*folders):
            return 2
    except (OSError, ValueError):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    campaign = modes.add_parser("campaign", allow_abbrev=False, help="register, capture and replay scheduled NTFS wait pairs")
    if sys.argv[1:2] == ["campaign"]:
        from io_rename_wait_campaign import arguments
        arguments(campaign)
    new = modes.add_parser("capture", allow_abbrev=False)
    saved = modes.add_parser("replay", allow_abbrev=False)
    paired = modes.add_parser("compare", allow_abbrev=False, help="compare repeated pairs of independently recorded directory waits")
    clean = modes.add_parser("cleanup", allow_abbrev=False)
    for sub in (new, saved, clean):
        sub.add_argument("--directory", required=True)
    for sub in (new, saved, paired):
        sub.add_argument("--exe", required=True)
        sub.add_argument("--exe-sha256", required=True)
    new.add_argument("--slot", type=int, choices=(1, 2), default=2)
    new.add_argument("--notification-api", choices=("basic", "extended"), default="extended")
    capture_plan = new.add_mutually_exclusive_group()
    capture_plan.add_argument("--ready-stack", action="store_true",
                     help="record ReadyThread stacks for the basic wait or combine with --wait-objects for either notification API")
    capture_plan.add_argument("--driver-notify", action="store_true",
                              help="record driver dispatch and completion events for the two watched directories")
    new.add_argument("--wait-objects", action="store_true",
                     help="retain read-only references to both original events and compare them with the scheduler wait and driver records")
    new.add_argument("--terminal-source", choices=("event", "port"),
                     help="retain the two terminal OVERLAPPED results, optionally checking a private completion port")
    new.add_argument("--wait-ms", type=int, default=1200)
    new.add_argument("--rename-delay-ms", type=int, metavar="MS",
                     help="mark and time a controlled 0..30000 ms pause before the owned rename with --wait-objects")
    saved.add_argument("--session-sha256", required=True)
    paired.add_argument("--pair", nargs=4, action="append", required=True, metavar=("BASE_DIR", "BASE_SESSION_SHA", "CAND_DIR", "CAND_SESSION_SHA"))
    treatment = paired.add_mutually_exclusive_group()
    treatment.add_argument("--rename-delay-pair", nargs=2, type=int, metavar=("BASE_MS", "CAND_MS"),
                           help="compare two explicitly marked delay settings with all other recorded controls matched")
    treatment.add_argument("--issuer-build-pair", nargs=2, metavar=("BASE_SHA256", "CAND_SHA256"),
                           help="require these two live issuer images with the same workload and one common replay reader")
    paired.set_defaults(driver_terminals=False, stack_image=(), stack_pdb=(), stack_build_etl=None)
    for sub in (saved, paired):
        sub.add_argument("--wait-latency", nargs=2, required=sub is paired, metavar=("CPU_ADAPTER_ZIP", "SHA256"),
                         help="compare blocked and ready time for the retained directory event with Microsoft TraceProcessor")
    saved.add_argument("--driver-terminals", action="store_true",
                       help="check file-provider terminal status against the two recorded notification IRPs")
    saved.add_argument("--stack-build-etl", nargs=2, metavar=("ETL", "SHA256"), help="compare a same-host image-ID merge to the original wait")
    saved.add_argument("--stack-image", nargs=2, action="append", default=[], metavar=("PE", "SHA256"),
                       help="identify sampled functions in a pinned ntoskrnl.exe or ntfs.sys")
    saved.add_argument("--stack-pdb", nargs=2, action="append", default=[], metavar=("PDB", "SHA256"),
                       help="use a matching local public PDB for the supplied image")
    for sub in (saved, paired):
        dest = sub.add_mutually_exclusive_group(required=True)
        dest.add_argument("--output")
        dest.add_argument("--check-report")
    clean.add_argument("--owner-sha256", required=True)
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows ETW reader required")
        if not safe_sinks(*folders):
            return 2
        if args.mode == "campaign":
            from io_rename_wait_campaign import execute
            receipt, code = execute(args, comparison_reader, write_comparison)
        elif args.mode == "replay":
            receipt, code = replay(args, local_path(args.directory))
        elif args.mode == "compare":
            receipt, code = compare_runs(args)
        elif args.mode == "capture":
            from io_rename_trace_session import capture
            receipt, code = capture(args)
        else:
            from mutex_scheduler_session import recover_session
            receipt, code = recover_session(args, prefix=proof.PREFIX, enable_flags=proof.FLAGS)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError) as error:
        if safe_sinks(*folders):
            print("Invalid rename trace input or failed I/O.", file=sys.stderr)
            print(failure_location(error), file=sys.stderr)
        return 2
    return (write_result(encoded(receipt)) or code) if safe_sinks(*folders) else 2


if __name__ == "__main__":
    raise SystemExit(main())
