"""Capture the installed Windows Event Utility reading immutable snapshots from a registered corpus."""
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile

from etl_reader_process import WindowsFiles, file_hash, run_reader
from event_reader_execution import CONFIGURATIONS, HOST_SCHEMA, SCHEMA, SNAPSHOT_NAME, canonical, capture_config, query_arguments, selections
from file_read_scope import signing_key
from owned_module_benchmark import check, sha
from retained_corpus import MAX_DOCUMENT, OutputCollision, seal, visit_original
from saved_etl_comparison import DIAGNOSTIC, MIB, local_path, original, outputs_safe


def capture(args, stream, corpus, cases, originals, declared_config, host_plan=None, *, submission_template=None, decode=None):
    check(os.name == "nt", "native event acquisition requires Windows")
    timeout = 30000 if args.native_timeout_ms is None else args.native_timeout_ms
    check(1 <= timeout <= 600000, "event reader timeout must be 1..600000 ms")
    files = WindowsFiles()
    program = files.system_directory / "wevtutil.exe"
    key_path, output = map(local_path, (args.native_signing_key, args.native_event_capture))
    with ExitStack() as stack:
        parents = set()
        for path in (program, key_path, output):
            files.parents(stack, path.parent, parents)
        check(not os.path.lexists(output), "choose a new event reader run path")
        key_stream = stack.enter_context(files.hold(key_path))
        image = stack.enter_context(files.hold(program))
        if not outputs_safe((), key_stream) or not outputs_safe((), image):
            raise OutputCollision("output aliases an event reader input")
        key = signing_key(key_stream)
        public = key.public_key().public_bytes_raw()
        check(file_hash(image) == args.native_reader_sha256, "installed event reader differs from its expected SHA-256")
        groups = selections(cases)
        config = capture_config(groups, declared_config)
        if submission_template is not None:
            check(submission_template["tool"]["binary_sha256"] == args.native_reader_sha256 and declared_config == config,
                  "submission reader image or configuration differs from registration")
        body = dict(source_package_sha256=args.sha256, corpus_sha256=args.plan_sha256, capture_nonce=args.capture_nonce,
                    os_build=sys.getwindowsversion().build, reader_sha256=args.native_reader_sha256,
                    reader_identity=files.file_identity(image), config_sha256=config, timeout_ms=timeout, sources={}, queries=[])
        schema = SCHEMA
        if host_plan is not None:
            from event_source_provenance import PLAN, local_dns_name, local_instance
            host = (local_instance if host_plan["schema"] == PLAN else local_dns_name)(host_plan["capture_nonce"])
            check(host_plan["reader"] == dict(key_sha256=sha(public), host_sha256=host), "reader differs from the enrolled host or key")
            body["host_enrollment"] = dict(plan_sha256=args.event_host_plan[1], host_sha256=host)
            schema = HOST_SCHEMA
        stage = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=output.parent, prefix=".kn-event-")))
        files.parents(stack, stage, parents)
        retained = {args.native_reader_sha256: program}
        def keep(pin, raw):
            if pin not in retained:
                path = stage / pin
                with path.open("xb") as destination:
                    destination.write(raw)
                retained[pin] = path
        keep(config, CONFIGURATIONS[config])
        snapshot = stage / SNAPSHOT_NAME
        completed = 0
        for pin, numbers in groups.items():
            with ExitStack() as source:
                if pin in originals:
                    with snapshot.open("xb") as destination:
                        visit_original(stream, pin, originals[pin], destination.write)
                    source.callback(snapshot.unlink)
                    held = source.enter_context(files.hold(snapshot))
                    check(file_hash(held) == pin, "event reader snapshot differs from the retained original")
                    body["sources"][pin] = files.file_identity(held)
                else:
                    body["sources"][pin] = None
                for number in numbers:
                    attempt = None
                    if pin in originals:
                        argv = query_arguments(config, number)
                        attempt = run_reader(program, argv, stage, timeout, MIB, files, image, measure_process=True, report_final_exit=True)
                        attempt["arguments_sha256"] = sha(canonical(argv))
                        for name, limit in (("stdout", MIB), ("stderr", DIAGNOSTIC)):
                            raw, _ = original(attempt[name], limit)
                            keep(attempt[name]["retained_sha256"], raw)
                            del attempt[name]["base64"]
                        completed += (attempt["state"] == "exited" and attempt["exit_code"] == 0 and
                                      attempt["image_binding"]["status"] == "matched" and attempt["process_times"]["win32"] == 0)
                    body["queries"].append(dict(artifact_sha256=pin, windows_event_record_id=number, attempt=attempt))
        check(file_hash(image) == args.native_reader_sha256, "event reader image changed during capture")
        if submission_template is not None:
            from event_reader_execution import SUBMISSION_SCHEMA, query_rows
            from event_submission import produce
            from event_type_adjudication import BINARY, parse_observation
            schema = SUBMISSION_SCHEMA
            body.setdefault("host_enrollment", None)
            queries = query_rows(body, observe=lambda pin: parse_observation(retained[pin].read_bytes()))
            submission = produce(submission_template, cases, stream, originals, decode, body, queries)
            raw = canonical(submission)
            check(len(raw) <= MAX_DOCUMENT, "event submission exceeds 8 MiB")
            body["results_sha256"] = sha(raw)
            keep(body["results_sha256"], raw)
            binary = sum(row["outcome"] in BINARY for row in submission["assessments"])
        envelope = canonical(dict(schema=schema, public_key=public.hex(), body=body,
                                  signature=key.sign(schema.encode() + b"\0" + canonical(body)).hex()))
        check(len(envelope) <= MAX_DOCUMENT, "event reader execution record exceeds 8 MiB")
        receipt = seal(output, corpus, envelope, retained.values(), retained.keys(), require_all=True)
    total = len(body["queries"])
    report = dict(schema="kn.benchmark_event_reader_capture.v1", package_sha256=receipt["package_sha256"],
                  source_package_sha256=args.sha256, corpus_sha256=args.plan_sha256, controller_key_sha256=sha(public),
                  reader_sha256=args.native_reader_sha256, registered_queries=total, successful_process_exits=completed)
    complete = completed == total
    if submission_template is not None:
        report.update(schema="kn.benchmark_event_submission_capture.v1", results_sha256=body["results_sha256"],
                      submitted_cases=len(cases), binary_decisions=binary)
        complete = complete and binary == len(cases)
    return report, int(not complete)
