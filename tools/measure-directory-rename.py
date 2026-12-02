"""Capture or replay an owned NTFS rename, its actual notification and the wait that returned."""
import argparse
from contextlib import ExitStack
import io
import os
from pathlib import Path
import runpy
import stat
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parent))
from etl_reader_process import WindowsFiles, file_hash
from io_rename_evidence import ACTOR_LIMIT, PACKAGE_LIMIT, MATCHED_RELATIONS, assess
import io_wait_study as study
from owned_module_benchmark import check, encoded, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, record_bytes, write_result


def capture(args, *, observe_directory=None, observe_watches=None, before_rename=None):
    check(os.name == "nt", "live acquisition requires Windows")
    from io_rename_actor import RenameActor
    check(1 <= args.wait_ms <= 30000, "invalid wait duration")
    output, exe = local_path(args.output), local_path(args.exe)
    files = WindowsFiles()
    collect = runpy.run_path(str(Path(__file__).with_name("measure-io-waits.py")))["acquire"]
    api = getattr(args, "notification_api", "extended")
    check(api in ("basic", "extended"), "invalid notification API")
    terminal = getattr(args, "terminal_source", None)
    object_mode = getattr(args, "wait_objects", False)
    if object_mode and terminal is None:
        terminal = "event"
    timed = api == "extended" and (getattr(args, "time_submission", False) or bool(terminal))
    plan = SimpleNamespace(change_witness=api == "extended", basic_change_witness=api == "basic", wait_all=False, completion_port=False, wait_ms=args.wait_ms,
                           timed_change_witness=timed, terminal_source=terminal, samples=512, interval_ms=12, exe_sha256=digest(args.exe_sha256.lower()))
    with ExitStack() as held:
        parents = set()
        files.parents(held, output.parent, parents)
        check(not os.path.lexists(output), "choose a new capture file")
        files.parents(held, exe.parent, parents)
        pinned = held.enter_context(files.hold(exe))
        check(file_hash(pinned) == plan.exe_sha256, "collector digest mismatch")
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=".kn-rename-") as temp, ExitStack() as handles:
            work = Path(temp)
            files.parents(handles, work, parents)
            folders = [work/"first", work/"second"]
            for folder in folders:
                folder.mkdir()
                files.parents(handles, folder, parents)
            if observe_watches is not None:
                observe_watches(folders)
            actor = RenameActor(files, handles, folders[args.slot-1], work/"journal.bin", before_rename=before_rename)
            if object_mode:
                from io_wait_object_capture import HeldWaitObjects
                actor.wait_objects = HeldWaitObjects(actor)
                handles.callback(actor.wait_objects.close)
            waits = collect(plan, work, files, exe, pinned, folders, sample_hook=actor.sample, rename_handles=actor.references,
                            wait_objects=actor.wait_objects)
            evidence = actor.finish()
            if observe_directory is not None:
                observe_directory(actor)
        sources = dict(schema="kn.io_basic_rename_capture.v1" if api == "basic" else "kn.io_rename_capture.v1",
                       wait_capture=record_bytes(io.BytesIO(encoded(waits)), study.PACKAGE_LIMIT),
                       rename_actor=record_bytes(io.BytesIO(encoded(evidence)), ACTOR_LIMIT))
        if timed:
            sources["schema"] = "kn.io_timed_rename_capture.v1"
        if terminal:
            sources["schema"] = "kn.io_" + api + "_result_rename_capture.v1"
        if object_mode:
            from io_wait_objects import SOURCE_LIMIT
            sources["schema"] = "kn.io_" + api + "_object_rename_capture.v1"
            sources["wait_objects"] = record_bytes(io.BytesIO(encoded(actor.wait_objects.evidence)), SOURCE_LIMIT)
        data = encoded(sources)
        check(len(data) <= PACKAGE_LIMIT, "rename package exceeds byte limit")
        report = assess(sources, sha(data))
        pin = publish_new(output, lambda stream: stream.write(data))
    return report, pin, "captured"


def replay(args):
    source = local_path(args.capture)
    pin = digest(args.sha256.lower())
    check(stat.S_ISREG(source.stat().st_mode), "use a regular capture")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(source, flags), "rb") as stream:
        check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode) and outputs_safe(sys.argv[1:], stream), "invalid input or output alias")
        raw = stream.read(PACKAGE_LIMIT+1)
    check(len(raw) <= PACKAGE_LIMIT and sha(raw) == pin, "rename capture extent or SHA-256 mismatch")
    report = assess(study.decode(raw), pin)
    data = encoded(report)
    if args.check_report:
        return report, pin, "matched" if digest(args.check_report.lower()) == sha(data) else "mismatch"
    output = local_path(args.output)
    with ExitStack() as stack:
        if os.name == "nt":
            WindowsFiles().parents(stack, output.parent, set())
        check(not os.path.lexists(output), "choose a new report file")
        publish_new(output, lambda stream: stream.write(data))
    return report, pin, "written"


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    new = modes.add_parser("capture", help="create two temporary directories and rename one new private file", allow_abbrev=False)
    new.add_argument("--exe", required=True)
    new.add_argument("--exe-sha256", required=True)
    new.add_argument("--slot", type=int, choices=(1, 2), default=2)
    new.add_argument("--notification-api", choices=("basic", "extended"), default="extended")
    new.add_argument("--wait-objects", action="store_true", help="query both original event objects through retained read-only references")
    new.add_argument("--wait-ms", type=int, default=1200)
    new.add_argument("--output", required=True)
    saved = modes.add_parser("replay", help="compare the retained actor, file and wait observations", allow_abbrev=False)
    saved.add_argument("--capture", required=True)
    saved.add_argument("--sha256", required=True)
    dst = saved.add_mutually_exclusive_group(required=True)
    dst.add_argument("--output")
    dst.add_argument("--check-report")
    args = parser.parse_args()
    try:
        report, pin, status = capture(args) if args.mode == "capture" else replay(args)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"Directory rename comparison failed: {exc}", file=sys.stderr)
        return 2
    receipt = dict(schema="kn.io_rename_receipt.v1", status=status, relation=report["relation"],
                   capture_sha256=pin, report_sha256=sha(encoded(report)))
    code = int(status == "mismatch" or report["relation"] not in MATCHED_RELATIONS)
    if "held_wait_objects" in report:
        receipt["held_wait_object_status"] = report["held_wait_objects"]["status"]
        code |= int(receipt["held_wait_object_status"] != "both_dispatcher_events_observed")
    return (write_result(encoded(receipt)) or code) if outputs_safe(sys.argv[1:]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
