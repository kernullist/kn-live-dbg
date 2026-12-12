"""Capture and replay the intersection and results of two cooperating Windows mutex waits."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import stat
import subprocess
import sys

# Use the repository readers when Python is invoked in isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import mutex_wait_evidence as evidence
from etl_reader_process import WindowsFiles
from owned_module_benchmark import check, encoded, publish_new, sha
from saved_etl_comparison import digest, local_path, outputs_safe, write_result


def read_input(stack, path, expected, limit):
    path = local_path(path)
    check(stat.S_ISREG(path.stat().st_mode), "a regular saved file is required")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    stream = stack.enter_context(os.fdopen(os.open(path, flags), "rb"))
    check(stat.S_ISREG(os.fstat(stream.fileno()).st_mode) and outputs_safe(sys.argv[1:], stream), "invalid input or output alias")
    raw = stream.read(limit + 1)
    check(len(raw) <= limit and sha(raw) == digest(expected.lower()), "input size or SHA-256 mismatch")
    return raw


def destination(stack, value):
    path = local_path(value)
    if os.name == "nt":
        WindowsFiles().parents(stack, path.parent, set())
    check(not os.path.lexists(path), "a new output file is required")
    return path


class Once(argparse.Action):
    def __call__(self, parser, args, value, option_string=None):
        check(getattr(args, self.dest, None) is None, "repeated mutex input")
        setattr(args, self.dest, value)


def main():
    if sys.argv[1:2] == ["--actor"]:
        from mutex_wait_capture import actor
        return actor(sys.argv[2:])
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    live = modes.add_parser("capture", allow_abbrev=False, help="record two owned mutex participants and the selected WCT collector")
    live.add_argument("--exe", required=True)
    live.add_argument("--exe-sha256", required=True)
    live.add_argument("--scenario", choices=evidence.LOCAL_SCENARIOS, required=True,
                      help="serial starts the reverse wait after the first recorded timeout")
    live.add_argument("--scheduler-witness", action="store_true", help="record launch command digests and clock bounds for an ETL comparison")
    live.add_argument("--output", required=True, help="new private capture file")
    session = modes.add_parser("capture-scheduler", allow_abbrev=False, help="start an owned kernel ETL and capture both mutex participants")
    session.add_argument("--exe", required=True)
    session.add_argument("--exe-sha256", required=True)
    session.add_argument("--scenario", choices=evidence.SCENARIOS, required=True)
    session.add_argument("--directory", required=True, help="new private acquisition directory")
    close = modes.add_parser("stop-scheduler", allow_abbrev=False, help="recover an interrupted owned kernel tracing session")
    close.add_argument("--directory", required=True)
    close.add_argument("--owner-sha256", required=True)
    replay = modes.add_parser("replay", allow_abbrev=False, help="compare original participant transcripts and WCT rounds")
    extract = modes.add_parser("extract", allow_abbrev=False, help="write one original source to a new file")
    for sub in (replay, extract):
        sub.add_argument("--capture", required=True, action=Once)
        sub.add_argument("--sha256", required=True, action=Once)
    extract.add_argument("--source", choices=("wct", "journal"), required=True)
    extract.add_argument("--output", required=True)
    compare = modes.add_parser("compare", allow_abbrev=False, help="check separately pinned WCT and cooperative application records")
    for source in ("wct", "journal"):
        compare.add_argument("--" + source, required=True, action=Once)
        compare.add_argument("--" + source + "-sha256", required=True, action=Once)
    for sub in (replay, compare):
        sub.add_argument("--graph", action="count", help="derive time-bounded waits, owners and potential cycles")
        sub.add_argument("--at-qpc", action=Once, help="select one QPC tick within the graph's half-open intervals")
        sub.add_argument("--check-graph", action=Once, help="check the exact graph output against a saved SHA-256")
    args = parser.parse_args()
    if args.mode in ("replay", "compare"):
        check(args.graph == 1 or (args.graph is None and args.at_qpc is None and args.check_graph is None),
              "expected one --graph for a point or graph check")
    with ExitStack() as stack:
        if args.mode in ("capture-scheduler", "stop-scheduler"):
            check(os.name == "nt", "scheduler capture requires Windows")
            from mutex_scheduler_session import capture_session, recover_session
            folder = local_path(args.directory)
            protected = [folder / name for name in ("owner.json", "session.json", "started.json", "waits.json")]
            if folder.is_dir():
                protected.extend(folder.glob("scheduler-*.etl"))
            if not outputs_safe(list(map(str, protected))):
                return 2
            result, code = (capture_session if args.mode == "capture-scheduler" else recover_session)(args)
            return write_result(encoded(result)) or code
        if args.mode == "capture":
            check(os.name == "nt", "live mutex capture requires Windows")
            from mutex_wait_capture import record
            path = destination(stack, args.output)
            package = record(args)
            raw = encoded(package)
            check(len(raw) <= evidence.PACKAGE_LIMIT, "capture exceeds byte limit")
            sources = evidence.unpack(package)
            report = evidence.assess(sources["wct"], sources["journal"])
            pin = publish_new(path, lambda stream: stream.write(raw))
            result = dict(schema="kn.mutex_wait_receipt.v1", capture_sha256=pin, status=report["status"],
                          intersections=len(report["intersections"]))
        else:
            if args.mode == "compare":
                wct = read_input(stack, args.wct, args.wct_sha256, evidence.SERIES_LIMIT)
                journal = read_input(stack, args.journal, args.journal_sha256, evidence.JOURNAL_LIMIT)
            else:
                raw = read_input(stack, args.capture, args.sha256, evidence.PACKAGE_LIMIT)
                sources = evidence.unpack(evidence.decode(raw))
                wct, journal = sources["wct"], sources["journal"]
            if args.mode in ("replay", "compare") and args.graph:
                from mutex_wait_graph import render
                result, code = render(wct, journal, args.at_qpc, args.check_graph)
                if not outputs_safe(sys.argv[1:]):
                    return 2
                return write_result(encoded(result)) or code
            report = result = evidence.assess(wct, journal)
            if args.mode == "extract":
                path = destination(stack, args.output)
                pin = publish_new(path, lambda stream: stream.write(sources[args.source]))
                result = dict(schema="kn.mutex_wait_source.v1", source=args.source, source_sha256=pin, status=report["status"])
        if not outputs_safe(sys.argv[1:]):
            return 2
        return write_result(encoded(result)) or int(report["status"] != "evaluated")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, TypeError, RecursionError, subprocess.TimeoutExpired) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"mutex wait measurement failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
