"""Measure TCP and UDP send and receive events within observed process lifetimes in a saved Windows ETL."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import etl_network_activity as network
from etl_reader_process import WindowsFiles, file_hash
from owned_module_benchmark import check, decimal, encoded, publish_new, sha
from saved_etl_comparison import MAX_ETL, digest, local_path, outputs_safe, write_result


class Once(argparse.Action):
    def __call__(self, parser, namespace, value, option_string=None):
        check(getattr(namespace, self.dest, None) is None, "repeated transfer option")
        setattr(namespace, self.dest, value)


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("etl", "reader"):
        parser.add_argument("--"+name, action=Once, required=True)
        parser.add_argument("--"+name+"-sha256", action=Once, required=True)
    parser.add_argument("--between-qpc", nargs=2, metavar=("START", "STOP"), action=Once,
                        help="include only transfers at or after START and strictly before STOP, using the full trace for lifetimes")
    parser.add_argument("--max-pages", type=int, action=Once, help="1 to 32 pages of 1024 activity marks (default 8)")
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--output", action=Once, help="write a new private report and print a private receipt")
    target.add_argument("--check-report", action=Once, help="replay and compare a private report SHA-256")
    args = parser.parse_args()
    check(os.name == "nt" and (args.max_pages is None or 1 <= args.max_pages <= 32), "requires Windows and a valid page limit")
    if args.between_qpc:
        start, stop = map(decimal, args.between_qpc)
        check(0 < start < stop <= 1 << 63, "invalid transfer interval")
    pin, reader_pin = digest(args.etl_sha256.lower()), digest(args.reader_sha256.lower())
    expected = digest(args.check_report.lower()) if args.check_report is not None else None
    files = WindowsFiles()
    with ExitStack() as stack:
        parents = set()

        def hold(argument, identity):
            path = local_path(argument)
            files.parents(stack, path.parent, parents)
            opened = stack.enter_context(files.hold(path))
            size = os.fstat(opened.fileno()).st_size
            check(0 < size <= MAX_ETL and outputs_safe(sys.argv[1:], opened), "input size or output alias")
            check(file_hash(opened) == identity, "input SHA-256 mismatch")
            opened.seek(0)
            return path, opened, size

        etl, trace, size = hold(args.etl, pin)
        exe, image, _ = hold(args.reader, reader_pin)
        output = None
        if args.output is not None:
            output = local_path(args.output)
            files.parents(stack, output.parent, parents)
            check(not os.path.lexists(output), "a new network activity report is required")
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        files.parents(stack, directory, parents)
        report = dict(schema="kn.network_activity.v1", etl_sha256=pin, etl_bytes=size)
        result = network.measure(report, (exe, image, etl, directory, files), reader_pin,
                                 args.max_pages or 8, interval=args.between_qpc)
        report.update(status=result["status"], network_activity=result)
        partial = result["status"] == "partial"
        check(file_hash(trace) == pin and file_hash(image) == reader_pin and outputs_safe(sys.argv[1:]), "transfer inputs changed")
        raw = encoded(report)
        if output or expected:
            identity = publish_new(output, lambda f: f.write(raw)) if output else sha(raw)
            receipt = dict(schema="kn.network_activity_receipt.v1", status=result["status"],
                           report_sha256=identity, **network.counts(result))
            if expected:
                receipt["matched"] = expected == identity
                partial |= not receipt["matched"]
            raw = encoded(receipt)
        return write_result(raw) or int(partial)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError, UnicodeError, RecursionError) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"network measurement failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
