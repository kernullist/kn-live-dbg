"""Capture or replay recorded event alerts per observed awake host-hour."""
import argparse
import os
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
if getattr(sys.flags, "safe_path", sys.flags.isolated):
    sys.path.insert(0, str(HERE))

import retained_corpus as archive
from owned_module_benchmark import encoded
from saved_etl_comparison import digest, outputs_safe, write_result


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    live = modes.add_parser("capture", allow_abbrev=False)
    for key in ("plan", "plan-sha256", "output", "signing-key"):
        live.add_argument("--" + key, required=True)
    live.add_argument("--notify-ready", action="store_true", help="flush subscription-ready to stderr after sampling the start watermark")
    read = modes.add_parser("replay", allow_abbrev=False)
    for key in ("package", "sha256", "plan-sha256"):
        read.add_argument("--" + key, required=True)
    read.add_argument("--get-original", metavar="SHA256", help="recover one original from the verified signed package")
    read.add_argument("--destination", metavar="NEW_FILE")
    args = parser.parse_args()
    if args.mode == "replay" and (args.get_original is None) != (args.destination is None):
        parser.error("--get-original and --destination belong together")
    try:
        import event_alert_burden as burden
        decode = runpy.run_path(str(HERE / "evaluate-corpus.py"))["decode_document"]
        if args.mode == "capture":
            if os.name != "nt":
                raise ValueError("live channel acquisition requires Windows")
            from capture_event_burden import capture
            raw = archive.document_bytes(args.plan)
            report, status = capture(args, raw, burden.registration(raw, args.plan_sha256, decode), decode)
        else:
            with archive.regular_file(args.package) as stream:
                plan, body, objects = burden.open_capture(stream, args.sha256, args.plan_sha256, decode)
                if args.get_original is not None:
                    pin = digest(args.get_original)
                    if pin not in objects:
                        raise ValueError("requested original is missing")
                    archive.restore(stream, args.destination, pin, objects[pin])
                    report, status = dict(schema="kn.benchmark_original_recovery.v1", package_sha256=args.sha256,
                                          corpus_sha256=args.plan_sha256, original_sha256=pin, original_bytes=objects[pin][1]), 0
                else:
                    report, status = burden.replay(stream, args.sha256, plan, body, objects)
                if not outputs_safe(sys.argv[1:], stream):
                    return 2
        if not outputs_safe(sys.argv[1:]):
            return 2
        return write_result(encoded(report)) or status
    except archive.OutputCollision:
        return 2
    except (ImportError, ValueError, TypeError, OSError, RecursionError, OverflowError) as exc:
        if outputs_safe(sys.argv[1:]):
            print("event burden measurement failed: " + str(exc), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
