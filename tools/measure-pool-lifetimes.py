"""Replay kernel pool allocation lifetimes around repeated work in a saved Windows trace."""
import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import etl_traceprocessor as sdk
from etl_reader_process import WindowsFiles, file_hash, reader_receipt, run_reader
from owned_module_benchmark import check, encoded, publish_new, sha
from pool_lifetime_diagnosis import diagnose
from pool_lifetime_age import compare_age
from saved_etl_comparison import MAX_ETL, MIB, digest, local_path, original, outputs_safe, write_result


def analyze(args):
    path = local_path(args.etl)
    source_pin = digest(args.sha256.lower())
    expected = digest(args.check_report.lower()) if args.check_report else None
    activity = uuid.UUID(args.activity)
    check(activity.int and str(activity) == args.activity.lower(), "expected a nonzero activity GUID")
    minimums = (args.min_steady_ms, args.min_followup_ms)
    check(all(1 <= value <= 2**31-1 for value in minimums), "invalid minimum observation time")
    group_index = args.diagnose_group
    detailed = group_index is not None
    check(not detailed or 0 <= group_index < 256, "group index must be between 0 and 255")
    aged = args.age_ms is not None
    check(not aged or (detailed and 1 <= args.age_ms <= 2**31-1), "invalid pool age or missing group")
    files = WindowsFiles()
    with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        held = set()
        files.parents(stack, path.parent, held)
        source = stack.enter_context(files.hold(path))
        check(outputs_safe(sys.argv[1:], source) and 0 < os.fstat(source.fileno()).st_size <= MAX_ETL and
              file_hash(source) == source_pin, "invalid original trace or digest")
        if args.output:
            output = local_path(args.output)
            files.parents(stack, output.parent, held)
            check(not os.path.lexists(output), "choose a new report")
        exe, image, adapter = sdk.admit(args.adapter, Path(temp), files, stack, held, pool=True)
        arguments = [str(path), source_pin, str(activity), *map(str, minimums)]
        if detailed:
            arguments.append(str(group_index))
        if aged:
            arguments.append(str(args.age_ms))
        attempt = run_reader(exe, arguments, Path(temp), 120000, MIB, files, image)
        receipt = reader_receipt(attempt)
        rows = None
        if (receipt["state"] == "exited" and receipt["exit_code"] == 0 and
                receipt["image_binding"] == dict(status="matched", win32_status=0)):
            raw, whole = original(attempt["stdout"], MIB)
            check(whole, "pool projection exceeds byte limit")
            rows = json.loads(raw)
            row_schema = "kn.pool_lifetime_diagnosis_rows.v1" if detailed else "kn.pool_lifetime_rows.v1"
            if aged:
                row_schema = "kn.pool_lifetime_age_rows.v1"
            check(rows["schema"] == row_schema and rows["source_sha256"] == source_pin and
                  rows["activity_id"] == str(activity) and (rows["min_steady_ms"], rows["min_followup_ms"]) == minimums and
                  rows["status"] in ("partial", "measured") and (rows["reason"] is None) == (rows["status"] == "measured"),
                  "pool projection does not match the request")
            sdk.verify_modules(rows["loaded_processing_modules"], ("Events", "Memory", "Processes", "Processing"))
            if detailed:
                check(type(rows["group_index"]) is int and rows["group_index"] == group_index,
                      "pool diagnosis group differs from the request")
        status = rows["status"] if rows is not None else "reader_unavailable"
        report = dict(schema="kn.pool_lifetime_study.v1", source_sha256=source_pin, activity_id=str(activity),
                      min_steady_ms=minimums[0], min_followup_ms=minimums[1], adapter=adapter, reader=receipt,
                      status=status, pool_projection=rows)
        if detailed:
            report.update(schema="kn.pool_lifetime_diagnosis.v1", group_index=group_index, diagnosis=diagnose(rows))
        if aged:
            comparison = compare_age(rows, args.age_ms)
            if status == "measured" and comparison["reason"] is not None:
                status = "partial"
            report.update(schema="kn.pool_lifetime_age.v1", status=status, pool_age_ms=args.age_ms,
                          pool_age_comparison=comparison)
        data = encoded(report)
        pin = sha(data)
        if args.output:
            check(publish_new(output, lambda f: f.write(data)) == pin, "published pool report differs")
        verification = "written" if args.output else "matched" if expected == pin else "mismatch"
    receipt_schema = "kn.pool_lifetime_diagnosis_receipt.v1" if detailed else "kn.pool_lifetime_receipt.v1"
    if aged:
        receipt_schema = "kn.pool_lifetime_age_receipt.v1"
    result = dict(schema=receipt_schema, status=status, report_sha256=pin, verification=verification)
    return result, int(status != "measured" or verification == "mismatch")


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--etl", required=True)
    parser.add_argument("--sha256", required=True, help="original ETL SHA-256")
    parser.add_argument("--activity", required=True, help="workload run GUID recorded in the ETL")
    parser.add_argument("--adapter", nargs=2, required=True, metavar=("ZIP", "SHA256"))
    parser.add_argument("--min-steady-ms", type=int, required=True)
    parser.add_argument("--min-followup-ms", type=int, required=True)
    parser.add_argument("--diagnose-group", type=int, metavar="INDEX",
                        help="compare explanations for one zero-based group in this activity's pool study")
    parser.add_argument("--age-ms", type=int, metavar="MS",
                        help="compare allocations at this age in --diagnose-group, 1 to 2147483647 ms")
    dest = parser.add_mutually_exclusive_group(required=True)
    dest.add_argument("--output")
    dest.add_argument("--check-report", metavar="SHA256")
    args = parser.parse_args()
    try:
        check(os.name == "nt", "Windows TraceProcessor required")
        result, code = analyze(args)
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        if outputs_safe(sys.argv[1:]):
            print("Invalid pool study input or failed I/O.", file=sys.stderr)
        return 2
    return (write_result(encoded(result)) or code) if outputs_safe(sys.argv[1:]) else 2


if __name__ == "__main__":
    raise SystemExit(main())
