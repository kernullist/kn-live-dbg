"""Plan or replay the incremental cost of ETW around cooperative pending READs. Never loads the fixture."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from etl_reader_process import WindowsFiles, file_hash, own_reader_lifetime
from mutex_wait_evidence import decode
from owned_module_benchmark import check, encoded, sha, uint
import pending_read_cost as cost
import pending_read_final as final
import pipe_scheduler_clock as clock
from saved_etl_comparison import MAX_ETL, digest, local_path, write_result
import scheduler_pending_reads

MEASURE = runpy.run_path(str(HERE / "measure-scheduler-waits.py"))


def scheduler(files, reader, reader_pin, folder, record, note, etl, size, closure):
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "comparison.json"
        args = [sys._base_executable, "-I", "-B", HERE / "measure-scheduler-waits.py",
                "--exe", reader, "--exe-sha256", reader_pin, "--etl", etl, "--etl-sha256", note["etl_sha256"],
                "--read-run", folder / "result.json", record["trace_run_sha256"], "--output", report]
        p = subprocess.run(args, capture_output=True, timeout=300)
        check(p.returncode in (0, 1) and not p.stderr, "scheduler replay failed")
        receipt = decode(p.stdout)
        with files.hold(report) as stream:
            raw = stream.read()
        body = decode(raw)
        version = 33 if "trace_page_audit" in closure else 28
        if version == 33:
            audit = closure["trace_page_audit"]
            check(receipt["trace_page_audit_verified"] is (audit["status"] == "evaluated")
                  and all(receipt[k] == audit[k] for k in ("trace_page_replies_matched", "trace_page_rejections_matched")),
                  "different page audit receipt")
        check(receipt["schema"] == f"kn.scheduler_wait_receipt.v{version}" and receipt["report_sha256"] == sha(raw)
              and body["schema"] == f"kn.scheduler_wait_overlap.v{version}" and body["status"] == receipt["status"]
              and body["status"] == ("partial" if p.returncode else "evaluated")
              and body["reader_sha256"] == reader_pin and body["etl_sha256"] == note["etl_sha256"]
              and uint(body["etl_bytes"]) == size and body["pending_read_final"] == closure
              and receipt["trace_run_ledger_verified"] is (closure["status"] == "evaluated")
              and receipt["trace_read_clock_matched"] is (body["pending_read_comparison"]["offset_ticks"] is not None)
              and receipt["matched_read_episodes"] == scheduler_pending_reads.counts(
                  body["pending_read_comparison"])["matched_read_episodes"], "different scheduler replay")
        return receipt


def source(files, root, reader, reader_pin, index, record, note):
    folder = root / str(index)
    with ExitStack() as stack:
        parents = set()

        def acquire(path, pin, limit):
            path, stream, length = MEASURE["lease"](stack, files, path, pin, parents, limit)
            return path, stream.read(length)

        reads = scheduler_pending_reads.load(folder / "launch.knioschedule", note["trace_launch_sha256"], acquire)
        session = receipt = None
        witness = (None, None)
        size = 0
        if record["traced"]:
            pin = note["trace_read_clock_sha256"]
            directory = folder / "scheduler"
            _, raw = acquire(directory / "session.knioschedule", pin, clock.LIMIT)
            witness = clock.load_reads(raw, pin, reads, note["etl_sha256"])
            session = witness[0]
            etl, _, size = MEASURE["lease"](stack, files, directory / session["etl_file"], note["etl_sha256"],
                                            parents, MAX_ETL)
        else:
            check(not os.path.lexists(folder / "scheduler"), "unexpected scheduler directory for control")
        closure = final.assess(note, record["trace_run_sha256"], reads, witness, note["etl_sha256"])
        if record["traced"]:
            receipt = scheduler(files, reader, reader_pin, folder, record, note, etl, size, closure)
        return reads, closure, session, receipt, size


def replay(files, stack, root, tail, reader, reader_pin):
    tail = digest(tail.lower())
    plan, entries, interrupted = cost.chain(files, stack, root, tail)
    check(plan["reader_sha256"] == reader_pin, "different or missing reader")
    if reader is not None:
        reader = local_path(reader)
        files.parents(stack, reader.parent, set())
        check(file_hash(stack.enter_context(files.hold(reader))) == reader_pin, "reader SHA-256 mismatch")
        own_reader_lifetime()
    report = cost.evaluate(plan, entries, interrupted,
                           lambda i, record, note: source(files, root, reader, reader_pin, i, record, note))
    report["trace_cost_prefix_sha256"] = tail
    return report


def safe():
    return all(not stat.S_ISREG(os.fstat(s.fileno()).st_mode) for s in (sys.stdout, sys.stderr) if s)


def main():
    if not safe():
        return 2
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    once = MEASURE["Once"]
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action=once, metavar="NEW_DIRECTORY")
    mode.add_argument("--replay", action=once, nargs=2, metavar=("DIRECTORY", "LAST_SHA256"))
    parser.add_argument("--pairs", action=once, type=int, choices=cost.COUNTS, help="plan only, default 2")
    parser.add_argument("--control", action="count", help="plan both arms with the logger off")
    parser.add_argument("--page-audit", action="count", help="require the page outcome ledger on both arms of a new plan")
    parser.add_argument("--exe", action=once, help="local x64 KnLiveDbg reader for off/on replay")
    parser.add_argument("--exe-sha256", action=once, help="trusted reader pin for both off/on planning and replay")
    parser.add_argument("--details", action="store_true", help="include per-attempt evidence and gaps")
    parser.add_argument("--check-report", action=once, metavar="SHA256", help="compare on replay")
    args = parser.parse_args()
    files = WindowsFiles()
    pin = digest(args.exe_sha256.lower()) if args.exe_sha256 is not None else None
    with ExitStack() as stack:
        if args.plan is not None:
            check(args.page_audit in (None, 1) and args.control in (None, 1) and bool(args.control) == (pin is None) and args.exe is None
                  and not args.details and args.check_report is None, "choose --control or --exe-sha256 when planning")
            order = cost.plan_series(files, stack, local_path(args.plan), args.pairs or 2, bool(args.control), pin,
                                     page_audit=bool(args.page_audit))
            return write_result(encoded(order))
        check(args.page_audit is None and args.control is None and args.pairs is None and (args.exe is None) == (pin is None),
              "invalid READ replay options")
        expected = digest(args.check_report.lower()) if args.check_report is not None else None
        report = replay(files, stack, local_path(args.replay[0]), args.replay[1], args.exe, pin)
        version = 2 if report["plan"]["schema"] == cost.PREFIX + "_plan.v2" else 1
        receipt = dict(schema=cost.PREFIX + f"_receipt.v{version}", status=report["status"], control=report["plan"]["control"],
                       trace_control_hz=report["plan"]["trace_control_hz"], trace_cost_sha256=sha(encoded(report)),
                       trace_cost_prefix_sha256=report["trace_cost_prefix_sha256"], overall=report["overall"],
                       by_first=report["by_first"])
        if args.details:
            receipt["report"] = report
        if expected is not None:
            receipt["matched"] = receipt["trace_cost_sha256"] == expected
        return write_result(encoded(receipt)) or int(report["status"] != "evaluated" or not receipt.get("matched", True))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, AssertionError, subprocess.TimeoutExpired,
            RecursionError, IndexError, AttributeError) as error:
        if safe():
            print("pending READ cost measurement failed:", type(error).__name__, file=sys.stderr)
        raise SystemExit(2)
