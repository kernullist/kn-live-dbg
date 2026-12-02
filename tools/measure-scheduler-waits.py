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
from owned_module_benchmark import check, encoded, publish_new, uint
from saved_etl_comparison import MAX_ETL, MIB, digest, local_path, original, outputs_safe, write_result


def lease(stack, files, path, pin, parents, limit=None):
    path = local_path(path)
    files.parents(stack, path.parent, parents)
    stream = stack.enter_context(files.hold(path))
    size = os.fstat(stream.fileno()).st_size
    check(outputs_safe(sys.argv[1:], stream) and (limit is None or 0 < size <= limit), "input size or output alias")
    check(file_hash(stream) == digest(pin.lower()), "input SHA-256 mismatch")
    stream.seek(0)
    return path, stream, size


def measure_thread(program, pinned, etl, pin, size, root, files, directory, page_size, max_pages, *, dispatch=False):
    spans, queries, omitted = [], [], Counter()
    view = dict(pid=root[0], tid=root[1], lifetimes=None, spans=spans, pages=queries, gaps=[], qpc_hz=None, log_mode=None)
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
        rows = page["switches"]
        matches = uint(header["interval_source"]["matched_switches"])
        check(
            len(rows) == min(page_size, matches - after)
            and all(row["match_ordinal"] == n for n, row in enumerate(rows, after + 1)),
            "incomplete scheduler page",
        )
        gaps = scheduler.scheduler_spans(page, root, spans, omitted, dispatch=dispatch)
        if gaps:
            view["gaps"].extend(gaps)
            break
        after += len(rows)
        if after == matches:
            check(page["next_after"] is None, "unexpected continuation")
            break
        check(rows and page["next_after"] == after < matches, "invalid scheduler cursor")
    else:
        view["gaps"].append("scheduler_page_budget")
    check(
        all(mutex.tick(a["qpc"][1]) < mutex.tick(b["qpc"][0]) for a, b in zip(spans, spans[1:])),
        "selected thread has overlapping scheduler intervals",
    )
    view["unqualified_switch_ins"] = dict(omitted)
    return view


def main():
    if not outputs_safe(sys.argv[1:]):
        return 2
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for source in ("etl", "exe"):
        p.add_argument("--" + source, required=True)
        p.add_argument("--" + source + "-sha256", required=True)
    p.add_argument("--capture", help="original cooperative mutex capture with launch witnesses")
    p.add_argument("--capture-sha256")
    p.add_argument("--left", nargs=2, type=int, metavar=("PID", "TID"))
    p.add_argument("--right", nargs=2, type=int, metavar=("PID", "TID"))
    p.add_argument("--page-size", type=int, default=128)
    p.add_argument("--max-pages", type=int, default=32, help="maximum native pages per thread")
    p.add_argument("--output", help="publish the full report as a new private file")
    args = p.parse_args()
    check(
        os.name == "nt" and 1 <= args.page_size <= 128 and 1 <= args.max_pages <= 256,
        "requires Windows and valid page limits",
    )
    check(
        bool(args.capture) == bool(args.capture_sha256)
        and ((args.capture and not args.left and not args.right) or (not args.capture and args.left and args.right)),
        "select an original capture or two PID/TID pairs",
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
        else:
            roots = [args.left, args.right]
        check(
            all(0 < uint(v, 0xFFFFFFFE) for root in roots for v in root) and roots[0][1] != roots[1][1],
            "two distinct selected thread IDs required",
        )
        private = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        etl_pin = args.etl_sha256.lower()
        views = [
            measure_thread(exe, image, etl, etl_pin, size, root, files, private, args.page_size, args.max_pages)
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
        report["status"] = "partial" if partial else "evaluated"
        check(file_hash(trace) == etl_pin and outputs_safe(sys.argv[1:]), "ETL or output path changed")
        raw = encoded(report)
        if output:
            pin = publish_new(output, lambda f: f.write(raw))
            raw = encoded(
                dict(
                    schema="kn.scheduler_wait_receipt.v1",
                    status=report["status"],
                    report_sha256=pin,
                    overlapping_waits=len(common),
                )
            )
        return write_result(raw) or int(partial)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ValueError, OSError, KeyError, TypeError, UnicodeError, RecursionError) as exc:
        if outputs_safe(sys.argv[1:]):
            print(f"scheduler wait measurement failed: {exc}", file=sys.stderr)
        raise SystemExit(2)
