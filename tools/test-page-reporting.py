"""Exercise page reporting and optionally challenge native trial receipts."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

TOOL = Path(__file__).with_name("analyze-page-reporting.py")
M = runpy.run_path(str(TOOL))
CHECK = M["CHECK"]
Oracle = CHECK["Oracle"]
decode = M["LOAD"]["unique_object"]


def reject(oracle, fn, label):
    try:
        fn()
    except (AssertionError, KeyError, TypeError, ValueError):
        oracle.check(True, label)
    else:
        raise AssertionError(f"accepted invalid {label}")


def controls(oracle):
    stages = M["stages"]
    page = dict(close_end_us="0", close_ok=True, outcome="published", writer_return_us="21")
    detail = dict(schema="kn.page_reporting.v1", timeline_valid=True, hash_start_us="1", hash_end_us="3",
                  event_start_us="4", event_ready_us="6", push_start_us="17", push_end_us="18",
                  pressure_waits="2", first_wait_us="8", pressure_sleep_us="8", pressure_peak="384",
                  capture_depth_before="511", capture_accepted=True, stop_observed=True)
    page["reporting"] = detail
    expected = dict(close_to_hash=1, hash_call=2, hash_to_event=1, event_build=2, ready_to_push=11,
                    capture_push=1, push_to_return=3, pressure_sleep=8, close_to_return=21)
    oracle.check(stages(oracle, page) == expected, "sleep is nested and does not stretch the partition")
    full = dict(detail, capture_depth_before="512", capture_accepted=False)
    oracle.check(stages(oracle, dict(page, reporting=full)) == expected, "event loss preserves a successful file")
    failed = dict(page, outcome="create_failed", close_end_us=None, close_ok=False, dispatched_us="0")
    oracle.check(stages(oracle, failed) is None, "reporting a failure has no close latency")
    for key, value in (("timeline_valid", 1), ("schema", ""), ("hash_start_us", "4"), ("hash_end_us", None),
                       ("event_start_us", "7"), ("event_ready_us", "9"), ("first_wait_us", "5"),
                       ("first_wait_us", "18"), ("pressure_peak", "383"), ("pressure_peak", "513"),
                       ("pressure_waits", "0"), ("pressure_sleep_us", "10"), ("pressure_sleep_us", "-1"),
                       ("push_start_us", "19"), ("push_end_us", "22"), ("capture_depth_before", "512"),
                       ("stop_observed", 0), ("capture_accepted", 1), ("capture_accepted", False), ("capture_depth_before", "0511"),
                       ("pressure_waits", str(2 ** 64))):
        modified = dict(page, reporting={**detail, key: value})
        reject(oracle, lambda: stages(Oracle(), modified), key)
    instant = dict(detail, **dict.fromkeys(M["FIELDS"][1:-1], "0"), pressure_waits="0", pressure_peak="0",
                   pressure_sleep_us="0", first_wait_us=None)
    oracle.check(not any(stages(oracle, dict(page, reporting=instant, writer_return_us="0")).values()),
                 "zero is a valid clock")
    histogram = CHECK["page_histogram"]
    verify = M["verify_histogram"]
    known = [0] * 18
    complete = histogram(known + [17])
    verify(oracle, complete, known, 1)
    false_rank = dict(complete, p50_upper_us="31")
    reject(oracle, lambda: verify(Oracle(), false_rank, known, 1), "unattainable median")
    reject(oracle, lambda: verify(Oracle(), dict(complete, max_us="0"), [17], 18), "missing maximum")
    reject(oracle, lambda: verify(Oracle(), dict(complete, p99_upper_us="23"), known, 1), "invalid bucket")
    reject(oracle, lambda: verify(Oracle(), dict(complete, p99_upper_us="0"), known, 1), "missing tail")
    reject(oracle, lambda: decode([("id", "a"), ("id", "b")]), "duplicate receipt field")


def native(oracle, path):
    raw = path.read_bytes()
    record = json.loads(raw, object_pairs_hook=decode)
    result = M["analyze"](record)
    oracle.check(result["all_receipts_present"] is False and
                 [t["missing_receipts"] for t in result["trials"]] == [0, 0, 17] and
                 [t["reporting_intervals"]["close_to_return"]["samples"] for t in result["trials"]] == [272, 272, 255],
                 "only surviving receipts enter the exact quantiles")
    expected = dict(result, receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=None)
    for extra, code in (([], 0), (["--require-complete"], 3)):
        run = subprocess.run([sys.executable, "-B", str(TOOL), "--input", str(path), *extra],
                             timeout=90, capture_output=True)
        oracle.check(run.returncode == code and json.loads(run.stdout) == expected, "CLI replay and coverage policy")
    with tempfile.TemporaryDirectory() as folder:
        broken = Path(folder) / "duplicate.json"
        broken.write_bytes(raw.replace(b'{', b'{"schema":"a",', 1))
        run = subprocess.run([sys.executable, "-B", str(TOOL), "--input", str(broken)], timeout=90, capture_output=True)
        oracle.check(run.returncode == 1 and not run.stdout, "malformed replay produces no result")

    draining, resume, stop = record["trials"]
    shutdown = stop["summary"]["shutdown"]
    tail = shutdown["reporting"]
    for obj, key, wrong in (
        (record, "driver_loaded", True), (draining, "observed_wait_us", "0"),
        (draining["io"][0], "reporting", None), (draining["io"][1], "id", draining["io"][0]["id"]),
        (resume, "consumer_action_us", "0"), (resume["counters"], "diagnostic_queue_peak", "384"),
        (resume["io"][191]["reporting"], "capture_depth_before", "382"),
        (resume["io"][192]["reporting"], "pressure_peak", "384"),
        (resume["summary"], "active_wait_since_us", "0"),
        (stop, "io", stop["io"][:-1]), (stop, "captures", stop["captures"][:-1]),
        (stop["reopened"][-1], "sha256", "0" * 64), (stop["captures"][-1], "id", "0:0"),
        (stop["io"][192], "writer_shutdown", True), (stop["io"][192]["reporting"], "stop_observed", False),
        (stop["io"][-1]["reporting"], "capture_depth_before", "511"),
        (stop["collection"], "complete_jobs", "255"), (stop["counters"], "diagnostic_queue_dropped", "17"),
        (stop["counters"], "source_continuity_lost", "33"), (stop["summary"], "completion", "close"),
        (tail, "receipt_rejected", "16"), (tail, "capture_rejected", "17"), (tail, "receipt_unknown", "1"),
        (tail["pressure_sleep"], "max_us", "1"), (tail["hash_call"], "samples", "62"),
        (tail["close_to_return"], "p99_upper_us", "2"), (shutdown["read_call"], "samples", "62"),
        (shutdown["read_end_to_failed_return"], "samples", "1"),
    ):
        old = obj[key]
        try:
            obj[key] = wrong
            reject(oracle, lambda: M["analyze"](record), key)
        finally:
            obj[key] = old
    oracle.check(M["analyze"](record) == result, "replay is repeatable")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="native --self-test page-reporting JSON")
    parser.add_argument("--scheduler-input", type=Path, help="native --self-test publication-scheduler JSON")
    args = parser.parse_args()
    oracle = Oracle()
    controls(oracle)
    if args.input:
        native(oracle, args.input)
    if args.scheduler_input:
        record = json.loads(args.scheduler_input.read_bytes(), object_pairs_hook=decode)
        CHECK["product_pages"](oracle, record)
        M["reporting"](oracle, record["initial_pages"], record["initial_io"])
        for trial in record["page_runs"]:
            M["reporting"](oracle, trial["summary"], trial["io"])
    print(f"page reporting checks={oracle.checks} passed")


if __name__ == "__main__":
    main()
