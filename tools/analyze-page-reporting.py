"""Verify private page reporting receipts and isolate work after file close."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

LOAD = runpy.run_path(str(Path(__file__).with_name("analyze-publication-load.py")))
CHECK = LOAD["CHECK"]
unsigned = LOAD["unsigned"]
distribution = LOAD["distribution"]
TRIALS = ("draining", "resume_waiting", "stop_waiting")
FIELDS = ("close_end_us", "hash_start_us", "hash_end_us", "event_start_us", "event_ready_us",
          "push_start_us", "push_end_us", "writer_return_us")
PARTS = ("close_to_hash", "hash_call", "hash_to_event", "event_build", "ready_to_push",
         "capture_push", "push_to_return")
STAGES = PARTS + ("pressure_sleep", "close_to_return")


def stages(oracle, page):
    report = page["reporting"]
    oracle.check(report["schema"] == "kn.page_reporting.v1" and report["timeline_valid"] is True,
                 "known page reporting schema and valid timeline")
    published = page["outcome"] == "published"
    start = page["close_end_us"] if page["close_end_us"] is not None else page["dispatched_us"]
    clocks = [unsigned(start), *(unsigned(report[k]) for k in FIELDS[1:-1]), unsigned(page["writer_return_us"])]
    oracle.check(clocks == sorted(clocks), "ordered hashing, event, insertion and return")
    depth = unsigned(report["capture_depth_before"])
    oracle.check(depth <= 512 and report["capture_accepted"] is (depth < 512) and
                 type(report["stop_observed"]) is bool, "locked admission depth and stop state")
    waits, sleep, peak = (unsigned(report[k]) for k in ("pressure_waits", "pressure_sleep_us", "pressure_peak"))
    if waits:
        first = unsigned(report["first_wait_us"])
        oracle.check(384 <= peak <= 512 and clocks[4] <= first <= clocks[5] and sleep <= clocks[5] - first,
                     "sleep belongs to an observed pressure interval")
    else:
        oracle.check(report["first_wait_us"] is None and peak == sleep == 0, "no invented pressure")
    if not published:
        return None
    oracle.check(page["close_end_us"] is not None and page["close_ok"] is True, "completed file endpoint")
    values = {k: b - a for k, a, b in zip(PARTS, clocks, clocks[1:])}
    oracle.check(sum(values.values()) == clocks[-1] - clocks[0], "non-overlapping close-to-return partition")
    values.update(pressure_sleep=sleep, close_to_return=clocks[-1] - clocks[0])
    return values


def verify_histogram(oracle, actual, known, missing):
    if not missing:
        oracle.check(actual == CHECK["page_histogram"](known), "exact receipt-derived reporting histogram")
        return
    # A dropped receipt never becomes a zero-duration observation. Check
    # constraints implied by the surviving subset and the finished count.
    n = len(known) + missing
    maximum = unsigned(actual["max_us"])
    oracle.check(unsigned(actual["samples"]) == n and maximum >= max(known, default=0),
                 "full histogram includes the surviving observations")
    # If the maximum has not survived, one missing value must be
    # reserved for it. The remaining unknowns can occupy any bucket.
    known = list(known)
    if maximum not in known:
        known.append(maximum)
        missing -= 1
    prior = 0
    for percent in (50, 95, 99):
        value = unsigned(actual[f"p{percent}_upper_us"])
        rank = (n * percent + 99) // 100
        low = (value + 1) // 2
        oracle.check(not (value & (value + 1)) and prior <= value and low <= maximum and
                     sum(x <= value for x in known) + missing >= rank and sum(x < low for x in known) < rank and
                     (rank != n or maximum <= value), "bucket compatible with partial observations")
        prior = value


def reporting(oracle, summary, rows, truncated=False):
    oracle.check(summary["active_wait_since_us"] is None, "no pressure wait after join")
    segments = []
    for phase in ("normal", "shutdown"):
        group = summary[phase]
        report = group["reporting"]
        members = [r for r in rows if (r["writer_shutdown"] or r["capture_shutdown"]) == (phase == "shutdown")]
        missing = 17 if phase == "shutdown" and truncated else 0
        rejected = 16 if missing else 0
        observed = [p["reporting"] for p in members]
        attempts = len(members) + missing
        oracle.check(unsigned(group["attempts"]) == attempts and report["capture_accepted"] == str(attempts - rejected)
                     and report["receipt_accepted"] == str(len(members)) and report["receipt_rejected"] == str(missing)
                     and report["capture_rejected"] == str(rejected) and
                     report["capture_unknown"] == report["receipt_unknown"] == report["invalid_timelines"] == "0",
                     f"{phase} capture and receipt insertions reconcile independently")
        waits = [unsigned(r["pressure_waits"]) for r in observed]
        sleep = [unsigned(r["pressure_sleep_us"]) for r in observed]
        oracle.check(all(r["capture_accepted"] is True and type(r["stop_observed"]) is bool for r in observed)
                     and unsigned(report["stop_observed"]) == sum(r["stop_observed"] for r in observed) + missing
                     and unsigned(report["throttled_pages"]) == sum(w > 0 for w in waits)
                     and unsigned(report["pressure_waits"]) == sum(waits)
                     and unsigned(report["pressure_sleep_us"]) == sum(sleep), "reporting phase and pressure totals")
        intervals = [values for values in (stages(oracle, p) for p in members) if values is not None]
        for key in STAGES:
            values = [v[key] for v in intervals]
            if missing and key == "pressure_sleep":
                # Stop was observed on every missing page. There are no
                # additional waits in the native totals.
                oracle.check(report[key] == CHECK["page_histogram"](values + [0] * missing),
                             "no sleep on the missing stopped pages")
            else:
                verify_histogram(oracle, report[key], values, missing)
        segments.extend(intervals)
    lost = sum(unsigned(summary[phase]["reporting"]["receipt_rejected"]) for phase in ("normal", "shutdown"))
    throttled = sum(unsigned(p["reporting"]["pressure_waits"]) > 0 for p in rows)
    return dict(reporting_coverage="partial" if lost else "complete",
                missing_receipts=lost, visible_receipts=len(rows), throttled_pages=throttled,
                reporting_intervals={k: distribution(x[k] for x in segments) for k in STAGES})


def check_trial(oracle, trial):
    name, summary, rows = trial["name"], trial["summary"], trial["io"]
    stopping = name == "stop_waiting"
    capture = unsigned(trial["capture_id"])
    visible = 255 if stopping else 272
    captures = trial["captures"]
    files = trial["reopened"]
    oracle.check(summary["schema"] == "kn.page_publication.v1" and summary["clock_domain"] == "collector_steady_us"
                 and summary["scope"] == "finished_page_writer_attempts" and
                 summary["completion"] == "full_write_flush_and_close" and
                 summary["percentiles"] == "log2_bucket_upper_bounds" and unsigned(summary["collection_id"]) > 0 and capture > 0 and
                 len(rows) == visible and len(files) == 272 and len(captures) == (256 if stopping else 272),
                 "post-join capture, receipt and file populations")
    oracle.check(captures == files[:len(captures)], "capture events agree with reopened pages")
    previous = last_queued = 0
    for i, file in enumerate(files):
        content = i.to_bytes(2, "little") + bytes([i % 251]) * 4094
        oracle.check(file == {"id": f"{capture}:{4096 * i}", "sha256": hashlib.sha256(content).hexdigest()},
                     "reopened bytes independent of event availability")
        if i >= visible:
            continue
        row = rows[i]
        oracle.check(row["id"] == file["id"] and last_queued <= unsigned(row["read_start_us"]),
                     "read and page identity in FIFO order")
        previous = CHECK["page_row"](oracle, row, summary, content, "ReadProcessMemory", False, stopping and i >= 193,
                                     "published", previous)
        last_queued = unsigned(row["queued_us"])
        details = row["reporting"]
        oracle.check(details["stop_observed"] is (stopping and i >= 192), "stop observed while reporting")
        if not stopping:
            # Only the page writer produces events after the request. A
            # running producer rechecks for room before inserting.
            oracle.check(unsigned(details["capture_depth_before"]) <= min(383, 1 + 2 * i) and
                         unsigned(details["pressure_peak"]) <= min(385, 1 + 2 * i),
                         "active producer has room and respects the production count")
        if stopping or (name == "resume_waiting" and i < 192):
            oracle.check(unsigned(details["capture_depth_before"]) == 1 + 2 * i,
                         "undrained request plus two events per earlier page")
        if stopping:
            oracle.check((unsigned(details["pressure_waits"]) > 0) == (i == 192),
                         "only the in-flight capture waits at stop")
    oracle.check(last_queued <= unsigned(rows[0]["dispatched_us"]), "read pass before writer")
    if name == "draining":
        oracle.check(trial["observed_wait_us"] is None and trial["consumer_action_us"] is None,
                     "no controlled hold in draining trial")
    else:
        info = rows[192]["reporting"]
        oracle.check(unsigned(trial["observed_wait_us"]) == unsigned(info["first_wait_us"]) <=
                     unsigned(trial["consumer_action_us"]) <= unsigned(info["push_start_us"]) and
                     unsigned(info["pressure_peak"]) == 385 and unsigned(info["pressure_waits"]) > 0,
                     "first wait observed before consumer action")
    counters = trial["counters"]
    oracle.check(counters["capture_requests_traversed"] == "1" and counters["capture_read_bytes"] == str(272 * 4096)
                 and counters["capture_failures"] == counters["persistence_queue_dropped"] == "0" and
                 counters["diagnostic_queue_dropped"] == ("33" if stopping else "0") and
                 counters["source_continuity_lost"] == ("17" if stopping else "0"), "loss categories")
    observed_peak = unsigned(counters["diagnostic_queue_peak"])
    required_peak = max(max(unsigned(p["reporting"]["capture_depth_before"]) + 1,
                            unsigned(p["reporting"]["pressure_peak"])) for p in rows)
    oracle.check(required_peak <= observed_peak <= (512 if stopping else 385) and
                 (not stopping or observed_peak == 512) and (name != "resume_waiting" or observed_peak == 385),
                 "diagnostic high water")
    collection = trial["collection"]
    CHECK["collection_contract"](oracle, collection)
    oracle.check(collection["collection_id"] == summary["collection_id"] and collection["final"] is True and
                 collection["writer_finished"] is True and collection["admitted"] == collection["attempts"] ==
                 collection["complete_jobs"] == "272" and collection["rejected"] == "0" and
                 collection["closure_outcome"] == collection["publication_outcome"] == "complete" and
                 unsigned(collection["shutdown_attempts"]) == (79 if stopping else 0) and
                 unsigned(collection["normal_attempts"]) == (193 if stopping else 272), "file outcome versus reporting")
    if stopping:
        # Reconcile the full native population without inserting guesses
        # for the 17 missing timestamps into any latency distribution.
        for group, count in (("normal", 193), ("shutdown", 79)):
            actual = summary[group]
            members = [p for p in rows if p["writer_shutdown"] == (group == "shutdown")]
            failed = ("exception", "budget_exhausted", "create_failed", "write_failed", "flush_failed", "close_failed")
            outcomes = dict.fromkeys(failed, "0")
            outcomes["published"] = str(count)
            oracle.check(actual["attempts"] == str(count) and actual["outcomes"] == outcomes
                         and actual["read_end_to_failed_return"] == CHECK["page_histogram"]([])
                         and actual["invalid_timelines"] == actual["no_read_origin"] == actual["capture_shutdown"] == "0"
                         and unsigned(actual["writer_shutdown"]) == (count if group == "shutdown" else 0),
                         "native successful page population")
            for key, (a, b) in CHECK["PAGE_STAGES"].items():
                verify_histogram(oracle, actual[key], [unsigned(p[b]) - unsigned(p[a]) for p in members],
                                 count - len(members))
    else:
        CHECK["page_summary"](oracle, summary, rows)
    return {"name": name, "counters": counters, "reopened": len(files), "captures": len(captures),
            **reporting(oracle, summary, rows, stopping)}


def analyze(data, *, mixed_page_limit=384, mixed_requests=1, writer_first=False):
    oracle = CHECK["Oracle"]()
    if data["schema"] == "kn.publication_load_test.v1":
        LOAD["analyze"](data, mixed_page_limit=mixed_page_limit,
                        mixed_requests=mixed_requests, writer_first=writer_first)
        trials = []
        for run in data["runs"]:
            rows = [j for j in run["jobs"] if j["schema"] == "kn.page_io.v1"]
            summary = run["status"]["page_publication_json"]
            oracle.check(all("reporting" in p for p in rows), "load predates page reporting or is incomplete")
            oracle.check(all(p["reporting"]["stop_observed"] is False for p in rows), "no global stop in load trials")
            trials.append({"name": run["name"], **reporting(oracle, summary, rows)})
    else:
        oracle.check(data["schema"] == "kn.page_reporting_test.v1" and data["driver_loaded"] is False and
                     data["passed"] is True and data["clock_domain"] == "collector_steady_us" and
                     tuple(r["name"] for r in data["trials"]) == TRIALS, "complete owned trials")
        trials = [check_trial(oracle, trial) for trial in data["trials"]]
    return {"schema": "kn.page_reporting_analysis.v1", "checks": oracle.checks, "trials": trials,
            "all_receipts_present": all(t["missing_receipts"] == 0 for t in trials)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private UTF-8 JSON from page-reporting or publication-load")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--require-complete", action="store_true",
                        help="exit 3 if any raw page receipts are missing")
    args = parser.parse_args()
    binary = None
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "page-reporting"], timeout=300)
        if hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("executable changed during the run")
    else:
        raw = args.input.read_bytes()
    result = analyze(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=LOAD["unique_object"]))
    result.update(receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=binary)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 3 if args.require_complete and not result["all_receipts_present"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"page-reporting analysis failed ({reason})", file=sys.stderr)
        sys.exit(1)
