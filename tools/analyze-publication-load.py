"""Check a private publication-load recording and measure source/writer overlap."""
import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

CHECK = runpy.run_path(str(Path(__file__).with_name("test-publication-scheduling.py")))
NAMES = ("pages", "mixed", "capacity", "stop_in_page")
IMAGE, BUNDLE, PAGE = "image_reads", "evidence_bundle", "captured_page"


def unsigned(text):
    if (not isinstance(text, str) or not text.isascii() or not text.isdigit() or len(text) > 20
            or str(int(text)) != text or int(text) >= 1 << 64):
        raise ValueError("expected a canonical unsigned clock or count")
    return int(text)


def distribution(values):
    ordered = sorted(values)
    n = len(ordered)
    result = {"samples": n, "sum_us": sum(ordered), "max_us": ordered[-1] if n else None}
    for p in (50, 95, 99):
        result[f"p{p}_us"] = ordered[(p * n + 99) // 100 - 1] if n else None
    return result


def intervals(rows, start, end):
    return [(unsigned(row[start]), unsigned(row[end])) for row in rows]


def covered(windows, spans):
    """Count each instant at most once per window, even for concurrent waits."""
    merged = []
    for a, b in sorted(spans):
        if b < a:
            raise ValueError("reversed service interval")
        if b == a:
            continue
        if merged and a <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(b, merged[-1][1]))
        else:
            merged.append((a, b))
    starts = [a for a, _ in merged]
    cumulative = [0]
    for a, b in merged:
        cumulative.append(cumulative[-1] + b - a)

    def until(t):
        i = bisect_right(starts, t) - 1
        if i < 0:
            return 0
        return cumulative[i] + min(t, merged[i][1]) - starts[i]

    values = []
    for a, b in windows:
        if b < a:
            raise ValueError("reversed observation window")
        values.append(until(b) - until(a))
    return values


def measure(pages, images, bundles, sweeps):
    reads = intervals([p for p in pages if p["read_source"]], "read_start_us", "read_end_us")
    waits = intervals(pages, "queued_us", "dispatched_us")
    queue = [b - a for a, b in waits]
    service = {name: intervals(rows, "dispatched_us", "writer_return_us")
               for name, rows in ((PAGE, pages), (IMAGE, images), (BUNDLE, bundles))}
    service["manifest"] = intervals(sweeps, "manifest_start_us", "manifest_end_us")
    occupied = sorted(span for spans in service.values() for span in spans)
    if any(a < prev for (_, prev), (a, _) in zip(occupied, occupied[1:])):
        raise ValueError("writer jobs or manifests overlap")
    operations = {"write": intervals(pages, "write_start_us", "write_end_us"),
                  "flush": intervals(pages, "flush_start_us", "flush_end_us"),
                  "write_through_close": intervals(pages, "write_start_us", "close_end_us"),
                  "page_service": service[PAGE]}
    operations["write_or_flush"] = operations["write"] + operations["flush"]
    overlap = {}
    for key, windows in operations.items():
        positive = [v for v in covered(reads, windows) if v]
        overlap[key] = distribution(positive)
    costs = {name: sum(covered(waits, spans)) for name, spans in service.items()}
    other = sum(queue) - sum(costs.values())
    if other < 0:
        raise ValueError("double-counted service")
    pending = {}
    for name, jobs in ((IMAGE, images), (BUNDLE, bundles)):
        common = covered(waits, intervals(jobs, "queued_us", "dispatched_us"))
        pending[name] = {"wait": distribution(q for q, t in zip(queue, common) if t),
                         "pending_overlap_us": sum(common),
                         "own_wait": distribution(b - a for a, b in intervals(jobs, "queued_us", "dispatched_us"))}
    return {"read_calls": len(reads), "zero_length_reads": sum(a == b for a, b in reads),
            "read_overlap": overlap, "page_wait": distribution(queue), "wait_during_service_us": costs,
            "wait_outside_service_us": other, "waiting_with": pending,
            "read_to_close": distribution(unsigned(p["close_end_us"]) - unsigned(p["read_end_us"])
                                          for p in pages if p["read_source"])}


def check_status(oracle, run, counts, page_limit=384, requests=1):
    name, status = run["name"], run["status"]
    live = name in ("pages", "mixed")
    refused = int(name == "capacity")
    stopping = name == "stop_in_page"
    pages = counts[PAGE]
    counters = {k: unsigned(v) for k, v in status.items() if not k.endswith("_json")}
    expected = {"capture_requests_queued": requests if live else 0, "capture_requests_traversed": requests if live else 0,
                "capture_pending": 0, "capture_read_bytes": pages * 4096 if live else 0,
                "capture_read_failed_bytes": 0, "capture_known_unreadable_bytes": 0,
                "capture_failures": refused, "capture_queue_dropped": 0,
                "persistence_queue_peak": page_limit if live else pages, "persistence_queue_dropped": refused,
                "diagnostic_queue_dropped": 0, "source_continuity_lost": 0,
                "image_read_sets_dropped": 0, "evidence_bundles_dropped": 0}
    for key, value in expected.items():
        oracle.check(counters[key] == value, f"{name} {key}")
    oracle.check(0 < counters["diagnostic_queue_peak"] <= 512 and
                 (counters["capture_backpressure_waits"] > 0) == live and
                 (counters["capture_backpressure_us"] > 0) == live, "observed producer throttle or retained control")
    report = status["publication_scheduling_json"]
    families = CHECK["contract"](oracle, report)
    oracle.check(len(report["families"]) == 4 and set(families) == set(counts), "each family accounted once")
    for kind, count in counts.items():
        family = families[kind]
        oracle.check(unsigned(family["admitted"]) == count and
                     unsigned(family["rejected"]) == (refused if kind == PAGE else 0), "admission boundary")
        shutdown = int(stopping and kind == IMAGE)
        for phase, attempts in (("normal", count - shutdown), ("shutdown", shutdown)):
            values = family[phase]
            oracle.check(values["complete"] == values["attempts"] == values["file_publications"] == str(attempts)
                         and values["journal_commits"] == str(attempts if kind == IMAGE else 0)
                         and values["partial"] == values["failed"] == values["invalid_clocks"] == "0",
                         f"{name} {kind} {phase} dispatch, file and commit outcomes")
    session = status["collection_timing_json"]
    CHECK["collection_contract"](oracle, session)
    oracle.check(session["writer_finished"] and session["final"] and session["closure_outcome"] == "complete" and
                 session["publication_outcome"] == ("partial" if refused else "complete") and
                 session["invalid_clocks"] == session["protocol_errors"] == session["sweep_metadata_gaps"] ==
                 session["sweep_publication_failures"] == "0", "final collection outcome")
    oracle.check(session["admitted"] == session["attempts"] == session["complete_jobs"] == str(sum(counts.values()))
                 and unsigned(session["rejected"]) == refused and unsigned(session["shutdown_attempts"]) == int(stopping)
                 and unsigned(session["normal_attempts"]) == sum(counts.values()) - int(stopping),
                 "rejection separate from processed jobs and shutdown")
    timeline = [unsigned(session["start_ms"]), unsigned(session["first_known_queue_ms"])]
    for phase in session["phases"]:
        timeline.extend((unsigned(phase["start_ms"]), unsigned(phase["end_ms"])))
    timeline.append(unsigned(session["writer_end_ms"]))
    oracle.check(timeline == sorted(timeline), "collection clock ordered separately")
    oracle.check(unsigned(run["replayed"]) == counts[IMAGE] and
                 unsigned(run["segments"]) == (counts[IMAGE] * 2 + 1 if counts[IMAGE] else 0),
                 "recovered read sets, dependent manifests and closure")
    return counters


def request_sizes(count):
    if count == 2:
        return (960, 64)
    if count in (1, 4):
        return (1024 // count,) * count
    raise ValueError("unknown capture workload")


def request_ordinals(run, count):
    if count == 2 and run["capture_request_profile"]["schema"] == "kn.capture_requests.v3":
        # The bootstrap image and evidence bundle also consume capture
        # IDs. Use the two observed range IDs, not the first two numbers.
        long_id, short_id = (unsigned(r["id"]) for r in run["capture_request_profile"]["requests"])
        bundles = [unsigned(j["id"]) for j in run["jobs"] if j.get("family") == BUNDLE]
        if (long_id != 1 or short_id != bundles[0] + 1 or
                any(short_id == unsigned(j["id"]) for j in run["jobs"] if j.get("family") in (IMAGE, BUNDLE))):
            raise ValueError("short range must follow the bootstrap evidence ID")
        return {long_id: 1, short_id: 2}
    return {i: i for i in range(1, count + 1)}


def check_pages(oracle, run, pages, page_limit=384, requests=1):
    live = run["name"] in ("pages", "mixed")
    summary = run["status"]["page_publication_json"]
    oracle.check(len(pages) == len(run["reopened"]), "one reopened file per page")
    first = unsigned(pages[0]["id"].split(":")[0])
    oracle.check(first > 0, "positive capture identity")
    offsets = {i: 0 for i in range(1, requests + 1)}
    ordinals = request_ordinals(run, requests)
    sizes = request_sizes(requests)
    previous = last_queue = 0
    for i, (page, file) in enumerate(zip(pages, run["reopened"])):
        source = i
        expected = f"{first}:{i * 4096}" if live else f"{first + i}:0"
        if requests > 1:
            # Bind the payload to the submitted range, independently of
            # which request the worker actually served at this ordinal.
            capture_id = unsigned(page["id"].split(":")[0])
            request = ordinals.get(capture_id)
            oracle.check(request in offsets and offsets[request] < sizes[request - 1], "known request and page range")
            source = sum(sizes[:request - 1]) + offsets[request]
            expected = f"{capture_id}:{offsets[request] * 4096}"
            offsets[request] += 1
        raw = source.to_bytes(2, "little")
        if live:
            raw += bytes([0x31 + source % 127]) * 4094
        oracle.check(page["id"] == expected == file["id"] and file["sha256"] == hashlib.sha256(raw).hexdigest(),
                     "admitted request, offset, reopened content and hash")
        previous = CHECK["page_row"](oracle, page, summary, raw, "ReadProcessMemory" if live else None,
                                     False, False, "published", previous)
        oracle.check(last_queue <= unsigned(page["read_start_us"] if live else page["queued_us"]),
                     "FIFO pages and sequential reads")
        last_queue = unsigned(page["queued_us"])
    CHECK["page_summary"](oracle, summary, pages)
    first_dispatch = unsigned(run["jobs"][0]["dispatched_us"])
    if live:
        oracle.check(unsigned(pages[page_limit - 1]["queued_us"]) <= first_dispatch,
                     "initial page population prepared before dispatch")
    else:
        oracle.check(last_queue <= first_dispatch, "retained inputs already queued")


def check_artifacts(oracle, run, pages, images, bundles, *, writer_first=False):
    stopping = run["name"] == "stop_in_page"
    status, sweeps, jobs = run["status"], run["sweeps"], run["jobs"]
    cid = status["collection_timing_json"]["collection_id"]
    if stopping:
        oracle.check([j.get("family", PAGE) for j in jobs] == [IMAGE, PAGE, IMAGE],
                     "independent page and later image were both pending")
        before, after = unsigned(run["stop_before_us"]), unsigned(run["stop_after_us"])
        page = pages[0]
        oracle.check(max(unsigned(j["queued_us"]) for j in jobs) <= unsigned(jobs[0]["dispatched_us"]) and
                     unsigned(page["dispatched_us"]) <= before <= after <= unsigned(page["write_start_us"]),
                     "stop bracketed by page dispatch and file write")
    else:
        oracle.check(run["stop_before_us"] is None and run["stop_after_us"] is None, "no artificial stop")
    for kind, rows in ((IMAGE, images), (BUNDLE, bundles)):
        image = kind == IMAGE
        absent = set() if image else {"first_read_start_us", "last_read_end_us", "reference_ready_us", "slice_ready_us",
                                      "journal_start_us", "segment_accepted_us", "journal_return_us"}
        for i, job in enumerate(rows):
            oracle.check(job["schema"] == "kn.artifact_io.v1" and job["timeline_valid"] is True and
                         unsigned(job["id"]) > 0 and job["producer_shutdown"] is False and
                         job["writer_shutdown"] is (stopping and i == 1) and job["file_published"] is True and
                         job["input_gaps"] is False and job["outcome"] == "complete" and
                         job["primary_in_transaction"] is image and job["journal_committed"] is image and
                         job["journal_indexed"] is image and job["journal_reused"] is False and
                         job["segment_sequence"] == (str(2 * i + 1) if image else None), "peer publication and phase")
            CHECK["decimal_ticks"](oracle, job, CHECK["ARTIFACT_CLOCKS"], absent)
            if image:
                latency = unsigned(job["segment_accepted_us"]) - unsigned(job["last_read_end_us"])
                oracle.check(job["retained_reads"] == job["timed_reads"] and unsigned(job["timed_reads"]) > 0 and
                             job["retained_bytes"] == job["timed_bytes"] and unsigned(job["timed_bytes"]) >= 4096 and
                             job["last_read_to_publication_us"] == str(latency), "image input and publication time")
            else:
                oracle.check(job["timed_reads"] == job["timed_bytes"] == "0" and
                             (job["retained_reads"], job["retained_bytes"]) == ("2", "40") and
                             job["last_read_to_publication_us"] is None, "no new read supplied for retained bundle")
            if not stopping:
                if i == 0:
                    if writer_first:
                        launch, = [a for a in run["consumer_activities"] if a["task"] == "writer_start"]
                        oracle.check(unsigned(launch["end_us"]) <= unsigned(job["queued_us"]),
                                     "first pair follows the writer launch call")
                    else:
                        oracle.check(unsigned(job["queued_us"]) <= unsigned(jobs[0]["dispatched_us"]),
                                     "first pair waiting at writer start")
                else:
                    oracle.check(unsigned(pages[i * 128 - 1]["writer_return_us"]) <= unsigned(job["queued_us"]),
                                 "new pair follows actual completed pages")
    oracle.check(len(sweeps) == len(images) == len({r["sweep_id"] for r in sweeps}), "one manifest per image")
    index = {j["id"]: i for i, j in enumerate(jobs)}
    for i, (source, row) in enumerate(zip(images, sweeps)):
        oracle.check(row["schema"] == "kn.sweep_io.v1" and row["clock_domain"] == "collector_steady_us" and
                     row["collection_id"] == cid and row["sweep_id"].startswith(cid + "-") and
                     row["trigger_read_set_id"] == source["id"] and row["at_collection_close"] is False and
                     row["writer_shutdown"] is stopping and row["ready_shutdown"] is (stopping and i == 1) and
                     row["journal_reused"] is False and row["segment_sequence"] == str(2 * i + 2) and
                     all(row[k] is True for k in ("file_published", "claim_written", "journal_committed",
                                                  "journal_indexed", "timeline_valid")), "manifest trigger and phase")
        other = row["interleaved_family"]
        # When the writer launches first, the independent queues can
        # change before the first sweep. Verify the actual intervening
        # job below, including its identity, times and manifest barrier.
        if not i and not writer_first:
            oracle.check(other == (PAGE if stopping else BUNDLE), "first selected independent job")
        missing = {"interleaved_start_us", "interleaved_end_us"} if other is None else set()
        CHECK["decimal_ticks"](oracle, row, CHECK["SWEEP_CLOCKS"], missing)
        oracle.check(unsigned(source["journal_return_us"]) <= unsigned(row["ready_us"])
                     <= unsigned(source["writer_return_us"]) <= unsigned(row["manifest_start_us"]),
                     "terminal readiness and image return")
        following = index[source["id"]] + 1
        if other is not None:
            oracle.check(other in (PAGE, BUNDLE) and following < len(jobs) and row["ready_shutdown"] is False,
                         "one independent job can pass")
            next_job = jobs[following]
            oracle.check(next_job.get("family", PAGE) == other and row["interleaved_id"] == next_job["id"] and
                         row["interleaved_start_us"] == next_job["dispatched_us"] and
                         row["interleaved_end_us"] == next_job["writer_return_us"], "intervening job identity")
            following += 1
        else:
            oracle.check(row["interleaved_id"] is None, "no phantom intervening job")
        if following < len(jobs):
            oracle.check(unsigned(row["manifest_end_us"]) <= unsigned(jobs[following]["dispatched_us"]),
                         "held manifest runs before further work")
    CHECK["sweep_stats"](oracle, status["sweep_publication_json"], sweeps, "shutdown" if stopping else "normal")


def analyze(record, *, mixed_page_limit=384, mixed_requests=1, writer_first=False):
    if writer_first and (mixed_page_limit not in (16, 128) or mixed_requests != 2):
        raise ValueError("writer-first order requires the two-request depth comparison")
    oracle = CHECK["Oracle"]()
    if mixed_page_limit not in (16, 128, 192, 384) or (mixed_page_limit in (16, 128) and mixed_requests != 2):
        raise ValueError("unknown page throttle")
    if mixed_requests not in (1, 2, 4) or (mixed_requests == 4 and mixed_page_limit != 384):
        raise ValueError("unknown request population")
    oracle.check(record["schema"] == "kn.publication_load_test.v1" and record["passed"] is True and
                 record["driver_loaded"] is False and record["clock_domain"] == "collector_steady_us" and
                 tuple(r["name"] for r in record["runs"]) == NAMES, "complete owned workload")
    output = []
    for run in record["runs"]:
        name, status, jobs = run["name"], run["status"], run["jobs"]
        page_limit = mixed_page_limit if name == "mixed" else 384
        requests = mixed_requests if name == "mixed" else 1
        if ("capture_request_profile" in run) != (requests > 1):
            raise ValueError("request profile must match the mixed population")
        if page_limit in (16, 128, 192):
            oracle.check(run.get("capture_queue_limit") == str(page_limit), "missing page depth marker")
            if requests == 2:
                oracle.check(run["capture_request_profile"]["schema"] == "kn.capture_requests.v3",
                             "two requests at reduced depth require submission while writing")
        elif "capture_queue_limit" in run:
            raise ValueError("unexpected page depth marker")
        oracle.check(len(jobs) == len({j["id"] for j in jobs}), "unique job IDs")
        session = status["collection_timing_json"]
        cid = session["collection_id"]
        oracle.check(unsigned(cid) > 0 and cid == status["page_publication_json"]["collection_id"]
                     == status["sweep_publication_json"]["collection_id"], "one collection per run")
        counts = {IMAGE: 4 if name == "mixed" else 2 if name == "stop_in_page" else 0,
                  BUNDLE: 4 if name == "mixed" else 0, "irp_capture": 0,
                  PAGE: 512 if name == "capacity" else 1 if name == "stop_in_page" else 1024}
        counters = check_status(oracle, run, counts, page_limit, requests)
        grouped = {k: [] for k in counts}
        last = 0
        for job in jobs:
            queued, dispatched, returned = (unsigned(job[key]) for key in ("queued_us", "dispatched_us", "writer_return_us"))
            oracle.check(job["collection_id"] == cid and job["clock_domain"] == "collector_steady_us" and
                         max(queued, last) <= dispatched <= returned, "serial writer and local clock")
            grouped[job.get("family", PAGE)].append(job)
            last = returned
        oracle.check({k: len(v) for k, v in grouped.items()} == counts, f"{name} exact family populations")
        pages, images, bundles = (grouped[k] for k in (PAGE, IMAGE, BUNDLE))
        check_pages(oracle, run, pages, page_limit, requests)
        check_artifacts(oracle, run, pages, images, bundles, writer_first=writer_first and name == "mixed")
        metrics = measure(pages, images, bundles, run["sweeps"])
        output.append({"name": name, "counters": counters, "publication_outcome": session["publication_outcome"],
                       "rejected": unsigned(session["rejected"]), "reopened_pages": len(pages),
                       "first_queue_to_end_ms": unsigned(session["writer_end_ms"]) - unsigned(session["first_known_queue_ms"]),
                       "read_calls_with_io": metrics["read_overlap"]["write_or_flush"]["samples"], **metrics})
    return {"schema": "kn.publication_load_analysis.v1", "checks": oracle.checks,
            "both_loads_overlap": all(r["read_calls_with_io"] > 0 for r in output[:2]), "runs": output}


def unique_object(items):
    value = dict(items)
    if len(value) != len(items):
        raise ValueError("duplicate receipt field")
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private UTF-8 JSON from --self-test publication-load")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--require-overlap", action="store_true",
                        help="exit 3 unless both native loads contain a read overlapping a write or flush")
    args = parser.parse_args()
    binary = None
    if args.exe:
        exe = args.exe.resolve(strict=True)
        binary = hashlib.sha256(exe.read_bytes()).hexdigest()
        raw = subprocess.check_output([str(exe), "--self-test", "publication-load"], timeout=300)
        if hashlib.sha256(exe.read_bytes()).hexdigest() != binary:
            raise ValueError("executable changed during the run")
    else:
        raw = args.input.read_bytes()
    result = analyze(json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_object))
    result.update(receipt_sha256=hashlib.sha256(raw).hexdigest(), binary_sha256=binary)
    print(json.dumps(result, ensure_ascii=True, separators=(",", ":")))
    return 3 if args.require_overlap and not result["both_loads_overlap"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, OSError,
            RecursionError, subprocess.SubprocessError) as error:
        reason = str(error) if isinstance(error, AssertionError) else type(error).__name__
        print(f"publication-load analysis failed ({reason})", file=sys.stderr)
        sys.exit(1)
