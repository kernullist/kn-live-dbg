"""Replay private consumer gaps and overlap with observed writer waits."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

RECORD = runpy.run_path(str(Path(__file__).with_name("analyze-record-events.py")))
LOAD = RECORD["LOAD"]
CHECK = RECORD["CHECK"]
unsigned = RECORD["unsigned"]
distribution = RECORD["distribution"]
UNLIMITED = (1 << 64) - 1
POST = ("drain_accounting", "status_build", "snapshot_lock", "snapshot_copy",
        "status_json", "status_finish", "status_record")
GAPS = POST + ("caller", "entry")
ACTIONS = dict(request="R", retained="A", worker_start="S", worker_join="J",
               writer_start="W", writer_join="K", image="I", bundle="B", poll="P", sleep="L")


def consumer(oracle, trial, fixed):
    batches = trial["drain_batches"]
    groups = {k: {stage: [] for stage in GAPS} for k in ("normal", "shutdown")}
    spans = {k: [] for k in POST + ("entry",)}
    calls = []
    status = [] if fixed else trial["pipeline_status_events"]
    oracle.check(isinstance(status, list), "status history is ordered")
    due, last_check, last_seq, emitted = UNLIMITED if fixed else 0, 0, 0, 0
    for b in batches:
        tail = b["drain_tail"]
        entry = unsigned(tail["consumer_entry_us"])
        start, end = unsigned(b["drain_start_us"]), unsigned(b["drain_end_us"])
        oracle.check(entry <= start <= end, "consumer entry precedes the event loop")
        if calls:
            last = calls[-1]
            oracle.check(last["returned"] <= entry, "status cannot overlap the next call")
            group = groups["shutdown" if b["shutdown"] else "normal"]
            for key, value in last["costs"].items():
                group[key].append(value)
            group["caller"].append(entry - last["returned"])
            group["entry"].append(start - entry)
        spans["entry"].append((entry, start))
        for row in b["removals"]:
            seq = unsigned(row["record_cost"]["event_sequence"])
            if seq:
                oracle.check(seq > last_seq, "record cannot reuse a status slot")
                last_seq = seq
        check = unsigned(tail["status_checked_ms"])
        oracle.check(last_check <= check and unsigned(tail["status_due_ms"]) == due, "status deadline chain")
        last_check = check
        emit = b["final"] or check >= due
        ticks = tail["post_drain_ends_us"]
        keys = POST if emit else POST[:1]
        oracle.check(isinstance(ticks, dict) and set(ticks) == set(keys), "exact set of status stages")
        previous, costs = end, {}
        for key in keys:
            tick = unsigned(ticks[key])
            oracle.check(previous <= tick, "status stage order")
            spans[key].append((previous, tick))
            costs[key] = tick - previous
            previous = tick
        if emit:
            oracle.check(emitted < len(status), "missing status event")
            event = status[emitted]
            seq = unsigned(event["event_sequence"])
            oracle.check(seq > last_seq and unsigned(event["interval_end_ms"]) == check,
                         "status ring order and millisecond decision clock")
            last_seq, due = seq, check + 5000
            emitted += 1
        calls.append(dict(entry=entry, start=start, end=end, returned=previous, costs=costs))
    oracle.check(len(status) == emitted, "no extra status events")
    for phase, measures in groups.items():
        summary = trial["drain_summary"][phase]["consumer_gaps"]
        oracle.check(summary["schema"] == "kn.consumer_gaps.v1" and unsigned(summary["invalid_gaps"]) == 0,
                     "all completed gap clocks present")
        expected = {k: dict(samples=str(len(v)), elapsed_us=str(sum(v)), max_us=str(max(v)) if v else None)
                    for k, v in measures.items()}
        oracle.check(summary["gap_stages"] == expected, "phase counts, totals and maxima match the previous tail")
    metrics = {phase: {k: distribution(v) for k, v in values.items()} for phase, values in groups.items()}
    return calls, spans, metrics


def activity_pattern(name, image_mode=None, short_after=None, *, writer_first=False):
    # Each wait loop observes readiness once after its last sleep or drain.
    held, poll = r"(?:PL)*P", r"(?:P[LD])*P"
    if name in ("draining", "resume_waiting", "stop_waiting"):
        before = "" if name == "draining" else held
        after = held if name == "stop_waiting" else poll
        return "RS" + held + "JZW" + before + after + "UKF"
    if name == "capacity":
        return "AW" + poll + "KF"
    if name == "stop_in_page":
        return "AIIW" + held + "KF"
    if name == "mixed":
        if image_mode == "idle":
            # A fixed-interval poll can find no work. The scheduler replay
            # accounts for each such turn and its enclosing wait.
            launch = "RHS" if short_after == 0 else "RS"
            if short_after == "writing":
                # Only the first ordinary wave admits the short request.
                first = "WIB" if writer_first else "IBW"
                return launch + held + first + r"(?:P(?:[VTD]|IB)*)*PHO(?:[VTD]|IB)*(?:PO?(?:[VTD]|IB)*)*PJKF"
            arrival = "H" if short_after == 384 else ""
            return launch + held + arrival + r"IBW(?:PO?(?:[VTD]|IB)*)+PJKF"
        if image_mode in ("rotation", "peers"):
            return "RS" + held + r"IBW(?:P(?:L|O?(?:[VTD]|IB)+))*PJKF"
        if image_mode in ("notify", "both"):
            poll = r"(?:P[QD])*P"
        wave = "D?IB" if image_mode in ("drain", "both") else "IB"
        return "RS" + held + "IBW" + (poll + wave) * 3 + poll + "JKF"
    if name == "pages":
        return "RS" + held + "W" + poll + "JKF"
    raise ValueError("unrecognized workload")


def caller(oracle, trial, calls, image_mode=None, short_after=None, *, writer_first=False):
    actions = ACTIONS
    if trial["name"] == "mixed" and image_mode in ("notify", "both"):
        actions = dict(ACTIONS, queue_wait="Q")
    if trial["name"] == "mixed" and image_mode in ("rotation", "peers", "idle"):
        actions = dict(ACTIONS, admit="O", live="V", ti="T")
        if short_after is not None:
            actions["short_request"] = "H"
    spans = {k: [] for k in actions}
    acts = trial["consumer_activities"]
    steps = []
    oracle.check(isinstance(acts, list), "caller records are ordered")
    index, last = 0, 0
    for i, call in enumerate(calls):
        while index < len(acts):
            row = acts[index]
            after = unsigned(row["after_drains"])
            if after != i:
                break
            task = row["task"]
            begin, end = unsigned(row["begin_us"]), unsigned(row["end_us"])
            oracle.check(task in spans and last <= begin <= end <= call["entry"],
                         "caller activity stays between completed calls")
            spans[task].append((begin, end))
            steps.append(actions[task])
            last = end
            index += 1
        batch = trial["drain_batches"][i]
        budget = unsigned(batch["budget_ms"])
        steps.append("F" if batch["final"] else "U" if budget == UNLIMITED else "Z" if not budget else "D")
        last = call["returned"]
    pattern = activity_pattern(trial["name"], image_mode, short_after, writer_first=writer_first)
    oracle.check(index == len(acts) and re.fullmatch(pattern, "".join(steps)),
                 "caller order, release and join barriers, every sleep and drain follows a poll")
    return spans


def ring_order(oracle, trial):
    # Each owned one-page scan has a fresh identity and emits a region
    # change and an image coverage record synchronously. At finalization
    # the consumer also emits one progress event per image before status.
    scans = [0] * len(trial["drain_batches"])
    for op in trial["consumer_activities"]:
        if op["task"] == "image":
            scans[unsigned(op["after_drains"])] += 1
    last = statuses = 0
    for index, batch in enumerate(trial["drain_batches"]):
        last += 2 * scans[index]
        for row in batch["removals"]:
            last += 1
            oracle.check(unsigned(row["record_cost"]["event_sequence"]) == last,
                         "every ring slot is a queued record, a direct scan event or status")
        if batch["final"]:
            last += sum(scans)
        if "status_record" in batch["drain_tail"]["post_drain_ends_us"]:
            last += 1
            oracle.check(unsigned(trial["pipeline_status_events"][statuses]["event_sequence"]) == last,
                         "status follows the exact number of direct and queued events")
            statuses += 1
    oracle.check(statuses == len(trial["pipeline_status_events"]), "all status slots accounted for")


def bindings(oracle, trial, spans, pages, calls):
    writer = spans["writer_start"][0][0]
    joined = spans["writer_join"][0]
    jobs = trial.get("jobs", pages)
    oracle.check(writer <= unsigned(jobs[0]["dispatched_us"]) and
                 unsigned(jobs[-1]["writer_return_us"]) <= joined[1] <= calls[-1]["entry"],
                 "dispatch and final drain bracket the writer lifetime")
    for task, family in (("image", LOAD["IMAGE"]), ("bundle", LOAD["BUNDLE"])):
        rows = [j for j in jobs if j.get("family") == family]
        oracle.check(len(rows) == len(spans[task]), "one caller action per peer job")
        for i, (job, (begin, end)) in enumerate(zip(rows, spans[task])):
            queued = unsigned(job["queued_us"])
            oracle.check(begin <= queued <= end, "peer queue stamp within the submitting operation")
            if task == "image":
                oracle.check(begin <= unsigned(job["first_read_start_us"]) <= unsigned(job["last_read_end_us"]) <= queued,
                             "image reads within the submitting scan")
                if i and trial["name"] == "mixed":
                    oracle.check(unsigned(pages[128 * i - 1]["writer_return_us"]) <= begin,
                                 "a later wave follows observed page completion")
    close = unsigned(pages[0]["close_end_us"])
    if spans["retained"]:
        begin, end = spans["retained"][0]
        oracle.check(begin <= unsigned(pages[0]["queued_us"]) <= unsigned(pages[-1]["queued_us"]) <= end <= writer,
                     "retained inputs precede the writer")
        return None
    start, admitted = spans["request"][0]
    first = unsigned(pages[0]["read_start_us"])
    read_end = unsigned(pages[0]["read_end_us"])
    oracle.check(admitted <= spans["worker_start"][0][0] <= first <= read_end <= close and
                 unsigned(pages[-1]["queued_us"]) <= spans["worker_join"][0][1],
                 "owned request, worker, first read, first file close and producer join")
    return dict(request_to_read_us=first - start, request_to_first_close_us=close - start,
                read_end_to_first_close_us=close - read_end, receipt_count=len(pages))


def outside(oracle, windows, loops, spans, prior):
    # Each measured activity is disjoint on the caller thread. Count only
    # the intersection with the writer's observed [wait, resume) interval.
    covered = LOAD["covered"]
    inside = covered(windows, loops)
    lengths = [b - a for a, b in windows]
    outside_us = [length - running for length, running in zip(lengths, inside)]
    oracle.check(distribution(outside_us) == prior["outside_drain"] and
                 distribution(lengths) == prior["wait_to_resume"], "same resolved waits as the drain replay")
    parts = {name: covered(windows, intervals) for name, intervals in spans.items()}
    remainder = [length - sum(v[i] for v in parts.values()) for i, length in enumerate(outside_us)]
    oracle.check(all(v >= 0 for v in remainder), "no double counting within or between calls")
    parts["other_caller"] = remainder
    return {k: distribution(v) for k, v in parts.items()}


def wait_during_record(oracle, trial, windows, prior):
    """Split only the portion of each writer wait inside RecordEvent."""
    spans = {key: [] for key in (*RECORD["PARTS"], "after_prepare")}
    calls = []
    for b in trial["drain_batches"]:
        for row in b["removals"]:
            start, finish = unsigned(row["record_begin_us"]), unsigned(row["record_end_us"])
            calls.append((start, finish))
            ends = row["record_cost"]["prepare_ends_us"]
            for key in RECORD["PARTS"]:
                end = unsigned(ends[key])
                spans[key].append((start, end))
                start = end
            spans["after_prepare"].append((start, finish))
    covered = LOAD["covered"]
    columns = {key: covered(windows, items) for key, items in spans.items()}
    expected = covered(windows, calls)
    oracle.check([sum(parts) for parts in zip(*columns.values())] == expected and
                 distribution(expected) == prior["recording"], "writer overlap conserved at every record boundary")
    return {key: distribution(v) for key, v in columns.items()}


def wait_during_classification(oracle, trial, windows, prior):
    """Intersect each wait with the four classification parts, including zero overlap."""
    spans = {key: [] for key in RECORD["DRAIN"]["CLASSIFICATION"]}
    parent = []
    for batch in trial["drain_batches"]:
        for row in batch["removals"]:
            cost = row["record_cost"]
            outer = cost["prepare_ends_us"]
            parent.append((unsigned(outer["observation"]), unsigned(outer["classification"])))
            for key, pair in RECORD["DRAIN"]["classification_spans"](cost).items():
                spans[key].append(pair)
    columns = {k: LOAD["covered"](windows, v) for k, v in spans.items()}
    expected = LOAD["covered"](windows, parent)
    oracle.check([sum(parts) for parts in zip(*columns.values())] == expected and distribution(expected) == prior,
                 "writer overlap conserved within each classification interval")
    return {key: distribution(v) for key, v in columns.items()}


def analyze(data, *, image_mode=None, analysis_budgets=None, mixed_page_limit=384, mixed_requests=1,
            short_after=None, writer_first=False):
    if mixed_page_limit in (16, 128, 192) and mixed_requests == 2 and short_after != "writing":
        raise ValueError("expected short submission during writing at reduced depth")
    if (mixed_requests == 2) != (short_after is not None) or (short_after is not None and
                                                             (short_after not in (0, 384, "writing") or image_mode != "idle")):
        raise ValueError("invalid short request timing")
    result = RECORD["analyze"](data, analysis_budgets=analysis_budgets, mixed_page_limit=mixed_page_limit,
                               mixed_requests=mixed_requests, writer_first=writer_first)
    oracle = CHECK["Oracle"]()
    fixed = data["schema"] == "kn.record_events_test.v1"
    trials = data["runs" if data["schema"] == "kn.publication_load_test.v1" else "trials"]
    for trial, report in zip(trials, result["trials"]):
        calls, spans, metrics = consumer(oracle, trial, fixed)
        report["gap_metrics"] = metrics
        report["status_costs"] = {k: distribution(b - a for a, b in spans[k]) for k in POST}
        if fixed:
            continue
        actions = caller(oracle, trial, calls, image_mode, short_after, writer_first=writer_first)
        ring_order(oracle, trial)
        pages = trial["io"] if "io" in trial else [p for p in trial["jobs"] if p["schema"] == "kn.page_io.v1"]
        delays = bindings(oracle, trial, actions, pages, calls)
        windows = []
        for page in pages:
            r = page["reporting"]
            if r["consumer_wait"] and not r["stop_observed"]:
                windows.append((unsigned(r["first_wait_us"]), unsigned(r["consumer_wait"]["resumed_us"])))
        loops = [(b["start"], b["end"]) for b in calls]
        parts = outside(oracle, windows, loops, {**spans, **actions}, report["wait_decomposition"])
        if "prepare_part_metrics" in report["normal"]:
            report["wait_during_record"] = wait_during_record(oracle, trial, windows, report["wait_decomposition"])
            if "classification_schema" in trial:
                report["wait_during_classification"] = wait_during_classification(
                    oracle, trial, windows, report["wait_during_record"]["classification"])
        report.update(wait_outside_stages=parts, observation_delays=delays,
                      caller_metrics={k: distribution(b - a for a, b in v) for k, v in actions.items()})
    result.update(schema="kn.consumer_gap_analysis.v1", checks=result["checks"] + oracle.checks)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="private UTF-8 JSON from record-events, page-reporting or publication-load")
    source.add_argument("--exe", type=Path, help="run an owned KnLiveDbg executable")
    parser.add_argument("--require-complete", action="store_true",
                        help="exit 3 if any raw page receipts are missing")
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
        print(f"consumer gap analysis failed ({reason})", file=sys.stderr)
        sys.exit(1)
