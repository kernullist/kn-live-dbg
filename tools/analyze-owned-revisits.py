"""Verify owned-job visits against fixed or changing cohorts and optional background evidence."""

import argparse
from bisect import bisect_left, bisect_right
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys


GAPS = runpy.run_path(str(Path(__file__).with_name("analyze-candidate-gaps.py")))
require, count, decode = (GAPS[name] for name in ("require", "count", "decode"))
PERIOD = 5000
QUALIFICATION_MS = 5000
GAP_LIMIT = 60000
ROUNDS = {24: 10, 257: 10, 1025: 22}
TURNOVER = {257: (64, 2, 7), 1025: (8, 8, 22)}
BATCH_COUNTS = set("""size change i departed blocked reused n inventory_us qualification_us comparison_us
    epoch started finished compare_start compare_end limit attempted pairs success revisit waiting deferred rows
    issues policy invalid unavailable reconciled lookups reads apis""".split())
REPORT_COUNTS = set("""epoch events kept dropped rotations bytes scans interval logging failed analysis_over_budget
    capture_failed capture_pending evidence_failed evidence_written layout_checked collector_gap
    start active request finish""".split())


def artifact(stack, paths, path, maximum):
    def version(info):
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum)
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns

    previous = version(path.stat())
    require(previous[:2] not in paths)
    stream = stack.enter_context(path.open("rb"))

    def unchanged():
        require(previous == version(os.fstat(stream.fileno())) == version(path.stat()))

    unchanged()
    paths.add(previous[:2])
    stack.callback(unchanged)
    return stream, previous[2]


def pinned(stream, size, digest):
    raw = stream.read(size + 1)
    require(len(raw) == size and raw.endswith(b"\n") and hashlib.sha256(raw).hexdigest() == digest)
    return raw


def manifest(raw):
    require(raw.count(b"\n") == 1)
    m = decode(raw.decode("utf-8-sig"))
    digests = {"file_sha256", "snapshot_sha256", "selected_sha256"}
    require(type(m) is dict and set(m) == REPORT_COUNTS | digests | {"dir", "log"})
    require(all(count(m[k]) for k in REPORT_COUNTS))
    for k in digests:
        require(type(m[k]) is str and GAPS["hex_field"](m[k].lower(), 64))
        m[k] = m[k].lower()
    require(m["file_sha256"] == m["snapshot_sha256"] and m["interval"] == PERIOD
            and m["epoch"] and m["events"] == m["kept"] and m["scans"] > 0
            and m["start"] <= m["active"] < m["request"] <= m["finish"]
            and not any(m[k] for k in ("dropped", "rotations", "logging", "failed", "capture_failed",
                                       "capture_pending", "evidence_failed", "evidence_written", "layout_checked")))
    # The manifest names are labels only. Never open a path derived from them.
    name = re.fullmatch(r"private-([1-9][0-9]{0,9})-([0-9]{1,20})", m["dir"])
    require(name and int(name[2]) <= m["start"] and m["log"] == f"kmon-events.{name[1]}.0.jsonl")
    return m, name[1]


def samples(values, length, size, width):
    require(type(values) is list and len(values) == length)
    result = {}
    for row in values:
        require(type(row) is list and len(row) == width and all(map(count, row)))
        key = row[0]
        require(key < size and key not in result)
        result[key] = row[1:]
    return result


def pairs(b, size, denied, key_limit=None):
    if key_limit is None:
        key_limit = size
    n = b["attempted"]
    require(0 < b["limit"] <= 128 and (b["i"] or b["limit"] == 128)
            and n == min(size, b["limit"]) == b["pairs"] and b["deferred"] == size - n)
    require(b["started"] <= b["compare_start"] <= b["compare_end"] <= b["finished"])
    before = samples(b["before"], n, key_limit, 3)
    after = samples(b["after"], n, key_limit, 3)
    times = samples(b["times"], n, key_limit, 4)
    require(before.keys() == after.keys() == times.keys())
    elapsed = b["comparison_us"]
    previous = b["started"]
    for key, (cost, tick) in before.items():
        require(previous <= times[key][0] <= tick <= b["compare_start"])
        previous = tick
        elapsed += cost
    previous = b["compare_end"]
    for key, (cost, tick) in after.items():
        _, end, active = times[key]
        # The fixture samples before the scheduler timestamps the return.
        require(previous <= tick <= end <= b["finished"] and active == int(not denied)
                and (not active or end - b["started"] < QUALIFICATION_MS))
        previous = end
        elapsed += cost
    require(elapsed <= b["qualification_us"])
    return times


def batch(b, i, size, epoch, denied, isolated, change=0):
    # Isolated recordings carry the epoch only in the arrival and stop reports.
    counters = BATCH_COUNTS - {"epoch"} if isolated else BATCH_COUNTS
    require(type(b) is dict and set(b) == counters | {"kind", "denied", "arrivals", "before", "after", "times"}
            and all(count(b[k]) for k in counters))
    stable = size - change
    present = size if i else stable
    require(b["kind"] == "owned_job_batch" and b["i"] == i and b["denied"] is denied
            and (isolated or b["epoch"] == epoch)
            and b["size"] == size and b["n"] == present and b["change"] == change and b["apis"] == 4
            and not any(b[k] for k in ("departed", "blocked", "invalid")))
    a = b["arrivals"]
    GAPS["check_arrival_fields"](a)
    require(a["batch"] == i + 1 and a["source_epoch"] == epoch
            and (a["entered"] is None if i == 0 else count(a["entered"]) and a["entered"] == change))
    times = pairs(b, present, denied, size + change)
    # The fixture alternates two ordinal banks. Each batch starts a new
    # residence, even when an ordinal from two batches ago appears again.
    arrivals = {key for key in times if key >= stable}
    begin = stable if i % 2 else size
    require(arrivals <= set(range(begin, begin + (change if i else 0))))
    require(a["attempted"] == a["paired"] == a["succeeded"] == len(arrivals))
    reserved = a["reserved"]
    # Selected children are API-visible. New members join the back
    # of a continuing queue longer than the largest batch.
    require(reserved == len(arrivals) and (not a["single_cost"] or b["limit"] < 128))
    if reserved:
        keep = max(16, (b["limit"] + 4) // 5)
        require(reserved == change and reserved + keep <= b["limit"]
                and {r[0] for r in b["before"][-reserved:]} == arrivals)
    calls = 2 * len(times)
    require(b["lookups"] == present + calls * (1 if denied else 2) and b["reads"] == (0 if denied else 10 * calls)
            and b["issues"] == b["lookups"] + b["reads"] and b["policy"] == (calls if denied else 0)
            and b["rows"] == b["issues"] + b["policy"] and b["unavailable"] == (len(times) if denied else 0)
            and b["success"] == b["reconciled"] == (0 if denied else len(times)))
    return times


def interval(values):
    return dict(count=len(values), max_ms=max(values, default=None), total_ms=sum(values))


def histogram(values):
    bins = [0] * (len(GAPS["LIMITS"]) + 1)
    for gap in values:
        bins[bisect_left(GAPS["LIMITS"], gap)] += 1
    return dict(count=len(values), max_ms=max(values, default=None), bins=bins)


def replay(rows, stop, size, epoch, denied, *, isolated=False, change=0):
    stable = size - change
    require(not (change and denied))
    first, repeats, attempts, seen, revisited = [], [], set(), {}, set()
    new_first, new_left, missed, new_tail, unserved = [], [], [], [], []
    start = rows[0]["started"]
    first_batch = repeat_batch = None
    successes = [0] * stable
    for i, b in enumerate(rows):
        times = batch(b, i, size, epoch, denied, isolated, change)
        # No raw PID or creation time is in this export. Only check that
        # the cumulative reuse count could have grown by this many.
        require(0 <= b["reused"] - (rows[i - 1]["reused"] if i else 0) <= (change if i >= 2 else 0))
        if i:
            prior = rows[i - 1]
            require(prior["finished"] <= b["started"])
            if b["arrivals"]["reserved"]:
                require(prior["pairs"] >= 16)
            if b["arrivals"]["single_cost"]:
                # The exported comparison interval omits wrapper time.
                # The entire preceding qualification bounds that cost.
                require(prior["finished"] - prior["started"] > QUALIFICATION_MS // 2)
        attempts.update(key for key in times if key < stable)
        later = [end for key, (_, end, _) in times.items() if key >= stable]
        waiting = (change if i else 0) - len(later)
        if i and change:
            new_first.extend(end - b["started"] for end in later)
            if i == len(rows) - 1:
                new_tail = later
                unserved = [b["started"]] * waiting
            else:
                boundary = rows[i + 1]["started"]
                require(count(boundary) and boundary >= b["finished"])
                new_left.extend(boundary - end for end in later)
                missed.extend([boundary - b["started"]] * waiting)
        old = len(repeats)
        for key, (_, end, active) in times.items():
            if active and key < stable:
                successes[key] += 1
                if key in seen:
                    repeats.append(end - seen[key])
                    revisited.add(key)
                else:
                    first.append(end - start)
                seen[key] = end
        require(b["revisit"] == len(repeats) - old and b["waiting"] == stable - len(seen) + waiting)
        if first_batch is None and len(seen) == stable:
            first_batch = i + 1
        if repeat_batch is None and len(revisited) == stable:
            repeat_batch = i + 1

    require(type(stop) is dict and set(stop) == {"kind", "end", "gaps", "revisits"} and stop["kind"] == "owned_job_stop")
    end, gaps, visits = stop["end"], stop["gaps"], stop["revisits"]
    report = GAPS["analyze"](end, gaps, GAP_LIMIT)
    proof = GAPS["check_revisits"](report, visits)
    cutoff = end["cutoff_ms"]
    require(gaps["status"] == "measured" and gaps["batch"] == len(rows) and gaps["source_epoch"] == epoch
            and end["inventory_complete"] and end["candidates"] == size and end["finished_ms"] == rows[-1]["finished"]
            and gaps["started_ms"] == start and gaps["returned"] == len(rows) and not gaps["incomplete"]
            and gaps["candidate_ms"] == stable * (cutoff - start) + (change * (cutoff - rows[1]["started"]) if change else 0)
            and gaps["later"]["entered"] == change * (len(rows) - 1) and gaps["initial"]["entered"] == stable
            and gaps["initial"]["unattempted"] == stable - len(attempts)
            and end["unattempted"] == stable - len(attempts) + len(unserved))
    new_tail = [cutoff - tick for tick in new_tail]
    unserved = [cutoff - tick for tick in unserved]
    require(gaps["later"]["unattempted"] == len(missed) + len(unserved))
    for k, values in (("first", new_first), ("revisit", []), ("left_waiting", missed), ("left_observed", new_left),
                      ("invalidated", []), ("tail_waiting", unserved), ("tail_observed", new_tail)):
        require(gaps["later"][k] == interval(values))
    pending = [cutoff - start] * (stable - len(seen))
    last = [cutoff - tick for key, tick in seen.items() if key in times]
    other = [cutoff - tick for key, tick in seen.items() if key not in times]
    for k, values in zip(GAPS["TAIL_GROUPS"], (pending + unserved, other, last + new_tail)):
        require(end[k] == histogram(values))
    for k, values in (("first", first), ("revisit", repeats), ("tail_waiting", pending), ("tail_observed", last + other)):
        require(gaps["initial"][k] == interval(values))
    require(proof["retained"] == stable and proof["revisited"] == len(revisited)
            and visits["initial"]["tail"]["repeat_successes"] == len(repeats))
    if denied:
        ok = not seen and not proof["passed"] and not report["budget"]["passed"]
    else:
        ok = proof["passed"] and report["budget"]["passed"]
    result = dict(rounds=len(rows), children=size, attempted=sum(b["attempted"] for b in rows),
                  deferred=sum(b["deferred"] for b in rows), all_first_batch=first_batch, all_repeat_batch=repeat_batch,
                  min_successes=min(successes), max_successes=max(successes),
                  unattempted=stable - len(attempts), first=len(first), revisit=len(repeats), revisited=len(revisited),
                  waiting=len(pending), unavailable=sum(b["unavailable"] for b in rows),
                  policy_denied=sum(b["policy"] for b in rows), lookups=sum(b["lookups"] for b in rows),
                  reads=sum(b["reads"] for b in rows), max_gap_ms=report["max_gap_ms"],
                  initial_revisit_passed=proof["passed"], gap_passed=report["budget"]["passed"], expected=ok)
    if change:
        result.update(continuing=stable, per_turn=change, later_entered=change * (len(rows) - 1),
                      later_first=len(new_first), later_missed=len(missed) + len(unserved),
                      later_reserved=sum(b["arrivals"]["reserved"] for b in rows),
                      continuing_max_gap_ms=report["cohorts"]["initial"]["max_gap_ms"],
                      later_max_gap_ms=report["cohorts"]["later"]["max_gap_ms"],
                      later_first_max_ms=max(new_first, default=None), reported_pid_reuses=rows[-1]["reused"])
    return result


class Mirror:
    def __init__(self, recording, snapshot):
        self.recording = recording
        self.snapshot = snapshot

    def readline(self, limit):
        raw = self.recording.readline(limit)
        require(raw == self.snapshot.readline(limit))
        return raw


def background(recording, snapshot, meta, owner):
    require(recording[1] == snapshot[1] == meta["bytes"])
    windows = []
    events = 0

    def observe(row):
        nonlocal events
        events += 1
        if row["kind"] == "coverage.process_reads":
            fields = row["evidence"]
            reads = GAPS["evidence"](fields, "process_reads_json")
            budget = GAPS["evidence"](fields, "process_budget_json")
            require(reads["source_id"].split(":")[1] == owner and reads["connection_epoch"] == str(meta["epoch"]))
            start, finish = int(budget["started_ms"]), int(budget["ended_ms"])
            require(meta["start"] <= start <= finish <= meta["finish"] and (not windows or windows[-1][1] <= start))
            windows.append((start, finish))

    stream = Mirror(recording[0], snapshot[0])
    result = GAPS["read_parts"]([(stream, meta["bytes"], meta["file_sha256"])], GAP_LIMIT, True, False, False,
                                PERIOD, observe_row=observe)
    schedule, batches, record = result["scan_schedule"], result["batches"], result["recording"]
    require(meta["request"] <= result["end"]["cutoff_ms"] <= meta["finish"] and events == meta["events"]
            and record["matched"] and schedule["matched"] and schedule["timed_scans"] == len(windows) == meta["scans"])
    passed = all(result[k]["passed"] for k in ("budget", "initial_revisit", "recording", "scan_schedule"))
    return dict(events=events, scans=len(windows), analysis_over_budget=meta["analysis_over_budget"],
                completed_batches=batches["batch_rows"], not_run=batches["not_run"],
                cid_incomplete=batches["incomplete_sources"]["cid_table"], outcomes=batches["outcomes"]["completed"],
                first=batches["first"], revisit=batches["revisit"], initial_revisit=result["initial_revisit"],
                max_gap_ms=result["max_gap_ms"], max_queue_ms=schedule["max_queue_ms"], deadlines=schedule["deadlines"],
                gap_passed=result["budget"]["passed"], recording_passed=record["passed"],
                schedule_passed=schedule["passed"], passed=passed), windows


def overlap(rows, windows):
    spans = [sum(max(0, min(b["finished"], end) - max(b["started"], start)) for b in rows)
             for start, end in windows]
    return dict(scans=sum(span > 0 for span in spans), elapsed_ms=sum(spans))


def boundary_overlap(rows, windows, *, continuing=None):
    active = [(a, b) for a, b in windows if a < b]
    result = measure_boundaries(rows, active, continuing)
    if continuing is not None:
        # Cohort envelopes can overlap. Measure each union separately.
        result["continuing"] = measure_boundaries(rows, active, continuing, later=False)
        result["later"] = measure_boundaries(rows, active, continuing, later=True)
    return result


def measure_boundaries(rows, active, continuing, *, later=None):
    # Replay has checked that every before/after pair contains the common
    # comparison interval. Their union is a single interval per batch.
    ends = [end for _, end in active]
    envelopes = []
    hits = Counter()
    pairs = zero = 0
    for i, row in enumerate(rows):
        times = row["times"]
        if later is not None:
            times = [t for t in times if (t[0] >= continuing) == later]
        if not times:
            continue
        envelopes.append(dict(started=min(t[1] for t in times), finished=max(t[2] for t in times)))
        for key, start, end, _ in times:
            pairs += 1
            if start == end:
                zero += 1
                continue
            # Count each pair once, even when it crosses multiple scans.
            index = bisect_right(ends, start)
            if index < len(active) and active[index][0] < end:
                # A reused arrival ordinal has a new lifetime each round.
                lifetime = i if continuing is not None and key >= continuing else None
                hits[lifetime, key] += 1
    return dict(**overlap(envelopes, active), pairs=pairs, zero_ms_pairs=zero,
                overlapping_pairs=sum(hits.values()), children=len(hits),
                repeated_children=sum(n >= 2 for n in hits.values()))


def rotation(denied, allowed, size):
    # Both passes start fresh with the same roster. No member has new
    # priority. Denials cannot earn a retry slot until the third round.
    def admissions(rows):
        return [call[0] for b in rows for call in b["before"] if call[0] < size]

    refused, admitted = admissions(denied), admissions(allowed)
    cycle = admitted[:size]
    return (len(set(cycle)) == size and
            all(key == cycle[i % size] for series in (refused, admitted) for i, key in enumerate(series)))


def isolated_pair(path, sha256):
    require(GAPS["hex_field"](sha256, 64))
    with ExitStack() as stack:
        raw = pinned(*artifact(stack, set(), path, 1 << 20), sha256)
    require(raw.count(b"\n") == 31)
    data = [decode(row.decode("utf-8-sig" if i == 0 else "utf-8")) for i, row in enumerate(raw[:-1].split(b"\n"))]
    epoch = data[0]["arrivals"]["source_epoch"]
    require(count(epoch) and epoch > 0)
    trials = []
    for group, size in ((data[:8], 257), (data[8:], 1025)):
        rows = group[:-1]
        result = replay(rows, group[-1], size, epoch, False, isolated=True)
        result["fifo_matched"] = rotation([], rows, size)
        result["minimum_spacing_ms"] = min(b["started"] - a["finished"] for a, b in zip(rows, rows[1:]))
        trials.append(result)
    require(data[7]["end"]["cutoff_ms"] <= data[8]["started"])
    return dict(schema="kn.isolated_owned_revisits.v1", report_sha256=sha256, max_candidate_gap_ms=GAP_LIMIT,
                trials=trials, background=None, passed=all(r["expected"] and r["fifo_matched"] for r in trials))


def isolated_turnover(path, sha256):
    require(GAPS["hex_field"](sha256, 64))
    with ExitStack() as stack:
        raw = pinned(*artifact(stack, set(), path, 1 << 20), sha256)
    require(raw.count(b"\n") in {prefix + rounds + 2 for _, prefix, rounds in TURNOVER.values()})
    data = [decode(row.decode("utf-8-sig" if i == 0 else "utf-8")) for i, row in enumerate(raw[:-1].split(b"\n"))]
    size = data[-2]["size"]
    require(count(size) and size in TURNOVER)
    change, prefix, rounds = TURNOVER[size]
    require(len(data) == prefix + rounds + 2)
    stable = size - change
    epoch = data[0]["arrivals"]["source_epoch"]
    require(count(epoch) and epoch > 0)
    control, changing = data[:prefix], data[prefix + 1:-1]
    baseline = replay(control, data[prefix], stable, epoch, False, isolated=True)
    del baseline["expected"]
    trial = replay(changing, data[-1], size, epoch, False, isolated=True, change=change)
    require(data[prefix]["end"]["cutoff_ms"] <= changing[0]["started"])
    ordered = rotation(control, changing, stable)
    # The short control fixes the common FIFO prefix. It can end
    # before the first rotation, especially at reduced batch sizes.
    return dict(schema="kn.isolated_owned_turnover.v1", report_sha256=sha256, max_candidate_gap_ms=GAP_LIMIT,
                control=baseline, changing=trial, fifo_matched=ordered, background=None,
                passed=ordered and trial["expected"])


def analyze(report, sha256, selected, recording, snapshot, *, replacement=False):
    require(GAPS["hex_field"](sha256, 64))
    with ExitStack() as stack:
        paths = set()
        meta, owner = manifest(pinned(*artifact(stack, paths, report, 16384), sha256))
        control = pinned(*artifact(stack, paths, selected, 1 << 20), meta["selected_sha256"])
        require(4 < control.count(b"\n") <= max(ROUNDS.values()) + 4)
        raw = control[:-1].split(b"\n")
        data = [decode(row.decode("utf-8")) for row in raw]
        size = data[3]["size"]
        require(count(size) and size in ROUNDS and len(data) == ROUNDS[size] + 4)
        require(not replacement or size in TURNOVER)
        change = TURNOVER[size][0] if replacement else 0
        stable = size - change
        denied, allowed = data[:2], data[3:-1]
        negative = replay(denied, data[2], stable, meta["epoch"], True)
        positive = replay(allowed, data[-1], size, meta["epoch"], False, change=change)
        rows = denied + allowed
        require(meta["active"] <= rows[0]["started"] and data[-1]["end"]["cutoff_ms"] <= meta["request"]
                and data[2]["end"]["cutoff_ms"] <= allowed[0]["started"])
        spacing = min(b["started"] - a["finished"] for a, b in zip(rows, rows[1:]))
        native, windows = background(artifact(stack, paths, recording, 100 << 20),
                                     artifact(stack, paths, snapshot, 100 << 20), meta, owner)
    require(windows[0][1] <= rows[0]["started"])
    shared = overlap(allowed, windows)
    ordered = rotation(denied, allowed, stable)
    controlled = ordered and negative["expected"] and positive["expected"] and spacing >= PERIOD and shared["elapsed_ms"] > 0
    schema = "kn.owned_turnover.v1" if replacement else "kn.owned_revisits.v1"
    return dict(schema=schema, report_sha256=sha256, period_ms=PERIOD, max_candidate_gap_ms=GAP_LIMIT,
                denied=negative, allowed=positive, fifo_matched=ordered, minimum_spacing_ms=spacing, allowed_overlap=shared,
                allowed_boundary_overlap=boundary_overlap(allowed, windows, continuing=stable if replacement else None),
                denied_boundary_overlap=boundary_overlap(denied, windows),
                denied_overlap=overlap(denied, windows), control_passed=controlled, background=native,
                passed=controlled and native["passed"])


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--report", type=Path, help="concurrent worker report")
    mode.add_argument("--replacement-report", type=Path, help="concurrent worker report with rotating arrivals")
    mode.add_argument("--isolated-pair", type=Path, help="one standalone file with the 257 and 1025 trials")
    mode.add_argument("--isolated-turnover", type=Path, help="short fixed control followed by a replacement trial")
    for option in ("selected", "recording", "snapshot"):
        parser.add_argument("--" + option, type=Path)
    parser.add_argument("--sha256", type=str.lower, required=True, help="previously saved SHA-256 of the report")
    args = parser.parse_args()
    if not GAPS["hex_field"](args.sha256, 64):
        parser.error("expected 64 hexadecimal digits")
    inputs = (args.selected, args.recording, args.snapshot)
    if args.isolated_turnover:
        if any(inputs):
            parser.error("--isolated-turnover cannot be combined with concurrent inputs")
        result = isolated_turnover(args.isolated_turnover, args.sha256)
    elif args.isolated_pair:
        if any(inputs):
            parser.error("--isolated-pair cannot be combined with concurrent inputs")
        result = isolated_pair(args.isolated_pair, args.sha256)
    else:
        if not all(inputs):
            parser.error("concurrent reports require --selected, --recording and --snapshot")
        result = analyze(args.report or args.replacement_report, args.sha256, *inputs,
                         replacement=args.replacement_report is not None)
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["passed"] else 3


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, IndexError, TypeError, RecursionError, OverflowError):
        print("owned revisit analysis failed", file=sys.stderr)
        sys.exit(1)
