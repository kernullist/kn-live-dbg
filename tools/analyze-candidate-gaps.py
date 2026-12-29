"""Check the candidate scheduling intervals in one closed, private KMON log."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys


INTERVALS = ("first", "revisit", "left_waiting", "left_observed", "invalidated", "tail_waiting", "tail_observed")
TAIL_GROUPS = ("waiting_for_first", "open_histories", "last_successful")
LIMITS = [0, 999, 4999, 29999, 59999]
UNAVAILABLE = ("source_changed", "clock_conflict", "interrupted", "overflow", "inconsistent", "not_run")


def require(condition):
    if not condition:
        raise ValueError("inconsistent candidate coverage")


def count(value):
    return type(value) is int and 0 <= value < 1 << 64


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result)
        result[key] = value
    return result


def decode(raw):
    def invalid(_):
        raise ValueError("non-finite JSON number")

    return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)


def check_tail_group(group, age):
    require(type(group) is dict and set(group) == {"count", "max_ms", "bins"} and count(group["count"]))
    bins, maximum = group["bins"], group["max_ms"]
    require(type(bins) is list and len(bins) == len(LIMITS) + 1 and all(map(count, bins))
            and sum(bins) == group["count"])
    if not group["count"]:
        require(maximum is None)
        return 0, 0
    require(count(maximum) and maximum >= age)
    highest = max(i for i, n in enumerate(bins) if n)
    require(highest == sum(maximum > n for n in LIMITS))
    # Reserve the actual maximum. Bound every other duration by its bucket.
    low = high = maximum
    for i, n in enumerate(bins):
        if not n:
            continue
        n -= int(i == highest)
        floor = max(age, LIMITS[i - 1] + 1 if i else 0)
        ceiling = maximum if i == highest else LIMITS[i]
        require(floor <= ceiling)
        low += n * floor
        high += n * ceiling
    return low, high


def check_end(end):
    require(type(end) is dict and set(end) == {"scope", "status", "batch", "source_epoch", "finished_ms",
            "cutoff_ms", "inventory_complete", "candidates", "unattempted", "bin_upper_ms", *TAIL_GROUPS})
    require(end["scope"] == "last_candidate_queue" and end["bin_upper_ms"] == LIMITS
            and all(map(count, end["bin_upper_ms"])) and count(end["batch"]) and count(end["cutoff_ms"]))
    status = end["status"]
    require(status in ("measured", "incomplete_inventory", "source_changed", "clock_conflict", "interrupted",
                       "not_run") and (status == "not_run") == (end["batch"] == 0))
    epoch, finish = end["source_epoch"], end["finished_ms"]
    if status in ("not_run", "interrupted"):
        require(epoch is None and finish is None and end["inventory_complete"] is None and end["candidates"] is None)
    else:
        require(count(finish) and count(end["candidates"]) and type(end["inventory_complete"]) is bool)
        require(epoch is None if status == "source_changed" else count(epoch) and epoch > 0)
    if status not in ("measured", "incomplete_inventory"):
        require(end["unattempted"] is None and all(end[k] is None for k in TAIL_GROUPS))
        return None
    require(finish <= end["cutoff_ms"] and end["inventory_complete"] == (status == "measured"))
    # All terminal waits and last successes began by the end of
    # the final call. Even the youngest has aged since that tick.
    age = end["cutoff_ms"] - finish
    bounds = [check_tail_group(end[k], age) for k in TAIL_GROUPS]
    require(end["last_successful"]["count"] <= 128)
    require(end["candidates"] == sum(end[k]["count"] for k in TAIL_GROUPS)
            and count(end["unattempted"]) and end["unattempted"] <= end["waiting_for_first"]["count"])
    return bounds


def check_cohort(c, duration, batches, tail_age):
    require(type(c) is dict and set(c) == {"entered", "unattempted", *INTERVALS}
            and count(c["entered"]) and count(c["unattempted"]))
    for key in INTERVALS:
        group = c[key]
        require(type(group) is dict and set(group) == {"count", "total_ms", "max_ms"})
        n, total, peak = group["count"], group["total_ms"], group["max_ms"]
        require(count(n) and count(total))
        if n:
            tail = key in ("tail_waiting", "tail_observed")
            floor, ceiling = (tail_age, duration) if tail else (0, duration - tail_age)
            require(count(peak) and floor <= peak <= ceiling and peak + (n - 1) * floor <= total <= n * peak)
        else:
            require(peak is None and not total)
    seen = c["first"]["count"]
    unseen = c["left_waiting"]["count"] + c["tail_waiting"]["count"]
    require(c["entered"] == seen + unseen and c["unattempted"] <= unseen)
    require(seen == sum(c[k]["count"] for k in ("left_observed", "invalidated", "tail_observed"))
            and c["revisit"]["count"] <= max(0, batches - 1) * seen)
    # Successful residences closed by another batch cannot extend into
    # the interval between the final batch finish and the cutoff.
    active = c["first"]["total_ms"] + c["revisit"]["total_ms"]
    closing = c["left_observed"]["total_ms"] + c["invalidated"]["total_ms"]
    closed = seen - c["tail_observed"]["count"]
    require(active + closing + c["tail_observed"]["total_ms"] <= seen * duration - closed * tail_age)
    total = sum(c[k]["total_ms"] for k in INTERVALS)
    require(total <= c["entered"] * duration)
    return dict(entered=c["entered"], observed=seen, unobserved=unseen, unattempted=c["unattempted"],
                candidate_ms=total, max_gap_ms=max((c[k]["max_ms"] for k in INTERVALS if c[k]["count"]), default=None))


def minimum_interval(group):
    # Even if every other interval attains the peak, this much remains.
    return max(0, group["total_ms"] - (group["count"] - 1) * (group["max_ms"] or 0))


def check_initial_successes(end, gaps, visits=None):
    # All continuing initial residences started together. Their final
    # intervals determine exactly how much time preceded their last successes.
    c = gaps["initial"]
    first, repeat, tail = c["first"], c["revisit"], c["tail_observed"]
    span = gaps["cutoff_ms"] - gaps["started_ms"]
    retained = tail["count"]
    closed = first["count"] - retained
    before_tail = retained * span - tail["total_ms"]
    before_close = first["total_ms"] + repeat["total_ms"] - before_tail
    require(before_close >= 0)
    if visits is None:
        tail_repeats = retained * (gaps["batch"] - 1)
        closed_repeats = closed * max(0, gaps["batch"] - 2)
    else:
        tail_repeats = visits["initial"]["tail"]["repeat_successes"]
        closed_repeats = repeat["count"] - tail_repeats

    # A whole interval must fit in one residence. Each successful
    # residence must also have room for its first wait and final gap.
    age = end["cutoff_ms"] - end["finished_ms"]
    shortest_first = minimum_interval(first)
    largest_prefix = 0
    for group, limit, elapsed, floor in ((tail, span, before_tail, age),
                                         (c["left_observed"], span - age, before_close, 0),
                                         (c["invalidated"], span - age, before_close, 0)):
        if not group["count"]:
            continue
        require(group["max_ms"] + shortest_first <= limit)
        room = limit - max(floor, minimum_interval(group))
        largest_prefix = max(largest_prefix, min(elapsed, room))
    require((first["max_ms"] or 0) <= largest_prefix)
    if repeat["count"]:
        require(repeat["max_ms"] + shortest_first <= largest_prefix)
    for n, repeats, elapsed in ((retained, tail_repeats, before_tail), (closed, closed_repeats, before_close)):
        first_cap = min(first["total_ms"], n * (first["max_ms"] or 0))
        repeat_cap = min(repeat["total_ms"], repeats * (repeat["max_ms"] or 0))
        require(elapsed <= first_cap + repeat_cap)


def check_initial_waits(end, gaps, duration, tail_age):
    # Each pending original wait covers the entire session. Remove these
    # exact entries before bounding the later waits from the remaining bins.
    waiting = gaps["initial"]["tail_waiting"]
    n = waiting["count"]
    require(waiting["total_ms"] == n * duration)
    if n:
        require(waiting["max_ms"] == duration)
        residual = end["waiting_for_first"]["bins"].copy()
        residual[sum(duration > bound for bound in LIMITS)] -= n
        later = gaps["later"]["tail_waiting"]
        low, high = check_tail_group(dict(count=later["count"], max_ms=later["max_ms"], bins=residual), tail_age)
        require(low <= later["total_ms"] <= high)


def analyze(end, gaps, limit=None):
    bounds = check_end(end)
    keys = {"batch", "cutoff_ms", "returned", "incomplete", "no_device", "no_inventory", "failed"}
    require(type(gaps) is dict and set(gaps) == keys | {"scope", "status", "source_epoch", "started_ms",
            "candidate_ms", "initial", "later"} and all(count(gaps[k]) for k in keys))
    batch, status = gaps["batch"], gaps["status"]
    require(gaps["scope"] == "candidate_residence" and batch == end["batch"]
            and gaps["cutoff_ms"] == end["cutoff_ms"] and gaps["incomplete"] <= gaps["returned"] <= batch
            and (status == "not_run") == (not batch))
    require(limit is None or count(limit))
    report = dict(schema="kn.candidate_gaps.v1", end=end, gaps=gaps, cohorts=None, max_gap_ms=None)
    if status in UNAVAILABLE:
        require(all(gaps[k] is None for k in ("started_ms", "candidate_ms", "source_epoch", "initial", "later")))
        if status == "interrupted":
            require(gaps["returned"] < batch)
    else:
        partial = any(gaps[k] for k in ("no_device", "no_inventory", "failed", "incomplete"))
        require(bounds is not None and gaps["returned"] == batch and status == ("partial" if partial else "measured")
                and count(gaps["source_epoch"]) and gaps["source_epoch"] == end["source_epoch"]
                and count(gaps["started_ms"]) and gaps["started_ms"] <= end["finished_ms"]
                and count(gaps["candidate_ms"]) and int(not end["inventory_complete"]) <= gaps["incomplete"]
                <= batch - int(end["inventory_complete"]))
        window = gaps["cutoff_ms"] - gaps["started_ms"]
        cs = [gaps["initial"], gaps["later"]]
        tail_age = gaps["cutoff_ms"] - end["finished_ms"]
        cohorts = {k: check_cohort(gaps[k], window, batch - int(k == "later"), tail_age)
                   for k in ("initial", "later")}
        check_initial_waits(end, gaps, window, tail_age)
        check_initial_successes(end, gaps)
        require(gaps["candidate_ms"] == sum(row["candidate_ms"] for row in cohorts.values()))
        require(gaps["candidate_ms"] >= tail_age * end["candidates"])
        # Each successful pair belongs to one batch. The last queue
        # supplies the exact final count. Earlier batches can each serve
        # at most 128 distinct successes, with only initial members in batch one.
        successes = sum(c["first"]["count"] + c["revisit"]["count"] for c in cs)
        earlier = successes - end["last_successful"]["count"]
        initial_seen, later_seen = (c["first"]["count"] for c in cs)
        capacity = min(128, initial_seen) if batch > 1 else 0
        capacity += max(0, batch - 2) * min(128, initial_seen + later_seen)
        require(end["open_histories"]["count"] <= earlier <= capacity)
        require(sum(c["invalidated"]["count"] for c in cs) <= cs[1]["entered"])
        if batch == 1:
            require(not cs[1]["entered"] and cs[0]["entered"] == end["candidates"]
                    and gaps["candidate_ms"] == window * end["candidates"])
        unattempted = sum(c["unattempted"] for c in cs)
        require(end["unattempted"] <= unattempted <= end["unattempted"] + sum(c["left_waiting"]["count"] for c in cs))
        # The last queue splits previously successful members by whether
        # the last batch missed them. The session reports their union.
        for key, indices in (("tail_waiting", (0,)), ("tail_observed", (1, 2))):
            rows = [end[TAIL_GROUPS[i]] for i in indices]
            groups = [c[key] for c in cs]
            require(sum(g["count"] for g in groups) == sum(r["count"] for r in rows))
            require(max((g["max_ms"] for g in groups if g["count"]), default=None)
                    == max((r["max_ms"] for r in rows if r["count"]), default=None))
            require(sum(bounds[i][0] for i in indices) <= sum(g["total_ms"] for g in groups)
                    <= sum(bounds[i][1] for i in indices))
        report["cohorts"] = cohorts
        report["max_gap_ms"] = max((r["max_gap_ms"] for r in cohorts.values() if r["entered"]), default=None)
    if limit is not None:
        ok = (status == "measured" and report["max_gap_ms"] is not None and report["max_gap_ms"] <= limit
              and not any(c["unobserved"] for c in report["cohorts"].values()))
        report["budget"] = dict(limit_ms=limit, passed=ok)
    return report


def check_revisits(report, visits):
    gaps = report["gaps"]
    binding = {"status", "batch", "cutoff_ms", "source_epoch", "started_ms"}
    require(type(visits) is dict and set(visits) == binding | {"schema", "initial", "later"}
            and visits["schema"] == "kn.candidate_revisits.v1")
    for key in binding:
        require(type(visits[key]) is type(gaps[key]) and visits[key] == gaps[key])
    result = dict(status=gaps["status"], retained=None, waiting_for_first=None,
                  observed_once=None, revisited=None, passed=False)
    if report["cohorts"] is None:
        require(visits["initial"] is None and visits["later"] is None)
        return result

    min_final = 0
    for name in ("initial", "later"):
        cohort, groups = gaps[name], visits[name]
        require(type(groups) is dict and set(groups) == {"left", "invalidated", "tail"})
        batches = gaps["batch"] - int(name == "later")
        total = 0
        for key, interval in (("left", "left_observed"), ("invalidated", "invalidated"), ("tail", "tail_observed")):
            group = groups[key]
            require(type(group) is dict and set(group) == {"revisited", "repeat_successes"})
            revisited, repeats = group["revisited"], group["repeat_successes"]
            observed = cohort[interval]["count"]
            # Neither a departed residence nor a retired lifetime can have
            # succeeded in the batch which closed it.
            slots = batches - int(key != "tail")
            require(count(revisited) and count(repeats) and revisited <= observed
                    and (slots > 0 or not observed)
                    and revisited <= repeats <= revisited * max(0, slots - 1))
            total += repeats
            if key == "tail":
                # At most slots-2 repeats per revisited residence could
                # precede the final batch. First successes also use a slot.
                min_final += observed if slots == 1 else max(0, repeats - revisited * max(0, slots - 2))
        require(total == cohort["revisit"]["count"])
    require(min_final <= report["end"]["last_successful"]["count"])
    check_initial_successes(report["end"], gaps, visits)
    waiting = gaps["initial"]["tail_waiting"]["count"]
    observed = gaps["initial"]["tail_observed"]["count"]
    repeated = visits["initial"]["tail"]["revisited"]
    result.update(retained=waiting + observed, waiting_for_first=waiting, observed_once=observed - repeated,
                  revisited=repeated, passed=gaps["status"] == "measured" and 0 < repeated == waiting + observed)
    return result


def live_log(path, limit=None, require_initial_revisit=False):
    def version(stat):
        return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns

    require(path.is_file())
    receipt = None
    digest = hashlib.sha256()
    offset = line = 0
    with path.open("rb") as stream:
        before = version(os.fstat(stream.fileno()))
        require(before[2] <= 256 << 20)
        while raw := stream.readline((8 << 20) + 1):
            offset += len(raw)
            line += 1
            require(offset <= 256 << 20 and len(raw) <= 8 << 20 and raw.endswith(b"\n"))
            digest.update(raw)
            row = decode(raw.decode("utf-8-sig" if line == 1 else "utf-8"))
            require(type(row) is dict and type(row["kind"]) is str and count(row["seq"]) and row["seq"] > 0)
            if row["kind"] != "coverage.process_session_end":
                continue
            fields = row["evidence"]
            require(receipt is None and type(fields) is dict and type(fields["session_end_json"]) is str
                    and type(fields["candidate_gaps_json"]) is str)
            receipt = analyze(decode(fields["session_end_json"]), decode(fields["candidate_gaps_json"]), limit)
            if "candidate_revisits_json" in fields:
                require(type(fields["candidate_revisits_json"]) is str)
                visits = decode(fields["candidate_revisits_json"])
                receipt["initial_revisit"] = check_revisits(receipt, visits)
                receipt["revisits"] = visits
            elif require_initial_revisit:
                receipt["initial_revisit"] = dict(status="missing", retained=None, waiting_for_first=None,
                                                  observed_once=None, revisited=None, passed=False)
            require(receipt["end"]["batch"] or any(receipt["gaps"][k] for k in ("no_device", "no_inventory", "failed")))
            receipt.update(line=line, sequence=row["seq"])
        require(offset == before[2] and before == version(os.fstat(stream.fileno())) == version(path.stat()))
    require(receipt is not None)
    receipt["receipt_sha256"] = digest.hexdigest()
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live-log", type=Path, required=True, help="private KMON JSONL with one candidate session end")
    parser.add_argument("--max-candidate-gap-ms", type=int, metavar="N",
                        help="require complete scheduling coverage and a maximum interval of N milliseconds")
    parser.add_argument("--require-initial-revisit", action="store_true",
                        help="require a measured session with at least one continuing initial candidate "
                             "and a successful revisit for every such candidate")
    args = parser.parse_args()
    if args.max_candidate_gap_ms is not None and not count(args.max_candidate_gap_ms):
        parser.error("limit must be an unsigned 64-bit integer")
    result = live_log(args.live_log, args.max_candidate_gap_ms, args.require_initial_revisit)
    print(json.dumps(result, separators=(",", ":")))
    missed = (("budget" in result and not result["budget"]["passed"]) or
              (args.require_initial_revisit and not result["initial_revisit"]["passed"]))
    return 3 if missed else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("candidate gap analysis failed", file=sys.stderr)
        sys.exit(1)
