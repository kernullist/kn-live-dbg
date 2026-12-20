"""Replay every ordinary poll interval in a pinned fixed-ceiling evaluation."""
import argparse
import json
from pathlib import Path
import runpy
import sys


HERE = Path(__file__).resolve()
REG = runpy.run_path(str(HERE.with_name("registered_page_pacing.py")))
P, C, check = (REG[k] for k in ("P", "C", "check"))
A, B, u = (P[k] for k in ("A", "B", "u"))
SOURCE = C["sha"](HERE.read_bytes())
SCHEMA = "kn.registered_poll_intervals.v1"
TASKS = ("poll", "short_request", "admit", "live", "ti", "image", "bundle", "events", "unassigned")


def consumer_work(ops, end, threshold):
    """Use the merged drain and activity order. Leave inter-call time unassigned."""
    clock = start = ops[0][1]
    total, over = dict.fromkeys(TASKS, 0), dict.fromkeys(TASKS, 0)

    def charge(task, tick):
        nonlocal clock
        check(clock <= tick <= end, "consumer work outside turn")
        total[task] += tick - clock
        over[task] += max(0, tick - max(threshold, clock))
        clock = tick

    for task, begin, finish in ops:
        check(task in TASKS and task != "unassigned", "unrecognized consumer action")
        charge("unassigned", begin)
        charge(task, finish)
    charge("unassigned", end)
    check(sum(total.values()) == end - start and sum(over.values()) == max(0, end - max(threshold, start)),
          "incomplete turn accounting")
    return dict(consumer_task_us=total, late_consumer_task_us=over)


def wait_row(call, origin, ordinal, target, tick):
    """Split blocking and state reacquisition independently at the request deadline."""
    decision, entry, due, back = (u(call[k + "_us"]) for k in ("decided", "entry", "deadline", "return"))
    wake = B["gate_wake"](call)
    check(origin <= decision <= entry <= back <= tick and decision < due, "invalid wait order")
    if call["wake"] == "expired":
        check(wake is None and due <= entry == back, "expired wait has a wake")
        before = late = early_lock = late_lock = None
    else:
        check(wake is not None and entry < due and entry <= wake <= back, "missing or unordered wake")
        before = min(wake, due) - entry
        late = max(0, wake - due)
        early_lock = max(0, min(back, due) - wake)
        late_lock = max(0, back - max(wake, due))
        check(before + late + early_lock + late_lock == back - entry, "incomplete wait accounting")
    return dict(wait_ordinal=ordinal, reason=call["reason"], wake=call["wake"],
                decision_from_poll_us=decision - origin, decision_to_entry_us=entry - decision,
                deadline_from_poll_us=due - origin, observed_wake_from_poll_us=None if wake is None else wake - origin,
                return_from_poll_us=back - origin, before_wake_deadline_us=before, past_wake_deadline_us=late,
                early_relock_us=early_lock, late_relock_us=late_lock,
                following_step=target, return_to_step_us=tick - back)


def replay_intervals(trial, limit):
    """Keep intermediate polls inside their original gaps, including tied timestamps."""
    ops = list(A["stream"](trial))
    start, = (i for i, op in enumerate(ops) if op[0] == "writer_start")
    polls = [i for i, op in enumerate(ops) if i > start and op[0] == "poll"]
    turns = trial["analysis_turns"]
    rows = B["poll_gaps"](trial, ops, limit, None)
    linked = {}
    progress = P["PEAKS"]["progress_for"](trial, linked=linked)
    ordinal = direct = 0
    for row, window in zip(rows, trial["idle_windows"], strict=True):
        first = row["after_turn"] - 1
        extra = window["deadline_ms"] is not None
        following = first + 1 + int(extra)
        origin = ops[polls[first]][1]
        threshold = origin + limit
        parts = row["poll_phases_us"]
        for index, phase in ((first, "ordinary_turn"), (first + 1, "extra_turn")):
            if phase == "extra_turn" and not extra:
                row[phase] = None
                continue
            end = u(turns[index]["end_us"])
            work = consumer_work(ops[polls[index]:polls[index + 1]], end, threshold)
            excess = sum(x["duration_us"] for x in row["past_poll_limit"] if x["phase"] == phase)
            check(sum(work["consumer_task_us"].values()) == parts[phase] and
                  sum(work["late_consumer_task_us"].values()) == excess, "wrong consumer phase")
            row[phase] = work

        requests = window["wait_requests"]
        details = []
        previous = u(window["start_us"])
        for index, call in enumerate(requests):
            ordinal += 1
            check(previous <= u(call["decided_us"]), "overlapping wait decisions")
            previous = u(call["return_us"])
            end_wait = call["reason"] == "end"
            if index + 1 < len(requests) and (requests[index + 1]["reason"] == "end") == end_wait:
                step = "wait_again"
                tick = u(requests[index + 1]["decided_us"])
            else:
                idle = extra and not end_wait
                poll = first + 1 if idle else following
                check(linked.get(poll) == str(ordinal), "wrong wake to poll link")
                direct += 1
                step = "idle_poll" if idle else "ordinary_poll"
                tick = ops[polls[poll]][1]
            details.append(wait_row(call, origin, ordinal, step, tick))
        check(previous <= u(window["return_us"]), "wait crossed window exit")
        late_wake = sum(parts[k] for k in ("before_notify_lag", "after_notify_lag", "no_post_lag"))
        for key, elapsed in (("before_wake_deadline_us", parts["before_deadline"]),
                             ("past_wake_deadline_us", late_wake),
                             ("early_relock_us", parts["early_relock"]),
                             ("late_relock_us", parts["relock_lag"])):
            check(sum(d[key] or 0 for d in details) == elapsed, "different poll and wait partitions")
        row["poll_wait_details"] = details
    check(direct == len(linked) and ordinal == u(progress["requests"]), "missing wait")
    return rows


def summarize(records, limit):
    observed = [r for r in records if r["outcome"] == "recorded"]
    gaps = [g for r in observed for g in r["poll_gaps"]]
    waits = [d for g in gaps for d in g["poll_wait_details"]]
    metric = C["summary"]([g["gap_us"] for g in gaps], limit)
    metric["exceeded_slots"] = [r["slot"] for r in observed if r["poll_limit_exceeded"]]
    result = B["poll_summary"](observed, metric)
    result.update(recorded_slots=len(observed), planned_slots=len(records),
                  extra_turns=sum(g["extra_turn"] is not None for g in gaps),
                  wait_requests=len(waits), expired_at_entry=sum(d["wake"] == "expired" for d in waits),
                  wake_lateness_us=C["summary"]([d["past_wake_deadline_us"] for d in waits
                                                if d["past_wake_deadline_us"] is not None]))
    return result


def recording(root, row, limit):
    data = dict(slot=row["slot"], ceiling=row["ceiling"], outcome=row["outcome"],
                receipt_sha256=row.get("receipt_sha256"), poll_gaps=None, poll_limit_exceeded=None)
    if row["outcome"] != "recorded":
        return data
    raw = C["read_bytes"](C["raw_path"](root, row["slot"]), C["MAX_BYTES"])
    check(C["sha"](raw) == row["receipt_sha256"], "changed poll recording")
    mixed = json.loads(raw.decode("utf-8-sig"))["runs"][1]
    gaps = replay_intervals(mixed, limit)
    peak = max(g["gap_us"] for g in gaps)
    check(peak == row["pressure_maxima"]["poll_gap_us"] and
          (peak > limit) == ("poll_gap_us" in row["exceeded"]), "poll result differs from registration")
    return dict(data, poll_gaps=gaps, poll_limit_exceeded=peak > limit)


def analyze(root, plan, snapshot, groups):
    # The registered evaluator remains the only authority for coverage,
    # exclusions, chronology and the six-limit verdict.
    base = REG["evaluate"](root, plan, snapshot, groups)
    limit = base["reference_limits"]["poll_gap_us"]
    series, all_rows = [], []
    with REG["exclusive"](root):
        for group in base["repeat_series"]:
            rows = [recording(root, r, limit) for r in group["pacing_recordings"]]
            all_rows.extend(rows)
            series.append(dict(series_id=group["series_id"], verdict=group["verdict"],
                               complete=group["complete"], pressure_arms=group["pressure_arms"],
                               poll_gap_summary=summarize(rows, limit), registered_poll_runs=rows))
        # Check the saved roster again under the lock, including holes and
        # failures, in case it changed after the registered reader returned.
        current = REG["read_plan"](root, plan)
        frozen = C["document"](root / REG["SNAPSHOT"], snapshot)
        expected = dict(REG["attempts"](root, current, plan), sealed_by_recorder=base["sealed_by_recorder"])
        check(C["encoded"](frozen) == C["encoded"](expected), "changed poll snapshot")
        development, _ = REG["E"]["exclusions"](groups)
        check(development == base["development"], "changed development indexes")
        REG["check_sources"]()
        check(C["sha"](HERE.read_bytes()) == SOURCE, "poll reader changed")
    return dict(base, schema=SCHEMA, poll_reader_sha256=SOURCE, repeat_series=series,
                poll_gap_summary=summarize(all_rows, limit))


def main():
    args = sys.argv[1:]
    if not C["FILES"]["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--snapshot-sha256", required=True)
    parser.add_argument("--development", action="append", required=True, nargs=2, metavar=("INDEX", "SHA256"))
    flags = [a.partition("=")[0] for a in args if a.startswith("--") and a.partition("=")[0] != "--development"]
    if len(flags) != len(set(flags)):
        parser.error("specify each option once except --development")
    opt = parser.parse_args(args)
    result = analyze(opt.directory, opt.plan_sha256, opt.snapshot_sha256, opt.development)
    print(json.dumps(result, separators=(",", ":"), allow_nan=False))
    return 0 if result["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AssertionError, ArithmeticError, AttributeError, LookupError, OSError, RecursionError,
            StopIteration, TypeError, ValueError) as error:
        print(f"registered poll analysis failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
