"""Within-study comparison of paired CLR requests with and without progress recording."""
from collections import defaultdict
import os

import hunt_clr_checkpoints as checkpoints
import hunt_clr_progress as progress
from hunt_workload_process import read_original
from owned_module_benchmark import IO_FIELDS, check, decimal, encoded, fields, sha


PLAN = "kn.hunt_clr_overhead_plan.v1"


def logged_pairs(count):
    check(count in (4, 8), "use 4 or 8 CLR pairs to compare progress recording")
    return [i for i in range(1, count + 1) if i % 4 in (2, 3)]


def original_events(row, admission):
    """Reconstruct the exact event stream from the sealed worker and reader records."""
    calls = row["requests"]
    stamps = row.get("clr_worker_clock")
    count = 0
    for i, call in enumerate(calls):
        if i == len(calls) - 1 and row["arm"] == "observe":
            count += 1
            yield encoded(progress.entry(admission, count, clr_reader=row["clr_reader"], reader_bounds=row["reader_bounds"]))
        reply = f'{call["serial"]} {call["sum"]}'
        if stamps is not None:
            stamp = stamps["samples"][i]
            reply += f' {stamp["worker_received_qpc"]} {stamp["worker_ready_qpc"]}'
        count += 1
        yield encoded(progress.entry(admission, count, clr_call=call, clr_worker_reply=reply))


def verify_arm(files, folder, plan, row, prior_pins):
    sample = row["clr_recording_windows"]
    fields(sample, "clr_progress_sha256 spans closed_qpc", "CLR recording windows")
    path = folder / progress.FILE
    logged = row["pair"] in plan["clr_progress_recording"]["logged_pairs"]
    if logged:
        worker = {k: row[k] for k in ("run", "pid", "created")}
        admission = sha(checkpoints.snapshot(row["plan_sha256"], prior_pins, worker))
        expected = b"".join(original_events(row, admission))
        raw = read_original(files, path, len(expected), sample["clr_progress_sha256"])
        check(raw == expected, "CLR progress differs from sealed calls or reader")
    else:
        check(sample["clr_progress_sha256"] is None, "unexpected CLR progress digest")
        try:
            os.lstat(path)
        except FileNotFoundError:
            pass
        else:
            raise ValueError("progress file in unlogged CLR run")

    calls, spans = row["requests"], sample["spans"]
    closed = decimal(sample["closed_qpc"])
    observed = row["arm"] == "observe"
    check(0 < closed < (1 << 63) and type(spans) is list and len(spans) == len(calls) + int(observed),
          "invalid CLR recording population or close time")
    frequency = decimal(plan["qpc_frequency"])

    def elapsed(span, lower, upper):
        check(type(span) is list and len(span) == 2, "invalid CLR recording bracket")
        begin, end = map(decimal, span)
        check(lower <= begin <= end <= upper, "CLR recording outside its controller interval")
        return (end - begin) * 1_000_000_000 // frequency

    # Both settings sample the same branches. The terminal branch runs just before the last control.
    limits = [decimal(r["begin_qpc"]) for r in calls[1:]] + [closed]
    limits[0] = decimal(row["clr_epoch_qpc"])
    replies = list(spans)
    exit_ns = None
    if observed:
        limits[0], limits[-2] = map(decimal, row["clr_reader"]["qpc"])
        exit_ns = elapsed(replies.pop(-2), limits[-2], decimal(calls[-1]["begin_qpc"]))
    reply_ns = [elapsed(span, decimal(call["end_qpc"]), limit) for span, call, limit in zip(replies, calls, limits)]
    return dict(clr_progress_enabled=logged, clr_reply_branch_ns=reply_ns, clr_exit_branch_ns=exit_ns)


def distribution(samples, percentile):
    if not samples:
        return None
    return dict(p50=percentile(samples, 50), p95=percentile(samples, 95), p99=percentile(samples, 99), maximum=max(samples))


def compare_role(plan, indexed, role, percentile):
    """Match the same reader role, launch order and request serial across each block of four pairs."""
    metrics = defaultdict(list)
    matches = []
    per_arm = (plan["rounds"] - 1) * plan["per_gap"]

    def add(key, left, right):
        values = metrics[key]
        if left is not None and right is not None:
            values.append((left, right, right - left))

    for first in range(1, plan["pairs"] + 1, 4):
        for plain, logged in ((first, first + 2), (first + 3, first + 1)):
            left, right = indexed[plain, role], indexed[logged, role]
            sealed = all("clr_recording_cost" in arm for arm in (left, right))
            eligible = sealed and left["eligible"] and right["eligible"]
            matches.append(dict(plain_pair=plain, logged_pair=logged, sealed=sealed, eligible=eligible))
            if not sealed:
                continue
            a, b = left["clr_recording_cost"], right["clr_recording_cost"]
            check(not a["clr_progress_enabled"] and b["clr_progress_enabled"], "wrong CLR recording assignment")
            for index in (0, -1):
                add("control_branch_ns", a["clr_reply_branch_ns"][index], b["clr_reply_branch_ns"][index])
            if role == "observe":
                add("exit_branch_ns", a["clr_exit_branch_ns"], b["clr_exit_branch_ns"])
                for key in ("cpu_100ns", "reader_elapsed_ns", *IO_FIELDS, "peak_working_set_bytes"):
                    add(key, left["clr_reader_cost"][key], right["clr_reader_cost"][key])
            for i in range(1, per_arm + 1):
                add("scheduled_branch_ns", a["clr_reply_branch_ns"][i], b["clr_reply_branch_ns"][i])
                x, y = left["clr_timed_requests"][i - 1], right["clr_timed_requests"][i - 1]
                check(x["serial"] == y["serial"] == i + 1, "unmatched CLR recording serial")
                for key in ("request_ns", "dispatch_lag_ns"):
                    add(key, x[key], y[key])
                if eligible:
                    for key in ("request_ns", "dispatch_lag_ns", "declaration_ns"):
                        add("eligible_" + key, x[key], y[key])

    summary = {}
    for key, values in metrics.items():
        summary[key] = dict(samples=len(values), **{
            label: distribution([v[j] for v in values], percentile)
            for j, label in enumerate(("plain", "logged", "delta"))})

    def counts(enabled):
        arms = [arm for (_, kind), arm in indexed.items()
                if kind == role and "clr_recording_cost" in arm and arm["clr_recording_cost"]["clr_progress_enabled"] == enabled]
        return dict(sealed_runs=len(arms), eligible_runs=sum(a["eligible"] for a in arms),
                    missed_slots=sum(len(a["missed_clr_slots"]) for a in arms),
                    outside_scan_gaps=sum(len(a["outside_clr_gaps"] or []) for a in arms))

    return dict(registered_serials=len(matches) * per_arm, sealed_serials=sum(m["sealed"] for m in matches) * per_arm,
                eligible_serials=sum(m["eligible"] for m in matches) * per_arm,
                plain=counts(False), logged=counts(True), clr_recording_matches=matches, clr_recording_metrics=summary)


def compare(plan, arms, percentile):
    indexed = {(a["pair"], a["arm"]): a for a in arms}
    return {role: compare_role(plan, indexed, role, percentile) for role in ("baseline", "observe")}
