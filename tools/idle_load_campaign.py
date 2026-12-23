"""Register and record private, serial runs of the owned idle-load pressure fixture."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import sys
import uuid


HERE = Path(__file__).resolve().parent
FILES = runpy.run_path(str(HERE / "owned_module_benchmark.py"))
check, fields, uint = (FILES[k] for k in ("check", "fields", "uint"))
sha, encoded = FILES["sha"], FILES["encoded"]
PLAN = "plan.kncampaign"
SNAPSHOT = "snapshot.kncampaign"
COMMAND = ["--self-test", "idle-load", "pressure"]
METRICS = ("poll_gap_us", "page_to_read_us", "writer_wait_us", "shutdown_pops")
MAX_BYTES = 16 * 1024 * 1024
MAX_ATTEMPTS = 32
TIMEOUT = 300
VERSIONS = {v: f"kn.idle_load_plan.v{v - 3}" for v in range(4, 12)}
ANALYSIS_VERSIONS = {f"kn.idle_load_analysis.v{v}": v for v in VERSIONS}
OUTCOMES = ("recorded", "binary_mismatch", "unavailable", "timed_out", "failed", "invalid_size")
ARRIVAL_PLAN = "kn.paired_idle_plan.v12"
WRITING_PLAN = "kn.paired_idle_plan.v13"
WRITING_DEPTH_PLAN = "kn.paired_idle_plan.v14"
WRITING_WINDOW_PLAN = "kn.paired_idle_plan.v15"
WRITER_RUNTIME_PLAN = "kn.paired_idle_plan.v16"
NOTIFY_PLAN = "kn.paired_idle_plan.v17"
WORKERS_PLAN = "kn.paired_idle_plan.v18"
SHORT_PLANS = (ARRIVAL_PLAN, WRITING_PLAN, WRITING_DEPTH_PLAN, WRITING_WINDOW_PLAN, WRITER_RUNTIME_PLAN,
               NOTIFY_PLAN, WORKERS_PLAN)
REFUSALS = {"long_request_refused", "short_request_refused"}


def pin(value):
    check(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "expected lowercase SHA-256")
    return value


def read_bytes(path, maximum):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= maximum, "invalid input or size")
    with path.open("rb") as source:
        raw = source.read(maximum + 1)
    check(len(raw) == info.st_size, "incomplete input")
    return raw


def document(path, expected=None):
    raw = read_bytes(path, 65536)
    if expected is not None:
        check(pin(expected) == sha(raw), "document digest mismatch")
    value = json.loads(raw.decode("ascii"))
    check(raw == encoded(value), "noncanonical or duplicate fields")
    return value


def publish(path, value):
    return FILES["publish_new"](path, lambda stream: stream.write(encoded(value)))


def binary(path):
    path = path.resolve(strict=True)
    check(path.is_file() and (os.name != "nt" or path.suffix.lower() == ".exe"), "expected an executable")
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def controller():
    return dict(python_sha256=binary(Path(sys.executable)), controller_sha256=sha(Path(__file__).read_bytes()),
                format_sha256=sha((HERE / "owned_module_benchmark.py").read_bytes()))


def validate_plan(plan):
    fields(plan, "schema campaign_id binary_sha256 controller command receipt_schema timeout_seconds "
                 "attempts idle_load_limits", "pressure plan")
    check(any(plan["schema"] == name and plan["receipt_schema"] == f"kn.idle_load_test.v{v}"
              for v, name in VERSIONS.items()) and plan["command"] == COMMAND and
          uint(plan["timeout_seconds"]) == TIMEOUT and
          0 < uint(plan["attempts"], MAX_ATTEMPTS), "unexpected pressure workload")
    check(re.fullmatch("[0-9a-f]{32}", plan["campaign_id"]), "invalid campaign identity")
    pin(plan["binary_sha256"])
    fields(plan["controller"], "python_sha256 controller_sha256 format_sha256", "controller")
    for digest in plan["controller"].values():
        pin(digest)
    limits = plan["idle_load_limits"]
    fields(limits, " ".join(METRICS), "pressure limits")
    for key, limit in limits.items():
        uint(limit, 2069 if key == "shutdown_pops" else TIMEOUT * 1_000_000)
    return plan


def create(directory, exe, attempts, limits, version=11):
    check(type(version) is int and version in VERSIONS, "unsupported receipt version")
    plan = validate_plan(dict(schema=VERSIONS[version], campaign_id=uuid.uuid4().hex,
                              binary_sha256=binary(exe), controller=controller(), command=COMMAND,
                              receipt_schema=f"kn.idle_load_test.v{version}", timeout_seconds=TIMEOUT,
                              attempts=attempts, idle_load_limits=limits))
    directory.mkdir()
    return publish(directory / PLAN, plan)


def raw_path(directory, slot):
    return directory / f"slot-{slot:02d}.raw.kncampaign"


def outcome_path(directory, slot):
    return directory / f"slot-{slot:02d}.kncampaign"


def capture(path, exe, expected, *, midpoint=False, cycles=False, states=False, early=False, sampled_early=False,
            hold_early=False, shallow=False, multiple=False, short_after=None, short_window=False, writer_runtime=False,
            worker_delivery=False, worker_activity=False, recheck=None):
    check(recheck in (None, "direct", "routed"), "unknown reference recheck order")
    check(short_after is None or short_after == "writing" or (type(short_after) is int and short_after in (0, 384)),
          "unknown arrival boundary")
    check(not worker_activity or worker_delivery, "worker counters require the delivery timeline")
    check(not worker_delivery or (short_after == "writing" and not shallow and not short_window and not writer_runtime),
          "worker observation requires ordinary submission during writing")
    check(not writer_runtime or (short_after == "writing" and not shallow and not short_window),
          "writer observation requires submission during writing at normal depth and timing")
    check(not short_window or (short_after == "writing" and not shallow),
          "a shorter window requires submission during writing at normal depth")
    check(sum((midpoint, cycles, states, early, sampled_early, hold_early, shallow and short_after != "writing", multiple,
               short_after is not None, recheck is not None)) <= 1,
          "select one pressure variant")
    # The caller supplies a trusted, private executable. Never take a path
    # or command line from a receipt or a saved plan.
    try:
        exe = exe.resolve(strict=True)
        if binary(exe) != expected:
            return "binary_mismatch", None
        with path.open("xb") as target:
            mode = ("pressure-recheck-direct" if recheck == "direct" else
                    "pressure-recheck-routed" if recheck == "routed" else
                    "pressure-short-writing-workers" if worker_activity else
                    "pressure-short-writing-notify" if worker_delivery else
                    "pressure-short-writing-runtime" if writer_runtime else
                    "pressure-short-writing-100ms" if short_window else
                    "pressure-short-writing-192" if shallow and short_after == "writing" else
                    "pressure-short-writing" if short_after == "writing" else
                    "pressure-short-ready" if short_after == 0 else "pressure-short-late" if short_after == 384 else
                    "pressure-requests-4" if multiple else "pressure-pages-192" if shallow else
                    "pressure-held-state" if hold_early else
                    "pressure-early-state" if sampled_early else
                    "pressure-early" if early else
                    "pressure-state" if states else "pressure-midpoint" if midpoint else
                    "pressure-cycles" if cycles else "pressure")
            command = [*COMMAND[:-1], mode]
            result = subprocess.run([str(exe), *command], stdin=subprocess.DEVNULL, stdout=target,
                                    stderr=subprocess.PIPE if short_after is not None else subprocess.DEVNULL,
                                    timeout=TIMEOUT, check=False)
        if binary(exe) != expected:
            return "binary_mismatch", None
        if result.returncode:
            if short_after is not None and result.returncode == 1:
                for reason in REFUSALS:
                    marker = b"[publication.load] FAIL " + reason.replace("_", "-").encode("ascii")
                    if result.stderr in (marker + b"\n", marker + b"\r\n"):
                        return reason, None
            return "failed", None
        if not 0 < path.stat().st_size <= MAX_BYTES:
            return "invalid_size", None
        return "recorded", sha(read_bytes(path, MAX_BYTES))
    except subprocess.TimeoutExpired:
        return "timed_out", None
    except (OSError, ValueError):
        return "unavailable", None


def acquire(directory, plan, digest, exe):
    check(plan["controller"] == controller(), "controller changed after registration")
    check(not (directory / SNAPSHOT).exists(), "campaign already frozen")
    # Claim the whole series once. Interruption leaves unused slots for
    # the snapshot. No racing retries can replace a selected result.
    publish(directory / "started.kncampaign", dict(schema="kn.idle_load_start.v1", plan_sha256=digest))
    recorded = 0
    for slot in range(1, plan["attempts"] + 1):
        outcome, raw_pin = capture(raw_path(directory, slot), exe, plan["binary_sha256"])
        publish(outcome_path(directory, slot), dict(schema="kn.idle_load_attempt.v1", plan_sha256=digest,
                                                    slot=slot, outcome=outcome, receipt_sha256=raw_pin))
        recorded += outcome == "recorded"
    return recorded


def validate_outcome(row, slot, digest, schema=None):
    fields(row, "schema plan_sha256 slot outcome receipt_sha256", "pressure attempt")
    allowed = row["outcome"] in OUTCOMES or (schema in SHORT_PLANS and isinstance(row["outcome"], str)
                                           and row["outcome"] in REFUSALS)
    check(row["schema"] == "kn.idle_load_attempt.v1" and row["plan_sha256"] == digest and
          uint(row["slot"]) == slot and allowed, "wrong attempt or plan")
    if row["outcome"] == "recorded":
        pin(row["receipt_sha256"])
    else:
        check(row["receipt_sha256"] is None, "failed attempt with a recording")


def snapshot(directory, plan, digest):
    rows = []
    for slot in range(1, plan["attempts"] + 1):
        try:
            row = document(outcome_path(directory, slot))
        except FileNotFoundError:
            row = None
        else:
            validate_outcome(row, slot, digest, plan.get("schema"))
        rows.append(row)
    return publish(directory / SNAPSHOT, dict(schema="kn.idle_load_snapshot.v1", plan_sha256=digest,
                                              idle_load_attempts=rows))


def read_snapshot(directory, plan, digest, expected):
    saved = document(directory / SNAPSHOT, expected)
    fields(saved, "schema plan_sha256 idle_load_attempts", "pressure snapshot")
    rows = saved["idle_load_attempts"]
    check(saved["schema"] == "kn.idle_load_snapshot.v1" and saved["plan_sha256"] == digest and
          type(rows) is list and len(rows) == plan["attempts"], "wrong plan or roster")
    for slot, row in enumerate(rows, 1):
        if row is not None:
            validate_outcome(row, slot, digest, plan.get("schema"))
    return rows


# Only compare timestamps from the native steady clock. An extra turn
# includes the caller's extra poll, but no part of the stop-only wait.
PHASES = ("extra_turn", "condition_wait", "other", "boundary")


def phase_at(ready, spans):
    if any(ready in (start, end) for start, end, _ in spans):
        return "boundary"
    matches = [kind for start, end, kind in spans if start < ready < end]
    check(len(matches) <= 1, "overlapping consumer intervals")
    return matches[0] if matches else "other"


def measurements(load, trial, report):
    u = load["u"]
    ops = iter(load["stream"](trial))
    next(op for op in ops if op[0] == "writer_start")
    polls = [start for task, start, _ in ops if task == "poll"]
    gaps, spans = [], []
    for window in trial["idle_windows"]:
        index = u(window["after_turn"])
        extra = window["deadline_ms"] is not None
        gaps.append(polls[index + extra] - polls[index - 1])
        if extra:
            spans.append((polls[index], u(trial["analysis_turns"][index]["end_us"]), "extra_turn"))
        for request in window["wait_requests"]:
            if request["wake"] != "expired":
                end = u(request.get("end_wake_us", request["return_us"]))
                spans.append((u(request["entry_us"]), end, "condition_wait"))
    waits = [u(record["resumed_us"]) - begin for begin, record in load["writer_waits"](trial)]
    check(load["dist"](gaps) == report["idle_timing"]["ordinary_poll_gap_us"] and
          load["dist"](waits) == report["writer_wait"], "different poll or writer population")
    waves = []
    for trace, timing, image in zip(trial["preparation_waves"][1:], report["preparation_waves"],
                                    report["scheduled_images"], strict=True):
        ready = u(trace["content"]["ready_us"])
        check(u(trace["wave"]) == timing["wave"] == image["wave"], "wave mismatch")
        waves.append(dict(wave=image["wave"], content_ready_phase=phase_at(ready, spans),
                          ready_to_read_us=timing["ready_to_read_us"], page_to_read_us=image["page_to_read_us"]))
        if ANALYSIS_VERSIONS.get(report.get("schema"), 0) >= 5:
            intervals = image["admission_intervals_us"]
            check(sum(intervals.values()) == image["page_to_read_us"] and
                  intervals["ready_to_first_read_us"] == timing["ready_to_read_us"] and
                  intervals["pickup_to_request_us"] == timing["between_phases_us"],
                  "admission intervals and preparation timings disagree")
            waves[-1].update(admission_intervals_us=intervals, handoff_no_budget=image["handoff_no_budget"],
                             deferred_metadata_claim=image["deferred_metadata_claim"])
    check(len(waves) == 3 and gaps, "missing pressure observations")
    values = dict(poll_gap_us=gaps, page_to_read_us=[w["page_to_read_us"] for w in waves],
                  writer_wait_us=waits, shutdown_pops=[report["shutdown_pops"]])
    return values, waves


def recording_identity(data):
    # The receipt digest still covers every byte. Changing only the storage
    # context or submission bounds cannot make a second observation.
    runs = data["runs"]
    if data.get("schema") == "kn.routed_pressure_test.v1":
        # The same underlying pressure work cannot fill two slots by
        # changing the order label or the lookup-only instrumentation.
        waves = [{k: v for k, v in w.items() if k != "reference_recheck"}
                 for w in runs[1]["preparation_waves"]]
        runs = [runs[0], dict(runs[1], preparation_waves=waves), *runs[2:]]
        data = dict(data, schema="kn.idle_load_test.v11", mode="pressure", runs=runs)
    annotations = {"page_volume_space", "capture_request_profile"}
    if annotations.intersection(runs[1]):
        mixed = {k: v for k, v in runs[1].items() if k not in annotations}
        data = dict(data, runs=[runs[0], mixed, *runs[2:]])
    return sha(json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"))


def page_volume_ranges(observed):
    readings = [r["page_volume_space"] for r in observed if "page_volume_space" in r]
    if not readings:
        return {}
    ranges = dict(recordings=len(readings),
                  both_samples=sum(r["before"] is not None and r["after"] is not None for r in readings))
    for endpoint in ("before", "after"):
        samples = [r[endpoint] for r in readings if r[endpoint] is not None]
        result = dict(samples=len(samples))
        for key in ("caller_available_bytes", "volume_free_bytes"):
            values = [s[key] for s in samples]
            result[key] = dict(minimum=min(values), maximum=max(values)) if values else None
        ranges[endpoint] = result
    return dict(page_volume_ranges=ranges)


def replay(load, raw, plan):
    data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=load["GAP"]["LOAD"]["unique_object"])
    check(data["schema"] == plan["receipt_schema"] and data["mode"] == "pressure", "wrong recording")
    report = load["analyze"](data)
    values, waves = measurements(load, data["runs"][1], report)
    detail = {}
    if "page_volume_space" in report:
        detail["page_volume_space"] = report["page_volume_space"]
    if "shutdown_timing" in report:
        detail["shutdown_timing"] = report["shutdown_timing"]
    version = ANALYSIS_VERSIONS[report["schema"]]
    if version >= 11:
        detail["metadata_application"] = report["metadata_application"]
    if version >= 10:
        detail["first_budget_check"] = report["first_budget_check"]
    if version >= 9:
        detail["ring_publication"] = report["ring_publication"]
    if version >= 8:
        detail["queue_refill"] = report["idle_timing"]["queue_refill"]
    if version >= 7:
        detail["backlog_retry"] = report["idle_timing"]["backlog_retry"]
    return recording_identity(data), values, waves, detail


def summary(values, limit=None):
    ordered = sorted(values)
    count = len(ordered)
    result = dict(samples=count, total=sum(ordered), maximum=ordered[-1] if count else None)
    for p in (50, 95, 99):
        result[f"p{p}"] = ordered[(p * count + 99) // 100 - 1] if count else None
    if limit is not None:
        result.update(limit=limit, over_limit=sum(v > limit for v in ordered))
    return result


def aggregate(results, limits):
    totals, groups = {}, {}
    exceeded, missing = set(), []
    for slot, row in enumerate(results, 1):
        if "idle_measurements" not in row:
            missing.append(slot)
    for key, limit in limits.items():
        samples, over, empty = [], [], []
        for slot, row in enumerate(results, 1):
            if "idle_measurements" not in row:
                continue
            values = row["idle_measurements"][key]
            if not values:
                empty.append(slot)
            if any(v > limit for v in values):
                over.append(slot)
            samples.extend(values)
        totals[key] = dict(summary(samples, limit), exceeded_slots=over, empty_slots=empty)
        exceeded.update(over)
    for phase in PHASES:
        matched = [w for row in results for w in row.get("idle_image_waves", [])
                   if w["content_ready_phase"] == phase]
        groups[phase] = dict(ready_to_read_us=summary([w["ready_to_read_us"] for w in matched]),
                             page_to_read_us=summary([w["page_to_read_us"] for w in matched],
                                                     limits["page_to_read_us"]))
    complete = not missing and all(m["samples"] for m in totals.values())
    verdict = "exceeded" if exceeded else "within_limits" if complete else "inconclusive"
    return dict(planned=len(results), observed=len(results) - len(missing), unobserved_slots=missing,
                exceeded_slots=sorted(exceeded), complete=complete, verdict=verdict,
                idle_load_metrics=totals, idle_content_groups=groups, idle_load_results=results,
                **page_volume_ranges([r for r in results if "idle_measurements" in r]))


def evaluate(directory, plan, rows):
    load = runpy.run_path(str(HERE / "analyze-analysis-load.py"))
    results, seen = [], set()
    for slot, row in enumerate(rows, 1):
        outcome = row["outcome"] if row is not None else "missing"
        item = dict(slot=slot, outcome=outcome)
        results.append(item)
        if outcome != "recorded":
            continue
        try:
            raw = read_bytes(raw_path(directory, slot), MAX_BYTES)
        except (OSError, ValueError):
            item["outcome"] = "unreadable"
            continue
        if sha(raw) != row["receipt_sha256"]:
            item["outcome"] = "digest_mismatch"
            continue
        try:
            identity, values, waves, detail = replay(load, raw, plan)
        except (AssertionError, IndexError, KeyError, TypeError, ValueError, AttributeError, ArithmeticError,
                RecursionError, StopIteration):
            item["outcome"] = "invalid"
            continue
        if identity in seen:
            item["outcome"] = "duplicate"
            continue
        seen.add(identity)
        item.update(outcome="observed", idle_measurements=values, idle_image_waves=waves, **detail)
    return aggregate(results, plan["idle_load_limits"])


def main():
    args = sys.argv[1:]
    if not FILES["safe_outputs"](args, directories=("--directory",)):
        return 1
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("create", "run", "snapshot", "evaluate"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--directory", type=Path, required=True)
        if name in ("create", "run"):
            command.add_argument("--exe", type=Path, required=True, help="trusted local KnLiveDbg executable")
        if name == "create":
            command.add_argument("--attempts", type=int, required=True, help="1 to 32 sequential runs")
            command.add_argument("--receipt-version", type=int, choices=tuple(VERSIONS), default=11,
                                 help="native recording version, 11 by default or 4 to 10 for earlier builds")
            for key in METRICS:
                command.add_argument("--max-" + key.replace("_", "-"), type=int, required=True)
        else:
            command.add_argument("--plan-sha256", required=True)
        if name == "evaluate":
            command.add_argument("--snapshot-sha256", required=True)
    flags = [arg.partition("=")[0] for arg in args if arg.startswith("--")]
    if len(set(flags)) != len(flags):
        parser.error("specify each option once")
    opt = parser.parse_args(args)
    root = opt.directory
    if opt.action == "create":
        limits = {k: getattr(opt, "max_" + k) for k in METRICS}
        digest = create(root, opt.exe, opt.attempts, limits, opt.receipt_version)
        print(json.dumps(dict(plan_sha256=digest)))
        return 0
    digest = opt.plan_sha256
    plan = validate_plan(document(root / PLAN, digest))
    if opt.action == "run":
        recorded = acquire(root, plan, digest, opt.exe)
        print(json.dumps(dict(planned=plan["attempts"], recorded=recorded)))
        return 0 if recorded == plan["attempts"] else 2
    if opt.action == "snapshot":
        print(json.dumps(dict(snapshot_sha256=snapshot(root, plan, digest))))
        return 0
    rows = read_snapshot(root, plan, digest, opt.snapshot_sha256)
    report = evaluate(root, plan, rows)
    schema = plan["schema"].replace("_plan.", "_evaluation.")
    report.update(schema=schema, plan_sha256=digest, snapshot_sha256=opt.snapshot_sha256,
                  binary_sha256=plan["binary_sha256"])
    print(json.dumps(report, separators=(",", ":")))
    return 0 if report["verdict"] == "within_limits" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (TypeError, ValueError, OSError, RecursionError) as error:
        print(f"idle load campaign failed ({type(error).__name__})", file=sys.stderr)
        sys.exit(1)
