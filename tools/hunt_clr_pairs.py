"""Pre-registered alternating CLR runs. Only observed runs start a live image-path reader."""
from collections import Counter
import re
from typing import NamedTuple

import hunt_clr_checkpoints as checkpoints
import hunt_clr_dispatch as dispatch_clock
import hunt_clr_overhead as overhead
from hunt_clr_workload import STUDY, adjudicate, settings, verified_calls, verify_trace
from hunt_workload_process import BURDEN
from owned_module_benchmark import check, decimal, fields, uint
from saved_etl_comparison import digest


class Schemas(NamedTuple):
    plan: str
    arm: str
    study: str
    capture: str
    replay: str
    dispatch: str


LEGACY = Schemas("kn.hunt_clr_pairs_plan.v1", "kn.hunt_clr_pairs_arm.v1", "kn.hunt_clr_pairs.v1",
                 "kn.hunt_clr_pairs_capture.v1", "kn.hunt_clr_pairs_replay.v1", "kn.hunt_clr_dispatch.v1")
TIMED = Schemas("kn.hunt_clr_pairs_plan.v2", "kn.hunt_clr_pairs_arm.v2", "kn.hunt_clr_pairs.v2",
                "kn.hunt_clr_pairs_capture.v2", "kn.hunt_clr_pairs_replay.v2", "kn.hunt_clr_dispatch.v2")
PROGRESS_PLAN = "kn.hunt_clr_progress_plan.v1"
MAX_PAIRS = 8
METRICS = ("request_ns", "declaration_ns", "dispatch_lag_ns")
WORKER_METRICS = ("to_worker", "worker_interval", "to_controller", "receive_to_jit", "load_to_ready")
equal = BURDEN["equal"]


def records_progress(plan, pair):
    if plan["schema"] == overhead.PLAN:
        return pair in plan["clr_progress_recording"]["logged_pairs"]
    return plan["schema"] == PROGRESS_PLAN


def schemas(plan):
    if plan["schema"] in (PROGRESS_PLAN, overhead.PLAN):
        profile = plan["clr_progress_recording"]
        compare = plan["schema"] == overhead.PLAN
        fields(profile, "worker_timing native_witness" + (" logged_pairs" if compare else ""), "CLR progress recording")
        check(type(profile["worker_timing"]) is bool and type(profile["native_witness"]) is bool, "invalid CLR progress recording")
        if compare:
            equal(profile["logged_pairs"], overhead.logged_pairs(uint(plan["pairs"])), "CLR recording schedule")
        return TIMED if profile["worker_timing"] else LEGACY
    check(plan["schema"] in (LEGACY.plan, TIMED.plan), "unknown CLR pair plan")
    return TIMED if plan["schema"] == TIMED.plan else LEGACY


def order(pairs):
    check(uint(pairs, MAX_PAIRS) > 0 and pairs % 2 == 0, "use an even number of CLR pairs from 2 to 8")
    roles = ("baseline", "observe")
    return [(i, arm) for i in range(1, pairs + 1) for arm in (roles if i % 2 else roles[::-1])]


def validate_plan(plan):
    extra = " clr_progress_recording" if plan["schema"] in (PROGRESS_PLAN, overhead.PLAN) else ""
    fields(plan, "schema pairs rounds pause_ms per_gap qpc_frequency worker_sha256 reader_sha256 "
           "workload_source_sha256 clr_pair_runs" + extra, "CLR pair plan")
    schemas(plan)
    settings(plan["rounds"], plan["pause_ms"], plan["per_gap"])
    schedule = order(plan["pairs"])
    runs = plan["clr_pair_runs"]
    check(type(runs) is list and len(runs) == len(schedule) and
          all(re.fullmatch("[0-9a-f]{32}", run) for run in runs) and len(set(runs)) == len(runs),
          "invalid CLR pair sessions")
    for key in ("worker_sha256", "reader_sha256", "workload_source_sha256"):
        digest(plan[key])
    hz = decimal(plan["qpc_frequency"])
    check(0 < hz < (1 << 63) and hz * plan["pause_ms"] >= 2000 * plan["per_gap"], "invalid CLR slot clock")
    return schedule


def deadlines(rounds, pause, per_gap, hz):
    """QPC offsets from a common epoch. Aim for the midpoint of each slot, without adding prior delays."""
    return [((2 * i + 1) * pause * hz // (2000 * per_gap), (i + 1) * pause * hz // (1000 * per_gap))
            for i in range((rounds - 1) * per_gap)]


def bind(plan, plan_pin, ordinal, row, pair, role):
    common = "schema plan_sha256 pair arm run pid created etl_sha256 stop_loss requests clr_epoch_qpc"
    extra = " hunt_sha256 receipt_sha256 reader_bounds clr_reader" if role == "observe" else ""
    version = schemas(plan)
    clocks = " clr_worker_clock" if version == TIMED else ""
    if plan["schema"] == overhead.PLAN:
        clocks += " clr_recording_windows"
    fields(row, common + extra + clocks, "CLR paired run")
    equal([row["schema"], row["plan_sha256"], row["pair"], row["arm"], row["run"]],
          [version.arm, plan_pin, pair, role, plan["clr_pair_runs"][ordinal]], "CLR pair order")
    check(uint(row["pid"], 0xffffffff) > 4 and decimal(row["created"]) > 0, "invalid arithmetic generation")
    digest(row["etl_sha256"])
    cfg = {k: plan[k] for k in ("rounds", "pause_ms", "per_gap", "reader_sha256", "worker_sha256",
                                "workload_source_sha256", "qpc_frequency")}
    cfg.update({k: row[k] for k in ("run pid created etl_sha256 stop_loss requests" + extra).split()})
    return dict(cfg, schema=STUDY, provider_requested=True)


def baseline(cfg, profile, xml):
    total = settings(cfg["rounds"], cfg["pause_ms"], cfg["per_gap"])
    check(type(cfg["stop_loss"]) is list and len(cfg["stop_loss"]) == 3, "invalid baseline stop counters")
    losses = [uint(value, 0xffffffff) for value in cfg["stop_loss"]]
    coverage, _, _, named, boot = verify_trace(cfg, profile, xml, total, decimal(cfg["qpc_frequency"]), losses)
    rows = [dict(serial=i, state=state if coverage else "trace_coverage_incomplete", declaration=evidence)
            for i, _, _, _, _, state, evidence in verified_calls(cfg, named)]
    return boot, rows, coverage


def ns(ticks, hz):
    return ticks * 1_000_000_000 // hz


def native_gap(source, gap, lo, hi):
    if gap >= len(source["rounds"]):
        return False
    previous, following = source["rounds"][gap - 1:gap + 1]
    end = decimal(previous["qpc_window"]["end"][1])
    start = decimal(following["qpc_window"]["begin"][0])
    return bool(end and start and end + 1 < lo and hi + 1 < start)


def slot_outcome(lo, hi, deadline):
    if lo >= deadline:
        return "late_dispatch"
    return "late_response" if hi >= deadline else "completed"


def evaluate_arm(cfg, registration, profile, xml, source=None, receipt=None, *, dispatch=False):
    observed = registration["arm"] == "observe"
    check(observed == (source is not None) == (receipt is not None), "unexpected CLR reader inputs")
    if observed:
        report = adjudicate(cfg, source, receipt, BURDEN, profile, xml)
        boot, rows, coverage = source["boot_id"], report["requests"], report["complete"]
    else:
        boot, rows, coverage = baseline(cfg, profile, xml)
    hz, epoch = decimal(cfg["qpc_frequency"]), decimal(registration["clr_epoch_qpc"])
    slots = deadlines(cfg["rounds"], cfg["pause_ms"], cfg["per_gap"], hz)
    calls = cfg["requests"]
    check(decimal(calls[0]["end_qpc"]) <= epoch and epoch + slots[-1][1] <= decimal(calls[-1]["begin_qpc"])
          and decimal(calls[-1]["end_qpc"]) < (1 << 63), "CLR controls contradict schedule")
    if observed:
        first = decimal(source["rounds"][0]["qpc_window"]["end"][1]) if source["rounds"] else 0
        check(decimal(cfg["clr_reader"]["qpc"][0]) <= epoch and first <= epoch + 1, "CLR epoch precedes first scan")
    clock = timing = None
    if registration["schema"] == TIMED.arm:
        clock = registration["clr_worker_clock"]
        timing = dispatch_clock.worker_timing(calls, rows, clock, hz)
    states = Counter(row["state"] for row in rows)
    controls = [rows[0]["state"], rows[-1]["state"]]
    trials = []
    for i, (due, until) in enumerate(slots):
        call, row = calls[i + 1], rows[i + 1]
        lo, hi = decimal(call["begin_qpc"]), decimal(call["end_qpc"])
        check(epoch + due <= lo, "arithmetic request precedes scheduled dispatch")
        gap = 1 + i // cfg["per_gap"]
        between = native_gap(source, gap, lo, hi) if observed else None
        event = row["declaration"]
        elapsed = None
        if row["state"] == "paired":
            elapsed = ns(decimal(event["load_qpc"]) - decimal(event["jit_start_qpc"]), hz)
        trials.append(dict(serial=call["serial"], gap=gap, state=row["state"],
                           clr_slot_outcome=slot_outcome(lo, hi, epoch + until),
                           between_scans=between, request_ns=ns(hi - lo, hz), declaration_ns=elapsed,
                           dispatch_lag_ns=ns(lo - epoch - due, hz)))
        if timing is not None:
            sample = timing["samples"][i + 1]
            for metric in WORKER_METRICS:
                ticks = sample[metric + "_ticks"]
                trials[-1][metric + "_ns"] = None if ticks is None else ns(ticks, hz)
    missed = [r["serial"] for r in trials if r["clr_slot_outcome"] != "completed"]
    outside = [r["serial"] for r in trials if r["between_scans"] is False]
    eligible = coverage and states["paired"] == len(calls) and not missed and not outside
    result = dict(pair=registration["pair"], arm=registration["arm"], run=cfg["run"], eligible=eligible,
                  registered_requests=len(calls), states=dict(states), controls=controls, clr_timed_requests=trials,
                  missed_clr_slots=missed, outside_clr_gaps=outside if observed else None)
    if observed:
        result.update(clr_reader_cost=report["clr_reader_cost"], image_rounds=report["image_rounds"],
                      image_path_investigations=report["image_path_investigations"],
                      observed_process_100ns=report["observed_process_100ns"], clr_observation_complete=report["complete"])
    if timing is not None:
        result["clr_worker_timing"] = timing
        result["eligible"] &= all(s["worker_state"] == "confirmed" for s in timing["samples"])
    if dispatch:
        result["clr_dispatch_timing"] = dispatch_clock.dispatch_timing(calls, rows, slots, epoch, hz, clock)
    return boot, result


def percentile(values, p):
    # Nearest rank over the ordered samples, including signed deltas.
    return sorted(values)[(len(values) * p + 99) // 100 - 1]


def summarize(plan, arms, study_pin, plan_pin, *, dispatch=False, checkpoint=None):
    version = schemas(plan)
    check(all(("clr_dispatch_timing" in a) == dispatch and ("clr_worker_timing" in a) == (version == TIMED)
              for a in arms), "mixed CLR timing reports")
    metrics = METRICS
    if version == TIMED:
        metrics += tuple(key + "_ns" for key in WORKER_METRICS)
    schedule = order(plan["pairs"])
    if checkpoint is not None:
        arms = checkpoints.prefix(plan, schedule, arms, checkpoint)
    equal([[a["pair"], a["arm"]] for a in arms], [list(x) for x in schedule], "CLR report order")
    pairs = []
    count = (plan["rounds"] - 1) * plan["per_gap"]
    for i in range(0, len(arms), 2):
        base, observed = sorted(arms[i:i + 2], key=lambda a: a["arm"])
        pair = dict(pair=base["pair"], first_arm=arms[i]["arm"], clr_request_deltas=None, clr_pair_metrics=None)
        pairs.append(pair)
        if not (base["eligible"] and observed["eligible"]):
            continue
        left, right = base["clr_timed_requests"], observed["clr_timed_requests"]
        for side in (left, right):
            equal([v["serial"] for v in side], list(range(2, count + 2)), "CLR request order")
        deltas = [dict(serial=a["serial"], **{k: b[k] - a[k] for k in metrics}) for a, b in zip(left, right)]
        pair["clr_request_deltas"] = deltas
        pair["clr_pair_metrics"] = {
            key: {name: dict(p50=percentile([r[key] for r in samples], 50),
                             p95=percentile([r[key] for r in samples], 95), maximum=max(r[key] for r in samples))
                  for name, samples in (("baseline", left), ("observe", right), ("delta", deltas))}
            for key in metrics}
    matched = sum(p["clr_pair_metrics"] is not None for p in pairs)
    if checkpoint is None:
        result = dict(schema=version.dispatch if dispatch else version.replay, study_sha256=study_pin,
                      plan_sha256=plan_pin, complete=matched == plan["pairs"])
    else:
        result = dict(schema=checkpoints.DISPATCH if dispatch else checkpoints.REPORT,
                      clr_checkpoint_sha256=study_pin, plan_sha256=plan_pin, complete=False,
                      **checkpoints.counts(plan, checkpoint))
    if plan["schema"] in (PROGRESS_PLAN, overhead.PLAN):
        result["clr_progress_recording"] = plan["clr_progress_recording"]
    if plan["schema"] == overhead.PLAN:
        result["clr_progress_comparison"] = overhead.compare(plan, arms, percentile)
    return dict(result, registered_pairs=plan["pairs"], matched_pairs=matched,
                registered_clr_comparisons=count * len(pairs), matched_clr_comparisons=count * matched, arms=arms, pairs=pairs)
