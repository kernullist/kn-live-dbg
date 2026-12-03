"""Compare independently replayed NTFS waits with matching recorded workload controls."""
from collections import Counter, defaultdict
from fractions import Fraction
import json

from etl_handoff import bounds, rational
from io_rename_trace_evidence import OBJECT_READY_SESSIONS, PREFIX
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest


SCHEMA = PREFIX + "_wait_comparison.v1"
MAX_PAIRS = 32
COUNTERS = ("wait_call", "blocked", "ready_queue", "off_cpu")
RANGES = ("outside_selected_span", "blocked_before_rename", "rename_to_ready")
DELAY_METRICS = ("rename_delay_call", "delay_marker_span", "blocked_outside_delay")
IDENTITIES = ("session_sha256", "owner_sha256", "etl_sha256", "capture_sha256", "journal_sha256", "held_source_sha256")


def side(report, matched, note, ctx):
    timing = report["wait_latency"]
    sdk = timing["sdk_query"] or {}
    page = sdk.get("projection") or {}
    results = report["directory_results"] or {}
    plan = None
    if ctx:
        plan = dict(**ctx["sampling_plan"], notification_api=note["notification_api"], terminal_source=note["terminal_source"],
                    ready_stack=note["schema"] in OBJECT_READY_SESSIONS, enable_flags=note["enable_flags"],
                    file_provider_win32=note["file_provider_win32"], driver_stack_win32=note["driver_stack_win32"],
                    ready_stack_win32=note.get("ready_stack_win32"), selected_generation=ctx["selected_generation"],
                    watched_volumes=[a["volume"] for a in ctx["driver_admissions"]], collector_sha256=note["exe_sha256"])
        if plan["host"]["machine"] in ("amd64", "x86_64"):
            plan["host"] = dict(plan["host"], machine="x64")
    terminal = [{k: row[k] for k in ("generation", "ntstatus", "transferred")} for row in results.get("requests", [])]
    arm = dict(status=timing["status"], session_sha256=report["session_sha256"], owner_sha256=note["owner_sha256"],
                etl_sha256=report["etl_sha256"], capture_sha256=report["capture_sha256"], journal_sha256=ctx["journal_sha256"] if ctx else None,
                held_source_sha256=(report["held_wait_objects"] or {}).get("source_sha256"), replay_report_sha256=sha(encoded(report)),
                replay_qualified=matched, replay_relation=report["relation"], start_win32=note["start_win32"], cleanup=report["cleanup"],
                condition=plan, terminal_results=terminal, interval=timing["interval"],
                clock_offset_bounds=(report["run_evidence"] or {}).get("clock_offset_bounds"),
                native_page_sha256=(timing["native_reader"] or {}).get("stdout_sha256"),
                sdk_status=sdk.get("status"), sdk_page_sha256=(sdk.get("reader") or {}).get("stdout_sha256"),
                sdk_requested_keys=page.get("requested_keys"), sdk_rows=sdk.get("correspondence"))
    if "rename_delay" in report:
        arm["rename_delay"] = report["rename_delay"]
        if plan is not None:
            plan["rename_delay_ms"] = note["rename_delay"]["requested_ms"]
    return arm


def intervals(observed, delay=None):
    scale = Fraction(1_000_000_000, int(observed["qpc_frequency"]))
    result = {}
    for key in COUNTERS:
        value = int(observed[key+"_ticks"])*scale
        result[key] = (value, value)
    for key in RANGES:
        ticks = observed[key+("_tick_bounds" if key == "outside_selected_span" else "_ticks")]
        if ticks is not None:
            result[key] = tuple(int(t)*scale for t in ticks)
    if delay is not None:
        for key in DELAY_METRICS:
            value = int(delay[key+"_ticks"])*scale
            result[key] = (value, value)
    return result


def issuer_builds(values):
    if values is None:
        return None
    check(len(values) == 2, "expected baseline and candidate issuer hashes")
    baseline, candidate = (digest(value.lower()) for value in values)
    check(baseline != candidate, "select two distinct issuer builds")
    return dict(baseline=baseline, candidate=candidate)


def paired_condition(before, after, delay_plan, builds=None):
    a, b = before.get("condition"), after.get("condition")
    if a is None or b is None:
        return "measurement_unavailable", None
    treatment = {}
    if delay_plan is not None:
        if (a.get("rename_delay_ms"), b.get("rename_delay_ms")) != tuple(delay_plan):
            return "different_delay_plan", None
        a = {k: v for k, v in a.items() if k != "rename_delay_ms"}
        b = {k: v for k, v in b.items() if k != "rename_delay_ms"}
        treatment["rename_delay_pair_ms"] = list(delay_plan)
    if builds is not None:
        if a.get("collector_sha256") != builds["baseline"] or b.get("collector_sha256") != builds["candidate"]:
            return "issuer_build_mismatch", None
        a = {k: v for k, v in a.items() if k != "collector_sha256"}
        b = {k: v for k, v in b.items() if k != "collector_sha256"}
        treatment["issuer_build_sha256"] = builds
    if a != b:
        return "different_conditions", None
    return "matched", {**a, **treatment}


def pair_status(before, after, counts, condition_status):
    for arm in (before, after):
        if any(arm.get(key) is not None and counts[key, arm[key]] > 1 for key in IDENTITIES):
            return "reused_recording"
    if condition_status != "matched":
        return condition_status
    if before["status"] != "measured" or after["status"] != "measured":
        return "measurement_unavailable"
    if len(before["terminal_results"]) != 2 or before["terminal_results"] != after["terminal_results"]:
        return "different_completion_results"
    for arm in (before, after):
        if "rename_delay_ms" in arm["condition"]:
            delay = arm.get("rename_delay") or {}
            if (delay.get("status") != "verified_in_blocked_interval" or delay.get("requested_ms") != arm["condition"]["rename_delay_ms"] or
                    (delay.get("interval") or {}).get("qpc_frequency") != arm["interval"]["qpc_frequency"]):
                return "delay_evidence_unavailable"
    return "compared"


def summarize(pairs, delay_plan=None, *, builds=None):
    check(builds is None or delay_plan is None, "vary the issuer builds or the rename delay separately")
    # Count identities in both roles before computing any difference. A reused
    # acquisition cannot contribute to a median through either of its pairings.
    counts = Counter((k, arm[k]) for pair in pairs for arm in pair for k in IDENTITIES if arm.get(k) is not None)
    observed, groups = [], {}
    statuses = Counter()
    metrics = (*COUNTERS, *RANGES, *(DELAY_METRICS if delay_plan is not None else ()))
    for index, (before, after) in enumerate(pairs, 1):
        condition_status, workload = paired_condition(before, after, delay_plan, builds)
        status = pair_status(before, after, counts, condition_status)
        statuses[status] += 1
        differences = None
        group = None
        if workload is not None and before["terminal_results"] and before["terminal_results"] == after.get("terminal_results"):
            condition = dict(workload=workload, terminal_results=before["terminal_results"])
            group = groups.setdefault(json.dumps(condition, sort_keys=True),
                                      dict(condition=condition, pair_numbers=[], compared_pairs=0, changes=defaultdict(list)))
            group["pair_numbers"].append(index)
        if status == "compared":
            group["compared_pairs"] += 1
            baseline, candidate = (intervals(arm["interval"], arm["rename_delay"]["interval"] if delay_plan is not None else None)
                                   for arm in (before, after))
            differences = {}
            for metric in metrics:
                if metric not in baseline or metric not in candidate:
                    differences[metric] = None
                    continue
                earlier, later = baseline[metric], candidate[metric]
                lo, hi = later[0]-earlier[1], later[1]-earlier[0]
                differences[metric] = dict(lower=rational(lo), upper=rational(hi))
                group["changes"][metric].append((lo, hi))
        observed.append(dict(pair=index, status=status, baseline=before, candidate=after, candidate_minus_baseline_ns=differences))
    for group in groups.values():
        group["changes"] = {metric: bounds(group["changes"][metric]) for metric in metrics}
    return dict(planned_pairs=len(pairs), compared_pairs=statuses["compared"], pair_status_counts=dict(statuses),
                pairs=observed, condition_groups=list(groups.values()))
