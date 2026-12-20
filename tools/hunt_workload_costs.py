"""Account for terminal reader counters and the spacing of verified native image-path scans."""
from hunt_observation_latency import observation_windows
from hunt_workload_process import BURDEN, process_cost, read_original
from owned_module_benchmark import IO_FIELDS, check, decimal, uint


SCHEMA = "kn.hunt_workload_costs.v1"
COUNTERS = ("user_100ns", "kernel_100ns", "cpu_100ns", *IO_FIELDS, "peak_working_set_bytes", "reader_elapsed_ns")
equal = BURDEN["equal"]


def sampling(source, plan, observed):
    """Use only a freshly verified publication. Acquisition windows are on the native awake clock."""
    equal(source["planned_rounds"], plan["rounds"], "planned scans")
    equal(source["pause_ms"], plan["pause_ms"], "registered pause")
    windows = observation_windows(source, "birth_clock" in source)
    matched = []
    for batch in source["rounds"]:
        target, = batch["targets"]
        check(type(target["source_generation_matches"]) is bool, "invalid scan identity")
        matched.append(target["source_generation_matches"])
    equal(sum(matched), uint(observed), "observed scan count")
    scans, gaps = [], []
    if "birth_clock" in source:
        previous = None
        for i, (start, end, _, _) in enumerate(windows):
            if not start or not end:
                previous = None
                continue
            scans.append(end - start)
            if previous is not None:
                duration = start - previous
                gaps.append(dict(after_round=i, gap_100ns=duration,
                                 beyond_pause_100ns=duration - plan["pause_ms"] * 10000,
                                 both_targets_matched=matched[i-1] and matched[i]))
            previous = end
    return dict(recorded_scans=len(windows), target_matches=sum(matched), timed_scans=len(scans),
                scan_window_sum_100ns=sum(scans) if scans else None, consecutive_scan_gaps=gaps)


def publication(files, path, pin, limit, plan):
    # The single-study replay already validated the receipt and target. Bind the second read to the same bytes.
    source = BURDEN["decode"](read_original(files, path / "hunt.json", limit, pin))
    target, = source["targets"]
    return sampling(source, plan, target["observed_rounds"])


def terminal_values(reader, frequency, seen):
    values = process_cost(reader["process"], seen)
    start, end = map(decimal, reader["qpc"])
    check(0 < start < end, "invalid reader interval")
    elapsed = (end - start) * 1_000_000_000 // decimal(frequency)
    return values, elapsed


def with_totals(values, elapsed):
    return dict(values, cpu_100ns=values["user_100ns"] + values["kernel_100ns"], reader_elapsed_ns=elapsed)


def terminal(kind, plan, arm, result, seen):
    """Keep failures with an observed reader exit even if they supplied no usable publication."""
    if arm["state"] in ("unavailable", "not_run", "acquisition_error") or arm["reader"] is None:
        check(result.get("reader_cost") is None and result["hunt"] is None, "unconfirmed reader")
        return None
    reader = arm["reader"]
    check(reader["state"] in ("exited", "timed_out") and type(reader["exit_code"]) is int, "invalid reader exit")
    values, elapsed = terminal_values(reader, plan["qpc_hz"], seen)
    # Paced frame replay checks this process but does not return its counters.
    if kind != "frames":
        name = "launch_to_exit_ns" if kind == "game" else "elapsed_ns"
        equal(result["reader_cost"], {**values, name: elapsed}, "reader process counters")
    return with_totals(values, elapsed)


def observed_reader(kind, plan, arm, result, files, path, seen):
    equal([arm["pair"], arm["arm"]], [result["pair"], "observe"], "reader arm")
    cost = terminal(kind, plan, arm, result, seen)
    eligible = result["submission"] is not None if kind == "frames" else result["qualified"]
    check(type(eligible) is bool and (not eligible or result["hunt"] is not None), "missing eligible hunt")
    sample = None
    if result["hunt"] is not None:
        sample = publication(files, path, arm["logs"]["hunt.json"], 1 << 20, plan)
        equal(sample["target_matches"], result["hunt"]["rounds"], "observed reader rounds")
    return dict(pair=arm["pair"], eligible=eligible, arm_outcome=arm["state"],
                terminal_state=arm["reader"]["state"] if cost else None,
                terminal_exit_code=arm["reader"]["exit_code"] if cost else None,
                terminal_counters=cost, native_sampling=sample)


def clr_reader(plan, data, files, directory, seen):
    # The original CLR study has only an outer awake-clock bracket.
    start, end = map(decimal, plan["reader_bounds"])
    check(0 < start <= end, "invalid CLR reader interval")
    sample = publication(files, directory, plan["hunt_sha256"], 8 << 20, plan)
    # The CLR report counts original scan windows, including any unmatched target.
    equal(sample["recorded_scans"], data["image_rounds"], "recorded CLR rounds")
    reader = plan.get("clr_reader")
    counters = None
    if reader is not None:
        values, elapsed = terminal_values(reader, plan["qpc_frequency"], seen)
        counters = with_totals(values, elapsed)
    equal(counters, data.get("clr_reader_cost"), "CLR reader counters")
    return dict(pair=None, eligible=None, terminal_state="exited" if reader else None,
                terminal_exit_code=reader["exit_code"] if reader else None, terminal_counters=counters,
                clr_reader_bracket_100ns=end-start, native_sampling=sample)


def totals(slots):
    records = [s["terminal_counters"] for s in slots if s["terminal_counters"] is not None]
    metrics = {}
    for key in COUNTERS:
        values = [r[key] for r in records if r[key] is not None]
        if key == "peak_working_set_bytes":
            metrics[key] = dict(samples=len(values), maximum=max(values, default=None))
        else:
            metrics[key] = dict(samples=len(values), total=sum(values) if values else None)
    return dict(terminal_processes=len(records), reader_metrics=metrics)


def summarize(plan, slots):
    check(len(slots) == plan.get("pairs", 1), "missing reader slots")
    publications = [s["native_sampling"] for s in slots if s["native_sampling"] is not None]
    measured = [p["scan_window_sum_100ns"] for p in publications if p["timed_scans"]]
    gaps = [dict(pair=s["pair"], **gap) for s in slots if s["native_sampling"] is not None
            for gap in s["native_sampling"]["consecutive_scan_gaps"]]
    linked = [g for g in gaps if g["both_targets_matched"]]
    eligible = [s for s in slots if s["eligible"]]
    return dict(reader_slots=slots, all_reader_costs=totals(slots),
                eligible_reader_costs=totals(eligible) if "pairs" in plan else None,
                registered_reader_slots=len(slots), published_reader_slots=len(publications),
                eligible_reader_slots=len(eligible) if "pairs" in plan else None,
                registered_scans=plan["rounds"] * len(slots),
                recorded_scans=sum(p["recorded_scans"] for p in publications),
                target_matches=sum(p["target_matches"] for p in publications),
                timed_scans=sum(p["timed_scans"] for p in publications),
                scan_window_sum_100ns=sum(measured) if measured else None,
                registered_scan_gaps=(plan["rounds"] - 1) * len(slots), timed_scan_gaps=len(gaps),
                matched_scan_gaps=len(linked),
                longest_matched_gap=max(linked, key=lambda g: g["gap_100ns"], default=None))
