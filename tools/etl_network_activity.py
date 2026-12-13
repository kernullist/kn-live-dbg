"""Measure recorded send and receive instants within observed process lifetimes."""
from bisect import bisect_left, bisect_right
from collections import defaultdict

from etl_disk_waits import Unavailable
import etl_transfer_records as records
from owned_module_benchmark import check, decimal
from scheduler_processes import ordered


def summarize(rows):
    buckets = {k:dict(transfer_events=0, recorded_bytes=0) for k in ("tcp_send", "tcp_receive", "udp_send", "udp_receive")}
    for row in rows:
        kind = row["stream"]+("_send" if row["opcode"] in (10, 26) else "_receive")
        buckets[kind]["transfer_events"] += 1
        buckets[kind]["recorded_bytes"] += row["transfer_bytes"]
    return dict(transfer_events=sum(b["transfer_events"] for b in buckets.values()),
                recorded_bytes=sum(b["recorded_bytes"] for b in buckets.values()), by_transfer=buckets)


def histories(marks):
    groups = defaultdict(list)
    for row in marks:
        if row["stream"] == "process":
            groups[row["logger_id"], row["pid"]].append(row)
    return {key:(rows, [r["record_ordinal"] for r in rows], ordered(rows, key[0])) for key, rows in groups.items()}


def resolve(history, row):
    if not history or row["pid"] in (0, 0xffffffff):
        return None, "no_process_bracket"
    rows, positions, qualified = history
    if not qualified:
        return None, "ambiguous_process_history"
    j = bisect_left(positions, row["record_ordinal"])
    if not j or j == len(rows):
        return None, "before_first_mark" if not j else "after_last_mark"
    left, right = rows[j-1:j+1]
    if not (left["opcode"] in (1, 3) and right["opcode"] in (2, 4) and
            left["version"] == right["version"] and left["pointer_bytes"] == right["pointer_bytes"] and
            left["key_record"] == right["key_record"] == left["record_ordinal"]):
        return None, "process_pair_unconfirmed"
    if not decimal(left["raw_timestamp"]) < decimal(row["raw_timestamp"]) < decimal(right["raw_timestamp"]):
        return None, "process_boundary_uncertain"
    return (left["record_ordinal"], right["record_ordinal"]), "observed_generation"


def account(marks, interval):
    if interval:
        start, stop = map(decimal, interval)
        if not marks or not (decimal(marks[0]["raw_timestamp"]) <= start < stop <= decimal(marks[-1]["raw_timestamp"])+1):
            raise Unavailable("transfer_interval_unobserved")
    scopes = histories(marks)
    links, groups, missing, included = [], defaultdict(list), [], []
    for i, row in enumerate(marks):
        if row["stream"] == "process":
            continue
        if interval and not start <= decimal(row["raw_timestamp"]) < stop:
            continue
        pair, status = resolve(scopes.get((row["logger_id"], row["pid"])), row)
        if pair:
            groups[pair].append(row)
        else:
            missing.append(row)
        included.append(row)
        links.append(dict(activity_mark=i, transfer_record=row["record_ordinal"], placement=status,
                          process_records=list(pair) if pair else None))
    totals = summarize(included)
    unresolved = summarize(missing)
    generations = [dict(process_records=list(pair), pid=rows[0]["pid"], logger_id=rows[0]["logger_id"], **summarize(rows))
                   for pair, rows in groups.items()]
    for k in ("transfer_events", "recorded_bytes"):
        check(sum(g[k] for g in generations)+unresolved[k] == totals[k], "transfer total differs from actor groups")
    return dict(transfer_links=links, transfer_groups=generations, unplaced_totals=unresolved, totals=totals)


def compare_processes(marks, actors):
    by_pid = defaultdict(list)
    for row in marks:
        if row["stream"] == "process":
            by_pid[row["pid"]].append(row)
    for actor in actors:
        life = actor["lifetimes"]
        if life is None or life["omitted_boundaries"] or life["unsupported_process_boundaries"]:
            raise Unavailable("transfer_actor_history_unavailable")
        events = [r for r in life["boundaries"] if r["payload_tid"] is None]
        history = by_pid[actor["pid"]]
        check(len(events) == len(history), "different process mark counts")
        for a, b in zip(events, history, strict=True):
            check(a["payload_pid"] == b["pid"] and all(a[k] == b[k] for k in
                  ("record_ordinal", "raw_timestamp", "logger_id", "opcode", "version", "key_record")),
                  "different process mark identity")


def process_pairs(report, marks, scope):
    proc = report["scheduler_processes"]
    original = {r["record_ordinal"]:r for r in marks if r["stream"] == "process"}
    pairs = []
    for i, link in enumerate(proc["phase_links"]):
        check(link["phase_window"] == i < len(scope), "misplaced process phase")
        actors = []
        for side, index in enumerate(link["actor_bindings"]):
            if index is None:
                raise Unavailable("transfer_actor_generation_unavailable")
            binding = proc["bindings"][index]
            generation = proc["generations"][binding["process_generation"]]
            actor = report["actors"][side]
            ids = generation["process_records"]
            a, b = (original[n] for n in ids)
            first, last = binding["thread_records"]
            clocks = [a["raw_timestamp"], b["raw_timestamp"]]
            check(binding["actor"] == side and binding["tid"] == actor["tid"] and
                  generation["pid"] == actor["pid"] == a["pid"] == b["pid"] and
                  generation["logger_id"] == a["logger_id"] == b["logger_id"] and
                  ids[0] < first < last < ids[1] and ids[0] == a["key_record"] == b["key_record"] and
                  a["opcode"] in (1, 3) and b["opcode"] in (2, 4) and a["version"] == b["version"] and
                  clocks == generation["observed_process_qpc"] and
                  decimal(clocks[0]) < decimal(scope[i]["qpc"][0]) < decimal(scope[i]["qpc"][1]) < decimal(clocks[1]),
                  "inconsistent transfer process bracket")
            actors.append(ids)
        check(len(actors) == 2, "incomplete transfer phase")
        pairs.append(actors)
    check(len(pairs) == len(scope), "different transfer phase coverage")
    return pairs


def windows(report, marks, links):
    """Match the process recorded on each side. A transfer shared by both actors gets one wall-clock entry."""
    phases = report["scheduler_phases"]
    scope = phases["windows"]
    if not scope or report["scheduler_processes"]["totals"] is None:
        raise Unavailable("transfer_windows_unavailable")
    pairs = process_pairs(report, marks, scope)
    delay = report.get("scheduler_delay")
    parts = delay["parts"] if delay else None
    starts = [decimal(w["qpc"][0]) for w in scope]
    cuts = [decimal(p["qpc"][0]) for p in parts] if parts else []
    hits, selected = [], []
    for j, entry in enumerate(links):
        row = marks[entry["activity_mark"]]
        t = decimal(row["raw_timestamp"])
        k = bisect_right(starts, t)-1
        if k < 0 or t >= decimal(scope[k]["qpc"][1]):
            continue
        sides = [s for s, pair in enumerate(pairs[k]) if pair == entry["process_records"]]
        if not sides:
            continue
        part = None
        if cuts:
            part = bisect_right(cuts, t)-1
            check(part >= 0 and parts[part]["phase_window"] == k and t < decimal(parts[part]["qpc"][1]),
                  "transfer tick outside delay part")
        hits.append(dict(transfer_link=j, phase_window=k, process_sides=sides, delay_part=part))
        selected.append(row)
    point = phases["point"]
    if point and point["phase_window"] is not None:
        point = dict(point, window_transfer_indices=[i for i, row in enumerate(selected) if row["raw_timestamp"] == point["qpc"]])
    else:
        point = None
    return dict(window_transfers=hits, window_totals=summarize(selected), point=point)


def measure(report, reader, pin, limit, *, common=None, interval=None):
    gaps = set()
    result = dict(transfer_reader_sha256=pin, interval_qpc=interval, scope_gaps=gaps, queries=[], source=None,
                  transfer_links=None, transfer_groups=None, unplaced_totals=None, totals=None,
                  window_transfers=None, window_totals=None, point=None, attributed_delay_ticks=None,
                  thread_attribution_established=False, network_inactivity_established=False)
    if common is not None:
        gaps.update(report["scheduler_processes"]["scope_gaps"])
    try:
        marks = records.collect(result, report, reader, common, limit)
        if marks is not None:
            if common is not None:
                compare_processes(marks, report["actors"])
            if not result["source"]["transfer_marks"]:
                raise Unavailable("transfer_rows_unobserved")
            result.update(account(marks, interval))
            if result["unplaced_totals"]["transfer_events"]:
                gaps.add("transfer_generation_unconfirmed")
            if common is not None:
                result.update(windows(report, marks, result["transfer_links"]))
    except Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result


def counts(result):
    def number(totals):
        return totals["transfer_events"] if totals is not None else None
    return dict(transfer_events=number(result["totals"]), unplaced_transfers=number(result["unplaced_totals"]),
                window_transfer_events=number(result["window_totals"]))
