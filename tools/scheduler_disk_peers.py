"""Compare in-flight requests on the same recorded disk during the selected issuers' shared windows."""
from collections import defaultdict

import etl_disk_waits as disk
from etl_activity_waits import tick
from owned_module_benchmark import check
import scheduler_disk_reader as source

LINK_LIMIT = 65536


def histories(packets, activities, native, left, right):
    """Require complete, non-interleaved uses of each packet through the query stop."""
    suffix = []
    rows = []
    for first, stream in packets.items():
        previous = None
        for i in range(0, len(stream), 2):
            a = stream[i]
            lo = tick(a["raw_timestamp"])
            if a["opcode"] not in disk.STARTS or (previous is not None and lo < previous):
                raise disk.Unavailable("disk_peer_history_ambiguous")
            if i+1 == len(stream):
                if lo < right:
                    raise disk.Unavailable("disk_peer_completion_missing")
                suffix.append(a["disk_ordinal"])
                break
            b = stream[i+1]
            hi = tick(b["raw_timestamp"])
            op = disk.OPERATIONS[a["opcode"]]
            if (b["opcode"] in disk.STARTS or disk.OPERATIONS[b["opcode"]] != op or
                    a["issuing_tid"] != b["issuing_tid"] or hi <= lo):
                raise disk.Unavailable("disk_peer_history_ambiguous")
            previous = hi
            if max(lo, left) >= min(hi, right):
                continue
            key = (first, op, tick(a["relative_ns"]), tick(b["relative_ns"]))
            activity = activities.pop(key, None)
            if activity is None:
                raise disk.Unavailable("disk_peer_table_pair_unconfirmed")
            row = disk.matched_request(a, b, activity, native)
            rows.append(dict(row, disk_number=activity["disk"]))
    if activities:
        raise disk.Unavailable("disk_peer_table_pair_unconfirmed")
    return sorted(rows, key=lambda r: r["init_record"]), sorted(suffix)


def bind(report, doc, start, stop):
    """Reconcile the unfiltered event sequence and each filtered query with the same original pages."""
    selected = report["scheduler_disk"]
    common = selected["source"]
    check(common["source_sha256"] == report["etl_sha256"] and common["source_bytes"] == report["etl_bytes"] and
          common["clock"]["header_perf_frequency"] == report["qpc_hz"], "different scheduler and disk source")
    packets, activities = disk.checked_projection(doc, common, start, stop, issuer=None)
    pages = selected["native_pages"]
    check(len(pages) == (doc["disk_events"]+127)//128 and pages, "disk peer page count differs")
    native = disk.native_endpoints(lambda cursor, count: pages[cursor//128], doc, common, None, [])
    events = doc["events"]
    tables = {r["table_row"]: r for r in doc["activities"]}
    loggers = set()
    filtered = {}
    scoped = zip(selected["disk_queries"], source.scopes(report), strict=True)
    for i, (q, (binding, actor, window)) in enumerate(scoped):
        check(q["issuer_binding"] == binding and q["actor"] == actor and
              q["disk_filter_qpc"] == [window[k]["raw_timestamp"] for k in ("start", "stop")],
              "disk peer issuer scope changed")
        loggers.add(window["start"]["logger_id"])
        prior = q["page"]
        history, _ = disk.projection(prior, common, window)
        check(all(prior[k] == doc[k] for k in ("activity_rows", "disk_events")) and
              all(prior["clock"][k] == doc["clock"][k] for k in ("reference_qpc", "reference_ns")),
              "disk peer table or clock changed")
        tid = window["start"]["header_thread_id"]
        check(history == {key: stream for key, stream in packets.items() if any(e["issuing_tid"] == tid for e in stream)},
              "disk packet history changed")
        for item in prior["activities"]:
            n = item["table_row"]
            check(tables.get(n) == item and n not in filtered, "disk peer table row changed")
            filtered[n] = i
    if (len(loggers) != 1 or any(e["logger_id"] not in loggers for e in events) or
            len({e["pointer_bytes"] for e in events}) != 1):
        raise disk.Unavailable("disk_peer_record_scope_unconfirmed")

    rows, suffix = histories(packets, activities, native, tick(start), tick(stop))
    links = {r["table_row"]: (i, r) for i, r in enumerate(selected["requests"])}
    check(len(links) == len(selected["requests"]) and links.keys() == filtered.keys(), "selected request coverage changed")
    for row in rows:
        n = row["table_row"]
        link = links.pop(n, None)
        if link is None:
            row["selected_disk_index"] = None
            continue
        i, request = link
        q = selected["disk_queries"][filtered[n]]
        check(request["disk_query"] == filtered[n] and request["actor"] == q["actor"] and
              request["issuer_binding"] == q["issuer_binding"] and
              all(request[k] == value for k, value in row.items() if k != "disk_number") and
              native[row["init_disk_ordinal"]]["reported_issuing_tid"] == report["actors"][request["actor"]]["tid"],
              "selected disk request changed")
        row["selected_disk_index"] = i
    check(not links, "selected request absent from disk peer records")
    return rows, suffix


def partition(fragments, rows):
    """Sweep the full histories once, clipping only to the guarded selected-request union."""
    edges = defaultdict(list)
    for row in rows:
        start, stop = tick(row["start_qpc"]), tick(row["stop_qpc"])
        check(start < stop, "empty disk peer request")
        item = (row["disk_number"], row["selected_disk_index"], row["table_row"])
        edges[start].append((True, item))
        edges[stop].append((False, item))
    changes = iter(sorted(edges.items()))
    edge = next(changes, None)
    selected, others = defaultdict(set), defaultdict(set)
    refs = previous = 0
    for i, f in enumerate(fragments):
        lo, hi = map(tick, f["qpc"])
        check(previous <= lo < hi and f["disk_indices"], "inconsistent selected disk fragments")
        previous = hi
        while lo < hi:
            while edge and edge[0] <= lo:
                for begin, (number, index, table) in edge[1]:
                    group, key = (others, table) if index is None else (selected, index)
                    if begin:
                        group[number].add(key)
                    else:
                        group[number].remove(key)
                        if not group[number]:
                            del group[number]
                edge = next(changes, None)
            end = min(hi, edge[0]) if edge else hi
            refs += sum(len(v)+len(others.get(n, ())) for n, v in selected.items())
            if refs > LINK_LIMIT:
                raise disk.Unavailable("disk_peer_link_budget")
            check(sorted(k for group in selected.values() for k in group) == f["disk_indices"],
                  "different active disk requests")
            groups = [dict(disk_number=n, selected_disk_indices=sorted(selected[n]),
                           outside_table_rows=sorted(others.get(n, ()))) for n in sorted(selected)]
            yield i, lo, end, groups
            lo = end


def account(selected, rows):
    parts = []
    amounts = dict(no_observed_peer=0, selected_only=0, outside_only=0, both=0)
    point = selected["point"]
    at = tick(point["qpc"]) if point else None
    found = None
    outside = set()
    peak = 0
    supporting, contrary = [], []
    for i, lo, hi, groups in partition(selected["fragments"], rows):
        if parts and parts[-1]["disk_fragment"] == i and parts[-1]["same_disk_groups"] == groups:
            parts[-1]["qpc"][1] = str(hi)
        else:
            parts.append(dict(disk_fragment=i, qpc=[str(lo), str(hi)], same_disk_groups=groups))
        if at is not None and lo <= at < hi:
            check(i == point["disk_fragment"], "disk peer point outside fragment")
            found = len(parts)-1
    for i, part in enumerate(parts):
        lo, hi = map(tick, part["qpc"])
        paired = extra = False
        for g in part["same_disk_groups"]:
            n, m = len(g["selected_disk_indices"]), len(g["outside_table_rows"])
            paired |= n > 1
            extra |= m > 0
            peak = max(peak, n+m)
            outside.update(g["outside_table_rows"])
        kind = ("both" if paired else "outside_only") if extra else ("selected_only" if paired else "no_observed_peer")
        part["peer_class"] = kind
        amounts[kind] += hi-lo
        (supporting if extra else contrary).append(i)
    total = sum(amounts.values())
    check(str(total) == selected["totals"]["disk_union_ticks"], "disk peer coverage differs from selected union")
    check(not point or (found is None) == (point["disk_fragment"] is None), "disk peer point missing")
    return dict(peer_parts=parts, point=dict(point, peer_part=found) if point else None,
                totals=dict(peer_class_ticks={k: str(v) for k, v in amounts.items()},
                            selected_union_ticks=str(total), peak_same_disk_requests=peak or None,
                            distinct_outside_requests=len(outside)),
                hypothesis=dict(candidate="outside_request_present_throughout_selected_disk_time",
                                supporting_peer_parts=supporting, contrary_peer_parts=contrary,
                                unobserved="device_queue_and_service_intervals",
                                next_observation="compare_device_queue_and_service_events", attributed_delay_ticks=None))


def measure(report, runtime, etl, folder, files):
    selected = report["scheduler_disk"]
    result = dict(peer_query=None, peer_requests=None, later_unpaired_disk_ordinals=None,
                  peer_parts=None, totals=None, point=None, hypothesis=None,
                  device_queue_depth=None, wait_cause_established=False)
    gaps = set(selected["scope_gaps"])
    try:
        if selected["totals"] is None:
            raise disk.Unavailable("selected_disk_requests_unavailable")
        windows = report["scheduler_phases"]["windows"]
        start, stop = windows[0]["qpc"][0], windows[-1]["qpc"][1]
        query = result["peer_query"] = dict(peer_filter_qpc=[start, stop])
        doc = source.read(*runtime[:2], [etl, "--disk-peers", start, stop], folder, files, query)["page"]
        rows, suffix = bind(report, doc, start, stop)
        result.update(peer_requests=rows, later_unpaired_disk_ordinals=suffix, **account(selected, rows))
    except disk.Unavailable as exc:
        gaps.add(str(exc))
    result.update(status="partial" if gaps else "evaluated", scope_gaps=sorted(gaps))
    return result


def counts(section):
    totals = section["totals"]
    return dict(disk_peer_parts=len(section["peer_parts"]) if totals is not None else None,
                distinct_outside_requests=totals["distinct_outside_requests"] if totals is not None else None)
