"""Replay a pinned Windows WCT capture or paired traversal series after the target exits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys


DWORD = (1 << 32) - 1
U64 = (1 << 64) - 1
LIMIT = 16  # WCT_MAX_NODE_COUNT
THREAD, THREAD_WAIT, SEND_MESSAGE, BLOCKED, OWNED = 8, 6, 2, 3, 6
LOCKS = {1: "critical_section", 3: "mutex"}
DEPENDENCIES = {**LOCKS, THREAD_WAIT: "thread_termination", SEND_MESSAGE: "synchronous_message"}
PARTIAL = {234, 565}  # ERROR_MORE_DATA, ERROR_TOO_MANY_THREADS
WAIT_TIMEOUT, WAIT_FAILED = 258, DWORD
PROCESS_SERIES = "kn.wait_process_series.v1"
WITNESSED_SERIES = "kn.wait_process_series.v2"
PROCESS_SCHEMAS = (PROCESS_SERIES, WITNESSED_SERIES)
SERIES_SCHEMAS = ("kn.wait_series.v1", *PROCESS_SCHEMAS)
RETAINED_MUTEX = "kn.retained_mutex_waits.v1"
MUTEX_OWNERS = "kn.mutex_owner_waits.v1"


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(row, names, context="capture"):
    check(type(row) is dict and row.keys() == set(names.split()), f"unexpected {context} fields")


def uint(n, limit=DWORD):
    check(type(n) is int and 0 <= n <= limit, "invalid unsigned integer")
    return n


def creation(value):
    check(type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}", value), "invalid FILETIME")
    return uint(int(value), U64)


def requested_generation(row, context="capture"):
    fields(row, "pid process_created tid thread_created", context)
    pid, tid = uint(row["pid"]), uint(row["tid"])
    check(pid and tid and creation(row["process_created"]) and creation(row["thread_created"]), "unbound requested generation")
    return pid, tid


def check_result(ok, error):
    check(type(ok) is bool, "invalid native success flag")
    if ok:
        check(error is None, "successful call has an error")
    else:
        uint(error)


def pin(p):
    fields(p, "requested id pid created failure error initial before after")
    for k in ("requested", "id", "pid"):
        uint(p[k])
    check(p["requested"] != 0, "missing requested handle identity")
    created = creation(p["created"])
    failure = p["failure"]
    check(failure in (None, "open", "id", "owner", "times"), "unknown binding stage")
    check_result(failure is None, p["error"])
    signals = [p[k] for k in ("initial", "before", "after")]
    if failure is not None:
        check(not created and not any(s is not None for s in signals) and
              bool(p["id"]) == (failure in ("owner", "times")) and bool(p["pid"]) == (failure == "times"),
              "failed binding supplies an incompatible identity or signal")
        return
    check(p["id"] and p["pid"], "missing handle identity")
    last, exited = 0, False
    for s in signals:
        fields(s, "result error tick")
        tick = uint(s["tick"], U64)
        result = uint(s["result"])
        check(result in (0, WAIT_TIMEOUT, WAIT_FAILED) and last <= tick, "invalid process or thread wait")
        check_result(result != WAIT_FAILED, s["error"])
        check(not exited or result != WAIT_TIMEOUT, "terminated handle became live")
        exited |= result == 0
        last = tick


def bound(p, pid, expected, edge):
    s = p[edge]
    return (p["failure"] is None and p["pid"] == pid and p["id"] == p["requested"] and
            p["created"] == expected and expected != "0" and s["result"] == WAIT_TIMEOUT)


def query(q):
    fields(q, "start end ok error reported cycle nodes")
    check(uint(q["start"], U64) <= uint(q["end"], U64), "reversed traversal")
    check_result(q["ok"], q["error"])
    check(type(q["cycle"]) is bool if q["ok"] else q["cycle"] is None, "cycle flag without successful traversal")
    count = uint(q["reported"])
    check(not q["ok"] or count <= LIMIT, "successful traversal exceeds its buffer")
    expected = min(count, LIMIT) if q["ok"] or q["error"] in PARTIAL else 0
    check(type(q["nodes"]) is list and len(q["nodes"]) == expected, "native node count mismatch")
    for n in q["nodes"]:
        check(type(n) is dict, "invalid result node")
        fields(n, "type status pid tid wait_time context_switches" if n.get("type") == THREAD else "type status")
        for value in n.values():
            uint(value)


def validate(c):
    fields(c, "schema source clock flags node_limit requested process threads session discovery query")
    check(c["schema"] == "kn.wait_chain.v1" and c["source"] == "windows_wct" and c["clock"] == "GetTickCount64_ms" and
          uint(c["flags"]) == 0 and uint(c["node_limit"]) == LIMIT, "unknown WCT capture contract")
    r, process, threads = c["requested"], c["process"], c["threads"]
    pid, tid = requested_generation(r)
    pin(process)
    check(process["requested"] == pid and type(threads) is list and len(threads) <= LIMIT + 1, "invalid pin roster")
    for t in threads:
        pin(t)
    admitted = bound(process, pid, r["process_created"], "initial")
    check(bool(threads) == admitted and (not threads or threads[0]["requested"] == tid), "root differs from admission")
    root = threads[0] if threads else None
    session, discovery, final = c["session"], c["discovery"], c["query"]
    check((session is not None) == bool(root and bound(root, pid, r["thread_created"], "initial")), "session admission mismatch")
    if session is not None:
        fields(session, "ok error")
        check_result(session["ok"], session["error"])
    check((discovery is not None) == bool(session and session["ok"]), "missing or unsolicited discovery")
    expected_ids = [tid] if root else []
    if discovery is not None:
        query(discovery)
        check(max(process["initial"]["tick"], root["initial"]["tick"]) <= discovery["start"], "discovery preceded admission")
        for n in discovery["nodes"]:
            if n["type"] == THREAD and n["pid"] == pid and n["tid"] and n["tid"] not in expected_ids:
                expected_ids.append(n["tid"])
        for p in threads[1:]:
            if p["initial"]:
                check(discovery["end"] <= p["initial"]["tick"], "owner pinned before discovery ended")
        check(discovery["end"] <= process["before"]["tick"], "query fence preceded discovery")
    check([t["requested"] for t in threads] == expected_ids, "pins differ from discovery roster")
    witnesses = [p for p in [process, *threads] if p["before"] is not None]
    signal_times = [p[phase]["tick"] for phase in ("before", "after") for p in witnesses]
    check(signal_times == sorted(signal_times), "out-of-order process and thread witnesses")
    prequalified = bool(discovery and bound(process, pid, r["process_created"], "before") and
                        bound(root, pid, r["thread_created"], "before"))
    check((final is not None) == prequalified, "traversal differs from its admission")
    if final is not None:
        query(final)
        for p in [process, *threads]:
            if p["before"]:
                check(p["before"]["tick"] <= final["start"] and final["end"] <= p["after"]["tick"],
                      "traversal outside pinned interval")
    return {p["requested"]: p for p in threads}


def assess(c, digest, *, message_waits=True):
    pins = validate(c)
    r, final = c["requested"], c["query"]
    nodes = [] if final is None else final["nodes"]
    report = dict(schema="kn.wait_assessment.v1", receipt_sha256=digest, requested=r, source="windows_wct",
                  clock=c["clock"], observation_interval=None if final is None else [final["start"], final["end"]],
                  provider_cycle=None if final is None else final["cycle"], session=c["session"],
                  traversal_error=None if final is None else final["error"], node_count=len(nodes),
                  edges=[], potential_cycle=None, scope_boundary=None, conclusion="inconclusive", deadlock_established=False,
                  collector_authenticated=False,
                  atomic_snapshot=False, whole_host_assessed=False, object_lifetimes_verified=False,
                  wait_timeout="unknown", cancellation="unknown")
    if final is None:
        report["reason"] = "session_unavailable" if c["session"] and not c["session"]["ok"] else "target_binding_unavailable"
        return report
    if not final["ok"]:
        report["reason"] = "partial_traversal" if final["error"] in PARTIAL else "traversal_failed"
        return report
    if not (bound(c["process"], r["pid"], r["process_created"], "after") and
            bound(pins[r["tid"]], r["pid"], r["thread_created"], "after")):
        report["reason"] = "target_exited_or_unavailable"
        return report
    if not nodes or nodes[0]["type"] != THREAD or (nodes[0]["pid"], nodes[0]["tid"]) != (r["pid"], r["tid"]):
        report["reason"] = "unbound_traversal_root"
        return report

    def thread(n):
        if n["type"] != THREAD or n["pid"] != r["pid"] or n["status"] not in (2, BLOCKED):
            return None
        p = pins.get(n["tid"])
        if p and all(bound(p, r["pid"], p["created"], e) for e in ("initial", "before", "after")):
            return (n["tid"], p["created"])
        return None

    pin_positions = {p["requested"]: i for i, p in enumerate(c["threads"])}

    def edge(relation, i, j, lock, key):
        report["edges"].append(dict(relation=relation, node_indices=[i, j], thread_id=key[0], thread_created=key[1],
                                    lock_semantics=lock, observation="/query",
                                    evidence=[f"/query/nodes/{i}", f"/query/nodes/{j}", "/process",
                                              f"/threads/{pin_positions[key[0]]}"]))

    # WCT nodes alternate thread/object. Object positions belong to this traversal alone.
    # The same mutex may be acquired recursively by its owner. A self edge cannot prove a blocked cycle.
    for i, node in enumerate(nodes):
        if (node["type"] == THREAD) != (i % 2 == 0):
            reason = "unexpected_chain_shape"
        elif node["type"] == THREAD and node["pid"] != r["pid"]:
            reason = "process_scope_boundary"
        elif node["type"] == THREAD and thread(node) is None:
            reason = "thread_binding_or_status_unavailable"
        else:
            continue
        report["scope_boundary"] = dict(node_index=i, reason=reason)
        nodes = nodes[:i]
        break

    complete = set()
    for i in range(0, len(nodes) - 1, 2):
        waiter, object_node = thread(nodes[i]), nodes[i + 1]
        if not waiter or nodes[i]["status"] != BLOCKED or object_node["status"] != OWNED:
            continue
        target = thread(nodes[i + 2]) if i + 2 < len(nodes) else None
        if object_node["type"] == THREAD_WAIT or (message_waits and object_node["type"] == SEND_MESSAGE):
            if target and target != waiter:
                if object_node["type"] == THREAD_WAIT:
                    relation = "waits_for_thread_termination"
                    endpoint = dict(target_tid=target[0], target_created=target[1], wait_selection="unknown")
                else:
                    relation = "waits_for_message_receiver"
                    endpoint = dict(receiver_tid=target[0], receiver_created=target[1], reply_status="unobserved")
                report["edges"].append(dict(relation=relation, node_indices=[i, i + 1, i + 2],
                                            thread_id=waiter[0], thread_created=waiter[1], **endpoint,
                                            observation="/query", evidence=[f"/query/nodes/{n}" for n in range(i, i + 3)] +
                                            ["/process", f"/threads/{pin_positions[waiter[0]]}", f"/threads/{pin_positions[target[0]]}"]))
                complete.add(i)
        elif object_node["type"] in LOCKS:
            semantics = LOCKS[object_node["type"]]
            edge("waits_for", i, i + 1, semantics, waiter)
            if target:
                edge("owned_by", i + 1, i + 2, semantics, target)
                if waiter != target:
                    complete.add(i)

    if report["scope_boundary"] is not None:
        report["reason"] = report["scope_boundary"]["reason"]
        return report
    if final["cycle"] and len(nodes) >= 5 and len(nodes) % 2 and nodes[-1]["status"] == BLOCKED:
        last = len(nodes) - 1
        end = thread(nodes[last])
        for first in range(0, last - 2, 2):
            segment = range(first, last, 2)
            members = [thread(nodes[i]) for i in segment]
            if end and members[0] == end and len(set(members)) == len(members) and all(i in complete for i in segment):
                report["potential_cycle"] = dict(node_indices=list(range(first, last + 1)),
                                                 evidence="/query", distinct_threads=len(members))
                report["conclusion"] = "potential_wait_cycle"
                types = {nodes[i + 1]["type"] for i in segment}
                if SEND_MESSAGE in types:
                    report["reason"] = "wct_cycle_with_pinned_message_wait"
                elif THREAD_WAIT in types:
                    report["reason"] = "wct_cycle_with_pinned_thread_termination_wait"
                else:
                    report["reason"] = "wct_cycle_with_pinned_exclusive_lock_chain"
                report["next_observation"] = "repeat_for_the_same_generations_or_collect_a_frozen_wait_snapshot"
                return report
    if final["cycle"]:
        report["reason"] = "provider_cycle_without_qualified_closed_chain"
    elif len(nodes) == 1:
        report["reason"] = "single_thread_or_unsupported_wait"
    else:
        report["reason"] = "no_qualified_cycle_in_this_traversal"
    return report


def qpc(value):
    if value is None:
        return None
    check(type(value) is str and re.fullmatch(r"0|[1-9][0-9]{0,18}", value), "invalid QPC integer")
    return uint(int(value), (1 << 63) - 1)


def held_inputs(receipt):
    # Discovery and initial identities came from a single open session per root.
    # Every embedded v1 view retains those exact inputs while bracketing a new call.
    def initial(p):
        return {k: v for k, v in p.items() if k not in ("before", "after")}
    return (receipt["requested"], initial(receipt["process"]), [initial(t) for t in receipt["threads"]],
            receipt["session"], receipt["discovery"])


def cycle_signature(c, cycle):
    if cycle is None:
        return None
    nodes = c["query"]["nodes"]
    generations = {t["requested"]: t["created"] for t in c["threads"]}
    arcs = []
    for i in range(cycle["node_indices"][0], cycle["node_indices"][-1], 2):
        waiter, target = nodes[i]["tid"], nodes[i + 2]["tid"]
        arcs.append((waiter, generations[waiter], DEPENDENCIES[nodes[i + 1]["type"]], target, generations[target]))
    # Traversals of the same directed cycle can start at different members.
    return tuple(sorted(arcs))


def cycle_relations(ring):
    relations = []
    for waiter, created, semantics, target, target_created in ring:
        row = dict(waiter_tid=waiter, waiter_created=created)
        if semantics == "thread_termination":
            row.update(wait_semantics=semantics, target_tid=target, target_created=target_created)
        elif semantics == "synchronous_message":
            row.update(wait_semantics=semantics, receiver_tid=target, receiver_created=target_created)
        else:
            row.update(lock_semantics=semantics, owner_tid=target, owner_created=target_created)
        relations.append(row)
    return relations


def witness_mutex_spelling(run, session, slot, comparison):
    name = f"\\BaseNamedObjects\\KnLiveDbg-Mutex-{run}-{slot}"
    if comparison == "session_name":
        name = f"\\Sessions\\{session}" + name
    return name.encode("utf-16-le").hex()


def series_view(view, digest, base, *, message_waits, run, session):
    witnessed = run is not None
    fields(view, "timing receipt" + (" mutex_names" if witnessed else ""))
    c, timing = view["receipt"], view["timing"]
    a = assess(c, digest, message_waits=message_waits)
    check((timing is not None) == (c["query"] is not None), "timing without its traversal")
    if timing is not None:
        fields(timing, "reader_tid begin end")
        check(uint(timing["reader_tid"]) > 0, "missing reader identity")
        begin, end = qpc(timing["begin"]), qpc(timing["end"])
        check(begin is None or end is None or begin <= end, "reversed reader QPC interval")

    edges = a["edges"]
    for edge in edges:
        edge["observation"] = base + edge["observation"]
        edge["evidence"] = [base + pointer for pointer in edge["evidence"]]
    cycle = a["potential_cycle"]
    signature = cycle_signature(c, cycle)
    if cycle is not None:
        cycle["evidence"] = base + cycle["evidence"]
    result = {k: a[k] for k in ("requested", "provider_cycle", "observation_interval", "reason", "conclusion",
                                "scope_boundary", "node_count", "traversal_error", "edges", "potential_cycle")}
    result["receipt"] = base
    if witnessed:
        names = view["mutex_names"]
        expected = [i for i, n in enumerate(c["query"]["nodes"]) if n["type"] == 3] if c["query"] else []
        check(type(names) is list and len(names) == len(expected), "mutex comparisons differ from original nodes")
        for index, entry in zip(expected, names):
            fields(entry, "node slot comparison name_utf16le", "mutex name comparison")
            reason = entry["comparison"]
            check(uint(entry["node"]) == index and reason in ("session_name", "base_name", "different_name", "unavailable") and
                  (session is not None or reason == "unavailable") and (reason != "base_name" or session == 0),
                  "invalid mutex name comparison")
            if reason in ("session_name", "base_name"):
                slot = uint(entry["slot"], 1)
                check(entry["name_utf16le"] == witness_mutex_spelling(run, session, slot, reason),
                      "WCT mutex name differs from its slot or namespace")
            else:
                check(entry["slot"] is None and entry["name_utf16le"] is None, "mutex slot without a matching name")
        result["mutex_names"] = names
    return result, signature


def overlap(round_, coordinator, hz):
    views = round_["views"]
    timings = [v["timing"] for v in views if v["timing"] is not None]
    mode = round_["dispatch"]
    failure = round_["failure"]
    if len(timings) == 2:
        check(mode in ("parallel", "serial_fallback"), "two readers require an explicit dispatch")
    else:
        check(mode == ("single" if timings else "unavailable"), "dispatch count mismatch")
    if mode == "serial_fallback":
        fields(failure, "stage win32_error")
        check(failure["stage"] in ("create_work", "initialize_barrier"), "unknown dispatch failure")
        uint(failure["win32_error"])
    else:
        check(failure is None, "unexpected dispatch failure")

    outer_start, outer_end = qpc(round_["begin_qpc"]), qpc(round_["end_qpc"])
    check(outer_start is None or outer_end is None or outer_start <= outer_end, "reversed coordinator QPC")
    windows = []
    for i, v in enumerate(views):
        t = v["timing"]
        if t is None:
            continue
        worker = mode == "parallel" and i == 1
        check((t["reader_tid"] != coordinator) == worker, "reader differs from dispatch")
        slack = int(worker)  # Ordering across Windows reader threads has one tick of ambiguity.
        a, b = qpc(t["begin"]), qpc(t["end"])
        for stamp in (a, b):
            if stamp is not None:
                check((outer_start is None or outer_start <= stamp + slack) and
                      (outer_end is None or stamp <= outer_end + slack), "reader outside coordinator QPC")
        windows.append((a, b))
    if len(windows) != 2:
        return "insufficient_queries", None, None
    if mode == "serial_fallback":
        check(windows[0][1] is None or windows[1][0] is None or windows[0][1] <= windows[1][0],
              "sequential calls overlap on one reader")
        check(views[0]["receipt"]["query"]["end"] <= views[1]["receipt"]["query"]["start"],
              "sequential calls overlap in native millisecond brackets")
        return "serial_fallback", None, None
    if hz is None or None in (outer_start, outer_end, *windows[0], *windows[1]):
        return "clock_unavailable", None, None
    a, b = windows
    whole = (min(a[0], b[0]), max(a[1], b[1]))
    lo, hi = max(a[0], b[0]), min(a[1], b[1])
    if hi < lo - 1:
        return "disjoint", None, whole
    if hi - lo <= 2:
        return "ambiguous", None, whole
    observations = [v["receipt"]["query"] for v in views]
    check(max(q["start"] for q in observations) <= min(q["end"] for q in observations),
          "overlap contradicts native millisecond brackets")
    return "overlapping", [str(lo + 1), str(hi - 1)], whole


class SeriesLifetimes:
    def __init__(self):
        self.terminated = set()
        self.parent_seen_after_discovery = set()

    def observe(self, view, slot, pin_, result, process=None):
        def generation(index, handle):
            if handle["created"] == "0":
                return (view, index)
            return ("thread" if index else "process", handle["pid"], handle["id"], handle["created"])

        key = generation(slot, pin_)
        if result == WAIT_TIMEOUT:
            check(key not in self.terminated, "retired process or thread generation became live")
            if process is not None:
                if slot == 0:
                    self.parent_seen_after_discovery.add(view)
                elif view in self.parent_seen_after_discovery and pin_["pid"] == process["id"]:
                    check(generation(0, process) not in self.terminated, "thread live after its process terminated")
        elif result == 0:
            self.terminated.add(key)


def series(c, digest, *, message_waits=True):
    witnessed = c.get("schema") == WITNESSED_SERIES
    fields(c, "schema planned_rounds pause_ms collector qpc_hz rounds" + (" witness_id boot_id session_id" if witnessed else ""))
    if witnessed:
        if c["session_id"] is not None:
            uint(c["session_id"])
        for name in ("witness_id", "boot_id"):
            value = c[name]
            check((name == "boot_id" and value is None) or
                  (type(value) is str and re.fullmatch(r"[0-9a-f]{32}", value) and value != "0" * 32),
                  "invalid cooperative run or boot identity")
    total, delay = uint(c["planned_rounds"], 8), uint(c["pause_ms"], 5000)
    check(total >= 2 and delay and type(c["rounds"]) is list and 1 <= len(c["rounds"]) <= total, "invalid series plan")
    collector = c["collector"]
    fields(collector, "pid created coordinator_tid")
    check(uint(collector["pid"]) and uint(collector["coordinator_tid"]), "unbound collector")
    check(collector["created"] is None or creation(collector["created"]), "invalid collector creation")
    hz = qpc(c["qpc_hz"])
    check(hz is None or hz > 0, "invalid QPC frequency")

    baseline = None
    last_ms, last_qpc = 0, 0
    lifetimes = SeriesLifetimes()
    previous_process = None
    previous_ring = previous_window = None
    streak_start = 0
    rows, streaks = [], []
    issued = successful = potentials = overlapping = corroborated = 0
    for ri, r in enumerate(c["rounds"]):
        fields(r, "pause begin_qpc end_qpc dispatch failure views")
        check(type(r["views"]) is list and len(r["views"]) == 2, "two root receipts required")
        views, rings = [], []
        receipts = []
        for vi, v in enumerate(r["views"]):
            view, ring = series_view(v, digest, f"/rounds/{ri}/views/{vi}/receipt", message_waits=message_waits,
                                     run=c.get("witness_id"), session=c.get("session_id"))
            views.append(view)
            rings.append(ring)
            receipts.append(v["receipt"])
        inputs = [held_inputs(receipt) for receipt in receipts]
        if baseline is None:
            left, right = (receipt["requested"] for receipt in receipts)
            if c["schema"] in PROCESS_SCHEMAS:
                check(left["pid"] != right["pid"] and left["tid"] != right["tid"],
                      "process series requires two distinct process and thread IDs")
            else:
                check(c["schema"] == "kn.wait_series.v1" and
                      (left["pid"], left["process_created"]) == (right["pid"], right["process_created"]) and
                      left["tid"] != right["tid"], "roots require distinct threads in the same process generation")
            baseline = inputs
            for vi, receipt in enumerate(receipts):
                for pi, witness in enumerate([receipt["process"], *receipt["threads"]]):
                    initial = witness["initial"]
                    if initial is not None:
                        check(last_ms <= initial["tick"], "out-of-order initial witnesses")
                        lifetimes.observe(vi, pi, witness, initial["result"])
                        last_ms = initial["tick"]
                if receipt["discovery"] is not None:
                    last_ms = max(last_ms, receipt["discovery"]["end"])
        else:
            check(inputs == baseline, "held identities, session or discovery changed between rounds")

        pause = r["pause"]
        if ri == 0:
            check(pause is None, "unexpected initial pause")
        else:
            check(previous_process is not None, "series continued after both roots were unavailable")
            fields(pause, "start signal")
            s = pause["signal"]
            fields(s, "tick result error")
            check(last_ms <= uint(pause["start"], U64) <= uint(s["tick"], U64), "pause preceded previous witnesses")
            check(uint(s["result"]) in (0, WAIT_TIMEOUT, WAIT_FAILED), "invalid pause result")
            check_result(s["result"] != WAIT_FAILED, s["error"])
            process = receipts[previous_process]["process"]
            lifetimes.observe(previous_process, 0, process, s["result"], process)
            last_ms = s["tick"]

        queries = [receipt["query"] for receipt in receipts if receipt["query"] is not None]
        for phase in ("before", "after"):
            for vi, receipt in enumerate(receipts):
                for pi, witness in enumerate([receipt["process"], *receipt["threads"]]):
                    s = witness[phase]
                    if s is not None:
                        check(last_ms <= s["tick"], "out-of-order series witnesses")
                        lifetimes.observe(vi, pi, witness, s["result"], receipt["process"])
                        last_ms = s["tick"]
            if phase == "before" and queries:
                check(last_ms <= min(q["start"] for q in queries), "traversal preceded shared witnesses")
                last_ms = max(q["end"] for q in queries)
        previous_process = next((i for i, receipt in enumerate(receipts) if receipt["query"] is not None), None)
        clock_status, interior, window = overlap(r, collector["coordinator_tid"], hz)
        for value in (r["begin_qpc"], r["end_qpc"]):
            stamp = qpc(value)
            if stamp is not None:
                check(stamp >= last_qpc, "coordinator clock regressed between rounds")
                last_qpc = stamp
        issued += len(queries)
        successful += sum(q["ok"] for q in queries)
        potentials += sum(ring is not None for ring in rings)
        overlapping += interior is not None
        ring = rings[0]
        if None in rings:
            status = "cycle_unconfirmed_by_both_roots"
        elif rings[0] != rings[1]:
            status = "different_directed_cycles"
        elif not {v["requested"]["tid"] for v in views} <= {arc[0] for arc in ring}:
            status = "roots_outside_closed_cycle"
        elif not interior or collector["created"] is None:
            status = "matching_cycles_without_qualified_overlap"
        else:
            status = "corroborated"
        gap = None
        if previous_window is not None and window is not None:
            gap = max(0, window[0] - previous_window[1] - 1)
        row = dict(round=ri + 1, status=status, timing=clock_status, overlap_qpc=interior,
                   previous_gap_lower_bound_ticks=None if gap is None else str(gap),
                   evidence=f"/rounds/{ri}", views=views)
        rows.append(row)
        if status == "corroborated":
            corroborated += 1
            consecutive = (previous_ring == ring and gap is not None and gap * 1000 >= delay * hz and
                           pause["signal"]["result"] == WAIT_TIMEOUT)
            if consecutive:
                if streak_start == ri - 1:
                    streaks.append(dict(first_round=streak_start + 1, last_round=ri + 1, relations=cycle_relations(ring)))
                else:
                    streaks[-1]["last_round"] = ri + 1
            else:
                streak_start = ri
            previous_ring = ring
        else:
            previous_ring = None
        previous_window = window
    check(len(rows) == total or previous_process is None, "series truncated before a terminal unavailable round")
    conclusion = "repeated_potential_wait_cycle" if streaks else "potential_wait_cycle" if potentials else "inconclusive"
    result = dict(schema="kn.wait_series_assessment.v1", receipt_sha256=digest, collector=collector,
                clock="windows_query_performance_counter", frequency_hz=c["qpc_hz"], requested_pause_ms=delay,
                coverage=dict(planned_rounds=total, recorded_rounds=len(rows), unrecorded_rounds=total-len(rows),
                              planned_queries=2*total, issued_queries=issued, unissued_queries=2*total-issued,
                              successful_queries=successful, potential_cycle_views=potentials,
                              overlapping_rounds=overlapping, corroborated_rounds=corroborated),
                conclusion=conclusion, repeated_groups=streaks, rounds=rows, atomic_snapshot=False,
                provider_execution_overlap_known=False, wait_interval_intersection_known=False,
                same_lock_lifetime_verified=False, continuous_wait_proven=False,
                deadlock_established=False, whole_host_assessed=False, collector_authenticated=False)
    if c["schema"] in PROCESS_SCHEMAS:
        assess_process_paths(c, result)
        if witnessed:
            result.update(schema="kn.wait_process_series_assessment.v2", witness_id=c["witness_id"],
                          boot_id=c["boot_id"], session_id=c["session_id"])
    return result


def held_through_query(pin_, pid, created):
    return all(bound(pin_, pid, created, phase) for phase in ("initial", "before", "after"))


def peer_path(views, receipts, slot):
    """Resolve only a typed path from this root to the explicitly selected foreign root."""
    view, peer_view = views[slot], views[1 - slot]
    src, peer = receipts[slot], receipts[1 - slot]
    primary, target = src["requested"], peer["requested"]
    base, peer_base = view["receipt"], peer_view["receipt"]
    boundary = view["scope_boundary"]
    if not boundary or boundary["reason"] != "process_scope_boundary":
        return view["reason"], []
    nodes = src["query"]["nodes"]
    last = boundary["node_index"]
    if last < 2 or last != len(nodes) - 1:
        return "foreign_endpoint_not_terminal", []
    foreign = nodes[last]
    if (foreign["pid"], foreign["tid"]) != (target["pid"], target["tid"]):
        return "foreign_thread_outside_selected_pair", []
    if foreign["status"] not in (2, BLOCKED):
        return "foreign_thread_status_unavailable", []
    if (not held_through_query(peer["process"], target["pid"], target["process_created"]) or not peer["threads"] or
            not held_through_query(peer["threads"][0], target["pid"], target["thread_created"])):
        return "peer_generation_unavailable", []

    # assess() has already qualified every local thread before this boundary.
    pins = {p["requested"]: (index, p) for index, p in enumerate(src["threads"])}
    endpoints, witnesses = [], []
    for n in nodes[:last:2]:
        index, p = pins[n["tid"]]
        endpoints.append(dict(pid=primary["pid"], process_created=primary["process_created"],
                              tid=n["tid"], thread_created=p["created"]))
        witnesses.append([base + "/process", f"{base}/threads/{index}"])
    endpoints.append(target)
    witnesses.append([peer_base + "/process", peer_base + "/threads/0"])
    if len({e["tid"] for e in endpoints}) != len(endpoints):
        return "repeated_thread_in_peer_path", []
    path = []
    for i in range(0, last, 2):
        obj = nodes[i + 1]
        semantics = DEPENDENCIES.get(obj["type"])
        if not semantics or (i + 2 == last and semantics == "critical_section"):
            return "unsupported_peer_wait_object", []
        if nodes[i]["status"] != BLOCKED or obj["status"] != OWNED:
            return "wait_or_owner_status_unavailable", []
        step = i // 2
        evidence = [base + "/requested", peer_base + "/requested", base + "/query",
                    *[f"{base}/query/nodes/{j}" for j in (i, i + 1, i + 2)],
                    *witnesses[step], *witnesses[step + 1]]
        role = {THREAD_WAIT: "awaited_thread", SEND_MESSAGE: "message_receiver"}.get(obj["type"], "lock_owner")
        path.append(dict(semantics=semantics, waiter=endpoints[step], target_role=role, target=endpoints[step + 1],
                         observation_clock=src["clock"], observation_interval=view["observation_interval"],
                         wait_timeout="unknown", cancellation="unknown",
                         node_indices=[i, i + 1, i + 2], evidence=list(dict.fromkeys(evidence))))
    return "selected_peer_reached", path


def assess_process_paths(capture, result):
    total_paths = reciprocal = qualified = 0
    previous = None
    groups = []
    for index, (raw, row) in enumerate(zip(capture["rounds"], result["rounds"])):
        receipts = [v["receipt"] for v in raw["views"]]
        held = [{p["id"] for p in c["threads"] if held_through_query(p, c["requested"]["pid"], p["created"])}
                for c in receipts]
        check(held[0].isdisjoint(held[1]), "live thread ID attributed to two processes")
        paths = []
        for slot, view in enumerate(row["views"]):
            reason, path = peer_path(row["views"], receipts, slot)
            view.update(peer_path_reason=reason, peer_path=path)
            paths.append(path)
            total_paths += bool(path)
        row["local_cycle_status"] = row["status"]
        if not all(paths):
            row["status"] = "directional_peer_wait" if any(paths) else "no_qualified_peer_path"
            previous = None
            continue
        reciprocal += 1
        if any(c["query"]["nodes"][-1]["status"] != BLOCKED for c in receipts):
            row["status"] = "reciprocal_paths_with_running_endpoint"
            previous = None
            continue
        if row["overlap_qpc"] is None or result["collector"]["created"] is None:
            row["status"] = "reciprocal_paths_without_qualified_overlap"
            previous = None
            continue
        qualified += 1
        row["status"] = "overlapping_reciprocal_paths"
        signature = [[(s["waiter"], s["semantics"], s["target"]) for s in path] for path in paths]
        gap = row["previous_gap_lower_bound_ticks"]
        if (previous == signature and gap is not None and raw["pause"]["signal"]["result"] == WAIT_TIMEOUT and
                int(gap) * 1000 >= capture["pause_ms"] * int(capture["qpc_hz"])):
            if groups and groups[-1]["last_round"] == index:
                groups[-1]["last_round"] = index + 1
            else:
                groups.append(dict(first_round=index, last_round=index + 1))
        previous = signature
    result["schema"] = "kn.wait_process_series_assessment.v1"
    result["coverage"].update(qualified_peer_paths=total_paths, reciprocal_rounds=reciprocal,
                              overlapping_reciprocal_rounds=qualified)
    result["repeated_peer_groups"] = groups
    if groups:
        result["conclusion"] = "repeated_potential_interprocess_wait_cycle"
    elif qualified:
        result["conclusion"] = "potential_interprocess_wait_cycle"
    elif total_paths and result["conclusion"] == "inconclusive":
        result["conclusion"] = "interprocess_wait_observed"


def first_cycle_exit(capture, rounds, first_round, primary, members):
    def same_process(pin_):
        return (pin_["failure"] is None and pin_["id"] == pin_["pid"] == primary["pid"] and
                pin_["created"] == primary["process_created"])

    for index in range(first_round, len(rounds)):
        views = rounds[index]
        if index > first_round:
            pause = capture["rounds"][index]["pause"]
            if pause["signal"]["result"] == 0:
                # The collector waited on the first process handle queried in the preceding round.
                prior, _, base = next(v for v in rounds[index - 1] if v[0]["query"] is not None)
                if same_process(prior["process"]):
                    return index, "process_termination_observed", [base + "/process", f"/rounds/{index}/pause/signal"]
        phases = ("after",) if index == first_round else ("before", "after")
        for phase in phases:
            for receipt, _, base in views:
                if not same_process(receipt["process"]):
                    continue
                pins = [("/process", receipt["process"])]
                pins.extend((f"/threads/{i}", p) for i, p in enumerate(receipt["threads"])
                            if p["failure"] is None and p["id"] == p["requested"] and p["pid"] == primary["pid"]
                            and (p["id"], p["created"]) in members)
                for path, p in pins:
                    signal = p[phase]
                    if signal is not None and signal["result"] == 0:
                        kind = "process_termination_observed" if path == "/process" else "cycle_member_termination_observed"
                        return index, kind, [base + "/process", base + path, base + path + "/" + phase]
    return None


def primary_owned_wait(edges, primary):
    for wait, owner in zip(edges, edges[1:]):
        if (wait["relation"] == "waits_for" and owner["relation"] == "owned_by" and
                wait["node_indices"][1] == owner["node_indices"][0] and
                (wait["thread_id"], wait["thread_created"]) == primary and
                (owner["thread_id"], owner["thread_created"]) != primary):
            return wait, owner
    return None


def diagnose_process_paths(capture, assessment):
    primary = capture["rounds"][0]["views"][0]["receipt"]["requested"]
    facts, gaps = [], []
    for row in assessment["rounds"]:
        for slot, view in enumerate(row["views"]):
            path = view["peer_path"]
            if not path:
                gaps.append(dict(round=row["round"], receipt=view["receipt"], reason=view["peer_path_reason"]))
            elif slot == 0:
                evidence = list(dict.fromkeys(p for step in path for p in step["evidence"]))
                facts.append(dict(kind=PEER_WAIT, round=row["round"], evidence=evidence,
                                  semantics=[s["semantics"] for s in path], peer=path[-1]["target"]))
        if row["status"] == "overlapping_reciprocal_paths":
            facts.append(dict(kind=PEER_CYCLE, round=row["round"], evidence=["/collector", "/qpc_hz", row["evidence"]]))
    for group in assessment["repeated_peer_groups"]:
        first, last = group["first_round"], group["last_round"]
        facts.append(dict(kind=PEER_REPEAT, round=first, last_round=last,
                          evidence=["/collector", "/qpc_hz", "/pause_ms", *[f"/rounds/{i}" for i in range(first - 1, last)]]))
    candidates = []
    for claim, kind, missing, next_observation in PROCESS_HYPOTHESES:
        support = [i for i, f in enumerate(facts) if f["kind"] == kind]
        candidates.append(dict(candidate=claim, status="observed" if support else "insufficient_evidence",
                               supporting_facts=support, counterevidence=[], unobserved=list(missing), next_observation=next_observation))
    return dict(schema="kn.wait_diagnosis.v1", receipt_sha256=assessment["receipt_sha256"],
                source_schema=capture["schema"], primary=primary, facts=facts, candidates=candidates,
                coverage=assessment["coverage"], unclassified_views=gaps, deadlock_established=False,
                cause_of_hang_established=False, intent_assessed=False, whole_host_assessed=False, collector_authenticated=False)


def diagnose(capture, assessment):
    if capture["schema"] in PROCESS_SCHEMAS:
        return diagnose_process_paths(capture, assessment)
    paired = capture["schema"] == "kn.wait_series.v1"
    if paired:
        rounds = [[(raw["receipt"], view, view["receipt"])
                   for raw, view in zip(r["views"], row["views"])]
                  for r, row in zip(capture["rounds"], assessment["rounds"])]
        planned_rounds = capture["planned_rounds"]
        planned_queries = assessment["coverage"]["planned_queries"]
    else:
        rounds = [[(capture, assessment, "")]]
        planned_rounds = planned_queries = 1
    primary = rounds[0][0][0]["requested"]
    primary_key = (primary["tid"], primary["thread_created"])
    facts, open_waits, closed_views, gaps = [], [], [], []
    termination_waits, message_waits = [], []
    reference_support, different_cycles = [], []
    reference = None
    first_round = None
    issued = 0

    def fact(kind, index, evidence, **details):
        facts.append(dict(kind=kind, round=index + 1, evidence=list(dict.fromkeys(evidence)), **details))
        return len(facts) - 1

    for index, views in enumerate(rounds):
        for c, a, base in views:
            q = c["query"]
            issued += q is not None
            primary_targets = [e for e in a["edges"]
                               if e["relation"] in ("waits_for_thread_termination", "waits_for_message_receiver")
                               and (e["thread_id"], e["thread_created"]) == primary_key]
            for dependency in primary_targets:
                evidence = [base + "/query", *dependency["evidence"]]
                if dependency["relation"] == "waits_for_message_receiver":
                    message_waits.append(fact("synchronous_message_wait_observed", index, evidence,
                                              receiver_tid=dependency["receiver_tid"], receiver_created=dependency["receiver_created"]))
                else:
                    termination_waits.append(fact("thread_termination_wait_observed", index, evidence,
                                                  target_tid=dependency["target_tid"], target_created=dependency["target_created"]))
            cycle = a["potential_cycle"]
            ring = cycle_signature(c, cycle)
            if ring and any((arc[0], arc[1]) == primary_key for arc in ring):
                if reference is None:
                    reference, first_round = ring, index
                raw = [cycle["evidence"]]
                for edge in a["edges"]:
                    if edge["node_indices"][0] >= cycle["node_indices"][0]:
                        raw.extend(edge["evidence"])
                kind = "cycle_observed_in_traversal" if ring == reference else "different_cycle_observed_in_traversal"
                pos = fact(kind, index, raw, root_tid=c["requested"]["tid"])
                closed_views.append(pos)
                if ring == reference:
                    reference_support.append(pos)
                else:
                    different_cycles.append(pos)
                continue
            reason = "cycle_excludes_primary_generation" if ring else a["reason"]
            if q and q["cycle"] is False and a["scope_boundary"] is None:
                tids = [n["tid"] for n in q["nodes"] if n["type"] == THREAD]
                pair = primary_owned_wait(a["edges"], primary_key)
                if len(set(tids)) != len(tids):
                    reason = "repeated_thread_without_provider_cycle"
                elif pair:
                    wait, owner = pair
                    open_waits.append(fact("owned_wait_without_reported_cycle", index,
                                           [base + "/query", base + "/query/cycle", base + "/threads",
                                            *wait["evidence"], *owner["evidence"]],
                                           root_tid=c["requested"]["tid"]))
                    continue
                elif primary_targets:
                    continue
            gaps.append(dict(round=index + 1, receipt=base, reason=reason))

    ended = []
    repeated = False
    relations = cycle_relations(reference) if reference else []
    if reference:
        for group in assessment.get("repeated_groups", []):
            if group["relations"] == relations:
                first, last = group["first_round"], group["last_round"]
                refs = ["/collector", "/qpc_hz", "/pause_ms", *[f"/rounds/{i}" for i in range(first - 1, last)]]
                reference_support.append(fact("cycle_observed_in_consecutive_paired_rounds", first - 1, refs, last_round=last))
                repeated = True
        exit_fact = first_cycle_exit(capture, rounds, first_round, primary, {(arc[0], arc[1]) for arc in reference})
        if exit_fact:
            index, kind, evidence = exit_fact
            ended.append(fact(kind, index, evidence))

    cycle_status = "insufficient_evidence"
    next_cycle = "obtain_a_qualified_wait_observation_for_the_requested_generation"
    if reference:
        cycle_status = "repeated_potential_wait_cycle" if repeated else "potential_wait_cycle"
        next_cycle = "collect_wait_lifetime_and_release_evidence_for_the_same_generations"
    if different_cycles:
        cycle_status = "multiple_cycle_configurations_observed"
    if ended:
        cycle_status = "reference_member_or_process_terminated"
        next_cycle = "review_recorded_wait_completions_releases_and_timeouts_before_exit"
    contention_status = "cycle_reported_in_recording" if closed_views else "owned_wait_observed" if open_waits else "insufficient_evidence"
    report = dict(schema="kn.wait_diagnosis.v1", receipt_sha256=assessment["receipt_sha256"],
                source_schema=capture["schema"], primary=primary, facts=facts,
                coverage=dict(planned_queries=planned_queries, issued_queries=issued, unissued_queries=planned_queries-issued,
                              planned_rounds=planned_rounds, recorded_rounds=len(rounds),
                              unrecorded_rounds=planned_rounds-len(rounds)), unclassified_views=gaps,
                candidates=[
                    dict(candidate="reference_cycle_persisted_to_end_of_capture", status=cycle_status, relations=relations,
                         supporting_facts=reference_support, counterevidence=different_cycles + ended,
                         unobserved=["lock_lifetimes", "wait_interval_intersection", "continuous_wait", "timeout_or_cancellation"],
                         next_observation=next_cycle),
                    dict(candidate="primary_contention_without_a_reported_cycle_throughout_capture", status=contention_status,
                         supporting_facts=open_waits, counterevidence=closed_views,
                         unobserved=["unsupported_wait_dependencies", "lock_release", "cause_of_delay"],
                         next_observation="record_owner_progress_and_wait_completion_or_timeout")],
                deadlock_established=False, cause_of_hang_established=False, intent_assessed=False,
                whole_host_assessed=False, collector_authenticated=False)
    if reference:
        semantics = {arc[2] for arc in reference}
        unknown = report["candidates"][0]["unobserved"]
        if not semantics.intersection(LOCKS.values()):
            unknown.remove("lock_lifetimes")
        if "thread_termination" in semantics:
            unknown.append("thread_wait_completion")
        if "synchronous_message" in semantics:
            unknown.append("message_reply_or_timeout")
    if termination_waits:
        report["candidates"].append(dict(candidate="primary_waited_for_thread_termination",
                                         status="dependency_observed", supporting_facts=termination_waits,
                                         counterevidence=[], unobserved=["wait_completion", "alternative_wait_objects", "timeout_or_cancellation",
                                                                        "target_exit_as_cause_of_wakeup"],
                                         next_observation="record_the_wait_result_and_target_thread_exit"))
    if message_waits:
        report["candidates"].append(dict(candidate="primary_waited_for_message_receiver",
                                         status="dependency_observed", supporting_facts=message_waits,
                                         counterevidence=[], unobserved=["window_and_message_identity", "handler_execution",
                                                                       "reply_or_timeout", "sender_return"],
                                         next_observation="compare_receiver_entry_and_reply_with_the_sender_return"))
    return report


# Each group names alternative facts for one necessary part of a witness.
# The persistence claim needs evidence of both the first cycle and a later exit.
CYCLE = "cycle_observed_in_traversal"
OTHER_CYCLE = "different_cycle_observed_in_traversal"
REPEATED = "cycle_observed_in_consecutive_paired_rounds"
OPEN_WAIT = "owned_wait_without_reported_cycle"
THREAD_WAIT_FACT = "thread_termination_wait_observed"
EXITS = ("process_termination_observed", "cycle_member_termination_observed")
OBSERVED_CYCLES = (CYCLE, OTHER_CYCLE)
INVESTIGATION_POLICY = "kn.wait_claim_policy.v1"
MESSAGE_POLICY = "kn.wait_claim_policy.v2"
PROCESS_POLICY = "kn.wait_process_claim_policy.v1"
MUTEX_POLICY = "kn.mutex_claim_policy.v1"
# Each named prerequisite is an observation, never a command to run.
MUTEX_WAIT_CLAIMS = {
    "primary_wait_on_selected_mutex_observed": "generation_bound_primary_wait_on_retained_name",
    "primary_wait_owner_identified": "generation_bound_wct_owner_for_primary_wait",
    "primary_wait_in_consecutive_rounds": "primary_wait_in_two_adjacent_recorded_rounds",
}
MUTEX_OWNER_CLAIMS = {
    "generation_bound_owner_sampled": "pss_sample_with_bound_owner",
    "abandoned_mutex_reported": "pss_sample_reporting_abandonment",
    "selected_mutex_state_change_observed": "different_qualified_states_in_ordered_samples",
    "same_owner_at_all_recorded_pss_samples": "complete_owner_roster_or_decisive_counterexample",
    "first_primary_wait_owner_matches_both_samples": "bound_wct_owner_and_two_ordered_bound_owner_samples",
}
PEER_WAIT = "selected_peer_wait_path_observed"
PEER_CYCLE = "reciprocal_peer_paths_in_overlapping_calls"
PEER_REPEAT = "reciprocal_peer_paths_in_consecutive_rounds"
PROCESS_HYPOTHESES = (
    ("primary_wait_path_to_selected_peer", PEER_WAIT, ("wait_completion", "cause_of_delay"),
     "compare_the_wait_result_with_owner_progress_target_exit_or_message_reply"),
    ("reciprocal_wait_paths_in_overlapping_calls", PEER_CYCLE, ("wait_interval_intersection", "timeout_or_cancellation"),
     "record_both_wait_entries_and_completions_on_a_shared_clock"),
    ("reciprocal_wait_paths_in_consecutive_rounds", PEER_REPEAT, ("continuous_wait", "same_object_lifetime"),
     "record_releases_and_reacquisitions_between_traversals"),
)
SINGLE_CAPTURE_LIMIT = 64 * 1024
CAPTURE_LIMIT = 512 * 1024
OWNER_CAPTURE_LIMIT = 1024 * 1024
PROPOSAL_LIMIT = 32 * 1024
MAX_VIEWS = 16
MAX_CITATIONS = 32

# name, supporting facts, counterevidence, sufficient support groups, sufficient refutation groups
WAIT_CLAIMS = (
    ("primary_cycle_observed", OBSERVED_CYCLES, (), (OBSERVED_CYCLES,), ()),
    ("primary_owned_wait_without_reported_cycle_observed", (OPEN_WAIT,), (), ((OPEN_WAIT,),), ()),
    ("primary_waited_for_thread_termination", (THREAD_WAIT_FACT,), (), ((THREAD_WAIT_FACT,),), ()),
    ("cycle_corroborated_in_consecutive_paired_rounds", (REPEATED,), (), ((REPEATED,),), ()),
    ("reference_cycle_persisted_to_end_of_capture", (CYCLE, REPEATED), (OTHER_CYCLE, *EXITS), (), ((CYCLE,), EXITS)),
    ("primary_contention_without_a_reported_cycle_throughout_capture", (OPEN_WAIT,), OBSERVED_CYCLES, (), (OBSERVED_CYCLES,)),
)
MESSAGE_FACT = "synchronous_message_wait_observed"
CLAIM_POLICIES = {INVESTIGATION_POLICY: WAIT_CLAIMS, MESSAGE_POLICY: WAIT_CLAIMS + (
    ("primary_waited_for_message_receiver", (MESSAGE_FACT,), (), ((MESSAGE_FACT,),), ()),
), PROCESS_POLICY: tuple((claim, (kind,), (), ((kind,),), ()) for claim, kind, _missing, _next in PROCESS_HYPOTHESES)}


def original_value(capture, pointer):
    value = capture
    for token in pointer.split("/")[1:]:
        # These pointers are generated by the WCT interpreter and have fixed field names or array indices.
        if type(value) is list:
            check(re.fullmatch(r"0|[1-9][0-9]*", token) and int(token) < len(value), "unresolved wait evidence index")
            value = value[int(token)]
        else:
            check(type(value) is dict and token in value, "unresolved wait evidence field")
            value = value[token]
    return value


def bound_facts(capture, diagnosis):
    facts = []
    for fact in diagnosis["facts"]:
        for pointer in fact["evidence"]:
            check(pointer == "" or pointer.startswith("/"), "invalid wait evidence pointer")
            original_value(capture, pointer)
        check(fact["evidence"], "wait evidence is missing")
        preimage = ["kn.wait_fact.v1", diagnosis["receipt_sha256"], fact]
        encoded = json.dumps(preimage, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        facts.append(dict(id=hashlib.sha256(encoded).hexdigest(), **fact))
    check(len({f["id"] for f in facts}) == len(facts), "duplicate wait evidence identity")
    return facts


def wait_hypotheses(facts, claims):
    def matches(kinds):
        return [f["id"] for f in facts if f["kind"] in kinds]

    hypotheses = []
    for name, supporting, counter, positive, negative in claims:
        verdict, required = "inconclusive", []
        for outcome, groups in (("supported", positive), ("refuted", negative)):
            witnesses = [matches(group) for group in groups]
            if witnesses and all(witnesses):
                check(verdict == "inconclusive", "conflicting decisive wait evidence")
                verdict, required = outcome, witnesses
        hypotheses.append(dict(claim=name, verdict=verdict, supporting_facts=matches(supporting),
                               counterevidence=matches(counter), required_evidence_groups=required))
    return hypotheses


def proposal_rows(proposal, digest, policy, claim_names, mutex_slot=None):
    expected = "schema policy receipt_sha256 target claims"
    if policy == MUTEX_POLICY:
        fields(proposal, expected + " mutex_slot", "mutex proposal")
        check(uint(proposal["mutex_slot"], LIMIT - 1) == mutex_slot, "proposal targets another mutex slot")
        schema = "kn.mutex_claim_proposal.v1"
    else:
        fields(proposal, expected, "proposal")
        schema = "kn.wait_claim_proposal.v1"
    check(proposal["schema"] == schema and proposal["policy"] == policy,
          "unsupported wait proposal schema or policy")
    check(proposal["receipt_sha256"] == digest, "proposal is outside the pinned capture")
    requested_generation(proposal["target"], "proposal target")
    rows = proposal["claims"]
    check(type(rows) is list and 1 <= len(rows) <= len(claim_names), "invalid proposed claim count")
    seen = set()
    for row in rows:
        fields(row, "claim verdict evidence_ids", "claim")
        name, ids = row["claim"], row["evidence_ids"]
        check(name in claim_names and name not in seen and row["verdict"] in ("supported", "refuted"), "invalid proposed claim")
        seen.add(name)
        check(type(ids) is list and 1 <= len(ids) <= MAX_CITATIONS and
              all(type(i) is str and re.fullmatch(r"[0-9a-f]{64}", i) for i in ids) and len(set(ids)) == len(ids),
              "invalid proposed evidence IDs")
    return rows


def check_proposed(rows, hypotheses):
    by_name = {h["claim"]: h for h in hypotheses}
    checked = []
    for row in rows:
        finding = by_name[row["claim"]]
        groups = finding["required_evidence_groups"]
        ids = set(row["evidence_ids"])
        if finding["verdict"] != row["verdict"]:
            reason = "verdict_not_established"
        elif not ids.issubset(i for group in groups for i in group):
            reason = "citation_outside_decisive_evidence"
        elif not all(ids.intersection(group) for group in groups):
            reason = "missing_required_witness"
        else:
            reason = "verified"
        checked.append(dict(claim=row["claim"], proposed_verdict=row["verdict"], evidence_ids=row["evidence_ids"], result=reason))
    return checked


def recorded_view_count(capture):
    check(type(capture) is dict, "invalid capture")
    if capture.get("schema") == "kn.wait_chain.v1":
        return 1
    check(capture.get("schema") in SERIES_SCHEMAS, "unsupported investigation source")
    rounds = capture.get("rounds")
    check(type(rounds) is list and 1 <= len(rounds) <= 8 and
          all(type(r) is dict and type(r.get("views")) is list and len(r["views"]) == 2 for r in rounds),
          "invalid recorded view count")
    return 2 * len(rounds)


def mutex_source(capture):
    check(capture.get("wct_schema") in ("kn.wait_chain.v1", *SERIES_SCHEMAS), "missing underlying WCT source")
    base = capture.copy()
    base["schema"] = base.pop("wct_schema")
    if capture["schema"] == MUTEX_OWNERS:
        check("owner_observation" in base, "missing mutex owner samples")
        del base["owner_observation"]
    else:
        check("mutex_observation" in base, "missing retained mutex source")
    base.pop("mutex_observation", None)
    return base


def mutex_spelling(value, units):
    check(type(value) is str and 0 < len(value) <= 4 * units and len(value) % 4 == 0 and
          re.fullmatch(r"[0-9a-f]+", value), "invalid mutex UTF-16 bytes")
    check(all(value[i:i + 4] != "0000" for i in range(0, len(value), 4)), "embedded mutex name terminator")
    return value


def mutex_graph_nodes(view):
    """Use only the local generation-fenced edges and the explicitly bound peer path."""
    roots = view["requested"]
    waiters, owners = {}, {}
    for edge in view["edges"]:
        if edge.get("lock_semantics") != "mutex":
            continue
        actor = dict(pid=roots["pid"], process_created=roots["process_created"],
                     tid=edge["thread_id"], thread_created=edge["thread_created"])
        a, b = edge["node_indices"]
        if edge["relation"] == "waits_for":
            waiters[b] = actor, edge["evidence"]
        elif edge["relation"] == "owned_by":
            owners[a] = actor, edge["evidence"]
    for step in view.get("peer_path", []):
        if step["semantics"] == "mutex":
            node = step["node_indices"][1]
            waiters[node] = step["waiter"], step["evidence"]
            owners[node] = step["target"], step["evidence"]
    return waiters, owners


def retained_object_state(obj):
    if obj["open_win32"]:
        return "open_failed"
    if obj["close_win32"]:
        return "close_failed"
    if obj["reopen_win32"]:
        return "reopen_failed"
    if obj["same_object"] is False and obj["compare_win32"] == 1656:  # ERROR_NOT_SAME_OBJECT
        return "object_comparison_mismatch"
    if obj["same_object"] is not True:
        return "object_comparison_unavailable"
    name = obj["native_name_utf16le"]
    if name is None:
        return "name_unavailable"
    if len(name) >= 4 * 127:
        return "outside_wct_name_bound"
    return "retained"


def retained_mutex_assessment(capture, base, wct, digest):
    observation = capture["mutex_observation"]
    fields(observation, "boot_id collector_pid collector_created qpc_hz held_from_qpc held_through_qpc objects queries")
    boot = observation["boot_id"]
    check(boot is None or (type(boot) is str and re.fullmatch(r"[0-9a-f]{32}", boot) and boot != "0" * 32),
          "invalid observer boot")
    pid, created = uint(observation["collector_pid"]), observation["collector_created"]
    check(pid and (created is None or creation(created)), "invalid observer generation")
    hz, start, end = (qpc(observation[k]) for k in ("qpc_hz", "held_from_qpc", "held_through_qpc"))
    check((hz is None or hz > 0) and (start is None or end is None or start <= end), "invalid retention clock")
    objects = observation["objects"]
    check(type(objects) is list and 1 <= len(objects) <= LIMIT, "invalid retained mutex roster")
    pins = {}
    states = []
    for slot, obj in enumerate(objects):
        fields(obj, "requested_utf16le open_win32 name_ntstatus native_name_utf16le reopen_win32 compare_win32 same_object close_win32")
        mutex_spelling(obj["requested_utf16le"], 260)
        opened = uint(obj["open_win32"]) == 0
        status, name, closed = obj["name_ntstatus"], obj["native_name_utf16le"], obj["close_win32"]
        reopened, compared, same = obj["reopen_win32"], obj["compare_win32"], obj["same_object"]
        if status is not None:
            uint(status)
        if opened:
            uint(closed)
            uint(reopened)
            if reopened == 0:
                uint(compared)
                check((same is None and compared == 127) or type(same) is bool, "unexpected mutex comparison result")
                check(same is not True or compared == 0, "successful mutex comparison has an error")
            else:
                check(compared is None and same is None, "mutex comparison without a second handle")
        else:
            check(all(x is None for x in (status, name, closed, reopened, compared, same)), "unopened mutex has observations")
        if name is not None:
            check(opened and status is not None and status < 0x80000000, "mutex name without a successful handle query")
            pins.setdefault(mutex_spelling(name, 1024), []).append(slot)
        states.append(dict(slot=slot, state=retained_object_state(obj), evidence=f"/mutex_observation/objects/{slot}"))

    if base["schema"] == "kn.wait_chain.v1":
        views = [(base, wct, None)]
    else:
        check((base["collector"]["pid"], base["collector"]["created"], base["qpc_hz"]) ==
              (pid, created, observation["qpc_hz"]), "different WCT and mutex observers")
        check("boot_id" not in base or base["boot_id"] == boot, "different WCT and mutex boots")
        views = [(v["receipt"], summary, v["timing"]) for r, assessed in zip(base["rounds"], wct["rounds"])
                 for v, summary in zip(r["views"], assessed["views"])]
    queries = observation["queries"]
    check(type(queries) is list and len(queries) == len(views), "mutex query roster differs from WCT")
    witness_names = set()
    session = base.get("session_id")
    if session is not None:
        namespaces = ("session_name", "base_name") if session == 0 else ("session_name",)
        witness_names = {witness_mutex_spelling(base["witness_id"], session, slot, ns)
                         for slot in range(2) for ns in namespaces}
    sightings, gaps, matched, total_nodes = [], [], 0, 0
    for index, ((receipt, view, timing), q) in enumerate(zip(views, queries)):
        original = receipt["query"]
        if original is None:
            check(q is None, "mutex observation on an unissued query")
            continue
        fields(q, "begin_qpc end_qpc mutex_nodes")
        a, b = qpc(q["begin_qpc"]), qpc(q["end_qpc"])
        clocks = [x for x in (start, a, b, end) if x is not None]
        check(clocks == sorted(clocks), "WCT query outside the retained handle interval")
        if timing is not None:
            check((q["begin_qpc"], q["end_qpc"]) == (timing["begin"], timing["end"]), "mutex query clock differs from WCT")
        positions = [i for i, n in enumerate(original["nodes"]) if n["type"] == 3]
        nodes = q["mutex_nodes"]
        check(type(nodes) is list and len(nodes) == len(positions), "mutex node roster differs from WCT")
        waiters, owners = mutex_graph_nodes(view)
        total_nodes += len(nodes)
        for j, (node, pos) in enumerate(zip(nodes, positions)):
            fields(node, "node name_utf16le")
            check(uint(node["node"]) == pos, "wrong WCT mutex node")
            name = node["name_utf16le"]
            if name is not None:
                mutex_spelling(name, 126)
                check(name in pins, "WCT name does not match a retained object")
            if "mutex_names" in view:
                witness = view["mutex_names"][j]
                spelling = witness["name_utf16le"]
                if spelling is not None:
                    check(name == (spelling if spelling in pins else None), "two names for one WCT mutex node")
                elif name is not None and session is not None:
                    check(witness["comparison"] == "different_name" and name not in witness_names,
                          "mutex witness contradicts the selected node name")
            query_pointer = f"/mutex_observation/queries/{index}"
            node_pointer = f"{query_pointer}/mutex_nodes/{j}"
            slots = []
            if name is not None:
                matched += 1
                slots = [slot for slot in pins[name] if states[slot]["state"] == "retained"]
            if name is None:
                reason = "no_complete_selected_name"
            elif not slots:
                reason = "object_binding_unavailable"
            elif pos not in waiters:
                reason = "waiter_binding_unavailable"
            elif None in (boot, created, hz, start, a, b, end):
                reason = "observer_identity_or_clock_unavailable"
            else:
                reason = None
            if reason:
                gaps.append(dict(query_index=index, mutex_node=pos, reason=reason, evidence=node_pointer))
                continue
            waiter, evidence = waiters[pos]
            owner, ownership = owners.get(pos, (None, []))
            evidence = [*evidence, *ownership, *(states[slot]["evidence"] for slot in slots),
                        "/mutex_observation/held_from_qpc", "/mutex_observation/held_through_qpc",
                        "/mutex_observation/boot_id", "/mutex_observation/collector_pid", "/mutex_observation/collector_created",
                        "/mutex_observation/qpc_hz", query_pointer, node_pointer]
            sightings.append(dict(query_index=index, mutex_node=pos, retained_slots=slots, waiter=waiter, observed_owner=owner,
                                  query_qpc=[q["begin_qpc"], q["end_qpc"]], evidence=list(dict.fromkeys(evidence))))
    return dict(schema="kn.retained_mutex_assessment.v1", receipt_sha256=digest, wct=wct, objects=states,
                held_qpc=[observation["held_from_qpc"], observation["held_through_qpc"]], sightings=sightings, unqualified_nodes=gaps,
                coverage=dict(views=len(views), mutex_nodes=total_nodes, selected_name_nodes=matched, qualified_sightings=len(sightings)),
                collector_authenticated=False, object_creation_observed=False, continuous_wait_established=False,
                continuous_ownership_established=False, deadlock_established=False)


def owner_selections(history, capture, named):
    rows = history["selections"]
    check(type(rows) is list and 1 <= len(rows) <= LIMIT, "invalid owner selection count")
    name_slots = []
    valid = []
    for row in rows:
        fields(row, "source name_slot input input_win32 open_win32 compare_win32 same_object close_win32")
        kind, state = row["source"], row["input"]
        opened, compared, same, closed = (row[k] for k in ("open_win32", "compare_win32", "same_object", "close_win32"))
        if kind == "win32_name":
            slot = uint(row["name_slot"])
            check(named and slot == len(name_slots) and slot < len(named["objects"]), "incorrect owner name slot")
            name_slots.append(slot)
            available = capture["mutex_observation"]["objects"][slot]["open_win32"] == 0
            check(row["input_win32"] is None and state == ("ready" if available else "name_unavailable"), "wrong name admission")
        else:
            check(kind == "inherited" and row["name_slot"] is None, "unknown owner handle source")
            error = row["input_win32"]
            if state == "standard_handle":
                check(error is None, "standard input handle was queried")
            else:
                uint(error)
                check((error > 0 and state == "input_query_failed") or
                      (error == 0 and state in ("ready", "not_inheritable")), "wrong inherited handle admission")
        if state != "ready":
            check(all(x is None for x in (opened, compared, same, closed)), "unadmitted owner handle was used")
        elif uint(opened) != 0:
            check(all(x is None for x in (compared, same, closed)), "unopened owner handle was used")
        else:
            uint(compared)
            uint(closed)
            check(type(same) is bool or (same is None and compared == 127), "invalid owner handle comparison")
            check(same is not True or compared == 0, "equal owner handle has an error")
        usable = same is True and closed == 0
        if kind == "win32_name":
            usable &= named["objects"][slot]["state"] in ("retained", "outside_wct_name_bound", "name_unavailable")
        valid.append(usable)
    check(len(name_slots) == (len(named["objects"]) if named else 0), "incomplete owner name roster")
    return valid


def pss_snapshot(row, selections):
    fields(row, "begin_qpc end_qpc start_ms end_ms capture_win32 marker_win32 walk_win32 marker_free_win32 snapshot_free_win32 entries")
    check(uint(row["start_ms"], U64) <= uint(row["end_ms"], U64), "reversed PSS millisecond bracket")
    capture, marker, walk, mfree, sfree = (row[k] for k in (
        "capture_win32", "marker_win32", "walk_win32", "marker_free_win32", "snapshot_free_win32"))
    if uint(capture):
        check(all(x is None for x in (marker, walk, mfree, sfree)), "PSS used a failed snapshot")
    else:
        uint(sfree)
        if uint(marker):
            check(walk is None and mfree is None, "PSS walked without a marker")
        else:
            uint(walk)
            uint(mfree)
    entries = row["entries"]
    check(type(entries) is list and len(entries) == len(selections), "PSS selected handle roster differs")
    for selection, entry in zip(selections, entries):
        if entry is None:
            continue
        check(selection["same_object"] is True and walk is not None, "PSS entry without the selected handle")
        fields(entry, "pss_flags pss_type capture_filetime mutant")
        flags, kind = uint(entry["pss_flags"]), uint(entry["pss_type"])
        creation(entry["capture_filetime"])
        m = entry["mutant"]
        if kind == 3 and flags & 9 == 9:  # PSS_OBJECT_TYPE_MUTANT, HAVE_TYPE and HAVE_TYPE_SPECIFIC_INFORMATION
            fields(m, "owner_pid owner_tid abandoned")
            uint(m["owner_pid"])
            uint(m["owner_tid"])
            check(type(m["abandoned"]) is bool, "invalid PSS abandoned flag")
        else:
            check(m is None, "PSS owner without type-specific mutex data")
    return walk == 259 and mfree == 0 and sfree == 0  # ERROR_NO_MORE_ITEMS ends a complete walk.


def pss_owner_sample(raw, selections, valid, clock_ok, pointer):
    fields(raw, "discovery actors observation")
    discovery, observed = raw["discovery"], raw["observation"]
    discovered = pss_snapshot(discovery, selections)
    complete = pss_snapshot(observed, selections)
    check(discovery["end_ms"] <= observed["start_ms"], "PSS owner discovery followed its observation")
    expected = []
    for entry in discovery["entries"]:
        m = entry and entry["mutant"]
        if m and m["owner_pid"] and m["owner_tid"]:
            expected.append((m["owner_pid"], m["owner_tid"]))
    expected = list(dict.fromkeys(expected))
    actors = raw["actors"]
    check(type(actors) is list and len(actors) == len(expected), "PSS discovery and owner pins differ")
    bindings = {}
    for i, (actor, key) in enumerate(zip(actors, expected)):
        fields(actor, "process thread")
        p, t = actor["process"], actor["thread"]
        pin(p)
        pin(t)
        check((p["requested"], t["requested"]) == key, "PSS owner pin targets another ID")
        for h in (p, t):
            if h["failure"] is None:
                check(discovery["end_ms"] <= h["initial"]["tick"] <= h["before"]["tick"] <= observed["start_ms"] and
                      observed["end_ms"] <= h["after"]["tick"], "owner generation checks do not bracket its PSS snapshot")
        if all(bound(h, key[0], h["created"], e) for h in (p, t) for e in ("initial", "before", "after")):
            bindings[key] = dict(pid=key[0], process_created=p["created"], tid=key[1], thread_created=t["created"]), i
    ticks = [qpc(s[k]) for s in (discovery, observed) for k in ("begin_qpc", "end_qpc")]
    rows = []
    for slot, entry in enumerate(observed["entries"]):
        m = entry and entry["mutant"]
        owner = None
        evidence = [f"/owner_observation/selections/{slot}", f"{pointer}/discovery",
                    f"{pointer}/observation", f"{pointer}/observation/entries/{slot}",
                    "/owner_observation/held_from_qpc", "/owner_observation/held_through_qpc",
                    "/owner_observation/boot_id", "/owner_observation/collector_pid",
                    "/owner_observation/collector_created", "/owner_observation/qpc_hz"]
        name_slot = selections[slot]["name_slot"]
        if name_slot is not None:
            evidence.append(f"/mutex_observation/objects/{name_slot}")
        if not valid[slot]:
            state = "object_binding_unavailable"
        elif not clock_ok or None in ticks:
            state = "observer_identity_or_clock_unavailable"
        elif not (discovered and complete):
            state = "snapshot_incomplete"
        elif m is None:
            state = "mutex_type_data_unavailable"
        elif m["owner_pid"] == 0 and m["owner_tid"] == 0:
            state = "abandoned_reported" if m["abandoned"] else "no_owner_reported"
        elif m["abandoned"] or not (m["owner_pid"] and m["owner_tid"]):
            state = "inconsistent_owner_fields"
        elif (m["owner_pid"], m["owner_tid"]) not in bindings:
            state = "owner_generation_unavailable"
        else:
            state = "owned"
            owner, i = bindings[m["owner_pid"], m["owner_tid"]]
            evidence.append(f"{pointer}/actors/{i}")
        rows.append(dict(slot=slot, state=state, owner=owner, evidence=evidence))
    return dict(sample_qpc=[observed["begin_qpc"], observed["end_qpc"]], slots=rows), ticks


def mutex_owner_history(capture, base, named):
    h = capture["owner_observation"]
    fields(h, "boot_id collector_pid collector_created qpc_hz held_from_qpc held_through_qpc selections rounds")
    boot, pid, created, hz = (h[k] for k in ("boot_id", "collector_pid", "collector_created", "qpc_hz"))
    check(boot is None or (type(boot) is str and re.fullmatch(r"[0-9a-f]{32}", boot) and boot != "0" * 32),
          "invalid PSS observer boot")
    check(uint(pid) and (created is None or creation(created)) and (hz is None or qpc(hz) > 0), "invalid PSS observer")
    single = base["schema"] == "kn.wait_chain.v1"
    if not single:
        check((pid, created, hz) == (base["collector"]["pid"], base["collector"]["created"], base["qpc_hz"]),
              "different PSS and WCT observers")
        check("boot_id" not in base or boot == base["boot_id"], "different PSS and WCT boots")
    if named:
        same = capture["mutex_observation"]
        check(all(same[k] == h[k] for k in ("boot_id", "collector_pid", "collector_created", "qpc_hz")),
              "different PSS and retained mutex observers")
    valid = owner_selections(h, capture, named)
    rounds, selections = h["rounds"], h["selections"]
    check(type(rounds) is list and len(rounds) == (1 if single else len(base["rounds"])), "wrong PSS round count")
    start, end = qpc(h["held_from_qpc"]), qpc(h["held_through_qpc"])
    clock_ok = None not in (boot, created, hz, start, end)
    clock = [qpc(capture["mutex_observation"]["held_from_qpc"])] if named else []
    clock.append(start)
    samples, changes = [], []
    prior = {}
    last_ms = 0
    for i, r in enumerate(rounds):
        fields(r, "before wct_begin_qpc wct_end_qpc after")
        wct_clock = (r["wct_begin_qpc"], r["wct_end_qpc"])
        if not single:
            wct_round = base["rounds"][i]
            check(wct_clock == (wct_round["begin_qpc"], wct_round["end_qpc"]), "PSS brackets a different WCT round")
        elif base["query"] is None:
            check(wct_clock == (None, None), "PSS brackets an unissued single query")
        elif named:
            q = capture["mutex_observation"]["queries"][0]
            check(wct_clock == (q["begin_qpc"], q["end_qpc"]), "inconsistent single WCT timing")
        for phase in ("before", "after"):
            if phase == "after":
                clock.extend(qpc(t) for t in wct_clock)
            where = f"/owner_observation/rounds/{i}/{phase}"
            sample, ticks = pss_owner_sample(r[phase], selections, valid, clock_ok, where)
            part = r[phase]
            check(last_ms <= part["discovery"]["start_ms"], "PSS owner samples out of chronological order")
            last_ms = max([part["observation"]["end_ms"]] + [h["after"]["tick"] for actor in part["actors"]
                          for h in (actor["process"], actor["thread"]) if h["after"] is not None])
            if phase == "before":
                before_fenced_ms = last_ms
            clock.extend(ticks)
            sample.update(round=i, phase=phase)
            for row in sample["slots"]:
                key, state = row["slot"], row["state"]
                if state not in ("owned", "no_owner_reported", "abandoned_reported"):
                    continue
                previous = prior.get(key)
                if previous is not None:
                    a = samples[previous]
                    old = a["slots"][key]
                    if ((old["state"], old["owner"]) != (state, row["owner"]) and
                            int(a["sample_qpc"][1]) < int(sample["sample_qpc"][0])):
                        changes.append(dict(slot=key, earlier_sample=previous, later_sample=len(samples),
                                            outer_qpc=[a["sample_qpc"][0], sample["sample_qpc"][1]],
                                            evidence=list(dict.fromkeys(old["evidence"] + row["evidence"]))))
                prior[key] = len(samples)
            samples.append(sample)
        receipts = [base] if single else [v["receipt"] for v in base["rounds"][i]["views"]]
        for receipt in receipts:
            q = receipt["query"]
            if q is not None:
                check(before_fenced_ms <= q["start"] <= q["end"] <= r["after"]["discovery"]["start_ms"],
                      "PSS millisecond observations do not bracket the WCT query")
    if named:
        clock.append(qpc(capture["mutex_observation"]["held_through_qpc"]))
    clock.append(end)
    known = [x for x in clock if x is not None]
    check(known == sorted(known), "PSS snapshots are outside the held or WCT interval")
    comparisons = []
    for sight in named["sightings"] if named else ():
        ri = 0 if single else sight["query_index"] // 2
        for slot, obj in enumerate(selections):
            if obj["name_slot"] not in sight["retained_slots"]:
                continue
            left, right = [s["slots"][slot] for s in samples[2 * ri:2 * ri + 2]]
            bracket = [samples[2 * ri]["sample_qpc"][1], *sight["query_qpc"], samples[2 * ri + 1]["sample_qpc"][0]]
            ordered = [qpc(t) for t in bracket if t is not None]
            check(ordered == sorted(ordered), "PSS samples do not bracket the actual WCT query")
            relation = "owner_sample_unavailable"
            if left["state"] == right["state"] == "owned":
                if left["owner"] != right["owner"]:
                    relation = "different_owners_around_query"
                elif sight["observed_owner"] is None:
                    relation = "same_sampled_owner_wct_owner_unbound"
                elif left["owner"] == sight["observed_owner"]:
                    relation = "same_owner_at_three_observations"
                else:
                    relation = "wct_owner_differs_from_both_samples"
            comparisons.append(dict(slot=slot, query_index=sight["query_index"], mutex_node=sight["mutex_node"], relation=relation,
                                    evidence=list(dict.fromkeys(left["evidence"] + sight["evidence"] + right["evidence"]))))
    owned = sum(item["state"] == "owned" for sample in samples for item in sample["slots"])
    return dict(samples=samples, changes=changes, wct_comparisons=comparisons,
                coverage=dict(selections=len(selections), samples=len(samples), slot_samples=len(samples) * len(selections),
                              generation_bound_owners=owned, observed_state_changes=len(changes), named_wct_comparisons=len(comparisons)),
                continuous_ownership_established=False, direct_transfer_established=False, exact_change_time_established=False)


def mutex_assessment(capture, base, wct, digest):
    named = retained_mutex_assessment(capture, base, wct, digest) if "mutex_observation" in capture else None
    if capture["schema"] == RETAINED_MUTEX:
        return named
    result = dict(named) if named else dict(wct=wct, receipt_sha256=digest, deadlock_established=False, collector_authenticated=False)
    result.update(schema="kn.mutex_owner_assessment.v1", owner_history=mutex_owner_history(capture, base, named))
    return result


def mutex_roster(capture, slot):
    """Resolve only the explicit roster index. Never align named and inherited slots by position."""
    uint(slot, LIMIT - 1)
    owners = capture["schema"] == MUTEX_OWNERS
    section, key = ("owner_observation", "selections") if owners else ("mutex_observation", "objects")
    obj = capture.get(section)
    rows = obj.get(key) if type(obj) is dict else None
    check(type(rows) is list and slot < len(rows) <= LIMIT, "mutex slot outside the recorded selection")
    return f"/{section}/{key}/{slot}"


def selected_mutex_facts(capture, assessment, digest, target, slot, pointer):
    owners = assessment.get("owner_history")
    name_slot = capture["owner_observation"]["selections"][slot]["name_slot"] if owners else slot
    facts = []

    def add(kind, evidence, **details):
        # Even aliases of the same named object are separate review scopes.
        facts.append(dict(kind=kind, mutex_slot=slot, evidence=list(dict.fromkeys([pointer, *evidence])), **details))

    for sight in assessment.get("sightings", []):
        if name_slot not in sight["retained_slots"] or sight["waiter"] != target:
            continue
        query = sight["query_index"]
        evidence = [p for p in sight["evidence"] if not p.startswith("/mutex_observation/objects/") or
                    p == f"/mutex_observation/objects/{name_slot}"]
        add("primary_mutex_wait", evidence, query_index=query, mutex_node=sight["mutex_node"],
            round=query // 2, query_qpc=sight["query_qpc"], waiter=target, observed_owner=sight["observed_owner"])

    if owners:
        for index, sample in enumerate(owners["samples"]):
            selected = sample["slots"][slot]
            add("mutex_owner_sample", selected["evidence"], sample_index=index, round=sample["round"],
                phase=sample["phase"], sample_qpc=sample["sample_qpc"], state=selected["state"], owner=selected["owner"])
        for change in owners["changes"]:
            if change["slot"] == slot:
                add("mutex_state_change", change["evidence"], earlier_sample=change["earlier_sample"],
                    later_sample=change["later_sample"], outer_qpc=change["outer_qpc"])
    return bound_facts(capture, dict(receipt_sha256=digest, facts=facts))


def mutex_hypotheses(facts, owners):
    """An inner group lists alternatives. A proposal must witness every outer group."""
    decisions = []

    def decide(name, groups, *, refuted=False):
        ids = [[row["id"] for row in group] for group in groups]
        witnesses = [item for group in ids for item in group]
        decisive = bool(ids) and all(ids)
        verdict = ("refuted" if refuted else "supported") if decisive else "inconclusive"
        decisions.append(dict(claim=name, verdict=verdict, supporting_facts=[] if refuted else witnesses,
                              counterevidence=witnesses if refuted else [], required_evidence_groups=ids if decisive else []))

    waits = [f for f in facts if f["kind"] == "primary_mutex_wait"]
    with_owner = [w for w in waits if w["observed_owner"] is not None]
    coverage = dict(primary_mutex_waits=len(waits), primary_waits_with_owner=len(with_owner))
    decide("primary_wait_on_selected_mutex_observed", [waits])
    decide("primary_wait_owner_identified", [with_owner])
    by_round = {}
    for w in waits:
        by_round.setdefault(w["round"], []).append(w)
    # Select the first qualifying pair. Two views of one round cannot corroborate one another.
    adjacent = next(([rows, by_round[i + 1]] for i, rows in by_round.items() if i + 1 in by_round), [])
    decide("primary_wait_in_consecutive_rounds", adjacent)
    if not owners:
        return decisions, coverage

    samples = [f for f in facts if f["kind"] == "mutex_owner_sample"]
    bound = [s for s in samples if s["state"] == "owned"]
    ownerless = [s for s in samples if s["state"] in ("abandoned_reported", "no_owner_reported")]
    changes = [f for f in facts if f["kind"] == "mutex_state_change"]
    coverage.update(owner_samples=len(samples), bound_owner_samples=len(bound), ownerless_reports=len(ownerless),
                    unavailable_samples=len(samples) - len(bound) - len(ownerless), state_changes=len(changes))
    decide("generation_bound_owner_sampled", [bound])
    decide("abandoned_mutex_reported", [[s for s in ownerless if s["state"] == "abandoned_reported"]])
    decide("selected_mutex_state_change_observed", [changes])

    # A missing sample cannot establish agreement. An explicit absence or a pair
    # of different generations can still refute it even with other samples missing.
    claim = "same_owner_at_all_recorded_pss_samples"
    different = [s for s in bound[1:] if s["owner"] != bound[0]["owner"]]
    if ownerless:
        decide(claim, [ownerless], refuted=True)
    elif different:
        decide(claim, [[bound[0]], different], refuted=True)
    else:
        decide(claim, [[s] if s["state"] == "owned" else [] for s in samples])

    # Never skip an incomplete first sighting in favour of a later, better one.
    groups, different_owner = [], False
    if waits and waits[0]["observed_owner"] is not None:
        wait = waits[0]
        i = 2 * wait["round"]
        left, right = samples[i:i + 2]
        if left["state"] == right["state"] == "owned":
            start, end = map(qpc, wait["query_qpc"])
            if qpc(left["sample_qpc"][1]) < start and end < qpc(right["sample_qpc"][0]):
                groups = [[wait], [left], [right]]
                different_owner = not (left["owner"] == wait["observed_owner"] == right["owner"])
    decide("first_primary_wait_owner_matches_both_samples", groups, refuted=different_owner)
    return decisions, coverage


def investigate(capture, digest, size, view_budget, proposal, proposal_sha256, policy=None, mutex_slot=None):
    original = capture
    retained = type(capture) is dict and capture.get("schema") in (RETAINED_MUTEX, MUTEX_OWNERS)
    if retained:
        capture = mutex_source(capture)
    required = recorded_view_count(capture)
    if policy is None:
        default_policy = PROCESS_POLICY if capture["schema"] in PROCESS_SCHEMAS else MESSAGE_POLICY
        if mutex_slot is not None:
            default_policy = MUTEX_POLICY
        policy = proposal.get("policy") if proposal is not None else default_policy
    if policy == MUTEX_POLICY:
        check(retained, "mutex policy requires a retained mutex or owner capture")
        if mutex_slot is None and proposal is not None:
            mutex_slot = proposal.get("mutex_slot")
        selection = mutex_roster(original, mutex_slot)
        owners = original["schema"] == MUTEX_OWNERS
        needs = {**MUTEX_WAIT_CLAIMS, **(MUTEX_OWNER_CLAIMS if owners else {})}
        claim_names = list(needs)
    else:
        check(mutex_slot is None, "mutex slot requires the mutex policy")
        check(type(policy) is str and policy in CLAIM_POLICIES, "unsupported wait investigation policy")
        check((capture["schema"] in PROCESS_SCHEMAS) == (policy == PROCESS_POLICY), "wait policy does not match capture scope")
        claim_names = [row[0] for row in CLAIM_POLICIES[policy]]
    rows = proposal_rows(proposal, digest, policy, claim_names, mutex_slot) if proposal is not None else []
    target_pointer = "/rounds/0/views/0/receipt/requested" if capture["schema"] in SERIES_SCHEMAS else "/requested"
    target = original_value(capture, target_pointer)
    requested_generation(target)
    if proposal is not None:
        check(proposal["target"] == target, "proposal targets another process or thread generation")
    limit = SINGLE_CAPTURE_LIMIT if not retained and capture["schema"] == "kn.wait_chain.v1" else CAPTURE_LIMIT
    if original["schema"] == MUTEX_OWNERS:
        limit = OWNER_CAPTURE_LIMIT
    plan = dict(goal="check_competing_wait_explanations_for_the_primary_thread", allowed_source=original["schema"],
                operation="replay_retained_wct", hypotheses=claim_names,
                stop_conditions=["view_budget_exceeded", "pinned_source_exhausted", "proposal_not_verified"], max_capture_bytes=limit,
                max_views=view_budget, max_claims=len(claim_names), max_evidence_ids_per_claim=MAX_CITATIONS,
                max_proposal_bytes=PROPOSAL_LIMIT, capture_bytes=size, required_views=required, evaluated_views=0)
    report = dict(schema="kn.wait_investigation.v1", policy=policy, receipt_sha256=digest,
                  plan=plan, target=None, target_evidence=None, proposal_sha256=proposal_sha256, facts=[], hypotheses=[], coverage=None, unclassified_views=[],
                  missing_observations=[], proposal_checks=[], status="deferred", stop_reason="view_budget_exceeded",
                  collector_authenticated=False, deadlock_established=False, cause_of_hang_established=False)
    if policy == MUTEX_POLICY:
        plan.update(goal="check_recorded_waits_and_ownership_for_one_mutex", operation="replay_retained_mutex",
                    mutex_slot=mutex_slot, max_additional_observations=0, max_owner_samples=16 if owners else 0)
        report.update(schema="kn.mutex_investigation.v1", mutex_slot=mutex_slot, selection_evidence=None, selection_coverage=None,
                      continuous_ownership_established=False, continuous_wait_established=False,
                      direct_transfer_established=False, exact_change_time_established=False)
    if required > view_budget:
        return report
    assessment = assessment_for(capture, digest, message_waits=policy != INVESTIGATION_POLICY)
    if retained:
        augmented = mutex_assessment(original, capture, assessment, digest)
        if "sightings" in augmented:
            report["retained_mutex_coverage"] = augmented["coverage"]
        if "owner_history" in augmented:
            report["owner_coverage"] = augmented["owner_history"]["coverage"]
    diagnosis = diagnose(capture, assessment)
    check(target == diagnosis["primary"], "unresolved primary identity")
    if policy == MUTEX_POLICY:
        facts = selected_mutex_facts(original, augmented, digest, target, mutex_slot, selection)
        hypotheses, report["selection_coverage"] = mutex_hypotheses(facts, owners)
        report["selection_evidence"] = selection
        missing = [dict(candidate=h["claim"], mutex_slot=mutex_slot, unobserved=[needs[h["claim"]]]) for h in hypotheses
                   if h["verdict"] == "inconclusive"]
    else:
        facts = bound_facts(original, diagnosis)
        hypotheses = wait_hypotheses(facts, CLAIM_POLICIES[policy])
        missing = [dict(candidate=c["candidate"], unobserved=c["unobserved"], next_observation=c["next_observation"])
                   for c in diagnosis["candidates"]]
    checks = check_proposed(rows, hypotheses)
    rejected = any(row["result"] != "verified" for row in checks)
    report.update(target=target, target_evidence=target_pointer, facts=facts, hypotheses=hypotheses, coverage=diagnosis["coverage"],
                  unclassified_views=diagnosis["unclassified_views"], proposal_checks=checks,
                  status="rejected" if rejected else "evaluated", stop_reason="proposal_not_verified" if rejected else "pinned_source_exhausted",
                  missing_observations=missing)
    plan["evaluated_views"] = required
    return report


def unique_object(pairs):
    result = dict(pairs)
    check(len(result) == len(pairs), "duplicate JSON key")
    return result


def read_capture(stream, digest):
    check(re.fullmatch(r"[0-9a-f]{64}", digest), "invalid SHA-256")
    raw = stream.read(OWNER_CAPTURE_LIMIT + 1)
    check(len(raw) <= OWNER_CAPTURE_LIMIT and hashlib.sha256(raw).hexdigest() == digest, "capture size or SHA-256 mismatch")
    capture = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    tagged = capture.get("schema") if type(capture) is dict else None
    check(tagged == MUTEX_OWNERS or len(raw) <= CAPTURE_LIMIT, "capture size limit exceeded")
    check(tagged in (*SERIES_SCHEMAS, RETAINED_MUTEX, MUTEX_OWNERS) or len(raw) <= SINGLE_CAPTURE_LIMIT,
          "single capture size limit exceeded")
    return capture, len(raw)


def assessment_for(capture, digest, *, message_waits=True):
    evaluate = series if type(capture) is dict and capture.get("schema") in SERIES_SCHEMAS else assess
    return evaluate(capture, digest, message_waits=message_waits)


def replay_stream(stream, digest, explain):
    capture, _ = read_capture(stream, digest)
    if type(capture) is dict and capture.get("schema") in (RETAINED_MUTEX, MUTEX_OWNERS):
        base = mutex_source(capture)
        wct = assessment_for(base, digest)
        report = mutex_assessment(capture, base, wct, digest)
        if explain:
            report["wct_diagnosis"] = diagnose(base, wct)
        return report
    result = assessment_for(capture, digest)
    return diagnose(capture, result) if explain else result


def replay(path, digest, *, explain=False):
    with path.open("rb") as stream:
        return replay_stream(stream, digest, explain)


def regular_identity(stream):
    if stream is None:
        return None
    info = os.fstat(stream.fileno())
    return info if stat.S_ISREG(info.st_mode) else None


def aliases_sink(identity):
    return identity is not None and any(sink is not None and os.path.samestat(identity, sink)
                                        for sink in (regular_identity(sys.stdout), regular_identity(sys.stderr)))


def diagnostic_allowed(stream, operands):
    sink = regular_identity(stream)
    if sink is None:
        return True
    stdin = regular_identity(sys.stdin)
    if stdin is not None and os.path.samestat(sink, stdin):
        return False
    for operand in operands:
        if os.fspath(operand).startswith(("\\\\", "//")):
            return False
        try:
            if os.path.samestat(sink, os.stat(operand)):
                return False
        except (FileNotFoundError, NotADirectoryError):
            continue
        except (OSError, ValueError):
            return False
    return True


class ReplayArguments(argparse.ArgumentParser):
    def _print_message(self, message, file=None):
        # On help or invalid grammar argparse can print before it identifies the capture.
        if diagnostic_allowed(file or sys.stderr, sys.argv[1:]):
            super()._print_message(message, file)


def run_investigation(args):
    if args.check_claims and aliases_sink(regular_identity(sys.stdin)):
        return 2
    # Hold the original input until the result has been written. A disk-backed
    # diagnostic may already have an open hard link to this same file.
    if os.name == "nt":
        name = os.fspath(args.capture).replace("/", "\\").upper()
        if name.startswith(("\\\\.\\", "\\\\?\\")):
            check(re.match(r"^[A-Z]:\\", name[4:]) or name[4:].startswith("UNC\\"), "a saved capture file is required")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(args.capture, flags), "rb") as stream:
        identity = regular_identity(stream)
        if aliases_sink(identity):
            return 2
        check(identity is not None, "a saved capture file is required")
        budget = MAX_VIEWS if args.max_views is None else uint(args.max_views, MAX_VIEWS)
        capture, size = read_capture(stream, args.sha256)
        proposal = proposal_sha = None
        if args.check_claims:
            data = sys.stdin.buffer.read(PROPOSAL_LIMIT + 1)
            check(0 < len(data) <= PROPOSAL_LIMIT, "invalid proposal size")
            proposal = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique_object)
            check(type(proposal) is dict, "expected a typed claim proposal")
            proposal_sha = hashlib.sha256(data).hexdigest()
        report = investigate(capture, args.sha256, size, budget, proposal, proposal_sha, args.policy, args.mutex_slot)
        payload = memoryview((json.dumps(report, separators=(",", ":"), allow_nan=False) + "\n").encode("ascii"))
        try:
            while payload:
                sent = os.write(sys.stdout.fileno(), payload[:32768])
                if not sent:
                    return 3
                payload = payload[sent:]
        except OSError:
            return 3
        return 0 if report["status"] == "evaluated" else 1


def main():
    parser = ReplayArguments(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("--sha256", required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--diagnose", action="store_true", help="compare wait hypotheses using the original capture")
    modes.add_argument("--investigate", action="store_true", help="evaluate bounded wait claims and emit their original evidence IDs")
    modes.add_argument("--check-claims", action="store_true", help="verify a typed claim proposal from standard input")
    parser.add_argument("--max-views", type=int, help="maximum recorded root views to evaluate, from 0 to 16")
    parser.add_argument("--policy", choices=(*CLAIM_POLICIES, MUTEX_POLICY), help="wait investigation policy to apply or require")
    parser.add_argument("--mutex-slot", type=int, action="append", metavar="N",
                        help="check one zero-based owner selection or retained mutex slot in the pinned capture")
    args = parser.parse_args()
    try:
        if args.mutex_slot is not None:
            check(len(args.mutex_slot) == 1 and (args.investigate or args.check_claims), "expected one investigation mutex slot")
            args.mutex_slot = args.mutex_slot[0]
        if args.investigate or args.check_claims:
            return run_investigation(args)
        check(args.max_views is None and args.policy is None, "view budget and policy require an investigation")
        with args.capture.open("rb") as stream:
            if aliases_sink(regular_identity(stream)):
                return 2
            result = replay_stream(stream, args.sha256, args.diagnose)
            print(json.dumps(result, separators=(",", ":"), allow_nan=False), flush=True)
    except (OSError, ValueError, RecursionError) as exc:
        if diagnostic_allowed(sys.stderr, (args.capture,)):
            print(f"wait-chain replay failed: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
