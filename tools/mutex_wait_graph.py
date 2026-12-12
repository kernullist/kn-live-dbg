"""Time-bounded wait and ownership evidence for a single cooperative mutex recording."""
import mutex_wait_evidence as mutex
from owned_module_benchmark import check, encoded, sha
from saved_etl_comparison import digest, original


SCHEMA = "kn.mutex_wait_graph.v1"
GRAPH_LIMIT = 512 << 10
tick = mutex.tick


def key(*parts):
    return sha(encoded([SCHEMA, *parts]))


class Sources:
    def __init__(self, scope, wct, journal, package, report):
        self.scope = scope
        self.records = {}
        self.rows = [[], []]
        self.lines = [[], []]
        self.journal = self.add("journal", journal, 0, len(journal), report["journal_sha256"])
        self.wct = self.add("wct", wct, 0, len(wct), report["wct_sha256"])
        for slot, actor in enumerate(package["actors"]):
            raw, _ = original(actor["stdout"], mutex.ACTOR_LIMIT)
            offset, pin = 0, sha(raw)
            for line, row in enumerate(raw.split(b"\n")[:-1], 1):
                self.rows[slot].append(mutex.decode(row))
                self.lines[slot].append(self.add("actor_stdout", row+b"\n", offset, len(row)+1, pin,
                                                 actor=slot, line=line))
                offset += len(row)+1

    def add(self, source, raw, start, length, pin, **position):
        eid = key("record", self.scope, source, pin, start, length)
        self.records[eid] = dict(evidence_id=eid, source=source, source_sha256=pin, byte_offset=start,
                                 byte_length=length, record_sha256=sha(raw), **position)
        return eid

    def actor(self, slot, line, *paths):
        return dict(evidence_id=self.lines[slot][line-1], json_pointers=list(paths))

    def retained(self, slot):
        return dict(evidence_id=self.journal,
                    json_pointers=[f"/objects/{slot}/held_from", f"/objects/{slot}/native_name", "/held_until",
                                   "/witness_id", "/boot_id", "/qpc_hz"])

    def sighting(self, item):
        return dict(round=item["round"], query_qpc=item["query_qpc"], evidence_id=self.wct,
                    json_pointers=[item["timing"], item["name_comparison"], *item["evidence"]])


def held_window(obj, start, stop):
    # Cross-thread comparisons allow one tick of clock ambiguity on each side.
    lo = max(tick(obj["held_from_qpc"])+1, start)
    hi = min(tick(obj["held_until_qpc"])-1, stop)
    return [str(lo), str(hi)] if lo < hi else None


def names_match(package, wct):
    # Even a mutex with no incoming wait edge can have an owner edge.
    # Compare both retained names to the run and session independently.
    session = wct["session_id"]
    choices = ("session_name", "base_name") if session == 0 else ("session_name",)
    for slot, obj in enumerate(package["objects"]):
        valid = [mutex.WCT["witness_mutex_spelling"](wct["witness_id"], session, slot, kind) for kind in choices]
        if obj["native_name"]["utf16le"] not in valid:
            return False
    return True


def ownerships(actor, rows):
    """Primary ownership and acquisitions of the other mutex are separate intervals."""
    yield actor["owner"]
    for call in actor["waits"]:
        if call["outcome"] not in ("acquired", "abandoned_acquired"):
            continue
        # wait_end is after acquisition. A successful release's begin
        # marker is the last safe bound. Never extend to process retirement.
        bound, line, reason = str(actor["last_qpc"]), len(rows), "still_owned_at_last_actor_marker"
        for n, row in enumerate(rows[call["return_line"]:], call["return_line"]+1):
            if row["event"] == "release" and row["object"] == call["object"] and row["ok"]:
                bound, line, reason = row["begin"], n, "explicit_release"
                break
        yield dict(object=call["object"], acquired_qpc=call["return_qpc"], acquired_line=call["return_line"],
                   until_qpc=bound, until_line=line, end=reason, attempt=call["attempt"], outcome=call["outcome"])


def relationships(report, refs, enabled):
    objects, actors = report["retained_objects"], report["actors"]
    threads = [key("thread", refs.scope, a["root"]) for a in actors]
    locks = [key("mutex", refs.scope, slot) for slot in range(2)]
    nodes, edges, calls, missing = [], [], [[], []], []
    for slot, actor in enumerate(actors):
        admission = refs.actor(slot, 1, "/root", "/same_objects", "/boot_id", "/qpc_hz", "/witness_id")
        nodes.append(dict(node_id=threads[slot], kind="thread", actor=slot, generation=actor["root"],
                          complete=actor["complete"], evidence=[admission]))
        obj = objects[slot]
        nodes.append(dict(node_id=locks[slot], kind="mutex", object_slot=slot,
                          held_from_qpc=obj["held_from_qpc"], held_until_qpc=obj["held_until_qpc"],
                          evidence=[refs.retained(slot)]))
        for owner in ownerships(actor, refs.rows[slot]):
            index, start, stop = owner["object"], owner["acquired_line"], owner["until_line"]
            window = held_window(objects[index], tick(owner["acquired_qpc"])+1, tick(owner["until_qpc"])-1)
            if not enabled or not window:
                missing.append(dict(actor=slot, object_slot=index, acquired_line=start))
                continue
            edges.append(dict(edge_id=key("owned_by", refs.scope, slot, start), relation="owned_by",
                              source_node=locks[index], target_node=threads[slot], actor=slot, object_slot=index,
                              owner_semantics="exclusive_recursive_mutex", timeout_ms=None, cancellation="not_applicable",
                              valid_qpc=window, acquisition=owner.get("outcome", "initial"),
                              release_boundary=owner["end"], attempt=owner.get("attempt"),
                              evidence=[admission, refs.retained(index),
                                        dict(evidence_id=refs.wct, json_pointers=["/session_id", "/witness_id"]),
                                        refs.actor(slot, start, ""),
                                        refs.actor(slot, stop, "")]))
        for call in actor["waits"]:
            index, attempt = call["object"], call["attempt"]
            proof = [admission, refs.retained(index), refs.actor(slot, call["begin_line"], "")]
            if call["return_line"] is not None:
                proof.append(refs.actor(slot, call["return_line"], ""))
            sightings = [refs.sighting(item) for item in call["sightings"]]
            item = dict(actor=slot, attempt=attempt, object_slot=index, begin_qpc=call["begin_qpc"],
                        return_qpc=call["return_qpc"], timeout_ms=call["timeout_ms"], outcome=call["outcome"],
                        win32_error=call["win32_error"], observations=len(sightings), wait_edge_id=None,
                        evidence=proof + sightings)
            calls[slot].append(item)
            bounds = call["outstanding_interval_qpc"]
            if not enabled or not bounds or call["outcome"] in ("unobserved", "failed"):
                continue
            # Correlation has checked the name and owner in each WCT
            # sighting. Clip the supported interval to the two retained lifetimes.
            owner = actors[index]["owner"]
            window = held_window(objects[index],
                                 max(tick(bounds[0]), tick(call["begin_qpc"])+1, tick(owner["acquired_qpc"])+1),
                                 min(tick(bounds[1]), tick(call["return_qpc"])-1, tick(owner["until_qpc"])-1))
            if not window:
                continue
            item["wait_edge_id"] = key("waits_for", refs.scope, slot, attempt)
            edges.append(dict(edge_id=item["wait_edge_id"], relation="waits_for", source_node=threads[slot],
                              target_node=locks[index], actor=slot, object_slot=index, attempt=attempt,
                              valid_qpc=window, timeout_ms=call["timeout_ms"], cancellation="no_cancellation_parameter",
                              owner_semantics="exclusive_recursive_mutex", outcome=call["outcome"],
                              evidence=proof + [refs.actor(index, 1, "/root", "/same_objects"),
                                                refs.actor(index, owner["acquired_line"], ""),
                                                refs.actor(index, owner["until_line"], ""),
                                                sightings[0], sightings[-1]]))
    return nodes, edges, calls, missing, threads[0]


def cycle_path(active, root):
    # A source has at most one outstanding mutex call or one owner.
    # Follow the actual directed edges, never a union of adjacent slices.
    outgoing = {edge["source_node"]: edge for edge in active}
    check(len(outgoing) == len(active), "overlapping owners or attempts")
    node, path, seen = root, [], set()
    for relation in ("waits_for", "owned_by", "waits_for", "owned_by"):
        edge = outgoing.get(node)
        if node in seen or not edge or edge["relation"] != relation:
            return []
        seen.add(node)
        path.append(edge)
        node = edge["target_node"]
    return path if node == root else []


def timeline(scope, root, edges, at):
    boundaries = sorted({tick(value) for edge in edges for value in edge["valid_qpc"]})
    periods, cycles, point = [], [], None
    if at is not None:
        point = dict(qpc=at, active_edge_ids=[], cycle_id=None, status="outside_supported_intervals")
        selected = tick(at)
    for lo, hi in zip(boundaries, boundaries[1:]):
        active = [e for e in edges if tick(e["valid_qpc"][0]) <= lo and hi <= tick(e["valid_qpc"][1])]
        if not active:
            continue
        path = cycle_path(active, root)
        interval = [str(lo), str(hi)]
        period = dict(valid_qpc=interval, active_edge_ids=[e["edge_id"] for e in active], cycle_id=None)
        if path:
            ids = [edge["edge_id"] for edge in path]
            period["cycle_id"] = key("cycle", scope, ids, interval)
            cycles.append(dict(cycle_id=period["cycle_id"], classification="potential_wait_cycle",
                               valid_qpc=interval, lower_bound_ticks=str(hi-lo), edge_ids=ids,
                               attempts=[path[0]["attempt"], path[2]["attempt"]]))
        if point is not None and lo <= selected < hi:
            point.update(period, status="within_supported_interval")
        periods.append(period)
    return periods, cycles, point


def pairs(calls, cycles, enabled):
    result = []
    for left in calls[0]:
        for right in calls[1]:
            attempts = [left["attempt"], right["attempt"]]
            cycle = next((c for c in cycles if c["attempts"] == attempts), None)
            relation = "unresolved"
            if cycle:
                relation = "mutual_outstanding_wait"
            elif enabled and left["return_qpc"] is not None and right["return_qpc"] is not None:
                # Non-intersecting WCT bounds alone do not prove disjoint calls.
                if tick(left["return_qpc"])+1 < tick(right["begin_qpc"])-1:
                    relation = "left_returned_before_right_begin"
                elif tick(right["return_qpc"])+1 < tick(left["begin_qpc"])-1:
                    relation = "right_returned_before_left_begin"
            result.append(dict(attempts=attempts, relation=relation, cycle_id=cycle["cycle_id"] if cycle else None))
    return result


def build(wct, journal, at=None):
    report = mutex.assess(wct, journal)
    scope = key("scope", report["wct_sha256"], report["journal_sha256"], report["witness_id"],
                report["boot_id"], report["qpc_hz"])
    package = mutex.decode(journal)
    refs = Sources(scope, wct, journal, package, report)
    gaps = list(report["scope_gaps"])
    # A torn tail can still bound a preceding, closed attempt. The
    # requested control cannot override what was actually observed.
    enabled = not (set(gaps) - {"participant_incomplete", "serial_control_unconfirmed"})
    if enabled and not names_match(package, mutex.decode(wct)):
        enabled = False
        gaps.append("retained_name_mismatch")
    nodes, edges, calls, missing, root = relationships(report, refs, enabled)
    periods, cycles, point = timeline(scope, root, edges, at)
    if missing:
        gaps.append("ownership_interval_unavailable")
    if any(c["wait_edge_id"] is None for side in calls for c in side):
        gaps.append("wait_interval_unavailable")
    if point and point["status"] != "within_supported_interval":
        gaps.append("point_outside_supported_intervals")
    graph = dict(schema=SCHEMA, graph_scope=scope, status="partial" if gaps else "evaluated",
                 witness_id=report["witness_id"], boot_id=report["boot_id"], qpc_hz=report["qpc_hz"],
                 journal_sha256=report["journal_sha256"], wct_sha256=report["wct_sha256"],
                 nodes=nodes, edges=edges, calls=calls, attempt_pairs=pairs(calls, cycles, enabled),
                 intervals=periods, cycles=cycles, point=point, scope_gaps=gaps,
                 unqualified_ownership=missing, wct_coverage=report["wct_coverage"],
                 unmatched_mutex_observations=report["unmatched_mutex_observations"],
                 unqualified_wct_views=report["unqualified_wct_views"], source_records=list(refs.records.values()),
                 continuous_scheduler_blocking_established=False, previous_owner_at_wait_return_established=False,
                 deadlock_established=False, deadlock_excluded=False)
    check(len(encoded(graph)) <= GRAPH_LIMIT, "mutex graph exceeds limit")
    return graph


def render(wct, journal, at=None, expected=None):
    graph = build(wct, journal, at)
    ok = graph["status"] == "evaluated"
    if expected is None:
        return graph, int(not ok)
    actual = sha(encoded(graph))
    matched = digest(expected.lower()) == actual
    return (dict(schema="kn.mutex_wait_graph_check.v1", graph_scope=graph["graph_scope"],
                 graph_sha256=actual, matched=matched, status=graph["status"]), int(not (ok and matched)))
