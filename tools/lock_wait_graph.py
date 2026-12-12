"""Offline lock call, ownership and wait evidence within one cooperative Windows recording."""
import json
import re

from io_wait_study import liveness, sample_status
from owned_module_benchmark import check, decimal, encoded, fields, sha, uint
from saved_etl_comparison import digest


SCHEMA = "kn.lock_wait_journal.v1"
GRAPH = "kn.lock_wait_graph.v1"
SCENARIOS = ("shared", "recursive", "cycle", "serial", "fan-in")
LIMIT = 512 << 10
DWORD = 0xffffffff


def key(*values):
    return sha(encoded([GRAPH, *values]))


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate journal key")
    return obj


def tick(text):
    t = decimal(text)
    check(0 < t < 1 << 63, "invalid performance counter")
    return t


def resource(mode):
    return "mutex" if mode == "mutex" else "srw"


def compatible(left, right):
    return left == right == "shared"


def validate_plan(row):
    fields(row, "kind run seq schema scenario process actors locks boot_id qpc_hz ready_qpc", "lock plan")
    check(row["schema"] == SCHEMA and row["scenario"] in SCENARIOS, "unsupported journal")
    validate_participants(row, 2, 3)
    tick(row["ready_qpc"])
    fields(row["locks"], "mutex srw", "lock instances")
    check(decimal(row["locks"]["mutex"]) and decimal(row["locks"]["srw"]), "invalid lock instance")


def validate_participants(row, minimum, maximum):
    for token in (row["run"], row["boot_id"]):
        check(type(token) is str and re.fullmatch("[0-9a-f]{32}", token) and int(token, 16), "invalid run or boot")
    tick(row["qpc_hz"])
    proc = row["process"]
    fields(proc, "pid process_created", "process")
    check(uint(proc["pid"], DWORD) and decimal(proc["process_created"]), "invalid process generation")
    actors = row["actors"]
    check(type(actors) is list and minimum <= len(actors) <= maximum, "invalid actor roster")
    tids = set()
    for actor in actors:
        fields(actor, "tid thread_created binding", "lock actor")
        tid = uint(actor["tid"], DWORD)
        b = actor["binding"]
        fields(b, "status win32_error owner_pid thread_id thread_created", "actor handle binding")
        check(tid and tid not in tids and decimal(actor["thread_created"]) and b["status"] == "bound" and
              uint(b["win32_error"]) == 0 and uint(b["owner_pid"]) == proc["pid"] and
              uint(b["thread_id"]) == tid and b["thread_created"] == actor["thread_created"], "actor generation mismatch")
        tids.add(tid)


def disposition(row):
    action, mode, timeout, result = (row[k] for k in ("action", "mode", "timeout_ms", "result"))
    check(mode in ("shared", "exclusive", "mutex") and action in ("try", "wait", "release"), "unknown lock call")
    if action == "try":
        check(uint(timeout) == 0, "nonzero try timeout")
    elif action == "wait" and mode == "mutex":
        check(uint(timeout, 9000) > 0, "expected a finite mutex wait")
    else:
        check(timeout is None, "unexpected timeout")
    if action == "release":
        check(uint(result) == 1 if mode == "mutex" else result is None, "release not confirmed")
        return "released"
    if mode == "mutex":
        check(uint(result) in (0, 258), "unsupported mutex result")
        acquired = result == 0
    elif action == "try":
        acquired = uint(result, 1) == 1
    else:
        check(result is None, "unexpected SRW return value")
        acquired = True
    return "acquired" if acquired else "busy" if action == "try" else "timed_out"


class Source:
    def __init__(self, raw):
        check(0 < len(raw) <= LIMIT, "invalid journal size")
        *chunks, tail = raw.split(b"\n")
        check(1 <= len(chunks) <= 192 and len(tail) <= 8192, "journal extent exceeds limits")
        self.pin, self.lines, self.tail = sha(raw), [], len(tail)
        self.calls, self.samples, self.end = {}, [], None
        offset = previous_ms = previous_sample = 0
        last = {}
        for seq, chunk in enumerate(chunks):
            check(0 < len(chunk) <= 8192, "invalid journal row size")
            row = json.loads(chunk.decode("utf-8"), object_pairs_hook=unique)
            check(type(row) is dict and "kind" in row and uint(row.get("seq")) == seq and not self.end,
                  "missing or late record")
            if seq == 0:
                check(row.get("kind") == "plan", "expected a lock plan")
                validate_plan(row)
                self.plan = row
                self.scope = key("scope", self.pin, row["run"], row["boot_id"], row["process"], row["qpc_hz"])
                ready = latest = previous_sample = tick(row["ready_qpc"])
            check(row.get("run") == self.plan["run"], "foreign run")
            digest = sha(chunk+b"\n")
            self.lines.append(dict(evidence_id=key("record", self.scope, seq, digest), source_sha256=self.pin,
                                   record_sha256=digest, byte_offset=offset, byte_length=len(chunk)+1, line=seq+1,
                                   kind=row["kind"]))
            offset += len(chunk)+1
            if not seq:
                continue
            start, stop = tick(row.get("begin_qpc")), tick(row.get("end_qpc"))
            check(ready <= start <= stop, "call or observation outside initialized lifetime")
            if row["kind"] == "call":
                fields(row, "kind run seq actor tid action mode timeout_ms instance begin_qpc end_qpc result", "lock call")
                check(len(self.calls) < 48, "too many lock calls")
                actor = uint(row["actor"], len(self.plan["actors"])-1)
                check(uint(row["tid"]) == self.plan["actors"][actor]["tid"] and start >= last.get(actor, ready),
                      "actor identity or call order changed")
                row["outcome"] = disposition(row)
                check(row["instance"] == self.plan["locks"][resource(row["mode"])], "lock instance changed")
                self.calls[seq] = row
                last[actor] = stop
            elif row["kind"] == "sample":
                fields(row, "kind run seq call begin_qpc end_qpc observation", "thread observation")
                call = self.calls.get(uint(row["call"]))
                check(call and call["action"] == "wait" and previous_sample <= start, "unexpected thread sample")
                binding = self.plan["actors"][call["actor"]]["binding"]
                sample = row["observation"]
                previous_ms, status = sample_status(sample, len(self.samples), binding, previous_ms, False)
                row["waiting"] = status == "observed" and sample["thread_row"]["thread_state"] == 5
                self.samples.append(row)
                previous_sample = stop
            else:
                check(row["kind"] == "end" and not tail and latest <= start, "invalid end of lock recording")
                fields(row, "kind run seq retired begin_qpc end_qpc exclusive_try mutex_try mutex_release mutex_close", "teardown")
                retired = row["retired"]
                check(type(retired) is list and len(retired) == len(self.plan["actors"]), "incomplete retirement roster")
                self.end = row
                row["clean"] = ([liveness(r) for r in retired] == [0]*len(retired) and
                                [uint(row[k]) for k in ("exclusive_try", "mutex_try", "mutex_release", "mutex_close")] == [1, 0, 1, 1])
            latest = max(latest, stop)

    def ref(self, index, *pointers):
        return dict(evidence_id=self.lines[index]["evidence_id"], json_pointers=list(pointers or ("",)))

    def node(self, name):
        return key("node", self.scope, name)

    def nodes(self):
        for slot, actor in enumerate(self.plan["actors"]):
            yield dict(node_id=self.node(slot), kind="thread", actor=slot, tid=actor["tid"],
                       thread_created=actor["thread_created"], evidence=[self.ref(0, f"/actors/{slot}", "/process")])
        for name in ("srw", "mutex"):
            yield dict(node_id=self.node(name), kind=name, owner_semantics=semantics(name),
                       evidence=[self.ref(0, "/locks/"+name, "/ready_qpc")])


def semantics(lock):
    return "recursive_exclusive" if lock == "mutex" else "shared_readers_or_one_writer"


def owners(src, gaps):
    # A change of recursion depth ends one interval, even if the same
    # thread will still hold the mutex after a partial release.
    held, pending, edges = {}, {}, []
    for n, call in src.calls.items():
        actor, mode, outcome = call["actor"], call["mode"], call["outcome"]
        lock = resource(mode)
        pair = actor, lock
        state = held.get(pair)
        prior = pending.pop(actor, None)
        if call["action"] == "wait":
            check(prior is not None and src.calls[prior]["mode"] == mode, "no matching denied try")
            call["try_seq"] = prior
        else:
            check(prior is None, "denied try not followed by its wait")
        if outcome == "busy":
            check(not state, "owner reported contention with itself")
            pending[actor] = n
            continue
        if outcome == "timed_out":
            continue
        if state is None:
            check(outcome == "acquired", "release without acquisition")
            held[pair] = (mode, 1, [n])
            continue
        current, depth, history = state
        since = history[-1]
        history.append(n)
        check(mode == current and (outcome == "released" or mode == "mutex"), "unsupported recursion or mode change")
        lo = tick(src.calls[since]["end_qpc"])+1
        hi = tick(call["begin_qpc"])-1
        if lo < hi:
            edge_id = key("owner", src.scope, since, n)
            edges.append(dict(edge_id=edge_id, relation="owned_by", actor=actor, lock=lock, mode=mode, depth=depth,
                              source_node=src.node(lock), target_node=src.node(actor), valid_qpc=[str(lo), str(hi)],
                              owner_semantics=semantics(lock), timeout_ms=None, cancellation="not_applicable",
                              evidence=[src.ref(0, f"/actors/{actor}", "/locks/"+lock),
                                        *[src.ref(i) for i in history]]))
        else:
            gaps.add("ownership_interval_too_short")
        depth += -1 if outcome == "released" else 1
        if depth:
            held[pair] = (mode, depth, history)
        else:
            del held[pair]
    if pending or held:
        gaps.add("open_ownership_or_attempt")
    for i, left in enumerate(edges):
        for right in edges[i+1:]:
            if left["lock"] == right["lock"] and not compatible(left["mode"], right["mode"]):
                check(not intersection([left, right]), "overlapping incompatible ownership")
    return edges


def intersection(path):
    lo = max(tick(edge["valid_qpc"][0]) for edge in path)
    hi = min(tick(edge["valid_qpc"][1]) for edge in path)
    return [str(lo), str(hi)] if lo < hi else None


def blockers(ownership, call, item):
    lo, hi = tick(item["begin_qpc"]), tick(item["end_qpc"])
    return [o["edge_id"] for o in ownership if o["lock"] == resource(call["mode"]) and
            o["actor"] != call["actor"] and not compatible(o["mode"], call["mode"]) and
            tick(o["valid_qpc"][0]) <= lo and hi < tick(o["valid_qpc"][1])]


def waits(src, ownership, gaps):
    edges, attempts = [], []
    for index, call in src.calls.items():
        if call["action"] != "wait":
            continue
        actor, mode, prior = call["actor"], call["mode"], call["try_seq"]
        lock = resource(mode)
        refusal = blockers(ownership, call, src.calls[prior])
        attempt = dict(actor=actor, mode=mode, wait_line=index+1, try_line=prior+1, outcome=call["outcome"],
                       timeout_ms=call["timeout_ms"], call_qpc=[call["begin_qpc"], call["end_qpc"]],
                       observations=[], edge_ids=[], evidence=[src.ref(prior), src.ref(index)])
        attempts.append(attempt)
        segments = []
        last = None
        for row in src.samples:
            if row["call"] != index:
                continue
            interior = (tick(call["begin_qpc"])+1 < tick(row["begin_qpc"]) and
                        tick(row["end_qpc"])+1 < tick(call["end_qpc"]))
            owners_here = blockers(ownership, call, row) if row["waiting"] and interior else []
            attempt["observations"].append(dict(sample_line=row["seq"]+1, waiting=row["waiting"], interior=interior,
                                                evidence=src.ref(row["seq"], "/observation", "/begin_qpc", "/end_qpc")))
            if owners_here:
                if last != owners_here:
                    segments.append((owners_here, []))
                segments[-1][1].append(row)
            last = owners_here
        if not refusal:
            gaps.add("denied_try_without_confirmed_owner")
            continue
        for owner_ids, group in segments:
            if len(group) < 2:
                continue
            first, final = group[0], group[-1]
            lo, hi = tick(first["end_qpc"])+1, tick(final["begin_qpc"])-1
            if lo >= hi:
                continue
            edge_id = key("wait", src.scope, index, first["seq"], final["seq"])
            attempt["edge_ids"].append(edge_id)
            edges.append(dict(edge_id=edge_id, relation="waits_for", actor=actor, lock=lock, mode=mode,
                              source_node=src.node(actor), target_node=src.node(lock), valid_qpc=[str(lo), str(hi)],
                              owner_semantics=semantics(lock), timeout_ms=call["timeout_ms"], cancellation="no_cancel_argument",
                              outcome=call["outcome"], blocking_owner_ids=owner_ids, wait_line=index+1,
                              evidence=[src.ref(0, f"/actors/{actor}", "/locks/"+lock), src.ref(prior), src.ref(index),
                                        *[src.ref(s["seq"]) for s in group]]))
        if not attempt["edge_ids"]:
            gaps.add("wait_interval_unqualified")
    return edges, attempts


def cycles(src, ownership, waiting):
    # Follow only incompatible, simultaneously supported owners. The
    # lowest actor on the path supplies one canonical starting point.
    owners_by_id = {o["edge_id"]: o for o in ownership}
    result = []

    def visit(root, actor, path, seen):
        for wait in waiting:
            if wait["actor"] != actor or wait["target_node"] in seen:
                continue
            for owner_id in wait["blocking_owner_ids"]:
                owner = owners_by_id[owner_id]
                peer = owner["actor"]
                steps = [*path, wait, owner]
                window = intersection(steps)
                if not window or peer < root:
                    continue
                if peer == root:
                    ids = [e["edge_id"] for e in steps]
                    result.append(dict(cycle_id=key("cycle", src.scope, ids), classification="potential_wait_cycle",
                                       edge_ids=ids, actors=[e["actor"] for e in steps[::2]], valid_qpc=window,
                                       lower_bound_ticks=str(int(window[1])-int(window[0]))))
                elif owner["target_node"] not in seen:
                    visit(root, peer, steps, seen | {wait["target_node"], owner["target_node"]})

    for actor in range(len(src.plan["actors"])):
        visit(actor, actor, [], {src.node(actor)})
    return result


def control(name, ownership, waiting, attempts, paths):
    # The requested scenario can fail even with internally consistent
    # observations. It is never an input to cycle construction.
    owners_by_id = {o["edge_id"]: o for o in ownership}
    observed = [(w["actor"], w["mode"], sorted((owners_by_id[k]["actor"], owners_by_id[k]["depth"])
                                              for k in w["blocking_owner_ids"])) for w in waiting]
    calls = [(a["actor"], a["mode"], a["outcome"]) for a in attempts]
    if name == "recursive":
        return (calls == [(1, "mutex", "acquired")] and not paths and
                observed == [(1, "mutex", [(0, 2)]), (1, "mutex", [(0, 1)])])
    writer = (1, "exclusive", "acquired")
    left, right = (0, "mutex", "timed_out"), (2, "mutex", "timed_out")
    readers = [(1, "exclusive", [(0, 1), (2, 1)]), (1, "exclusive", [(2, 1)])]
    if name == "shared":
        return (calls == [writer, (0, "shared", "acquired")] and not paths and
                observed == readers + [(0, "shared", [(1, 1)])])
    blocked = [(0, "mutex", [(1, 1)])]
    if name == "serial":
        return (calls == [left, writer] and observed == blocked + readers and not paths and
                tick(attempts[0]["call_qpc"][1])+1 < tick(attempts[1]["call_qpc"][0])-1)
    if name == "cycle":
        return (calls == [writer, left] and observed == readers + blocked and
                [p["actors"] for p in paths] == [[0, 1]])
    return (calls == [writer, left, right] and observed == readers + blocked + [(2, "mutex", [(1, 1)])] and
            [p["actors"] for p in paths] == [[0, 1], [1, 2]] and intersection(paths) is not None)


def graph(raw, at=None, expected_process=None, expected_run=None):
    src = Source(raw)
    plan, gaps = src.plan, set()
    if expected_process is not None:
        check(expected_process == plan["process"] and expected_run == plan["run"], "child identity changed")
    if not src.end:
        gaps.add("incomplete_journal")
    elif not src.end["clean"]:
        gaps.add("cleanup_unconfirmed")
    ownership = owners(src, gaps)
    if not src.end or not src.end["clean"] or "open_ownership_or_attempt" in gaps:
        ownership = []
    waiting, attempts = waits(src, ownership, gaps)
    paths = cycles(src, ownership, waiting)
    verified = control(plan["scenario"], ownership, waiting, attempts, paths)
    if not verified:
        gaps.add("workload_unconfirmed")
    edges = ownership + waiting
    point = None
    if at is not None:
        selected = tick(at)
        def active(row):
            return tick(row["valid_qpc"][0]) <= selected < tick(row["valid_qpc"][1])
        point = dict(qpc=at, active_edge_ids=[e["edge_id"] for e in edges if active(e)],
                     cycle_ids=[p["cycle_id"] for p in paths if active(p)])
        if not point["active_edge_ids"]:
            gaps.add("point_outside_supported_intervals")
    report = dict(schema=GRAPH, graph_scope=src.scope, journal_sha256=src.pin, scenario=plan["scenario"],
                  run=plan["run"], boot_id=plan["boot_id"], qpc_hz=plan["qpc_hz"], process=plan["process"],
                  status="partial" if gaps else "evaluated", control_verified=verified, scope_gaps=sorted(gaps),
                  nodes=list(src.nodes()), edges=edges, attempts=attempts, cycles=paths, point=point,
                  cleanup_confirmed=bool(src.end and src.end["clean"]),
                  cleanup_evidence=src.ref(src.end["seq"]) if src.end else None,
                  source_records=src.lines, trailing_bytes=src.tail, continuous_scheduler_blocking_established=False,
                  deadlock_established=False, deadlock_excluded=False, provider_authenticated=False)
    check(len(encoded(report)) <= LIMIT, "lock graph exceeds size limit")
    return report


def render(raw, at, expected):
    report = graph(raw, at)
    ok = report["status"] == "evaluated"
    if expected is None:
        return report, int(not ok)
    actual = sha(encoded(report))
    match = digest(expected) == actual
    return (dict(schema="kn.lock_wait_graph_check.v1", graph_scope=report["graph_scope"],
                 status=report["status"], graph_sha256=actual, matched=match), int(not (ok and match)))
